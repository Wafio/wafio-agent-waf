//! The slots of the connections to one application. A freed one goes to the waiting client address
//! that holds the fewest of them; among equals to the one that got its last one longest ago, or
//! never; then to the one that has waited longest. An address with many requests in line does not
//! keep the others waiting behind them.
//!
//! An eighth of the slots is kept for addresses that hold none, so that a new one finds a slot
//! while others hold theirs for long. A single address that nobody else holds or waits beside
//! leaves a quarter of those: it can be a proxy that all visitors come through, or an attacker.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

/// The address a client is counted under: an IPv6 client may have a /56 to take addresses from.
pub fn network(address: IpAddr) -> IpAddr {
    match address.to_canonical() {
        IpAddr::V6(v6) => Ipv6Addr::from(u128::from(v6) & !(u128::MAX >> 56)).into(),
        v4 => v4,
    }
}

/// [`network`] of the client address as the pipeline writes it.
fn counted(remote: &[u8]) -> IpAddr {
    let address = std::str::from_utf8(remote)
        .ok()
        .and_then(|s| s.parse().ok());
    address.map_or(Ipv4Addr::UNSPECIFIED.into(), network)
}

pub struct FairSlots {
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// Above 0 with others in line only while none of them may have a slot.
    free: usize,
    /// How many of the free slots are only for addresses that hold none.
    kept: usize,
    /// Those that hold a slot or wait for one.
    clients: HashMap<IpAddr, Client>,
    /// Those that wait: by the slots held, the number of the last slot given to them, and the
    /// arrival of their first waiter.
    next: BTreeSet<(usize, u64, u64, IpAddr)>,
    arrivals: u64,
    /// Slots given so far.
    given: u64,
}

#[derive(Default)]
struct Client {
    held: usize,
    /// Without it an address that just gave a slot back, and holds none for that moment, would go
    /// before a new one with the requests it queued earlier. 0: never given one.
    last: u64,
    /// By arrival, with the waker of the last poll.
    waiting: BTreeMap<u64, Option<Waker>>,
}

impl State {
    /// Changes one client and keeps its place in `next`.
    fn change<T>(&mut self, address: IpAddr, f: impl FnOnce(&mut Client) -> T) -> T {
        let place = |c: &Client| {
            let first = c.waiting.keys().next();
            first.map(|&at| (c.held, c.last, at, address))
        };
        let client = self.clients.entry(address).or_default();
        if let Some(old) = place(client) {
            self.next.remove(&old);
        }
        let out = f(client);
        match place(client) {
            Some(new) => {
                self.next.insert(new);
            }
            None if client.held == 0 => {
                self.clients.remove(&address);
            }
            None => {}
        }
        out
    }

    /// Whether an address that holds `held` may have a slot now. One that holds some is among
    /// `clients`, so a single one there is itself.
    fn may_have(&self, held: usize) -> bool {
        let left = match (held, self.clients.len()) {
            (0, _) => 0,
            (_, 1) => self.kept.div_ceil(4),
            _ => self.kept,
        };
        self.free > left
    }

    /// A free slot for `address`, when it may have one.
    fn take(&mut self, address: IpAddr) -> bool {
        let held = self.clients.get(&address).map_or(0, |c| c.held);
        if !self.may_have(held) {
            return false;
        }
        self.free -= 1;
        self.give(address);
        true
    }

    /// Gives free slots to those in line. The first of them holds the fewest: when it may not
    /// have one, no other may.
    fn hand_out(&mut self) {
        while let Some(&(held, _, arrival, chosen)) = self.next.first() {
            if !self.may_have(held) {
                break;
            }
            self.free -= 1;
            self.give(chosen);
            let waker = self.change(chosen, |c| c.waiting.remove(&arrival));
            if let Some(waker) = waker.flatten() {
                waker.wake();
            }
        }
    }

    /// Counts a slot given to `address`.
    fn give(&mut self, address: IpAddr) {
        self.given += 1;
        let number = self.given;
        self.change(address, |c| (c.held, c.last) = (c.held + 1, number));
    }

    /// A slot of `address` is free again.
    fn release(&mut self, address: IpAddr) {
        self.change(address, |c| c.held -= 1);
        self.free += 1;
        self.hand_out();
    }
}

impl FairSlots {
    pub fn new(slots: usize) -> Arc<FairSlots> {
        Arc::new(FairSlots {
            state: Mutex::new(State {
                free: slots,
                kept: slots / 8,
                ..State::default()
            }),
        })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The slots nobody holds.
    pub fn free(&self) -> usize {
        self.lock().free
    }

    /// The free slots beyond the kept ones: what a request of an address that holds some can still
    /// get.
    pub fn free_unkept(&self) -> usize {
        let state = self.lock();
        state.free.saturating_sub(state.kept)
    }

    /// A slot for the client at `remote`; `None` when it would have to wait for one.
    pub fn try_acquire(self: &Arc<Self>, remote: &[u8]) -> Option<Slot> {
        let address = counted(remote);
        self.lock().take(address).then(|| Slot {
            slots: self.clone(),
            address,
        })
    }

    /// A slot for the client at `remote`, after a wait in line when it may not have one now. A
    /// wait that is dropped leaves the line.
    pub async fn acquire(self: &Arc<Self>, remote: &[u8]) -> Slot {
        let address = counted(remote);
        let arrival = {
            let mut state = self.lock();
            if state.take(address) {
                None
            } else {
                let arrival = state.arrivals;
                state.arrivals += 1;
                state.change(address, |c| c.waiting.insert(arrival, None));
                Some(arrival)
            }
        };
        if let Some(arrival) = arrival {
            let wait = InLine {
                slots: self,
                address,
                arrival,
                served: false,
            };
            wait.await;
        }
        Slot {
            slots: self.clone(),
            address,
        }
    }
}

/// A wait in line, over when a slot was given to `address` for it.
struct InLine<'a> {
    slots: &'a FairSlots,
    address: IpAddr,
    arrival: u64,
    served: bool,
}

impl Future for InLine<'_> {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let slots = self.slots;
        let mut state = slots.lock();
        let client = state.clients.get_mut(&self.address);
        if let Some(waker) = client.and_then(|c| c.waiting.get_mut(&self.arrival)) {
            *waker = Some(cx.waker().clone());
            return Poll::Pending;
        }
        self.served = true;
        Poll::Ready(())
    }
}

impl Drop for InLine<'_> {
    fn drop(&mut self) {
        if self.served {
            return;
        }
        let mut state = self.slots.lock();
        let left = state.change(self.address, |c| c.waiting.remove(&self.arrival));
        match left {
            // The one address that is left may now have more of the kept slots.
            Some(_) => state.hand_out(),
            // Chosen and not taken: the slot goes to the next one.
            None => state.release(self.address),
        }
    }
}

/// One held slot, handed on when it is dropped.
pub struct Slot {
    slots: Arc<FairSlots>,
    address: IpAddr,
}

impl Slot {
    /// The slots this is one of.
    pub fn slots(&self) -> &Arc<FairSlots> {
        &self.slots
    }

    /// The slot now serves the client at `remote`: a kept connection serves one after another.
    pub fn move_to(&mut self, remote: &[u8]) {
        let to = counted(remote);
        if to != self.address {
            let mut state = self.slots.lock();
            state.change(self.address, |c| c.held -= 1);
            state.give(to);
            state.hand_out();
            self.address = to;
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.slots.lock().release(self.address);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    type Wait = Pin<Box<dyn Future<Output = Slot> + Send>>;

    fn poll(wait: &mut Wait) -> Poll<Slot> {
        wait.as_mut().poll(&mut Context::from_waker(Waker::noop()))
    }

    /// A wait of `remote` that stands in line.
    fn queue(slots: &Arc<FairSlots>, remote: &str) -> Wait {
        let (slots, remote) = (slots.clone(), remote.to_owned());
        let mut wait: Wait = Box::pin(async move { slots.acquire(remote.as_bytes()).await });
        assert!(poll(&mut wait).is_pending(), "no slot is free");
        wait
    }

    fn served(wait: &mut Wait) -> Slot {
        match poll(wait) {
            Poll::Ready(slot) => slot,
            Poll::Pending => panic!("still waits"),
        }
    }

    fn take(slots: &Arc<FairSlots>, remote: &str) -> Slot {
        slots.try_acquire(remote.as_bytes()).expect("a free slot")
    }

    fn empty(slots: &FairSlots) -> bool {
        let state = slots.lock();
        state.clients.is_empty() && state.next.is_empty()
    }

    #[test]
    fn a_free_slot_goes_to_who_holds_the_fewest_then_to_who_waited_longest() {
        let slots = FairSlots::new(3);
        let mut x: Vec<_> = (0..3).map(|_| take(&slots, "10.0.0.9")).collect();
        let mut a = [queue(&slots, "10.0.0.1"), queue(&slots, "10.0.0.1")];
        let mut b = queue(&slots, "10.0.0.2");
        let mut c = queue(&slots, "10.0.0.3");
        x.pop();
        let _a0 = served(&mut a[0]);
        assert!(poll(&mut a[1]).is_pending() && poll(&mut b).is_pending());
        // The first client holds one now: the two that hold none go before its next one.
        x.pop();
        let _b = served(&mut b);
        x.pop();
        let _c = served(&mut c);
        assert!(poll(&mut a[1]).is_pending());
        assert!(slots.try_acquire(b"10.0.0.4").is_none());
        assert_eq!(slots.free(), 0);
    }

    #[test]
    fn an_address_that_was_just_served_goes_behind_one_that_was_not() {
        let slots = FairSlots::new(1);
        let held = take(&slots, "10.0.0.1");
        let mut again = queue(&slots, "10.0.0.1");
        let mut new = queue(&slots, "10.0.0.2");
        drop(held);
        let held = served(&mut new);
        assert!(poll(&mut again).is_pending());
        drop(held);
        let _again = served(&mut again);
    }

    fn refused(slots: &Arc<FairSlots>, remote: &str) -> bool {
        slots.try_acquire(remote.as_bytes()).is_none()
    }

    #[test]
    fn the_last_eighth_is_only_for_an_address_that_holds_none() {
        let slots = FairSlots::new(16);
        let _b = take(&slots, "10.0.0.2");
        let _a: Vec<_> = (0..13).map(|_| take(&slots, "10.0.0.1")).collect();
        assert!(refused(&slots, "10.0.0.1") && refused(&slots, "10.0.0.2"));
        assert_eq!((slots.free(), slots.free_unkept()), (2, 0));
        let _c = take(&slots, "10.0.0.3");
        let _d = take(&slots, "10.0.0.4");
        assert!(refused(&slots, "10.0.0.5"));
    }

    #[test]
    fn a_single_address_leaves_a_quarter_of_the_kept_slots() {
        for (all, may) in [(512, 496), (16, 15), (8, 7), (7, 7), (1, 1)] {
            let slots = FairSlots::new(all);
            let held: Vec<_> = (0..may).map(|_| take(&slots, "10.0.0.1")).collect();
            assert_eq!((held.len(), slots.free()), (may, all - may));
            assert!(refused(&slots, "10.0.0.1"));
            assert_eq!(refused(&slots, "10.0.0.2"), may == all);
        }
    }

    #[test]
    fn a_slot_given_back_goes_to_one_in_line_only_when_it_may_have_it() {
        let slots = FairSlots::new(16);
        let mut b: Vec<_> = (0..3).map(|_| take(&slots, "10.0.0.2")).collect();
        let _a: Vec<_> = (0..11).map(|_| take(&slots, "10.0.0.1")).collect();
        let _c = take(&slots, "10.0.0.3");
        let mut more = queue(&slots, "10.0.0.1");
        b.pop();
        // Two slots are free and it waits all the same: they are the kept ones.
        assert!(poll(&mut more).is_pending());
        assert_eq!(slots.free(), 2);
        b.pop();
        let _more = served(&mut more);
        assert_eq!(slots.free(), 2);
    }

    #[test]
    fn an_address_whose_last_slot_comes_back_may_have_a_kept_one() {
        let slots = FairSlots::new(16);
        let a = take(&slots, "10.0.0.1");
        let _b: Vec<_> = (0..13).map(|_| take(&slots, "10.0.0.2")).collect();
        let _c = take(&slots, "10.0.0.3");
        let mut again = queue(&slots, "10.0.0.1");
        drop(a);
        let _again = served(&mut again);
        assert_eq!(slots.free(), 1);
    }

    #[test]
    fn a_second_address_takes_nothing_back_and_its_leaving_frees_the_kept_slots() {
        let slots = FairSlots::new(16);
        let mut a: Vec<_> = (0..15).map(|_| take(&slots, "10.0.0.1")).collect();
        let mut first = queue(&slots, "10.0.0.1");
        let b = take(&slots, "10.0.0.2");
        a.pop();
        assert!(poll(&mut first).is_pending());
        assert_eq!((slots.free(), a.len()), (1, 14));
        drop(b);
        let _first = served(&mut first);
        assert_eq!(slots.free(), 1);
    }

    #[test]
    fn a_wait_that_is_dropped_leaves_the_line() {
        let slots = FairSlots::new(1);
        let held = take(&slots, "10.0.0.9");
        let first = queue(&slots, "10.0.0.1");
        let mut second = queue(&slots, "10.0.0.2");
        drop(first);
        drop(held);
        drop(served(&mut second));
        // Nobody waits for the one that was dropped last.
        assert_eq!(slots.free(), 1);
        assert!(empty(&slots));
    }

    #[test]
    fn a_wait_dropped_in_the_moment_it_is_chosen_hands_the_slot_on() {
        let slots = FairSlots::new(1);
        let held = take(&slots, "10.0.0.9");
        let chosen = queue(&slots, "10.0.0.1");
        let mut next = queue(&slots, "10.0.0.2");
        drop(held);
        drop(chosen);
        drop(served(&mut next));
        assert_eq!(slots.free(), 1);
        assert!(empty(&slots));
    }

    #[test]
    fn an_ipv6_network_of_56_bits_is_one_client_and_a_slot_can_move() {
        let slots = FairSlots::new(2);
        let mut kept = take(&slots, "2001:db8:1::1");
        let other = take(&slots, "10.0.0.9");
        let mut near = queue(&slots, "2001:db8:1:ff::2");
        let mut far = queue(&slots, "2001:db8:1:100::1");
        drop(other);
        let _far = served(&mut far);
        assert!(poll(&mut near).is_pending());
        kept.move_to(b"10.0.0.5");
        drop(kept);
        let _near = served(&mut near);
    }

    #[tokio::test]
    async fn a_task_in_line_is_woken() {
        let slots = FairSlots::new(1);
        let held = take(&slots, "10.0.0.1");
        let waiting = slots.clone();
        let next = tokio::spawn(async move { waiting.acquire(b"10.0.0.2").await });
        while slots.lock().next.is_empty() {
            tokio::task::yield_now().await;
        }
        drop(held);
        let done = tokio::time::timeout(Duration::from_secs(5), next).await;
        done.expect("woken").expect("a slot");
    }

    #[test]
    fn ten_thousand_waiting_clients_stay_cheap() {
        let slots = FairSlots::new(8);
        let mut held: Vec<_> = (1..9)
            .map(|i| take(&slots, &format!("10.0.0.{i}")))
            .collect();
        let started = Instant::now();
        let mut waits: Vec<_> = (0..10_000u32)
            .map(|i| queue(&slots, &Ipv4Addr::from(0x0b00_0000 + i).to_string()))
            .collect();
        for wait in &mut waits {
            held.remove(0);
            held.push(served(wait));
        }
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
        drop(held);
        assert_eq!(slots.free(), 8);
        assert!(empty(&slots));
    }
}
