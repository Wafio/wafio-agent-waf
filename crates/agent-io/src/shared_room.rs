//! Memory, or room on the disk, that all connections of the agent share: for WebSocket messages that
//! are not whole yet or not handed on, and for request bodies while they arrive. Many clients that
//! each begin one and never end it take no more than the room.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tokio::time::Instant;

/// What a message holds without asking. Ordinary chat stays below it.
pub const SMALL: usize = 4 << 10;
/// The most that all messages hold beyond [`SMALL`] each.
pub const MESSAGES: usize = 64 << 20;
/// A message moves at least [`PACE`] bytes in this time while others wait for its room.
pub const PACE_TIME: Duration = Duration::from_secs(3);
pub const PACE: usize = 64 << 10;
const LOOK_AGAIN: Duration = Duration::from_millis(100);
/// How long a client leaves the turn past the room to others.
const PAST_AGAIN: Duration = Duration::from_secs(2);

#[derive(Debug)]
pub struct SharedRoom {
    size: usize,
    taken: Mutex<Taken>,
}

#[derive(Debug, Default)]
struct Taken {
    all: usize,
    by_client: HashMap<Arc<[u8]>, usize>,
    /// Whose message goes past the room, see [`Lease::grow`].
    past: Option<Arc<[u8]>>,
    /// Whose went before, and until when.
    last_past: Option<(Arc<[u8]>, Instant)>,
    /// How many messages wait for room, by client.
    waiting: HashMap<Arc<[u8]>, usize>,
    /// Those of them whose client would have no more than a sixteenth of the room. They wait only
    /// because of others; one that holds much itself asks nobody's room back.
    kept_out: usize,
    all_waiting: usize,
}

impl SharedRoom {
    pub fn new(size: usize) -> Arc<SharedRoom> {
        Arc::new(SharedRoom {
            size,
            taken: Mutex::default(),
        })
    }

    fn taken(&self) -> MutexGuard<'_, Taken> {
        self.taken.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A client holds no more than what is left free. One alone gets half of the room, ten get an
    /// eleventh each, and there is always some for the next.
    fn has_room(&self, taken: &Taken, client: &[u8], more: usize) -> bool {
        let has = taken.by_client.get(client).copied().unwrap_or(0);
        has + more <= self.size.saturating_sub(taken.all + more)
    }

    /// Whether `client` soon finds no room.
    pub fn is_scarce(&self, client: &[u8]) -> bool {
        !self.has_room(&self.taken(), client, self.size / 16)
    }

    /// Whether a message waits for what `client` holds: one of its own, one of a client that
    /// would still hold little, or any when `client` has the turn past the room.
    pub fn is_waited_for(&self, client: &[u8]) -> bool {
        let taken = self.taken();
        taken.kept_out > 0
            || taken.waiting.contains_key(client)
            || (taken.all_waiting > 0 && taken.past.as_deref() == Some(client))
    }
}

/// A message that waits for room.
struct Waiting {
    room: Arc<SharedRoom>,
    client: Arc<[u8]>,
    kept_out: bool,
}

impl Waiting {
    fn new(lease: &Lease, len: usize) -> Waiting {
        let (room, client) = (lease.room.clone(), lease.client.clone());
        let mut taken = room.taken();
        let has = taken.by_client.get(&client).copied().unwrap_or(0);
        let kept_out = has + len.saturating_sub(lease.has) <= room.size / 16;
        taken.kept_out += usize::from(kept_out);
        taken.all_waiting += 1;
        *taken.waiting.entry(client.clone()).or_default() += 1;
        drop(taken);
        Waiting {
            room,
            client,
            kept_out,
        }
    }
}

impl Drop for Waiting {
    fn drop(&mut self) {
        let mut taken = self.room.taken();
        taken.kept_out -= usize::from(self.kept_out);
        taken.all_waiting -= 1;
        if let Some(n) = taken.waiting.get_mut(&self.client) {
            *n -= 1;
            if *n == 0 {
                taken.waiting.remove(&self.client);
            }
        }
    }
}

/// What one message or body holds, given back when it is dropped.
#[derive(Debug)]
pub struct Lease {
    room: Arc<SharedRoom>,
    client: Arc<[u8]>,
    /// The bytes that count in the room.
    has: usize,
    /// The message goes past the room.
    past: bool,
}

impl Lease {
    pub fn new(room: Arc<SharedRoom>, client: Arc<[u8]>) -> Lease {
        Lease {
            room,
            client,
            has: 0,
            past: false,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.has == 0 && !self.past
    }

    pub fn is_waited_for(&self) -> bool {
        self.room.is_waited_for(&self.client)
    }

    pub fn client(&self) -> &Arc<[u8]> {
        &self.client
    }

    /// Makes this enough for `len` bytes, when the room has that much now.
    pub fn take(&mut self, len: usize) -> bool {
        let more = len.saturating_sub(self.has);
        let mut taken = self.room.taken();
        let fits = self.past || self.room.has_room(&taken, &self.client, more);
        if fits && !self.past {
            taken.all += more;
            *taken.by_client.entry(self.client.clone()).or_default() += more;
            self.has += more;
        }
        fits
    }

    /// Makes this enough for a message of `len` bytes. It waits for room, for `wait` at most; false
    /// when there is none by then.
    ///
    /// One message at a time goes past the room: one that is longer than what a client ever gets, or
    /// one that already holds a part, so that messages which each hold a part never wait for one
    /// another. The next turn goes to another client, if one waits.
    pub async fn grow(&mut self, len: usize, wait: Duration) -> bool {
        let start = Instant::now();
        let mut waiting = None;
        while !self.try_grow(len) {
            waiting.get_or_insert_with(|| Waiting::new(self, len));
            if start.elapsed() >= wait {
                return false;
            }
            tokio::time::sleep(LOOK_AGAIN).await;
        }
        true
    }

    fn try_grow(&mut self, len: usize) -> bool {
        if self.take(len) {
            return true;
        }
        let mut taken = self.room.taken();
        let may_pass = self.has > 0 || len > self.room.size / 2;
        let others_wait = taken.all_waiting > taken.waiting.get(&self.client).copied().unwrap_or(0);
        let again = others_wait
            && matches!(&taken.last_past, Some((who, until)) if *who == self.client && Instant::now() < *until);
        if may_pass && taken.past.is_none() && !again {
            taken.past = Some(self.client.clone());
            self.past = true;
        }
        self.past
    }

    pub fn clear(&mut self) {
        if self.is_empty() {
            return;
        }
        let mut taken = self.room.taken();
        taken.all -= self.has;
        if let Some(n) = taken.by_client.get_mut(&self.client) {
            *n -= self.has;
            if *n == 0 {
                taken.by_client.remove(&self.client);
            }
        }
        if self.past {
            taken.last_past = Some((self.client.clone(), Instant::now() + PAST_AGAIN));
            taken.past = None;
        }
        (self.has, self.past) = (0, false);
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: usize = 1 << 20;

    fn lease(room: &Arc<SharedRoom>, client: &str) -> Lease {
        Lease::new(room.clone(), client.as_bytes().into())
    }

    /// The MiB that `client` gets in messages of one.
    fn all_it_gets(room: &Arc<SharedRoom>, client: &str) -> Vec<Lease> {
        let mut got = Vec::new();
        loop {
            let mut l = lease(room, client);
            if !l.try_grow(MIB) {
                return got;
            }
            got.push(l);
        }
    }

    #[test]
    fn one_client_never_takes_all_and_the_room_is_never_exceeded() {
        let room = SharedRoom::new(MESSAGES);
        let first = all_it_gets(&room, "a");
        assert_eq!(first.len(), 32);
        assert!(room.is_scarce(b"a") && !room.is_scarce(b"b"));
        let others: Vec<_> = (0..200)
            .map(|i| all_it_gets(&room, &i.to_string()))
            .collect();
        assert_eq!(others[0].len(), 16);
        assert!(room.taken().all <= MESSAGES);
        assert!(room.is_scarce(b"new"));
        drop((first, others));
        let taken = room.taken();
        assert_eq!((taken.all, taken.by_client.len()), (0, 0));
    }

    #[tokio::test(start_paused = true)]
    async fn a_message_waits_for_room_and_gives_up() {
        let room = SharedRoom::new(MESSAGES);
        let mut held = all_it_gets(&room, "a");
        let mut next = lease(&room, "a");
        let wait = Duration::from_secs(10);
        assert!(!next.grow(MIB, wait).await);
        let freed = async {
            tokio::time::sleep(wait / 2).await;
            held.clear();
        };
        let (got, ()) = tokio::join!(next.grow(MIB, wait), freed);
        assert!(got);
    }

    /// Only what others wait for is asked back, and one client that waits on its own account does
    /// not take it from the others.
    #[tokio::test(start_paused = true)]
    async fn room_is_asked_back_when_a_message_waits_for_it() {
        let room = SharedRoom::new(MESSAGES);
        let mut long = lease(&room, "a");
        assert!(long.take(30 * MIB));
        assert!(!room.is_waited_for(b"a"), "nobody waits");
        let wait = Duration::from_secs(5);
        let look = async {
            tokio::time::sleep(wait / 2).await;
            (room.is_waited_for(b"a"), room.is_waited_for(b"b"))
        };
        let mut own = lease(&room, "a");
        let (got, asked) = tokio::join!(own.grow(8 * MIB, wait), look);
        assert_eq!((got, asked), (false, (true, false)));
        let mut little = lease(&room, "c");
        assert!(little.take(MIB));
        long.clear();
        assert!(long.take(28 * MIB));
        let look = async {
            tokio::time::sleep(wait / 2).await;
            room.is_waited_for(b"c")
        };
        let (got, asked) = tokio::join!(own.grow(4 * MIB, wait), look);
        assert_eq!((got, asked), (false, false), "its client holds much itself");
        // One that announces a long message, then one that asks for little while the room is full.
        let others: Vec<_> = (0..200)
            .map(|i| all_it_gets(&room, &i.to_string()))
            .collect();
        for (len, expected) in [(30 * MIB, false), (MIB, true)] {
            let look = async {
                tokio::time::sleep(wait / 2).await;
                room.is_waited_for(b"a")
            };
            let mut other = lease(&room, "b");
            let (got, asked) = tokio::join!(other.grow(len, wait), look);
            assert_eq!((got, asked), (false, expected), "{len} bytes");
        }
        drop(others);
        assert!(!room.is_waited_for(b"a"));
    }

    #[tokio::test(start_paused = true)]
    async fn the_turn_past_the_room_goes_round() {
        let room = SharedRoom::new(MESSAGES);
        let mut first = lease(&room, "a");
        assert!(first.try_grow(40 * MIB));
        first.clear();
        assert!(first.try_grow(40 * MIB), "nobody else waits");
        let mut other = lease(&room, "b");
        let turns = async {
            tokio::time::sleep(LOOK_AGAIN / 2).await;
            first.clear();
            assert!(!first.try_grow(40 * MIB), "another one waits");
        };
        let (got, ()) = tokio::join!(other.grow(40 * MIB, Duration::from_secs(1)), turns);
        assert!(got);
    }

    #[tokio::test(start_paused = true)]
    async fn one_message_at_a_time_goes_past_the_room() {
        let room = SharedRoom::new(MESSAGES);
        let (mut one, mut two) = (lease(&room, "a"), lease(&room, "b"));
        // Longer than a client ever gets, and it takes nothing from the others.
        assert!(one.try_grow(100 * MIB) && !two.try_grow(100 * MIB));
        assert_eq!(all_it_gets(&room, "c").len(), 32);
        one.clear();
        assert!(two.try_grow(100 * MIB));
        two.clear();
        // Each holds a part and none gets the rest: they end one after the other, and then the ones
        // that hold nothing.
        let mut parts: Vec<_> = (0..500).map(|i| lease(&room, &i.to_string())).collect();
        for step in 1..=8 {
            for l in &mut parts {
                l.try_grow(step * MIB / 8);
            }
        }
        parts.sort_by_key(|l| (!l.past, l.has == 0));
        for mut l in parts {
            assert!(l.try_grow(MIB), "{} bytes held", l.has);
        }
        assert_eq!(room.taken().all, 0);
    }
}
