//! One table of the open connections of every listener: the limit of the whole agent, and which
//! waiting connection ends to make room for a new one.
//!
//! A connection waits while the agent waits for its client: the TLS handshake, a request head, a
//! body, an answer the client takes slowly, the next message of a WebSocket, and while its request
//! stands in a queue. It is served while the agent, the engine or the application works; a
//! WebSocket, and a client that was slow with its answer, wait then too. Only a waiting one is ever
//! ended, and it learns that where it waits ([`Place::ended`]).

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::sync::Notify;
use wafio_agent_io::fair_slots::network;
use wafio_agent_io::queue::{WAITER, Waiter};
use wafio_agent_io::shared_room::PACE;

/// The least and the most a bundle may set.
pub const MIN_CONNECTIONS: usize = 1000;
pub const MAX_CONNECTIONS: usize = 262_144;
/// Connections the automatic number gives for each GiB of memory: what is left of it beside a control
/// plane and its database, for the connections that cost most.
const PER_GIB: u64 = 2000;
/// The automatic number where the memory of the host cannot be read.
const UNKNOWN_MEMORY: usize = 4000;
/// One in this many of the number may take its answer slowly at the same time. Each of those holds
/// some 330 KiB, in the buffers of the agent and in the kernel.
const TAKING_SLOWLY: usize = 8;
/// A client that takes this much of its answer in a second ends after the slower ones, unless its
/// address or its IPv6 /48 has more than one in [`FAST_SHARE`] of those places, or has [`MANY`] while
/// the fast ones have more than half of all. One held up for the
/// first time counts as such until it is judged: it would be the only slow one among fast ones.
pub(crate) const FAST_BYTES: usize = PACE;
const FAST_SHARE: usize = 8;
/// Clients held up for the first time end before the slow ones while they have more than one in this
/// many of those places: they need not have taken a byte. Of them the address with the most loses
/// one first. When that has fewer than [`MANY`], as a visitor who opens a page of pictures, it is
/// the one of the first [`COMPARED`] that left most of them untaken in the last [`LATELY`] to twice
/// that: it closed them, or took too little. Answers that are taken do not count, so an office is not
/// in front, nor do those that ended here: who loses one would lose the next ones too.
const NEW_SHARE: usize = 2;
const COMPARED: usize = 64;
const LATELY: Duration = Duration::from_secs(5);
/// How long that holds without another such second.
const FAST_FOR: Duration = Duration::from_millis(1500);
/// An address that holds this many waiting connections is taken for the one that fills the table.
/// While none does, an IPv6 /48 that holds more than one in [`BLOCK_SHARE`] of the limit is: one
/// customer of a provider can have all 256 networks of it. Less than that can be the visitors of a
/// mobile network, which are many to a /48 and not to blame.
const MANY: usize = 8;
const BLOCK_SHARE: usize = 64;
/// Waiting connections one new connection ends at most: two, so that a lowered limit is reached.
const ENDED_AT_ONCE: usize = 2;
/// A body or an answer is judged in windows of this: one that brought [`STEADY_BYTES`] in one has
/// kept the pace.
pub(crate) const STEADY_WINDOW: Duration = Duration::from_secs(1);
pub(crate) const STEADY_BYTES: usize = PACE / 3;
/// A waiting connection counts from a time, and among equals the earliest ends first. An idle one
/// counts from when it became idle. One in the middle of something (a handshake and first head, a
/// body, a request in a queue) counts from [`STARTED_CREDIT`] after that began, a body that keeps the
/// pace from [`STEADY_BODY_CREDIT`] after now and an answer that does from [`STEADY_CREDIT`]. Those
/// are longer by the longest time between two looks, 3 s and [`GULP`]: a transfer that keeps the pace
/// never counts earlier than a connection that has just started. An answer counts from
/// [`STEADY_CREDIT`] when it is first held up too, or among clients that all take theirs slowly but
/// steadily the newest would end itself.
pub(crate) const STARTED_CREDIT: Duration = Duration::from_secs(6);
const STEADY_BODY_CREDIT: Duration = Duration::from_secs(9);
pub(crate) const STEADY_CREDIT: Duration = Duration::from_secs(12);
/// The longest time between two parts of an answer that is taken at a steady pace. A program that
/// reads 30 KB a second opens its receive window again only when half of its buffer is free, and so
/// takes 128 KiB every 4.4 s.
pub(crate) const GULP: Duration = Duration::from_secs(6);

/// The automatic number for a host of `memory` bytes.
pub(crate) fn automatic(memory: Option<u64>) -> usize {
    const HALF_GIB: u64 = 1 << 29;
    let Some(memory) = memory.filter(|&m| m > 0) else {
        return UNKNOWN_MEMORY;
    };
    // A "2 GB" host reports a little under 2 GiB: up to the next half GiB first.
    let n = memory.div_ceil(HALF_GIB).saturating_mul(PER_GIB) / 2;
    let n = n.saturating_add(50) / 100 * 100;
    usize::try_from(n)
        .unwrap_or(MAX_CONNECTIONS)
        .clamp(MIN_CONNECTIONS, MAX_CONNECTIONS)
}

/// The soft `Max open files` of `/proc/self/limits`; `None` when it is unlimited or not there.
fn open_files(limits: &str) -> Option<u64> {
    let line = limits
        .lines()
        .find_map(|l| l.strip_prefix("Max open files"))?;
    line.split_whitespace().next()?.parse().ok()
}

/// The connections `open_files` descriptors are enough for. A proxied connection takes two; the
/// listeners, the control link, the upstream pools and files take their share of the rest.
fn room_for(open_files: Option<u64>) -> usize {
    open_files.map_or(MAX_CONNECTIONS, |n| {
        let spare = (n / 4).min(1024);
        usize::try_from((n - spare) / 2)
            .unwrap_or(MAX_CONNECTIONS)
            .clamp(1, MAX_CONNECTIONS)
    })
}

/// What the limit on open files of this process allows.
pub(crate) fn open_file_room() -> usize {
    let limits = std::fs::read_to_string("/proc/self/limits").unwrap_or_default();
    room_for(open_files(&limits))
}

/// Since when a connection waits, and which it is.
type Since = (Instant, u64);

/// The waiting connections, so that the one to end is found without a look at the others.
#[derive(Default)]
struct Waiting {
    /// Those of each address, the earliest first.
    of: HashMap<IpAddr, BTreeSet<Since>>,
    /// The addresses by how many of theirs wait, then by how long the first one has.
    rank: BTreeSet<(usize, Reverse<Since>, IpAddr)>,
    /// Those of each IPv6 /48, the earliest first, and the /48s by how many of theirs wait.
    of_block: HashMap<u64, BTreeSet<Since>>,
    blocks: BTreeSet<(usize, u64)>,
    /// Those of trusted proxies, which stand for many visitors.
    proxies: BTreeSet<Since>,
    /// Addresses with fewer than this count as equals.
    equals: usize,
}

/// The /48 of an IPv6 address.
fn block(address: IpAddr) -> Option<u64> {
    match address {
        IpAddr::V6(v6) => Some((u128::from(v6) >> 80) as u64),
        IpAddr::V4(_) => None,
    }
}

impl Waiting {
    /// Puts `at` in or takes it out, for `address`; `None` = a trusted proxy.
    fn set(&mut self, address: Option<IpAddr>, at: Since, waits: bool) {
        let Some(address) = address else {
            if waits {
                self.proxies.insert(at);
            } else {
                self.proxies.remove(&at);
            }
            return;
        };
        let set = self.of.entry(address).or_default();
        if let Some(&first) = set.first() {
            let held = set.len().max(self.equals);
            self.rank.remove(&(held, Reverse(first), address));
        }
        if waits {
            set.insert(at);
        } else {
            set.remove(&at);
        }
        let (len, first) = (set.len(), set.first().copied());
        match first {
            Some(first) => {
                let held = len.max(self.equals);
                self.rank.insert((held, Reverse(first), address));
            }
            None => {
                self.of.remove(&address);
            }
        }
        let Some(block) = block(address) else {
            return;
        };
        let set = self.of_block.entry(block).or_default();
        self.blocks.remove(&(set.len(), block));
        if waits {
            set.insert(at);
        } else {
            set.remove(&at);
        }
        if set.is_empty() {
            self.of_block.remove(&block);
        } else {
            self.blocks.insert((set.len(), block));
        }
    }

    /// The connection to end: the earliest one of the address with the most, or of the /48 with the
    /// most when each address holds few ([`MANY`]); one of a trusted proxy only when no other waits.
    fn to_end(&self, limit: usize) -> Option<u64> {
        let proxies = || self.proxies.first().map(|&(_, id)| id);
        self.of_an_address(limit).or_else(proxies)
    }

    /// The earliest one of an address, or of a /48, that has more than `share`.
    fn of_the_greedy(&self, share: usize) -> Option<u64> {
        if let Some(&(held, Reverse((_, id)), _)) = self.rank.last()
            && held > share
        {
            return Some(id);
        }
        let (_, block) = self.blocks.last().filter(|(held, _)| *held > share)?;
        let &(_, id) = self.of_block.get(block)?.first()?;
        Some(id)
    }

    fn of_an_address(&self, limit: usize) -> Option<u64> {
        let &(held, Reverse(first), _) = self.rank.last()?;
        let share = (limit / BLOCK_SHARE).max(MANY);
        if held < MANY
            && let Some((_, block)) = self.blocks.last().filter(|(held, _)| *held > share)
            && let Some(&(_, id)) = self.of_block.get(block).and_then(BTreeSet::first)
        {
            return Some(id);
        }
        Some(first.1)
    }
}

struct Slot {
    /// The peer, or for a WebSocket behind a trusted proxy the visitor the proxy names.
    address: IpAddr,
    proxy: bool,
    websocket: bool,
    /// What it counts from while the agent waits for bytes of the client, while the client has
    /// bytes to take, and while its request stands in a queue. All `None` while it is served. The
    /// times can lie ahead of now ([`STARTED_CREDIT`]): they order, and are no spans.
    read: Option<Instant>,
    unread: Option<Instant>,
    queued: Option<Instant>,
    /// `unread`, but less far ahead for a client slower than the pace: the order of the slow ones.
    paced: Instant,
    /// It takes its answer fast, or was held up just now, see [`FAST_BYTES`].
    fast: bool,
    /// It was held up just now for the first time, and is not judged yet.
    new: bool,
    /// It counts in `lately`.
    untaken: bool,
    end: Arc<End>,
}

/// Tells every part of a connection that waits that the connection was ended.
#[derive(Default)]
struct End {
    ended: AtomicBool,
    wake: Notify,
}

impl Slot {
    fn ranked(&self) -> Option<IpAddr> {
        (!self.proxy).then_some(self.address)
    }

    /// Where the connection stands among the waiting ones; `None` while it is served.
    fn rank(&self) -> Option<Rank> {
        let since = [self.read, self.unread, self.queued]
            .into_iter()
            .flatten()
            .min()?;
        Some(Rank {
            address: self.ranked(),
            websocket: self.websocket,
            // A WebSocket message has its own room, and one goes to many visitors at once.
            unread: self.unread.is_some() && !self.websocket,
            fast: self.fast,
            new: self.new,
            since,
            paced: self.paced,
        })
    }
}

/// What places a waiting connection in the rankings.
#[derive(PartialEq, Eq)]
struct Rank {
    address: Option<IpAddr>,
    websocket: bool,
    unread: bool,
    fast: bool,
    new: bool,
    since: Instant,
    paced: Instant,
}

/// The connections a limit is about.
#[derive(Clone, Copy)]
enum Of {
    All,
    WebSockets,
    /// Those whose client takes its answer slowly.
    Unread,
}

#[derive(Default)]
struct Table {
    open: HashMap<u64, Slot>,
    waiting: Waiting,
    websockets_waiting: Waiting,
    /// Those whose client takes its answer slowly, the fast ones ([`FAST_BYTES`]) apart, and the
    /// times of the fast ones. The new ones ([`NEW_SHARE`]) are among the fast ones.
    unread_waiting: Waiting,
    fast_waiting: Waiting,
    new_waiting: Waiting,
    fast: BTreeSet<Since>,
    new: usize,
    /// How many of its new ones each address left untaken since `lately_from`, and in the
    /// [`LATELY`] before that.
    lately: [HashMap<IpAddr, u32>; 2],
    lately_from: Option<Instant>,
    websockets: usize,
    unread: usize,
    last_id: u64,
    limit: usize,
    closed_total: u64,
    full_at: u64,
}

impl Table {
    /// Changes connection `id` and keeps the ranking in step. `false`: it was ended.
    fn update(&mut self, id: u64, change: impl FnOnce(&mut Slot)) -> bool {
        let Some(slot) = self.open.get_mut(&id) else {
            return false;
        };
        let was = slot.rank();
        change(slot);
        let now = slot.rank();
        if was != now {
            for (rank, waits) in [(was, false), (now, true)] {
                let Some(rank) = rank else { continue };
                let at = (rank.since, id);
                self.waiting.set(rank.address, at, waits);
                if rank.websocket {
                    self.websockets_waiting.set(rank.address, at, waits);
                }
                if rank.unread {
                    if !rank.fast {
                        self.unread_waiting
                            .set(rank.address, (rank.paced, id), waits);
                    } else {
                        self.fast_waiting.set(rank.address, at, waits);
                        if waits {
                            self.fast.insert(at);
                        } else {
                            self.fast.remove(&at);
                        }
                    }
                    if rank.new {
                        self.new_waiting.set(rank.address, at, waits);
                        self.new = if waits { self.new + 1 } else { self.new - 1 };
                    }
                    self.unread = if waits {
                        self.unread + 1
                    } else {
                        self.unread - 1
                    };
                }
            }
        }
        true
    }

    /// Waits for bytes of the client, counting from `since`; one that waits for them keeps its time.
    fn wait(&mut self, id: u64, since: Instant) {
        self.update(id, |slot| {
            slot.read.get_or_insert(since);
        });
    }

    /// Nothing is waited for from the client's side of the request. `false`: it was ended.
    fn serve(&mut self, id: u64) -> bool {
        self.update(id, |slot| slot.read = None)
    }

    fn remove(&mut self, id: u64) -> Option<Slot> {
        self.update(id, |slot| {
            (slot.read, slot.unread, slot.queued) = (None, None, None);
        });
        let slot = self.open.remove(&id)?;
        self.websockets -= usize::from(slot.websocket);
        Some(slot)
    }

    /// Ends waiting connections until fewer than `most` are held, [`ENDED_AT_ONCE`] at most; of all
    /// connections, or of some only. How many were ended.
    fn make_room(&mut self, of: Of, most: usize) -> usize {
        let mut ended = 0;
        while ended < ENDED_AT_ONCE {
            let held = match of {
                Of::All => self.open.len(),
                Of::WebSockets => self.websockets,
                Of::Unread => self.unread,
            };
            if held < most {
                break;
            }
            let id = match of {
                Of::All => self.waiting.to_end(self.limit),
                Of::WebSockets => self.websockets_waiting.to_end(self.limit),
                Of::Unread => self.unread_to_end(most),
            };
            let Some(id) = id else { break };
            if let Some(slot) = self.remove(id) {
                slot.end.ended.store(true, Relaxed);
                slot.end.wake.notify_waiters();
            }
            ended += 1;
        }
        ended
    }

    /// Starts the next [`LATELY`] when it is time.
    fn turn_lately(&mut self) {
        let now = Instant::now();
        let from = *self.lately_from.get_or_insert(now);
        if now - from >= LATELY {
            let before = std::mem::take(&mut self.lately[0]);
            self.lately[1] = if now - from < 2 * LATELY {
                before
            } else {
                HashMap::new()
            };
            self.lately_from = Some(now);
        }
    }

    /// Counts a connection of `address` that its client closed while it was new, or that was not
    /// judged in time. Many addresses at once fill no more than the limit.
    fn note_untaken(&mut self, address: IpAddr) {
        self.turn_lately();
        let of = &mut self.lately[0];
        if of.len() < self.limit || of.contains_key(&address) {
            *of.entry(address).or_default() += 1;
        }
    }

    /// The client of `id` took of its answer after all: it is not new, and not counted as untaken.
    fn takes(&mut self, id: u64) {
        let mut counted = None;
        self.update(id, |slot| {
            slot.new = false;
            counted = std::mem::take(&mut slot.untaken).then_some(slot.address);
        });
        let Some(address) = counted else { return };
        let mut counts = self.lately.iter_mut().filter_map(|of| of.get_mut(&address));
        if let Some(n) = counts.find(|n| **n > 0) {
            *n -= 1;
        }
    }

    /// The connection to end of those held up for the first time.
    fn new_to_end(&self) -> Option<u64> {
        let id = self.new_waiting.of_an_address(self.limit)?;
        let rank = &self.new_waiting.rank;
        let &(held, Reverse(first), _) = rank.last()?;
        if held >= MANY || id != first.1 {
            return Some(id);
        }
        let often = |address: &IpAddr| -> u32 {
            let counts = self.lately.iter().filter_map(|of| of.get(address));
            counts.sum()
        };
        let compared = rank.iter().rev().take(COMPARED);
        let most = compared.max_by_key(|(held, _, address)| (often(address), *held));
        most.map(|&(_, Reverse((_, id)), _)| id)
    }

    /// The connection to end of those whose client takes its answer slowly.
    fn unread_to_end(&mut self, most: usize) -> Option<u64> {
        self.turn_lately();
        let still = Instant::now() + STEADY_CREDIT - FAST_FOR;
        while let Some(&at) = self.fast.first().filter(|(since, _)| *since < still) {
            let mut untaken = None;
            if !self.update(at.1, |slot| {
                untaken = slot.ranked().filter(|_| slot.new);
                slot.untaken |= untaken.is_some();
                (slot.fast, slot.new) = (false, false);
            }) {
                self.fast.remove(&at);
            }
            if let Some(address) = untaken {
                self.note_untaken(address);
            }
        }
        let (slow, fast) = (&self.unread_waiting, &self.fast_waiting);
        if let Some(id) = fast.of_the_greedy((most / FAST_SHARE).max(MANY)) {
            return Some(id);
        }
        if self.new > most / NEW_SHARE
            && let Some(id) = self.new_to_end()
        {
            return Some(id);
        }
        if self.fast.len() > most / NEW_SHARE
            && let Some(&(MANY.., Reverse((_, id)), _)) = fast.rank.last()
        {
            return Some(id);
        }
        slow.of_an_address(self.limit)
            .or_else(|| fast.of_an_address(self.limit))
            .or_else(|| slow.to_end(self.limit))
            .or_else(|| fast.to_end(self.limit))
    }

    /// The line that says the limit is reached, with the address that has most waiting.
    fn line(&self) -> String {
        let most = self
            .waiting
            .rank
            .last()
            .map_or_else(String::new, |&(n, _, address)| {
                let net = if address.is_ipv6() { "/56" } else { "" };
                format!(", {n} waiting connections from {address}{net}, the most of one address")
            });
        format!(
            "[connections] the limit is reached: {} open of {}, {} of them WebSockets{most}; {} ended or refused since the start",
            self.open.len(),
            self.limit,
            self.websockets,
            self.closed_total
        )
    }
}

/// What the agent reports about its limit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConnectionReport {
    /// The number in force.
    pub limit: u64,
    /// The number automatic gives on this host, and the memory it comes from (0 = not known).
    pub automatic: u64,
    pub memory_bytes: u64,
    /// Connections ended or refused because of the limit since the start, and the unix time of the
    /// last one (0 = never).
    pub closed_total: u64,
    pub full_at: u64,
}

pub(crate) struct Connections {
    table: Mutex<Table>,
    automatic: usize,
    memory: u64,
    /// What the open files of the process allow.
    most: usize,
    logged: Mutex<Option<Instant>>,
    logged_slow: Mutex<Option<Instant>>,
}

impl Connections {
    pub(crate) fn new(automatic: usize, memory: u64, most: usize) -> Arc<Connections> {
        let connections = Connections {
            table: Mutex::default(),
            automatic,
            memory,
            most,
            logged: Mutex::default(),
            logged_slow: Mutex::default(),
        };
        {
            let mut table = connections.lock();
            table.unread_waiting.equals = MANY - 1;
            table.fast_waiting.equals = MANY - 1;
        }
        connections.set_limit(None);
        Arc::new(connections)
    }

    fn lock(&self) -> MutexGuard<'_, Table> {
        self.table.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The number in force from the next connection on; `None` = automatic. Nothing is closed now.
    pub(crate) fn set_limit(&self, own: Option<usize>) {
        let asked = own.unwrap_or(self.automatic);
        let limit = asked.min(self.most);
        if std::mem::replace(&mut self.lock().limit, limit) == limit {
            return;
        }
        let from = if own.is_some() {
            "set in the control plane"
        } else {
            "automatic"
        };
        tracing::info!("[connections] limit {limit} ({from})");
        if limit < asked {
            tracing::warn!(
                "[connections] {asked} connections are asked for and the limit on open files allows {limit}: raise LimitNOFILE of the unit"
            );
        }
    }

    pub(crate) fn report(&self) -> ConnectionReport {
        let table = self.lock();
        ConnectionReport {
            limit: table.limit as u64,
            automatic: self.automatic as u64,
            memory_bytes: self.memory,
            closed_total: table.closed_total,
            full_at: table.full_at,
        }
    }

    /// Counts a limit that was reached: `ended` connections, or the refusal of a new one.
    fn count(table: &mut Table, ended: usize) {
        let closed = ended.max(1) as u64;
        table.closed_total += closed;
        crate::metrics::CONNECTION_LIMIT_CLOSED.fetch_add(closed, Relaxed);
        table.full_at = u64::try_from(crate::decision::now_unix()).unwrap_or(0);
    }

    /// Counts it and gives the line to log when one is due.
    fn reached(&self, table: &mut Table, ended: usize) -> Option<String> {
        Self::count(table, ended);
        crate::spool::once_a_minute(&self.logged).then(|| table.line())
    }

    /// A place for a new connection of `peer`; a full table ends waiting connections for it. `None`:
    /// full and nothing waits. `proxy`: every app on the listener trusts the peer as a proxy.
    pub(crate) fn take(self: &Arc<Self>, peer: Option<IpAddr>, proxy: bool) -> Option<Arc<Place>> {
        let address = network(peer.unwrap_or_else(|| Ipv6Addr::UNSPECIFIED.into()));
        let mut table = self.lock();
        let (mut line, mut room) = (None, true);
        if table.open.len() >= table.limit {
            let limit = table.limit;
            let ended = table.make_room(Of::All, limit);
            room = ended > 0;
            line = self.reached(&mut table, ended);
        }
        let place = room.then(|| {
            table.last_id += 1;
            let id = table.last_id;
            let end = Arc::new(End::default());
            let slot = Slot {
                address,
                proxy,
                websocket: false,
                read: None,
                unread: None,
                queued: None,
                paced: Instant::now(),
                fast: false,
                new: false,
                untaken: false,
                end: end.clone(),
            };
            table.open.insert(id, slot);
            table.wait(id, Instant::now() + STARTED_CREDIT);
            Arc::new(Place {
                connections: self.clone(),
                id,
                end,
                proxy: AtomicBool::new(proxy),
            })
        });
        drop(table);
        if let Some(line) = line {
            tracing::warn!("{line}");
        }
        place
    }
}

/// The place of one connection in the table, given back when it is dropped. A new place waits, in
/// the middle of its handshake and first head.
pub(crate) struct Place {
    connections: Arc<Connections>,
    id: u64,
    end: Arc<End>,
    /// What [`Place::behind_proxy`] last said.
    proxy: AtomicBool,
}

impl Place {
    /// The connection waits, idle from now; one that waits already keeps its time.
    pub(crate) fn wait(&self) {
        let now = Instant::now();
        self.connections.lock().wait(self.id, now);
    }

    /// The connection waits in the middle of something that begins now.
    pub(crate) fn begin(&self) {
        let ahead = Instant::now() + STARTED_CREDIT;
        let mut table = self.connections.lock();
        table.update(self.id, |slot| slot.read = slot.read.max(Some(ahead)));
    }

    /// Whether the connection was ended for another; no lock.
    pub(crate) fn is_ended(&self) -> bool {
        self.end.ended.load(Relaxed)
    }

    /// Whether the app of the request trusts the peer as a proxy; it holds until the next request.
    pub(crate) fn behind_proxy(&self, proxy: bool) {
        // Most requests say what the one before said: they take no lock.
        if self.proxy.swap(proxy, Relaxed) == proxy {
            return;
        }
        let mut table = self.connections.lock();
        table.update(self.id, |slot| slot.proxy = proxy);
    }

    /// The client made progress: what it waits for counts from now. A time set ahead stays.
    pub(crate) fn wait_anew(&self) {
        let now = Instant::now();
        let mut table = self.connections.lock();
        table.update(self.id, |slot| slot.read = slot.read.max(Some(now)));
    }

    /// The client sends its body at the pace.
    pub(crate) fn steady(&self) {
        let ahead = Instant::now() + STEADY_BODY_CREDIT;
        let mut table = self.connections.lock();
        table.update(self.id, |slot| slot.read = Some(ahead));
    }

    /// The bytes waited for are here. `false`: the connection was ended while it waited.
    pub(crate) fn serve(&self) -> bool {
        self.connections.lock().serve(self.id)
    }

    /// The client has bytes to take; the connection counts from `since` for it. `fast`: it took
    /// [`FAST_BYTES`] in the last second, or is held up for the first time. Past the most that may
    /// do so at once the first of them in the ranking ends.
    pub(crate) fn unread_since(&self, since: Instant, fast: bool) {
        self.unread_paced(since, since, fast);
    }

    /// The same, with its own time among the slow ones, for a client that keeps the pace.
    pub(crate) fn unread_paced(&self, since: Instant, paced: Instant, fast: bool) {
        let mut table = self.connections.lock();
        let number = table.limit.max(self.connections.automatic);
        let most = number.max(MIN_CONNECTIONS) / TAKING_SLOWLY;
        let mut first = true;
        table.update(self.id, |slot| {
            first = slot.unread.is_none();
            slot.new = fast && first;
            (slot.unread, slot.paced, slot.fast) = (Some(since), paced, fast);
        });
        if !first {
            table.takes(self.id);
        }
        let ended = table.make_room(Of::Unread, most + 1);
        if ended > 0 {
            Connections::count(&mut table, ended);
        }
        drop(table);
        if ended > 0 && crate::spool::once_a_minute(&self.connections.logged_slow) {
            tracing::warn!(
                "[connections] more than {most} clients take their answers slowly, the most this limit on connections allows: the slowest of them are closed"
            );
        }
    }

    /// The client took it. `false`: the connection was ended while it waited.
    pub(crate) fn taken(&self) -> bool {
        let mut table = self.connections.lock();
        table.takes(self.id);
        table.update(self.id, |slot| slot.unread = None)
    }

    /// The whole answer is written, and the connection closes.
    pub(crate) fn answered(&self) {
        self.connections.lock().takes(self.id);
    }

    /// Ends when the connection was ended for another. This and the next three say `Send` where they
    /// are declared: the compiler cannot work it out for the task of a connection.
    #[expect(clippy::manual_async_fn, reason = "`Send` is declared")]
    pub(crate) fn ended(&self) -> impl Future<Output = ()> + Send + Sync {
        async move {
            // Made before the flag is read, so that an end in between still wakes it.
            let woken = self.end.wake.notified();
            if !self.is_ended() {
                woken.await;
            }
        }
    }

    /// Runs `work` until the connection is ended for another: `None`.
    #[expect(clippy::manual_async_fn, reason = "`Send` is declared")]
    pub(crate) fn unless_ended<F>(&self, work: F) -> impl Future<Output = Option<F::Output>> + Send
    where
        F: Future<Output: Send> + Send,
    {
        async move {
            tokio::select! {
                biased;
                done = work => Some(done),
                () = self.ended() => None,
            }
        }
    }

    /// Runs `work`, which answers one request. While that stands in a queue the connection waits
    /// and can be ended: then `None`, and the work is dropped where it stood.
    pub(crate) fn queueing<F>(
        self: &Arc<Self>,
        work: F,
    ) -> impl Future<Output = Option<F::Output>> + Send
    where
        F: Future<Output: Send> + Send,
    {
        self.unless_ended(WAITER.scope(self.clone(), work))
    }

    /// Since when the client has not taken what was written to it.
    #[cfg(test)]
    pub(crate) fn unread(&self) -> Option<Instant> {
        let table = self.connections.lock();
        table.open.get(&self.id).and_then(|slot| slot.unread)
    }

    /// Runs `from_client`, which waits for the client all along. `None`: the connection was ended.
    #[expect(clippy::manual_async_fn, reason = "`Send` is declared")]
    pub(crate) fn while_waiting<F>(
        &self,
        from_client: F,
    ) -> impl Future<Output = Option<F::Output>> + Send
    where
        F: Future<Output: Send> + Send,
    {
        async move {
            self.begin();
            tokio::select! {
                biased;
                () = self.ended() => None,
                done = from_client => self.serve().then_some(done),
            }
        }
    }

    /// The connection, served now, turns into a WebSocket. All WebSockets together take half of the
    /// limit at most; past that a waiting one ends, and `false` when none waits. `visitor` is the
    /// address the request came from, which behind a trusted proxy is the one it names.
    pub(crate) fn websocket(&self, visitor: Option<IpAddr>) -> bool {
        let mut table = self.connections.lock();
        if !table.open.contains_key(&self.id) {
            return false;
        }
        let half = table.limit / 2;
        let (mut line, mut room) = (None, true);
        if table.websockets >= half {
            let ended = table.make_room(Of::WebSockets, half);
            room = ended > 0;
            line = self.connections.reached(&mut table, ended);
        }
        if room {
            table.update(self.id, |slot| {
                slot.read = None;
                slot.websocket = true;
                if let Some(visitor) = visitor.map(network)
                    && visitor != slot.address
                {
                    (slot.address, slot.proxy) = (visitor, false);
                }
            });
            table.websockets += 1;
        }
        drop(table);
        if let Some(line) = line {
            tracing::warn!("{line}");
        }
        room
    }
}

impl Waiter for Place {
    fn join(&self) {
        let ahead = Instant::now() + STARTED_CREDIT;
        let mut table = self.connections.lock();
        table.update(self.id, |slot| slot.queued = Some(ahead));
    }

    fn leave(&self) -> bool {
        let mut table = self.connections.lock();
        table.update(self.id, |slot| slot.queued = None)
    }
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut table = self.connections.lock();
        if let Some(slot) = table.remove(self.id)
            && slot.new
            && !slot.websocket
            && let Some(address) = slot.ranked()
        {
            table.note_untaken(address);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn table(limit: usize) -> Arc<Connections> {
        Connections::new(limit, 0, MAX_CONNECTIONS)
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn take(c: &Arc<Connections>, peer: &str) -> Arc<Place> {
        c.take(Some(ip(peer)), false).expect("a place")
    }

    fn proxy(c: &Arc<Connections>, peer: &str) -> Arc<Place> {
        c.take(Some(ip(peer)), true).expect("a place")
    }

    fn gone(p: &Place) -> bool {
        !p.connections.lock().open.contains_key(&p.id)
    }

    fn open(c: &Connections) -> usize {
        c.lock().open.len()
    }

    #[test]
    fn the_longest_waiting_connection_of_the_address_with_the_most_ends() {
        let c = table(4);
        // The oldest of all is of an address that holds one only.
        let other = take(&c, "10.0.0.2");
        let held: Vec<_> = (0..3).map(|_| take(&c, "10.0.0.1")).collect();
        let _new = take(&c, "10.0.0.3");
        assert!(gone(&held[0]));
        assert!(!gone(&held[1]) && !gone(&held[2]) && !gone(&other));
        assert_eq!(open(&c), 4);
        assert_eq!(c.report().closed_total, 1);
        assert!(c.report().full_at > 0);
    }

    #[test]
    fn among_addresses_with_one_each_the_longest_waiting_ends() {
        let c = table(200);
        let held: Vec<_> = (0..200).map(|i| take(&c, &format!("10.1.0.{i}"))).collect();
        let new = take(&c, "10.2.0.1");
        let next = take(&c, "10.2.0.2");
        assert!(gone(&held[0]) && gone(&held[1]) && !gone(&held[2]));
        assert!(!gone(&new) && !gone(&next));
    }

    #[test]
    fn addresses_of_one_ipv6_network_of_56_bits_count_as_one() {
        let c = table(6);
        let single = take(&c, "10.0.0.1");
        let one_net: Vec<_> = ["2001:db8:1::1", "2001:db8:1::2", "2001:db8:1:ff::3"]
            .into_iter()
            .map(|a| take(&c, a))
            .collect();
        let next_door = take(&c, "2001:db8:1:100::1");
        let mapped = take(&c, "::ffff:10.0.0.1");
        // Three of the first network against two of the IPv4 address, written both ways.
        let _new = take(&c, "10.0.0.9");
        assert!(gone(&one_net[0]));
        assert!(!gone(&single) && !gone(&mapped) && !gone(&next_door));
    }

    #[test]
    fn a_trusted_proxy_is_ended_only_when_nothing_else_waits() {
        let c = table(7);
        let proxied: Vec<_> = (0..5).map(|_| proxy(&c, "10.0.0.1")).collect();
        let others = [take(&c, "203.0.113.1"), take(&c, "203.0.113.2")];
        let a = take(&c, "203.0.113.3");
        let b = take(&c, "203.0.113.4");
        assert!(gone(&others[0]) && gone(&others[1]));
        assert!(
            proxied.iter().all(|p| !gone(p)),
            "never ranked as one address"
        );
        assert!(a.serve() && b.serve());
        let _new = take(&c, "203.0.113.5");
        assert!(gone(&proxied[0]) && !gone(&proxied[1]));
    }

    #[test]
    fn a_connection_that_is_served_is_never_ended() {
        let c = table(2);
        let (a, b) = (take(&c, "10.0.0.1"), take(&c, "10.0.0.1"));
        assert!(a.serve() && b.serve());
        assert!(c.take(Some(ip("10.0.0.2")), false).is_none());
        assert!(!gone(&a) && !gone(&b));
        assert_eq!(c.report().closed_total, 1, "the refusal counts");
        // Once it waits for its next request it may go.
        a.wait();
        let _new = take(&c, "10.0.0.2");
        assert!(gone(&a) && !a.serve());
        assert!(!gone(&b));
    }

    #[test]
    fn a_connection_waits_while_either_side_of_it_does() {
        let c = table(2);
        let held = take(&c, "10.0.0.1");
        held.unread_since(Instant::now(), false);
        // The head is there; the client still has not taken what was written to it.
        assert!(held.serve());
        let served = take(&c, "10.0.0.2");
        assert!(served.serve() && served.taken());
        let _new = take(&c, "10.0.0.3");
        assert!(gone(&held) && !gone(&served));
        assert!(!held.serve() && !held.taken());
    }

    #[test]
    fn a_new_connection_outlives_several_accepts_in_a_table_full_of_answered_ones() {
        let c = table(40);
        let mut held = Vec::new();
        for i in 0..40 {
            let p = take(&c, &format!("10.1.0.{i}"));
            assert!(p.serve());
            p.wait();
            held.push(p);
        }
        // The head of each new one arrives five accepts after it.
        let mut coming = std::collections::VecDeque::new();
        for i in 0..30 {
            coming.push_back(take(&c, &format!("10.2.0.{i}")));
            if coming.len() > 5 {
                let p = coming.pop_front().unwrap();
                assert!(p.serve(), "newcomer {i}");
                p.wait();
                held.push(p);
            }
        }
    }

    #[test]
    fn idle_ones_end_first_then_stuck_ones_then_newcomers_then_steady_ones() {
        let c = table(5);
        let steady = take(&c, "10.0.0.1");
        let stuck = take(&c, "10.0.0.2");
        let queued = take(&c, "10.0.0.3");
        let idle = take(&c, "10.0.0.4");
        assert!(stuck.serve() && queued.serve() && idle.serve());
        stuck.begin();
        queued.join();
        idle.wait();
        let newcomer = take(&c, "10.0.0.5");
        steady.steady();
        let mut served = Vec::new();
        for (i, next) in [idle, stuck, queued, newcomer, steady].iter().enumerate() {
            assert!(!gone(next), "{i}");
            let p = take(&c, &format!("10.0.1.{i}"));
            assert!(gone(next), "{i}");
            assert!(p.serve());
            served.push(p);
        }
    }

    #[test]
    fn a_time_ahead_ends_last_among_equals_and_still_with_the_most() {
        let c = table(3);
        let steady = take(&c, "10.0.0.1");
        let others = [take(&c, "10.0.0.2"), take(&c, "10.0.0.3")];
        steady.steady();
        steady.wait_anew();
        let _new = take(&c, "10.0.0.4");
        assert!(!gone(&steady) && gone(&others[0]));

        let c = table(3);
        let other = take(&c, "10.0.0.2");
        let two = [take(&c, "10.0.0.1"), take(&c, "10.0.0.1")];
        for p in &two {
            p.steady();
        }
        let _new = take(&c, "10.0.0.3");
        assert!(gone(&two[0]) && !gone(&two[1]) && !gone(&other));
    }

    #[test]
    fn a_request_in_a_queue_makes_its_connection_wait() {
        let c = table(2);
        let first = take(&c, "10.0.0.1");
        let second = take(&c, "10.0.0.1");
        assert!(first.serve() && second.serve());
        first.join();
        assert!(first.leave());
        assert!(c.take(Some(ip("10.0.0.2")), false).is_none());
        first.join();
        let _new = take(&c, "10.0.0.2");
        assert!(gone(&first) && !gone(&second));
        assert!(!first.leave());
    }

    #[test]
    fn a_waiting_connection_can_start_and_stop_counting_as_a_trusted_proxy() {
        let c = table(2);
        let first = take(&c, "10.0.0.1");
        let second = take(&c, "10.0.0.2");
        first.behind_proxy(true);
        let third = take(&c, "10.0.0.3");
        assert!(!gone(&first) && gone(&second));
        assert!(third.serve());
        first.behind_proxy(false);
        let _fourth = take(&c, "10.0.0.4");
        assert!(gone(&first));
    }

    #[tokio::test]
    async fn an_ended_connection_hears_of_it_also_when_it_did_not_wait_for_it_yet() {
        let c = table(1);
        let a = take(&c, "10.0.0.1");
        let _b = take(&c, "10.0.0.2");
        tokio::time::timeout(Duration::from_secs(1), a.ended())
            .await
            .expect("told");
    }

    #[tokio::test]
    async fn a_place_is_given_back_after_a_drop_a_panic_and_an_abort() {
        let c = table(10);
        drop(take(&c, "10.0.0.1"));
        assert_eq!(open(&c), 0);
        let held = take(&c, "10.0.0.1");
        let panicked: tokio::task::JoinHandle<()> = tokio::spawn(async move {
            let _held = held;
            panic!("a connection task that panics");
        });
        assert!(panicked.await.is_err());
        assert_eq!(open(&c), 0);
        let held = take(&c, "10.0.0.1");
        let aborted = tokio::spawn(async move {
            let _held = held;
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        aborted.abort();
        assert!(aborted.await.is_err());
        assert_eq!(open(&c), 0);
        let table = c.lock();
        assert!(table.waiting.of.is_empty() && table.waiting.rank.is_empty());
        assert!(table.waiting.of_block.is_empty() && table.waiting.blocks.is_empty());
    }

    #[test]
    fn a_lowered_number_is_reached_by_ending_two_for_each_new_connection() {
        let c = table(10);
        let mut held: Vec<_> = (0..10).map(|_| take(&c, "10.0.0.1")).collect();
        c.set_limit(Some(4));
        assert_eq!(open(&c), 10, "nothing is closed by the change");
        let mut after = Vec::new();
        for _ in 0..7 {
            held.push(take(&c, "10.0.0.2"));
            after.push(open(&c));
        }
        assert_eq!(after, [9, 8, 7, 6, 5, 4, 4]);
        c.set_limit(None);
        assert_eq!(c.report().limit, 10);
        held.push(take(&c, "10.0.0.3"));
        assert_eq!(open(&c), 5);
    }

    #[test]
    fn websockets_take_half_of_the_number_at_most() {
        let c = table(4);
        let held: Vec<_> = (0..3).map(|_| take(&c, "10.0.0.1")).collect();
        for p in &held {
            assert!(p.serve());
        }
        assert!(held[0].websocket(None) && held[1].websocket(None));
        assert!(!held[2].websocket(None), "none of the two waits");
        assert!(!gone(&held[0]) && !gone(&held[1]) && !gone(&held[2]));
        held[1].wait();
        assert!(held[2].websocket(None));
        assert!(gone(&held[1]) && !gone(&held[0]));
        assert_eq!(c.lock().websockets, 2);
        drop(held);
        assert_eq!(c.lock().websockets, 0);
    }

    #[test]
    fn only_some_clients_may_take_their_answers_slowly_at_once() {
        let c = table(MIN_CONNECTIONS);
        let most = MIN_CONNECTIONS / TAKING_SLOWLY;
        let start = Instant::now();
        let slow = |peer: &str, at: u32| {
            let p = take(&c, peer);
            assert!(p.serve());
            p.unread_since(start + Duration::from_millis(1) * at, false);
            p
        };
        let visitor = slow("10.9.0.1", 0);
        let held: Vec<_> = (1..=most as u32).map(|i| slow("10.0.0.1", i)).collect();
        // The one past the most ends the first of the address with the most, not the visitor.
        assert!(gone(&held[0]) && !gone(&held[1]) && !gone(&visitor));
        assert_eq!(c.lock().unread, most);
        // One that has taken its answer, and one that is gone, give their share back.
        assert!(visitor.taken());
        drop(held);
        assert_eq!(c.lock().unread, 0);
    }

    /// As many slow but steady clients as may be, 3 from each address. The visitor whose browser
    /// loads 6 pictures is not the one to go, nor is a fast client, though both came first.
    #[test]
    fn a_visitor_outlasts_clients_that_take_just_enough() {
        let c = table(MIN_CONNECTIONS);
        let most = (MIN_CONNECTIONS / TAKING_SLOWLY) as u32;
        let now = Instant::now();
        let slow = |peer: &str, since: Instant, fast: bool| {
            let p = take(&c, peer);
            assert!(p.serve());
            p.unread_since(since, fast);
            p
        };
        let fast = slow(
            "10.9.0.9",
            now + STEADY_CREDIT - Duration::from_secs(1),
            true,
        );
        let steady: Vec<_> = (0..most - 1)
            .map(|i| {
                let since = now + STEADY_CREDIT - Duration::from_millis(100 + 10 * u64::from(i));
                slow(&format!("10.0.{}.1", i / 3), since, false)
            })
            .collect();
        let visitor: Vec<_> = (0..6)
            .map(|_| slow("10.9.0.1", now + STEADY_CREDIT, false))
            .collect();
        assert!(!visitor.iter().any(|p| gone(p)) && !gone(&fast));
        assert_eq!(steady.iter().filter(|p| gone(p)).count(), 6);
        assert_eq!(c.report().closed_total, 6);
    }

    /// As many fast clients as may be, and one more visitor: held up for the first time, or known to
    /// be slow. One slow visitor gives way to fast clients of many networks, and only to those.
    #[test]
    fn fast_clients_stay_only_while_they_are_and_not_all_of_one_address() {
        let most = MIN_CONNECTIONS / TAKING_SLOWLY;
        let seconds = Duration::from_secs;
        let many: fn(usize) -> String = |i| format!("10.0.0.{}", i % 20 + 1);
        let one: fn(usize) -> String = |_| "10.0.0.1".into();
        let one_48: fn(usize) -> String = |i| format!("2001:db8:1:{:x}::1", (i % 20) << 8);
        for (peer, since, visitor_new, visitor_stays) in [
            (many, STEADY_CREDIT, true, true),
            (many, STEADY_CREDIT, false, false),
            (many, STEADY_CREDIT - seconds(2), false, true),
            (one, STEADY_CREDIT, false, true),
            (one_48, STEADY_CREDIT, false, true),
        ] {
            let c = table(MIN_CONNECTIONS);
            let now = Instant::now();
            let held: Vec<_> = (0..most)
                .map(|i| {
                    let p = take(&c, &peer(i));
                    assert!(p.serve());
                    p.unread_since(now + since, true);
                    p.unread_since(now + since, true); // judged
                    p
                })
                .collect();
            let visitor = take(&c, "10.9.0.1");
            assert!(visitor.serve());
            visitor.unread_since(now + STEADY_CREDIT, visitor_new);
            assert_eq!(!gone(&visitor), visitor_stays, "{} {since:?}", peer(0));
            assert_eq!(
                held.iter().filter(|p| gone(p)).count(),
                usize::from(visitor_stays)
            );
            assert_eq!(c.lock().unread, most);
            drop((held, visitor));
            let table = c.lock();
            assert!(table.unread == 0 && table.fast.is_empty() && table.new == 0);
        }
    }

    /// Clients that open one held-up answer after the other and take nothing: from few addresses
    /// they end each other, and from many still no visitor that takes its answer slowly.
    #[test]
    fn new_answers_that_nobody_takes_end_no_slow_visitor() {
        const LIMIT: usize = 4_000; // a host of 2 GB
        for (addresses, stay) in [9, 36, 55, 200, 600]
            .map(|n| [(n, true), (n, false)])
            .concat()
        {
            let who = format!("{addresses} addresses, their connections stay: {stay}");
            let c = table(LIMIT);
            let held_up = |peer: &str, ago: Duration, fast: bool| {
                let p = take(&c, peer);
                assert!(p.serve());
                p.unread_since(Instant::now() + STEADY_CREDIT - ago, fast);
                p
            };
            let attack = |ago: Duration| {
                let peers = (0..4 * LIMIT / TAKING_SLOWLY).map(|i| i % addresses);
                peers.map(move |i| held_up(&format!("10.0.{}.{}", i / 250, i % 250), ago, true))
            };
            let slow = held_up("10.9.0.1", Duration::ZERO, false);
            let before: Vec<_> = if stay {
                attack(FAST_FOR).collect()
            } else {
                attack(Duration::ZERO).for_each(drop);
                Vec::new()
            };
            for _ in 0..30 {
                held_up("10.9.0.2", Duration::ZERO, true).taken();
                held_up("10.9.0.2", Duration::ZERO, true).answered();
            }
            let page: Vec<_> = (0..6)
                .map(|_| held_up("10.9.0.2", Duration::ZERO, true))
                .collect();
            let after: Vec<_> = attack(Duration::ZERO).collect();
            assert!(!gone(&slow), "{who}");
            assert!(!page.iter().any(|p| gone(p)), "{who}");
            drop((before, after));
        }
    }

    /// While no address has left an answer untaken yet, the page of a visitor has most new ones and
    /// may lose down to what each of the others has. It does not lose the rest for that.
    #[test]
    fn a_visitor_who_lost_an_answer_does_not_lose_the_next_for_it() {
        const LIMIT: usize = 4_000;
        let c = table(LIMIT);
        let held_up = |peer: String, fast: bool| {
            let p = take(&c, &peer);
            assert!(p.serve());
            p.unread_since(Instant::now() + STEADY_CREDIT, fast);
            p
        };
        let slow: Vec<_> = (0..225)
            .map(|i| held_up(format!("10.1.0.{i}"), false))
            .collect();
        let new = |net: u8| (0..275).map(move |i| format!("10.{net}.0.{}", i / 5));
        let others: Vec<_> = new(2).map(|peer| held_up(peer, true)).collect();
        let page: Vec<_> = (0..6).map(|_| held_up("10.9.0.2".into(), true)).collect();
        let more: Vec<_> = new(3).map(|peer| held_up(peer, true)).collect();
        let left = page.iter().filter(|p| !gone(p)).count();
        let each = LIMIT / TAKING_SLOWLY / NEW_SHARE / (2 * 55);
        assert!(
            left >= each,
            "{left} of 6 left, the others have {each} each"
        );
        assert!(!slow.iter().any(|p| gone(p)));
        drop((others, more));
    }

    /// Clients that take a gulp every three seconds keep the pace too, but end before a phone that
    /// takes three times as much.
    #[test]
    fn a_phone_outlasts_clients_that_take_less() {
        let c = table(MIN_CONNECTIONS);
        let now = Instant::now();
        let held_up = |peer: &str, ago: Duration, credit: Duration| {
            let p = take(&c, peer);
            assert!(p.serve());
            p.unread_paced(now + STEADY_CREDIT - ago, now + credit - ago, false);
            p
        };
        let phone = held_up("10.9.0.1", Duration::from_secs(2), STEADY_CREDIT);
        let gulps: Vec<_> = (0..2 * MIN_CONNECTIONS / TAKING_SLOWLY)
            .map(|i| {
                let peer = format!("10.1.0.{}", i % 250);
                held_up(&peer, Duration::ZERO, STEADY_CREDIT / 3)
            })
            .collect();
        assert!(!gone(&phone));
        drop(gulps);
        drop(phone);
        assert!(c.lock().unread_waiting.rank.is_empty());
    }

    /// A phone that was too slow to be judged in time and takes its answer all the same.
    #[test]
    fn an_answer_that_is_taken_late_counts_no_more() {
        let c = table(MIN_CONNECTIONS);
        let phone = take(&c, "10.9.0.1");
        assert!(phone.serve());
        phone.unread_since(Instant::now() + STEADY_CREDIT - FAST_FOR, true);
        let count = || {
            let mut table = c.lock();
            table.unread_to_end(MIN_CONNECTIONS / TAKING_SLOWLY);
            table.lately[0].values().sum::<u32>()
        };
        assert_eq!(count(), 1);
        phone.unread_since(Instant::now() + STEADY_CREDIT, false);
        assert_eq!(count(), 0);
    }

    /// Addresses that each hold some fast downloads fill the places: they lose one, and not the few
    /// visitors that are slower.
    #[test]
    fn many_fast_downloads_to_an_address_end_no_slow_visitor() {
        const LIMIT: usize = 4_000;
        let c = table(LIMIT);
        let taking = |peer: &str, fast: bool| {
            let p = take(&c, peer);
            assert!(p.serve());
            for _ in 0..2 {
                p.unread_since(Instant::now() + STEADY_CREDIT, fast);
            }
            p
        };
        let phone = taking("10.9.0.1", false);
        let page: Vec<_> = (0..6).map(|_| taking("10.9.0.2", true)).collect();
        let mut others = Vec::new();
        for i in 0..2 * LIMIT / TAKING_SLOWLY {
            others.push(taking(&format!("10.0.0.{}", i % 20), true));
        }
        assert!(!gone(&phone) && !page.iter().any(|p| gone(p)));
        assert!(others.iter().any(|p| gone(p)));
    }

    #[test]
    fn a_message_to_every_websocket_ends_none() {
        let c = table(MIN_CONNECTIONS);
        let held: Vec<_> = (0..MIN_CONNECTIONS / 2)
            .map(|i| {
                let p = take(&c, &format!("10.0.{}.{}", i / 250, i % 250));
                assert!(p.serve() && p.websocket(None));
                p.wait();
                p.unread_since(Instant::now() + STEADY_CREDIT, true);
                p
            })
            .collect();
        assert!(!held.iter().any(|p| gone(p)));
        assert_eq!(c.lock().unread, 0);
    }

    #[test]
    fn a_larger_number_lets_more_clients_be_slow() {
        let c = table(MIN_CONNECTIONS);
        c.set_limit(Some(2 * MIN_CONNECTIONS));
        let held: Vec<_> = (0..2 * MIN_CONNECTIONS / TAKING_SLOWLY)
            .map(|_| {
                let p = take(&c, "10.0.0.1");
                assert!(p.serve());
                p.unread_since(Instant::now(), false);
                p
            })
            .collect();
        assert!(!held.iter().any(|p| gone(p)));
    }

    /// Idle visitors of a mobile network: all from one /48, no two from the same /56.
    fn mobile_visitors(c: &Arc<Connections>, n: u32) -> Vec<Arc<Place>> {
        let visitor = |i| {
            let p = take(c, &format!("2001:db8:ffff:{:x}::1", i << 8));
            assert!(p.serve());
            p.wait();
            p
        };
        (0..n).map(visitor).collect()
    }

    #[test]
    fn one_customer_with_many_ipv6_networks_counts_as_one() {
        let c = table(1280);
        let honest = mobile_visitors(&c, 20);
        // 5 customers with a /48 each, one connection from each /56 of it.
        let mut held = Vec::new();
        for i in 0..1260 {
            held.push(take(
                &c,
                &format!("2001:db8:{:x}:{:x}::1", i % 5, (i / 5) << 8),
            ));
        }
        for i in 0..600 {
            held.push(take(
                &c,
                &format!("2001:db8:{:x}:{:x}::1", i % 5, (i / 5) << 8),
            ));
            let _new = take(&c, &format!("198.51.{}.{}", i / 250, i % 250));
        }
        assert!(!honest.iter().any(|p| gone(p)), "a visitor made room");
    }

    #[test]
    fn visitors_of_one_mobile_network_do_not_make_room_for_an_attack_from_elsewhere() {
        let c = table(1280);
        let honest = mobile_visitors(&c, 200);
        // From 100 addresses, more than ten each.
        for i in 0..4000 {
            let peer = format!("10.0.0.{}", i % 100);
            std::mem::forget(take(&c, &peer));
        }
        assert!(!honest.iter().any(|p| gone(p)), "a visitor made room");
    }

    #[test]
    fn a_websocket_behind_a_trusted_proxy_counts_for_its_visitor() {
        let c = table(100);
        let mut ws = Vec::new();
        for visitor in ["198.51.100.1", "198.51.100.2", "198.51.100.2"] {
            let p = proxy(&c, "10.0.0.1");
            assert!(p.serve() && p.websocket(Some(ip(visitor))));
            p.wait();
            ws.push(p);
        }
        // With no header the visitor is the proxy itself, which stays a proxy.
        let bare = proxy(&c, "10.0.0.1");
        assert!(bare.serve() && bare.websocket(Some(ip("10.0.0.1"))));
        bare.wait();
        c.set_limit(Some(4));
        let _new = take(&c, "203.0.113.1");
        // The visitor with two waiting WebSockets loses the older one.
        assert!(gone(&ws[1]));
        assert!(!gone(&bare));
    }

    /// 32,000 waiting connections, one address with half of them: each new one must find the one
    /// to end without a look at the others.
    #[test]
    fn a_full_table_of_32_000_stays_cheap_in_a_flood() {
        let c = table(32_000);
        let mut held: Vec<_> = (0..32_000u32)
            .map(|i| {
                let address = if i % 2 == 0 {
                    ip("10.0.0.1")
                } else {
                    IpAddr::from(std::net::Ipv4Addr::from(0x0b00_0000 + i))
                };
                c.take(Some(address), false).unwrap()
            })
            .collect();
        let started = Instant::now();
        for i in 0..10_000u32 {
            let address = IpAddr::from(std::net::Ipv4Addr::from(0x0c00_0000 + i));
            held.push(c.take(Some(address), false).unwrap());
        }
        // A walk over the table for each would take hundreds of millions of steps.
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "{:?}",
            started.elapsed()
        );
        assert_eq!(open(&c), 32_000);
    }

    #[test]
    fn the_automatic_number_follows_the_memory() {
        const KIB: u64 = 1024;
        const GIB: u64 = 1 << 30;
        // MemTotal of machines sold as 2, 4 and 8 GB, a little under the nominal size.
        for (memory, number) in [
            (Some(2_014_000 * KIB), 4_000),
            (Some(3_994_000 * KIB), 8_000),
            (Some(8_130_000 * KIB), 16_000),
            (Some(2 * GIB), 4_000),
            // A cgroup limit is what `host_memory` gives in place of MemTotal.
            (Some(GIB), 2_000),
            (Some(GIB / 2), 1_000),
            (Some(1), 1_000),
            (Some(1024 * GIB), 262_144),
            (Some(u64::MAX), 262_144),
            (Some(0), 4_000),
            (None, 4_000),
        ] {
            assert_eq!(automatic(memory), number, "{memory:?}");
        }
    }

    #[test]
    fn open_files_bound_the_number() {
        let limits = "Limit                     Soft Limit           Hard Limit           Units     \n\
                      Max processes             127590               127590               processes \n\
                      Max open files            65536                524288               files     \n";
        assert_eq!(open_files(limits), Some(65_536));
        assert_eq!(
            open_files("Max open files  unlimited  unlimited  files"),
            None
        );
        assert_eq!(open_files(""), None);
        // The unit's 65,536 is enough for the automatic number of an 8 GB host.
        assert_eq!(room_for(Some(65_536)), 32_256);
        assert_eq!(room_for(Some(1024)), 384);
        assert_eq!(room_for(Some(1_048_576)), MAX_CONNECTIONS);
        assert_eq!(room_for(Some(0)), 1);
        assert_eq!(room_for(None), MAX_CONNECTIONS);
        let c = Connections::new(64_000, 0, room_for(Some(65_536)));
        assert_eq!((c.report().limit, c.report().automatic), (32_256, 64_000));
        c.set_limit(Some(100_000));
        assert_eq!(c.report().limit, 32_256);
    }
}
