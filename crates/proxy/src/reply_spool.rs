//! A long FastCGI reply is read as fast as the application writes it, so that its worker is not
//! held by a slow client; so is an HTTP answer that got no room in memory and has a slow client.
//! What the client has not taken waits in memory, and past that in a file of the body spool. Where
//! no file takes more, the application waits for the client.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

use tokio::sync::{OwnedSemaphorePermit, mpsc};
use wafio_agent_io::fair_slots::FairSlots;
use wafio_agent_io::fastcgi_client::FastCgiBody;

use crate::answer_room::Room;
use crate::proxy::Shared;
use crate::spool::{PIECE, Spool, SpoolFile, once_a_minute};
use crate::upstream::Streamed;

/// What one reply holds in memory, and what it holds when many replies hold that much already.
const MEMORY: usize = 8 << 20;
const MEMORY_WHEN_MANY: usize = 64 << 10;

/// How long a client may take nothing of an answer that still holds a connection to the application
/// while every one of them is taken. Shorter than others wait for a free one by default.
pub(crate) const STALLED: Duration = Duration::from_secs(3);
/// How long until that is looked at again.
const LOOK_AGAIN: Duration = Duration::from_millis(500);

/// The next piece of a body; `None` at its end.
type Item = Result<Option<Vec<u8>>, String>;

/// What the pieces come from.
enum Source {
    Fcgi(HeldReply),
    Http(Box<Streamed>, Arc<Shared>, Arc<Held>),
}

/// Lives as long as an answer holds one of these connections to its application.
pub(crate) struct Held(Arc<FairSlots>);

/// A FastCGI reply and the room of what was read of it before it turned out long.
pub(crate) struct HeldReply(FastCgiBody, Option<Arc<Room>>);

impl HeldReply {
    async fn next(&mut self) -> Item {
        let piece = self.0.next().await;
        if !self.0.is_held() {
            self.1 = None;
        }
        piece
    }
}

impl Source {
    fn length(&self) -> Option<u64> {
        match self {
            Source::Fcgi(body) => body.0.length(),
            Source::Http(s, ..) => Some(s.length),
        }
    }

    fn slots(&self) -> Option<Arc<FairSlots>> {
        match self {
            Source::Fcgi(_) => None,
            Source::Http(s, ..) => Some(s.slots().clone()),
        }
    }

    /// The next piece, and the source again while it may have more.
    async fn next(self) -> (Option<Source>, Item) {
        match self {
            Source::Fcgi(mut body) => {
                let piece = body.next().await;
                (Some(Source::Fcgi(body)), piece)
            }
            Source::Http(mut s, shared, held) => match s.next().await {
                Ok(Some(piece)) => (Some(Source::Http(s, shared, held)), Ok(Some(piece.into()))),
                Ok(None) => {
                    s.finish(&shared).await;
                    (None, Ok(None))
                }
                Err(e) => (None, Err(e.to_string())),
            },
        }
    }
}

/// The rest of a reply that is longer than what is held whole.
pub(crate) enum Reply {
    /// Read as the client takes it.
    Direct(HeldReply),
    /// Read as the application writes it.
    Spooled {
        length: Option<u64>,
        pieces: mpsc::Receiver<Item>,
        room: Weak<Room>,
        held: Weak<Held>,
    },
}

impl Reply {
    pub fn new(spool: Option<&Arc<Spool>>, body: FastCgiBody, room: Room) -> Reply {
        let body = HeldReply(body, Some(Arc::new(room)));
        match spool {
            Some(spool) => Reply::spooled(spool, Source::Fcgi(body)),
            None => Reply::Direct(body),
        }
    }

    /// An HTTP answer with a length.
    pub fn of_http(spool: &Arc<Spool>, s: Box<Streamed>, shared: &Arc<Shared>) -> Reply {
        let held = Arc::new(Held(s.slots().clone()));
        Reply::spooled(spool, Source::Http(s, shared.clone(), held))
    }

    fn spooled(spool: &Arc<Spool>, body: Source) -> Reply {
        let length = body.length();
        let room = match &body {
            Source::Fcgi(HeldReply(_, Some(room))) => Arc::downgrade(room),
            _ => Weak::new(),
        };
        let held = match &body {
            Source::Http(_, _, held) => Arc::downgrade(held),
            Source::Fcgi(_) => Weak::new(),
        };
        let (out, pieces) = mpsc::channel(1);
        tokio::spawn(take(Waiting::new(spool), body, out));
        Reply::Spooled {
            length,
            pieces,
            room,
            held,
        }
    }

    pub fn length(&self) -> Option<u64> {
        match self {
            Reply::Direct(body) => body.0.length(),
            Reply::Spooled { length, .. } => *length,
        }
    }

    /// Whether it still has room for what was read before it turned out long.
    pub fn holds_room(&self) -> bool {
        match self {
            Reply::Direct(body) => body.1.is_some(),
            Reply::Spooled { room, .. } => room.strong_count() > 0,
        }
    }

    /// Whether it is still read from the application and every connection to that is taken.
    pub fn holds_the_last(&self) -> bool {
        match self {
            Reply::Direct(_) => false,
            Reply::Spooled { held, .. } => {
                held.upgrade().is_some_and(|held| held.0.free_unkept() == 0)
            }
        }
    }

    pub async fn next(&mut self) -> Item {
        match self {
            Reply::Direct(body) => body.next().await,
            Reply::Spooled { pieces, .. } => pieces
                .recv()
                .await
                .unwrap_or_else(|| Err("the reply was lost".into())),
        }
    }
}

/// Takes `body` as it comes and hands it to `out` as the client takes it. A client that left ends
/// this, which closes the file and, when the reply is not over, the application's connection. So
/// does one that is [`STALLED`] while others need that connection.
async fn take(waiting: Waiting, body: Source, out: mpsc::Sender<Item>) {
    let slots = body.slots();
    let taken = Mutex::new(None);
    tokio::select! {
        () = pass(waiting, body, out, &taken) => {}
        () = stalled(slots, &taken) => {}
    }
}

/// Since when the application waits for the client, and whether the client took a piece while it
/// waited. `None` while it does not wait and once the reply holds no connection.
type Taken = Mutex<Option<(Instant, bool)>>;

/// Ends when the client took nothing for [`STALLED`] and every connection is taken. One that takes its
/// answer has twice that for the next piece: 64 KiB in 6 s, the pace of an answer without a file.
async fn stalled(slots: Option<Arc<FairSlots>>, taken: &Taken) {
    let Some(slots) = slots else {
        return std::future::pending().await;
    };
    loop {
        let last = *taken.lock().unwrap_or_else(PoisonError::into_inner);
        let quiet = last.map_or(Duration::ZERO, |(since, _)| since.elapsed());
        let most = STALLED
            * if last.is_some_and(|(_, took)| took) {
                2
            } else {
                1
            };
        if quiet >= most && slots.free_unkept() == 0 {
            return;
        }
        tokio::time::sleep(STALLED.saturating_sub(quiet).max(LOOK_AGAIN)).await;
    }
}

async fn pass(mut waiting: Waiting, body: Source, out: mpsc::Sender<Item>, taken: &Taken) {
    let note = |at| *taken.lock().unwrap_or_else(PoisonError::into_inner) = at;
    let mut reading = Box::pin(body.next());
    let mut end = None;
    loop {
        tokio::select! {
            read = &mut reading, if end.is_none() && waiting.has_room() => match read {
                (Some(body), Ok(Some(piece))) => {
                    waiting.push(piece).await;
                    note(waiting.for_client());
                    reading.set(body.next());
                }
                (_, last) => {
                    end = Some(last);
                    waiting.tail.shrink_to_fit();
                    note(None);
                }
            },
            slot = out.reserve(), if end.is_some() || !waiting.is_empty() => {
                let Ok(slot) = slot else { return };
                if waiting.is_empty() {
                    if let Some(end) = end.take() {
                        slot.send(end);
                    }
                    return;
                }
                let piece = waiting.pop().await;
                if end.is_none() {
                    note(waiting.for_client());
                }
                let failed = piece.is_err();
                slot.send(piece);
                if failed {
                    return;
                }
            }
            () = out.closed() => return,
        }
    }
}

/// What the client has not taken yet: `memory`, then the file from `taken` on, then `tail`.
struct Waiting {
    memory: VecDeque<Vec<u8>>,
    in_memory: usize,
    most: usize,
    _room: Option<OwnedSemaphorePermit>,
    file: SpoolFile,
    taken: usize,
    /// The newest bytes, not yet written.
    tail: Vec<u8>,
    /// The file takes no more.
    full: bool,
    /// The client took a piece while there was no room.
    took: bool,
}

impl Waiting {
    fn new(spool: &Arc<Spool>) -> Waiting {
        let room = spool.reply_room();
        Waiting {
            memory: VecDeque::new(),
            in_memory: 0,
            most: if room.is_some() {
                MEMORY
            } else {
                MEMORY_WHEN_MANY
            },
            _room: room,
            file: spool.reply_file(),
            taken: 0,
            tail: Vec::new(),
            full: false,
            took: false,
        }
    }

    fn past_memory(&self) -> bool {
        self.taken < self.file.len() || !self.tail.is_empty()
    }

    fn is_empty(&self) -> bool {
        self.memory.is_empty() && !self.past_memory()
    }

    /// Whether another piece is taken from the application now.
    fn has_room(&self) -> bool {
        !self.full || (!self.past_memory() && self.in_memory < self.most)
    }

    /// What [`stalled`] goes by from now on.
    fn for_client(&self) -> Option<(Instant, bool)> {
        (!self.has_room()).then(|| (Instant::now(), self.took))
    }

    async fn push(&mut self, piece: Vec<u8>) {
        if !self.past_memory() && self.in_memory < self.most {
            self.in_memory += piece.len();
            self.memory.push_back(piece);
            return;
        }
        self.tail.extend_from_slice(&piece);
        if self.tail.len() >= PIECE
            && !self.full
            && let Err(why) = self.file.append(&mut self.tail).await
        {
            self.full = true;
            static LAST: Mutex<Option<Instant>> = Mutex::new(None);
            if once_a_minute(&LAST) {
                tracing::warn!("[inline-proxy] a long reply waits for its client: {why}");
            }
        }
    }

    async fn pop(&mut self) -> Item {
        self.took |= !self.has_room();
        if let Some(piece) = self.memory.pop_front() {
            self.in_memory -= piece.len();
            return Ok(Some(piece));
        }
        if self.taken < self.file.len() {
            let piece = self.file.read(self.taken).await;
            let piece = piece.map_err(|e| format!("the reply's file: {e}"))?;
            self.taken += piece.len();
            return Ok(Some(piece));
        }
        Ok((!self.tail.is_empty()).then(|| std::mem::take(&mut self.tail)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::spool::BodySpool;

    async fn drain(waiting: &mut Waiting, into: &mut Vec<u8>, pieces: usize) {
        for _ in 0..pieces {
            let Some(piece) = waiting.pop().await.unwrap() else {
                return;
            };
            into.extend(piece);
        }
    }

    /// While every connection to the application is taken, an answer whose client took a piece a
    /// moment ago keeps its own longer than one that nobody takes.
    #[tokio::test]
    async fn a_client_that_takes_its_answer_has_longer_for_the_next_piece() {
        let slots = FairSlots::new(1);
        let _last = slots.acquire(b"192.0.2.1").await;
        let ended_after = async |took: bool| {
            let began = Instant::now();
            stalled(Some(slots.clone()), &Mutex::new(Some((began, took)))).await;
            began.elapsed().as_secs()
        };
        assert_eq!(tokio::join!(ended_after(false), ended_after(true)), (3, 6));
    }

    /// Without a file each piece taken makes room for the next, and the application waits anew.
    #[tokio::test]
    async fn a_client_that_takes_its_answer_is_known_without_a_file() {
        let spool = Spool::new(BodySpool::new("/nonexistent".into()));
        let mut waiting = Waiting::new(&spool);
        let took = |waiting: &Waiting| waiting.for_client().map(|(_, took)| took);
        while waiting.has_room() {
            waiting.push(vec![0; PIECE]).await;
        }
        assert_eq!(took(&waiting), Some(false));
        while !waiting.has_room() {
            waiting.pop().await.unwrap();
        }
        assert_eq!(took(&waiting), None);
        while waiting.has_room() {
            waiting.push(vec![0; PIECE]).await;
        }
        assert_eq!(took(&waiting), Some(true));
    }

    /// Bytes leave in the order they came, through memory and the file, and memory holds no more
    /// than its share, which is smaller once eight replies wait.
    #[tokio::test]
    async fn waiting_bytes_keep_their_order_and_a_bound_in_memory() {
        let dir = std::env::temp_dir().join(format!("reply-spool-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let spool = Spool::new(BodySpool::new(dir.clone()));
        let sent: Vec<u8> = (0..24 << 20).map(|i| (i / 1009) as u8).collect();
        let mut others = Vec::new();
        for most in [MEMORY, MEMORY_WHEN_MANY] {
            let mut waiting = Waiting::new(&spool);
            assert_eq!(waiting.most, most);
            let mut got = Vec::new();
            for (i, piece) in sent.chunks(60_000).enumerate() {
                waiting.push(piece.to_vec()).await;
                assert!(waiting.in_memory < most + piece.len());
                assert!(waiting.tail.len() < PIECE + piece.len());
                // A client a third as fast as the application, which catches up now and then.
                if i % 3 == 0 {
                    drain(&mut waiting, &mut got, if i % 300 == 0 { 9999 } else { 1 }).await;
                }
            }
            assert!(waiting.file.len() > 0);
            drain(&mut waiting, &mut got, usize::MAX).await;
            assert!(waiting.is_empty());
            assert!(got == sent, "{} of {} bytes", got.len(), sent.len());
            // Eight other replies hold their share.
            drop(waiting);
            others.extend((0..8).map_while(|_| spool.reply_room()));
        }
        std::fs::remove_dir_all(dir).unwrap();
    }
}
