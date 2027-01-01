//! The request-body read: the body is read whole, framed by what the head declared
//! (`Head::content_length`), from the bytes already buffered and then from the stream straight into
//! the one vector that holds it; the bytes after it are left for the next request. Every failure is `Error when parsing request` (400),
//! except a deadline that passes while waiting for the bytes of a fixed-length read or for the
//! digits of a chunk size, which is answered `408 Request timeout`, a trailer block that
//! does not fit the read buffer (431), and a body over the limit, which the caller answers
//! ([`Stop::TooLong`]); [`BodyState::timeout_is_408`] and [`BodyState::too_big`] tell the caller
//! which one of the others it was.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::{Buf, BufMut, BytesMut};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::sync::OwnedSemaphorePermit;
use wafio_agent_io::shared_room::{Lease, PACE, SMALL, SharedRoom};

use crate::connections::{Place, STEADY_BYTES, STEADY_WINDOW};
use crate::head_parser::{self, HeadError};
use crate::spool::{PIECE, Payload, Refused, Spool, SpoolFile, once_a_minute, warn_kept};

/// A request body: the bytes and the trailers a chunked body carried.
#[derive(Default)]
pub struct Body {
    pub data: Payload,
    pub trailers: Vec<(Vec<u8>, Vec<u8>)>,
    /// What it takes of the memory that all bodies share, until it is done with.
    pub room: Room,
}

/// The place of a longer body that stayed in memory, and what the others take.
#[derive(Default)]
pub struct Room(
    #[allow(dead_code)] Option<OwnedSemaphorePermit>,
    #[allow(dead_code)] Option<Lease>,
);

/// Why a body was not read to its end.
#[derive(Debug)]
pub enum Stop {
    /// Broken framing, a cut stream or a trailer block that does not fit: [`BodyState`] says which.
    Failed,
    /// The body is longer than the limit. `data` holds its first bytes, as many as were asked for;
    /// `size` is the declared length, or what the chunk sizes read so far add up to.
    TooLong { data: Vec<u8>, size: usize },
    /// There is no memory to hold what arrived.
    NoMemory,
    /// No file takes the body and there is no memory for it, or it cannot be read back.
    Spool(Refused),
    /// Too little came while there was little room for the bodies of others.
    Slow,
    /// The connection was ended for another while the body was awaited.
    Ended,
}

/// Says that a body could not be held, in one line a minute.
pub(crate) fn warn_no_memory(app_id: &str) {
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    if once_a_minute(&LAST) {
        tracing::warn!("[inline-proxy] app={app_id} no memory for a request body, answered 503");
    }
}

impl From<()> for Stop {
    fn from((): ()) -> Stop {
        Stop::Failed
    }
}

/// Where a read stands, for the caller to classify a deadline that passed meanwhile.
#[derive(Default)]
pub struct BodyState {
    in_raw_read: AtomicBool,
    small_buffer: AtomicBool,
    silent_eof: AtomicBool,
    on_disk: AtomicBool,
    /// The bytes that came from the client.
    came: AtomicUsize,
    /// The body holds some of the shared memory; some of the files.
    in_room: AtomicBool,
    in_file: AtomicBool,
    /// The connection the body comes on, which waits while the body does.
    place: Option<Arc<Place>>,
}

impl BodyState {
    pub(crate) fn of(place: Arc<Place>) -> BodyState {
        BodyState {
            place: Some(place),
            ..BodyState::default()
        }
    }

    async fn ended(&self) {
        match &self.place {
            Some(place) => place.ended().await,
            None => std::future::pending().await,
        }
    }

    /// The deadline passed while waiting for a fixed-length read or a chunk size: 408, else 400.
    pub fn timeout_is_408(&self) -> bool {
        self.in_raw_read.load(Ordering::Relaxed)
    }

    /// The stream ended where a chunk size should start (a closed connection): no answer, the
    /// connection just ends.
    pub fn closed_silently(&self) -> bool {
        self.silent_eof.load(Ordering::Relaxed)
    }

    /// The deadline passed while waiting for the disk or for memory, which is not the client's doing: 503.
    pub fn on_disk(&self) -> bool {
        self.on_disk.load(Ordering::Relaxed)
    }

    /// The read failed because the trailers did not fit the read buffer: answered
    /// `431 Too big request header` instead of 400.
    pub fn too_big(&self) -> bool {
        self.small_buffer.load(Ordering::Relaxed)
    }
}

/// The most hex digits a chunk size may have.
const MAX_HEX_CHARS: usize = 15;

/// What a body's vector grows by at first.
const FIRST_RESERVE: usize = 64 << 10;

/// A shorter chunk is read through the buffer, with what follows it.
const SMALL_CHUNK: usize = 8 << 10;

/// What all bodies still arriving may together have claimed ahead of their bytes. A claim takes
/// address space, which a memory limit of the process or strict overcommit counts in full, so
/// past this a body's memory grows as the body arrives.
const CLAIM_CAP: usize = 256 << 20;
/// The memory for all bodies up to 64 KiB, for the pieces of longer ones and for those that no file
/// takes, beyond [`SMALL`] each.
pub(crate) const BODIES: usize = 64 << 20;
/// How long a body that no file takes waits for memory.
const ROOM_WAIT: Duration = Duration::from_secs(20);

/// The part of [`CLAIM_CAP`] in use.
static CLAIMED: AtomicUsize = AtomicUsize::new(0);

/// What one body has claimed and not yet filled.
#[derive(Default)]
struct Claim(usize);

impl Claim {
    /// Makes room for the `rest` of a body in `data`, where the cap and the memory allow it.
    fn take(&mut self, data: &mut Vec<u8>, rest: usize) -> bool {
        let within_cap = |held: usize| (rest <= CLAIM_CAP - held).then(|| held + rest);
        if CLAIMED
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, within_cap)
            .is_err()
        {
            return false;
        }
        self.0 += rest;
        if data.try_reserve_exact(rest).is_ok() {
            return true;
        }
        self.filled(rest);
        false
    }

    /// `n` more bytes arrived: they are no longer claimed ahead.
    fn filled(&mut self, n: usize) {
        let n = n.min(self.0);
        self.0 -= n;
        CLAIMED.fetch_sub(n, Ordering::Relaxed);
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        self.filled(self.0);
    }
}

/// Where a body is read to: memory, and past what one body may hold there, a file, with memory
/// as the buffer of the next piece. Where the file takes no more, all of it is in memory, as
/// without files, when there is room for that.
struct Sink<'a> {
    mem: Vec<u8>,
    /// What `mem` takes of the room that all bodies share, when it is more than [`SMALL`].
    lease: Lease,
    /// The place of a longer body that stays in memory.
    kept: Option<OwnedSemaphorePermit>,
    /// The declared length of the body.
    whole: Option<usize>,
    spool: Option<&'a Arc<Spool>>,
    file: Option<SpoolFile>,
    /// How many bytes of a refused body the decision looks at, and those bytes of a body that is
    /// in a file.
    keep: usize,
    start: Vec<u8>,
    st: &'a BodyState,
}

impl<'a> Sink<'a> {
    fn new(
        spool: Option<&'a Arc<Spool>>,
        lease: Lease,
        whole: Option<usize>,
        keep: usize,
        st: &'a BodyState,
    ) -> Sink<'a> {
        Sink {
            st,
            mem: Vec::new(),
            lease,
            kept: None,
            whole,
            spool,
            file: None,
            keep,
            start: Vec::new(),
        }
    }

    fn len(&self) -> usize {
        self.file.as_ref().map_or(0, SpoolFile::len) + self.mem.len()
    }

    /// What memory holds moves to the end of the file.
    async fn flush(&mut self, spool: &Arc<Spool>) -> Result<(), Stop> {
        let file = match &mut self.file {
            Some(file) => file,
            None => self
                .file
                .insert(spool.body_file(self.lease.client().clone())),
        };
        let more = self
            .keep
            .saturating_sub(self.start.len())
            .min(self.mem.len());
        self.start.extend_from_slice(&self.mem[..more]);
        self.st.on_disk.store(true, Ordering::Relaxed);
        self.st.in_file.store(true, Ordering::Relaxed);
        match file.append(&mut self.mem).await {
            Ok(()) => self.mem.shrink_to(PIECE),
            Err(why) => {
                warn_kept(&why);
                let len = file.len() + self.mem.len();
                if !self.lease.grow(self.whole.unwrap_or(len), ROOM_WAIT).await {
                    return Err(Stop::Spool(why));
                }
                self.st.in_file.store(false, Ordering::Relaxed);
                self.st.in_room.store(true, Ordering::Relaxed);
                let mut data = file.read_back(self.mem.len()).await.map_err(Stop::Spool)?;
                data.extend_from_slice(&self.mem);
                self.mem = data;
                (self.file, self.spool) = (None, None);
            }
        }
        self.st.on_disk.store(false, Ordering::Relaxed);
        Ok(())
    }

    /// How many of the next `n` bytes memory takes now. What it holds goes to the file first where
    /// it must.
    async fn next_step(&mut self, n: usize) -> Result<usize, Stop> {
        let len = self.mem.len();
        if self.kept.is_some() {
            return Ok(n);
        }
        let Some(spool) = self.spool else {
            // A body in chunks asks for as much again as it has.
            let want = self.whole.unwrap_or(len + n.min(len.max(FIRST_RESERVE)));
            if want > SMALL {
                self.st.on_disk.store(true, Ordering::Relaxed);
                if !self.lease.grow(want, ROOM_WAIT).await {
                    return Err(Stop::NoMemory);
                }
                self.st.on_disk.store(false, Ordering::Relaxed);
                self.st.in_room.store(true, Ordering::Relaxed);
            }
            return Ok(n.min(want - len));
        };
        let hold = if self.file.is_some() {
            PIECE
        } else {
            spool.memory_per_body().max(self.keep)
        };
        // Without room for so much, the body goes to its file in small pieces.
        let mut most = hold.min(len + n);
        if most > SMALL {
            if self.lease.take(most) {
                self.st.in_room.store(true, Ordering::Relaxed);
            } else {
                most = SMALL;
            }
        }
        if len < most {
            return Ok(most - len);
        }
        // Memory holds what one body may. A longer one stays there while the place for long bodies
        // lasts.
        if self.file.is_none()
            && let Some(whole) = self.whole.filter(|&whole| whole > hold)
            && let Some(kept) = spool.keep_resident(whole)
        {
            self.kept = Some(kept);
            self.lease.clear();
            self.st.in_room.store(false, Ordering::Relaxed);
            return Ok(n);
        }
        self.flush(spool).await?;
        Ok(0)
    }

    async fn finish(mut self) -> Result<(Payload, Room), Stop> {
        if let Some(spool) = self.spool
            && self.file.is_some()
            && !self.mem.is_empty()
        {
            self.flush(spool).await?;
        }
        Ok(match self.file {
            Some(file) => (Payload::File(file), Room::default()),
            None => (Payload::Memory(self.mem), Room(self.kept, Some(self.lease))),
        })
    }

    /// The start of a body that is not read to its end.
    fn into_start(mut self) -> Vec<u8> {
        if self.file.is_some() {
            return self.start;
        }
        self.mem.truncate(self.keep);
        self.mem
    }
}

struct Rd<'a, R> {
    io: &'a mut R,
    buffer: &'a mut BytesMut,
    /// The read buffer size: what a trailer block may take from its first byte.
    cap: usize,
    st: &'a BodyState,
}

impl<R: AsyncRead + Unpin> Rd<'_, R> {
    /// Reads more bytes; end of stream or an I/O error is `Err`.
    async fn fill(&mut self) -> Result<(), ()> {
        self.buffer.reserve(8192);
        match self.io.read_buf(self.buffer).await {
            Ok(n) if n > 0 => {
                self.st.came.fetch_add(n, Ordering::Relaxed);
                Ok(())
            }
            _ => Err(()),
        }
    }

    async fn peek(&mut self) -> Result<u8, ()> {
        while self.buffer.is_empty() {
            self.fill().await?;
        }
        Ok(self.buffer[0])
    }

    async fn byte(&mut self) -> Result<u8, ()> {
        let b = self.peek().await?;
        self.buffer.advance(1);
        Ok(b)
    }

    /// At least `n` bytes buffered.
    async fn need(&mut self, n: usize) -> Result<(), ()> {
        while self.buffer.len() < n {
            self.fill().await?;
        }
        Ok(())
    }

    /// Appends the next `n` bytes of the body to `data`: those buffered, then from the stream.
    /// `whole`: the declared length of the body; `data` is then sized once, when a sixteenth of it
    /// has arrived, so that a head alone claims no memory and no large body is moved. Where that
    /// claim fails or would pass [`CLAIM_CAP`], `data` grows with what arrives.
    async fn append(
        &mut self,
        data: &mut Vec<u8>,
        n: usize,
        whole: Option<usize>,
    ) -> Result<(), Stop> {
        let no_memory = |_| Stop::NoMemory;
        let end = data.len() + n;
        let have = self.buffer.len().min(n);
        data.try_reserve(have).map_err(no_memory)?;
        data.extend_from_slice(&self.buffer[..have]);
        self.buffer.advance(have);
        let mut claim = Claim::default();
        while data.len() < end {
            if data.len() == data.capacity() {
                let claimed = whole.is_some_and(|whole| {
                    data.len() >= whole / 16 && claim.take(data, whole - data.len())
                });
                if !claimed {
                    let more = (end - data.len()).min(FIRST_RESERVE);
                    data.try_reserve(more).map_err(no_memory)?;
                }
            }
            let left = end - data.len();
            let mut window = (&mut *data).limit(left);
            match self.io.read_buf(&mut window).await {
                Ok(n) if n > 0 => {
                    self.st.came.fetch_add(n, Ordering::Relaxed);
                    claim.filled(n);
                }
                _ => return Err(Stop::Failed),
            }
        }
        Ok(())
    }

    /// Appends the next `n` body bytes to the sink: [`Rd::append`], as much at a time as memory
    /// takes.
    async fn take(&mut self, sink: &mut Sink<'_>, mut n: usize) -> Result<(), Stop> {
        while n > 0 {
            let step = sink.next_step(n).await?;
            // Only a body that stays in memory as a whole claims its whole length.
            let whole = sink
                .whole
                .filter(|_| sink.kept.is_some() || sink.spool.is_none());
            self.append(&mut sink.mem, step, whole).await?;
            n -= step;
        }
        Ok(())
    }

    /// The chunk size, with the rest of the line (extension, optional blanks, CRLF) consumed.
    async fn read_chunk_length(&mut self, st: &BodyState) -> Result<usize, ()> {
        st.in_raw_read.store(true, Ordering::Relaxed);
        let (mut n, mut i) = (0usize, 0usize);
        loop {
            let c = match self.peek().await {
                Ok(c) => c,
                // The end of the stream after some digits still gives the number.
                Err(()) if i > 0 => break,
                Err(()) => {
                    st.silent_eof.store(true, Ordering::Relaxed);
                    return Err(());
                }
            };
            let Some(k) = (c as char).to_digit(16) else {
                if i == 0 {
                    return Err(());
                }
                break;
            };
            if i >= MAX_HEX_CHARS {
                return Err(());
            }
            n = (n << 4) | k as usize;
            i += 1;
            self.buffer.advance(1);
        }
        st.in_raw_read.store(false, Ordering::Relaxed);
        let (mut in_ext, mut after_ows) = (false, false);
        loop {
            let c = self.peek().await?;
            if c == b'\r' {
                break;
            }
            self.buffer.advance(1);
            if c == b'\n' {
                return Err(());
            }
            if in_ext {
                continue;
            }
            match c {
                b' ' | b'\t' => after_ows = true,
                b';' if !after_ows => in_ext = true,
                _ => return Err(()),
            }
        }
        // The CRLF after the chunk data.
        if self.byte().await? != b'\r' || self.byte().await? != b'\n' {
            return Err(());
        }
        Ok(n)
    }

    /// The trailers after the last chunk and the blank line that ends them. The block must end
    /// within `cap` bytes (431), unless those bytes are all CR/LF (a broken chunk, 400).
    async fn trailer(&mut self, st: &BodyState) -> Result<Vec<(Vec<u8>, Vec<u8>)>, ()> {
        loop {
            if !self.buffer.is_empty() {
                let window = &self.buffer[..self.buffer.len().min(self.cap)];
                match head_parser::parse_trailer_names(window) {
                    Ok((n, t)) => {
                        self.buffer.advance(n);
                        return Ok(t);
                    }
                    Err(HeadError::NeedMore) if window.len() >= self.cap => {
                        let only_crlf = window.iter().all(|&c| c == b'\r' || c == b'\n');
                        st.small_buffer.store(!only_crlf, Ordering::Relaxed);
                        return Err(());
                    }
                    Err(HeadError::NeedMore) => {}
                    Err(HeadError::Bad) => return Err(()),
                }
            }
            self.fill().await?;
        }
    }
}

/// Reads the body the head declares from `buf` (bytes already read) and then `io`. A body over
/// `limit` is not read past its first `keep` bytes; `cap` is the read buffer size; `spool` takes a
/// body too long for memory; `bodies` is the memory that all bodies share, with the client whose
/// share this one counts in; `st` classifies a deadline that cuts the read off and a trailer that
/// is too big.
#[allow(clippy::too_many_arguments)]
pub async fn read_framed_body<R: AsyncRead + Unpin>(
    io: &mut R,
    buf: &mut BytesMut,
    content_length: i64,
    limit: usize,
    keep: usize,
    cap: usize,
    spool: Option<&Arc<Spool>>,
    bodies: (&Arc<SharedRoom>, Arc<[u8]>),
    st: &BodyState,
) -> Result<Body, Stop> {
    // Neither a length nor chunked: a request has no body.
    if content_length == -2 {
        return Ok(Body::default());
    }
    let (room, client) = bodies;
    let lease = Lease::new(room.clone(), client.clone());
    let rd = Rd {
        io,
        buffer: buf,
        cap,
        st,
    };
    let read = read_whole(rd, content_length, limit, keep, spool, lease, st);
    tokio::pin!(read);
    // A body that is all in the buffer is done at the first poll. Only a missing byte makes the
    // connection wait.
    tokio::select! {
        biased;
        done = &mut read => return done,
        () = std::future::ready(()) => {}
    }
    if let Some(place) = &st.place {
        place.begin();
    }
    let (mut before, mut window, mut windows) = (0, 0, 0);
    let done = loop {
        tokio::select! {
            biased;
            () = st.ended() => return Err(Stop::Ended),
            done = tokio::time::timeout(STEADY_WINDOW, &mut read) => {
                if let Ok(done) = done {
                    break done;
                }
            }
        }
        let came = st.came.load(Ordering::Relaxed);
        if let Some(place) = &st.place {
            if came >= window + STEADY_BYTES {
                place.steady();
            } else if st.on_disk() {
                // The agent's own wait: no time against the client, and no credit either.
                place.wait_anew();
            }
        }
        window = came;
        // The rest goes by [`PACE_TIME`], three windows.
        windows += 1;
        if windows % 3 != 0 {
            continue;
        }
        // A client that sends next to nothing keeps no room that others wait for. While there are
        // files for the others, nobody waits for memory.
        let slow = came < before + PACE && !st.on_disk();
        before = came;
        let scarce = || {
            let holds = st.in_file.load(Ordering::Relaxed) || st.in_room.load(Ordering::Relaxed);
            holds
                && room.is_waited_for(&client)
                && spool.is_none_or(|spool| spool.is_scarce(&client))
        };
        if slow && scarce() {
            return Err(Stop::Slow);
        }
    };
    match &st.place {
        Some(place) if !place.serve() => Err(Stop::Ended),
        _ => done,
    }
}

async fn read_whole<R: AsyncRead + Unpin>(
    mut rd: Rd<'_, R>,
    content_length: i64,
    limit: usize,
    keep: usize,
    spool: Option<&Arc<Spool>>,
    lease: Lease,
    st: &BodyState,
) -> Result<Body, Stop> {
    let Ok(whole) = usize::try_from(content_length) else {
        return read_chunks(rd, limit, Sink::new(spool, lease, None, keep, st), st).await;
    };
    st.in_raw_read.store(true, Ordering::Relaxed);
    if whole > limit {
        let mut sink = Sink::new(spool, lease, None, keep, st);
        rd.take(&mut sink, keep.min(whole)).await?;
        return Err(Stop::TooLong {
            data: sink.into_start(),
            size: whole,
        });
    }
    let mut sink = Sink::new(spool, lease, Some(whole), 0, st);
    rd.take(&mut sink, whole).await?;
    let (data, room) = sink.finish().await?;
    Ok(Body {
        data,
        trailers: Vec::new(),
        room,
    })
}

async fn read_chunks<R: AsyncRead + Unpin>(
    mut rd: Rd<'_, R>,
    limit: usize,
    mut sink: Sink<'_>,
    st: &BodyState,
) -> Result<Body, Stop> {
    loop {
        let size = rd.read_chunk_length(st).await?;
        if size == 0 {
            break;
        }
        st.in_raw_read.store(true, Ordering::Relaxed);
        if sink.len() + size > limit {
            let total = sink.len() + size;
            let more = sink.keep.saturating_sub(sink.len()).min(size);
            rd.take(&mut sink, more).await?;
            return Err(Stop::TooLong {
                data: sink.into_start(),
                size: total,
            });
        }
        if size < SMALL_CHUNK {
            rd.need(size + 2).await?;
        }
        rd.take(&mut sink, size).await?;
        rd.need(2).await?;
        if &rd.buffer[..2] != b"\r\n" {
            return Err(Stop::Failed);
        }
        rd.buffer.advance(2);
    }
    st.in_raw_read.store(false, Ordering::Relaxed);
    let trailers = rd.trailer(st).await?;
    let (data, room) = sink.finish().await?;
    Ok(Body {
        data,
        trailers,
        room,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn room() -> (&'static Arc<SharedRoom>, Arc<[u8]>) {
        static ROOM: std::sync::LazyLock<Arc<SharedRoom>> =
            std::sync::LazyLock::new(|| SharedRoom::new(BODIES));
        (&ROOM, b"client".as_slice().into())
    }

    fn bytes(data: Payload) -> Vec<u8> {
        match data {
            Payload::Memory(data) => data,
            Payload::File(_) => panic!("no file was asked for"),
        }
    }

    async fn run(input: &[u8], cl: i64, limit: usize) -> (Result<Body, Stop>, Vec<u8>) {
        let mut io = input;
        let mut buf = BytesMut::new();
        let st = BodyState::default();
        let r =
            read_framed_body(&mut io, &mut buf, cl, limit, 0, 16 << 10, None, room(), &st).await;
        // What is left: buffered, then still in the stream.
        (r, [&buf[..], io].concat())
    }

    #[tokio::test]
    async fn chunked_body_framing() {
        let (r, rest) = run(b"3\r\nabc\r\n2;x=1\r\nde\r\n0 \r\n\r\nNEXT", -1, 100).await;
        let b = r.unwrap();
        assert_eq!(
            (bytes(b.data).as_slice(), rest.as_slice()),
            (&b"abcde"[..], &b"NEXT"[..])
        );
        let (r, _) = run(b"3\r\nabc\r\n0\r\nX-Tr: 1\r\nx-b : 2\r\n\r\n", -1, 100).await;
        assert_eq!(
            r.unwrap().trailers,
            vec![
                (b"X-Tr".to_vec(), b"1".to_vec()),
                (b"X-B".to_vec(), b"2".to_vec())
            ]
        );
        for bad in [
            &b"z\r\nabc\r\n0\r\n\r\n"[..],
            b"\r\nabc\r\n0\r\n\r\n",
            b"5\r\nhelloXX0\r\n\r\n",
            b"5\nhello\r\n0\r\n\r\n",
            b"5 ;a\r\nhello\r\n0\r\n\r\n",
            b"5x\r\nhello\r\n0\r\n\r\n",
            b"5;a\nb\r\nhello\r\n0\r\n\r\n",
            b"FFFFFFFFFFFFFFFFF\r\nabc\r\n0\r\n\r\n",
            b"7FFFFFFF\r\nabc\r\n0\r\n\r\n",
            b"3\r\nabc\r\n0\r\nContent-Length: 5\r\n\r\n",
            b"3\r\nabc\r\n0\r\nbroken\r\n\r\n",
            b"3\r\nabc\r\n0\r\nHost: x\r\n\r\n",
            b"3\r\nabc",
        ] {
            assert!(
                run(bad, -1, 100).await.0.is_err(),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
    }

    /// The end of the stream where a chunk size should start is a closed connection (no
    /// answer); inside a size, a chunk or the trailer it is a broken chunk (400).
    #[tokio::test]
    async fn eof_at_a_chunk_boundary_is_silent() {
        let silent = |input: &'static [u8]| async move {
            let mut io = input;
            let mut buf = BytesMut::new();
            let st = BodyState::default();
            let r =
                read_framed_body(&mut io, &mut buf, -1, 100, 0, 16 << 10, None, room(), &st).await;
            (r.is_err(), st.closed_silently())
        };
        assert_eq!(silent(b"").await, (true, true));
        assert_eq!(silent(b"5\r\nhello\r\n").await, (true, true));
        assert_eq!(silent(b"5").await, (true, false));
        assert_eq!(silent(b"5\r\nhel").await, (true, false));
        assert_eq!(silent(b"3\r\nabc\r\n0\r\n").await, (true, false));
        assert_eq!(silent(b"3\r\nabc\r\n0\r\n\r\n").await, (false, false));
    }

    /// A trailer block must end within the read buffer (431), counted from its first byte,
    /// whatever else was already read; CR/LF only is a broken chunk (400).
    #[tokio::test]
    async fn trailer_must_fit_the_read_buffer() {
        let cap = 64;
        let run_trailer_case = |tail: Vec<u8>| async move {
            let st = BodyState::default();
            let mut buf = BytesMut::from(&b"0\r\n"[..]);
            buf.extend_from_slice(&tail);
            let mut io: &[u8] = b"";
            let r = read_framed_body(&mut io, &mut buf, -1, 100, 0, cap, None, room(), &st).await;
            (r.is_ok(), st.too_big())
        };
        // X-T: <pad>\r\n\r\n is `pad + 9` bytes from the trailer's first byte.
        let block =
            |pad: usize| [b"X-T: ".to_vec(), vec![b'a'; pad], b"\r\n\r\n".to_vec()].concat();
        assert_eq!(run_trailer_case(block(cap - 9)).await, (true, false));
        assert_eq!(run_trailer_case(block(cap - 8)).await, (false, true));
        // Bytes past the buffer's worth are not looked at, so a fitting block with more behind it is fine.
        let mut more = block(cap - 9);
        more.extend_from_slice(&[b'z'; 200]);
        assert_eq!(run_trailer_case(more).await, (true, false));
        assert_eq!(run_trailer_case(vec![b'\n'; cap]).await, (false, false));
    }

    #[tokio::test]
    async fn fixed_and_none() {
        let (r, rest) = run(b"abcNEXT", 3, 100).await;
        assert_eq!(
            (bytes(r.unwrap().data), rest),
            (b"abc".to_vec(), b"NEXT".to_vec())
        );
        assert!(matches!(
            run(b"abc", 5000, 100).await.0,
            Err(Stop::TooLong { size: 5000, .. })
        ));
        assert!(run(b"ab", 3, 100).await.0.is_err());
        let (r, rest) = run(b"GET /next", -2, 100).await;
        assert_eq!((r.unwrap().data.len(), rest), (0, b"GET /next".to_vec()));
    }

    /// A body over the limit gives its first `keep` bytes and the length it is known to have, and
    /// nothing after them is taken from the buffer: the rest is the caller's to read or drop.
    #[tokio::test]
    async fn a_body_over_the_limit_gives_its_start() {
        let over = |input: &'static [u8], cl: i64| async move {
            let mut io = input;
            let mut buf = BytesMut::new();
            let st = BodyState::default();
            match read_framed_body(&mut io, &mut buf, cl, 4, 3, 16 << 10, None, room(), &st).await {
                Err(Stop::TooLong { data, size }) => (data, size),
                _ => panic!("not too long"),
            }
        };
        assert_eq!(over(b"abcdefgh", 8).await, (b"abc".to_vec(), 8));
        // The chunk that passes the limit is read only for the bytes still to keep.
        assert_eq!(over(b"9\r\nabc", -1).await, (b"abc".to_vec(), 9));
        assert_eq!(over(b"2\r\nab\r\n7\r\nc", -1).await, (b"abc".to_vec(), 9));
        assert_eq!(over(b"4\r\nabcd\r\n1\r\n", -1).await, (b"abc".to_vec(), 5));
    }

    /// A body that may go to a file takes memory for one piece of it, whatever length it declares.
    #[tokio::test]
    async fn a_body_on_its_way_to_a_file_claims_no_room_for_its_length() {
        let spool = Spool::new(crate::BodySpool::new("/nonexistent/spool".into()));
        let n = 96 << 10;
        let st = BodyState::default();
        let mut io: &[u8] = b"";
        // Enough of it with the head for a claim of the whole length.
        let mut buf = BytesMut::from(&vec![b'a'; 10 << 10][..]);
        let mut rd = Rd {
            io: &mut io,
            buffer: &mut buf,
            cap: 16 << 10,
            st: &st,
        };
        let (room, client) = room();
        let lease = Lease::new(room.clone(), client);
        let mut sink = Sink::new(Some(&spool), lease, Some(n), 0, &st);
        assert!(rd.take(&mut sink, n).await.is_err(), "it is cut");
        assert!(sink.mem.capacity() < n, "{}", sink.mem.capacity());
    }

    /// A body that comes in many reads is one vector: sized once where the length is declared,
    /// and the bytes after it are not read.
    #[tokio::test]
    async fn a_large_body_is_read_into_one_vector() {
        let body = vec![b'x'; 1 << 20];
        for cl in [body.len() as i64, -1] {
            let input = match cl {
                -1 => {
                    let size = format!("{:x}\r\n", body.len());
                    [size.as_bytes(), &body, b"\r\n0\r\n\r\n"].concat()
                }
                _ => [&body[..], b"NEXT"].concat(),
            };
            let (start, mut io) = input.split_at(100);
            let mut buf = BytesMut::from(start);
            let st = BodyState::default();
            let r = read_framed_body(
                &mut io,
                &mut buf,
                cl,
                2 << 20,
                0,
                16 << 10,
                None,
                room(),
                &st,
            )
            .await;
            let data = bytes(r.unwrap().data);
            assert!(data == body, "{cl}");
            if cl > 0 {
                assert_eq!((data.capacity(), io), (body.len(), &b"NEXT"[..]));
                assert!(buf.is_empty());
            }
        }
    }
}
