//! Temporary files for bytes too many to keep in memory: request bodies while they arrive, and
//! long FastCGI replies that wait for their client. A file has no name, so nothing is left when the
//! agent stops, and its bytes count against a limit that all of them share. For inspection a body is read back into memory, under a second limit. All file
//! work runs on blocking threads. Where a file cannot be written, the body stays in memory if the
//! room that all bodies share has space for it.

use std::borrow::Cow;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io;
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use nix::libc;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use wafio_agent_io::fastcgi_client::BodyPieces;
use wafio_agent_io::shared_room::{Lease, PACE_TIME, SharedRoom};

use crate::static_files::DiskGate;

/// The bytes written to a file at once and read from it for the application, which is what a body
/// in a file holds in memory. A multiple of 8 below 64 KiB: one FastCGI record without padding.
pub(crate) const PIECE: usize = (64 << 10) - 8;

/// How long one write or read may wait for its turn and then take. Longer than for the folders:
/// a disk that is only busy holds an upload up for seconds, and 503 would lose it.
const SPOOL_DEADLINE: Duration = Duration::from_secs(60);

/// The bytes of one read back for inspection.
const LOAD_PIECE: usize = 4 << 20;

/// The replies that hold their full share of memory at once, see [`Spool::reply_room`].
const REPLIES_IN_MEMORY: usize = 8;

/// Where the request bodies and FastCGI replies go that are too long for memory, and the limits.
#[derive(Clone, Debug)]
pub struct BodySpool {
    /// A directory only the agent can read.
    pub dir: PathBuf,
    /// The most of one body held in memory while it arrives; a longer one goes to a file, unless
    /// `resident_bytes` has room for all of it.
    pub memory_per_body: usize,
    /// The bytes of longer bodies with a declared length that stay in memory all the same, all
    /// together. One alone, up to this size, never touches the disk; many at once mostly do.
    pub resident_bytes: usize,
    /// The bytes all the files together may take. Those of replies take at most half.
    pub disk_bytes: u64,
    /// The most one reply takes in its file.
    pub reply_bytes: u64,
    /// The bytes the file system keeps free, or 5 % of it where that is less.
    pub disk_margin: u64,
    /// The bytes of bodies in files that are in memory for inspection at once. A longer body is
    /// inspected alone.
    pub inspect_bytes: usize,
    /// The free and the whole bytes of the file system of an open file, read before each write.
    pub free_space: fn(&File) -> io::Result<(u64, u64)>,
}

impl BodySpool {
    pub fn new(dir: PathBuf) -> BodySpool {
        BodySpool {
            dir,
            memory_per_body: 64 << 10,
            resident_bytes: 80 << 20,
            disk_bytes: 4 << 30,
            reply_bytes: 1 << 30,
            disk_margin: 1 << 30,
            inspect_bytes: 128 << 20,
            free_space,
        }
    }

    /// Whether a file can be made in `dir`. A directory that looks right may lie on a read-only
    /// file system.
    pub fn writable(&self) -> io::Result<()> {
        unnamed_file(&self.dir).map(drop)
    }
}

fn free_space(file: &File) -> io::Result<(u64, u64)> {
    let stat = nix::sys::statvfs::fstatvfs(file)?;
    #[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
    let (unit, free, size) = (
        stat.fragment_size() as u64,
        stat.blocks_available() as u64,
        stat.blocks() as u64,
    );
    Ok((free.saturating_mul(unit), size.saturating_mul(unit)))
}

pub(crate) struct Spool {
    settings: BodySpool,
    /// The bytes of the files that are open.
    used: AtomicU64,
    /// Those of them that hold replies.
    replies: AtomicU64,
    /// Those of them that hold request bodies, by client.
    bodies: Arc<SharedRoom>,
    /// When a piece last found no room on the disk, whoever sent it.
    refused: Mutex<Option<Instant>>,
    reply_room: Arc<Semaphore>,
    /// One permit for each KiB of `resident_bytes`.
    resident: Arc<Semaphore>,
    /// One permit for each KiB of `inspect_bytes`.
    inspect: Arc<Semaphore>,
    inspect_kib: u32,
    /// Buffers of inspected bodies, for the next ones while more wait. The allocator is slow to
    /// return a large freed block, so a burst of uploads would hold many of them.
    buffers: Mutex<Vec<Vec<u8>>>,
    gate: DiskGate,
    /// One permit for each blocking thread that closes a file. Of their own, so that the files of
    /// bodies that are done take no thread from those still being written.
    closes: Arc<Semaphore>,
}

/// Why a body cannot be written to a file or read back.
#[derive(Debug)]
pub enum Refused {
    /// The limit of the files or the free space of the file system.
    Full,
    NoMemory,
    Failed(io::Error),
}

impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Refused::Full => f.write_str("no room left for body files"),
            Refused::NoMemory => f.write_str("no memory"),
            Refused::Failed(e) => write!(f, "{e}"),
        }
    }
}

impl From<io::Error> for Refused {
    fn from(e: io::Error) -> Refused {
        match e.raw_os_error() {
            Some(libc::ENOSPC | libc::EDQUOT) => Refused::Full,
            _ => Refused::Failed(e),
        }
    }
}

/// True once a minute for one `last`: every request on a full disk would log the same line.
pub(crate) fn once_a_minute(last: &Mutex<Option<Instant>>) -> bool {
    let mut last = last.lock().unwrap_or_else(PoisonError::into_inner);
    let due = last.is_none_or(|t| t.elapsed() >= Duration::from_secs(60));
    if due {
        *last = Some(Instant::now());
    }
    due
}

/// The log line of a body that no file takes for a [`Refused`].
pub(crate) fn warn_kept(why: &Refused) {
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    if once_a_minute(&LAST) {
        tracing::warn!("[inline-proxy] request body not in a file: {why}");
    }
}

/// The log line of a body answered `503` for a [`Refused`].
pub(crate) fn warn_refused(app_id: &str, why: &Refused) {
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    if once_a_minute(&LAST) {
        tracing::warn!("[inline-proxy] app={app_id} request body answered 503: {why}");
    }
}

impl Spool {
    pub fn new(settings: BodySpool) -> Arc<Spool> {
        let inspect_kib = u32::try_from(settings.inspect_bytes >> 10)
            .unwrap_or(u32::MAX >> 4)
            .clamp(1, u32::MAX >> 4);
        let resident_kib = (settings.resident_bytes >> 10).min(Semaphore::MAX_PERMITS);
        Arc::new(Spool {
            used: AtomicU64::new(0),
            replies: AtomicU64::new(0),
            bodies: SharedRoom::new(settings.disk_bytes as usize),
            refused: Mutex::default(),
            reply_room: Arc::new(Semaphore::new(REPLIES_IN_MEMORY)),
            resident: Arc::new(Semaphore::new(resident_kib)),
            inspect: Arc::new(Semaphore::new(inspect_kib as usize)),
            inspect_kib,
            buffers: Mutex::default(),
            gate: DiskGate::new(DiskGate::default_slots(), SPOOL_DEADLINE),
            closes: Arc::new(Semaphore::new(DiskGate::default_slots())),
            settings,
        })
    }

    pub fn memory_per_body(&self) -> usize {
        self.settings.memory_per_body
    }

    /// Room to keep a body of `len` bytes in memory, when the shared room still has it. Nothing
    /// waits for it: without it the body goes to a file.
    pub fn keep_resident(&self, len: usize) -> Option<OwnedSemaphorePermit> {
        let kib = u32::try_from(len.div_ceil(1024)).ok()?;
        self.resident.clone().try_acquire_many_owned(kib).ok()
    }

    /// The permits of `inspect` that `len` bytes take.
    fn inspect_kib_of(&self, len: usize) -> u32 {
        u32::try_from(len.div_ceil(1024))
            .unwrap_or(u32::MAX)
            .clamp(1, self.inspect_kib)
    }

    /// An empty buffer for `len` bytes: one of an inspected body where one of about that size is
    /// kept, else a new one, and the others go. A kept one may be longer than the body: all of it
    /// counts, so `room` takes the rest of it, or a new one is made.
    fn buffer(&self, len: usize, room: &mut OwnedSemaphorePermit) -> Result<Vec<u8>, Refused> {
        let mut kept = self.buffers.lock().unwrap_or_else(PoisonError::into_inner);
        let fits = |b: &Vec<u8>| b.capacity() >= len && b.capacity() / 2 <= len;
        if let Some(i) = kept.iter().position(fits) {
            let data = kept.swap_remove(i);
            let rest = self.inspect_kib_of(data.capacity()) as usize - room.num_permits();
            if let Ok(more) = self.inspect.clone().try_acquire_many_owned(rest as u32) {
                room.merge(more);
                return Ok(data);
            }
        }
        kept.clear();
        drop(kept);
        let mut data = Vec::new();
        data.try_reserve_exact(len).map_err(|_| Refused::NoMemory)?;
        Ok(data)
    }

    /// An empty file for a body of `client`; nothing is made on disk until the first
    /// [`SpoolFile::append`].
    pub fn body_file(self: &Arc<Self>, client: Arc<[u8]>) -> SpoolFile {
        let mut file = self.file();
        file.share = Some(Lease::new(self.bodies.clone(), client));
        file
    }

    /// Whether the bodies of `client` soon get no more room in files.
    pub fn is_scarce(&self, client: &[u8]) -> bool {
        let refused = *self.refused.lock().unwrap_or_else(|e| e.into_inner());
        refused.is_some_and(|at| at.elapsed() < 2 * PACE_TIME) || self.bodies.is_scarce(client)
    }

    fn note_refused(&self) {
        *self.refused.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
    }

    fn file(self: &Arc<Self>) -> SpoolFile {
        SpoolFile {
            spool: self.clone(),
            file: None,
            len: 0,
            taken: 0,
            share: None,
            reply: false,
        }
    }

    /// [`Spool::file`] for a reply, which has the limits of replies too.
    pub fn reply_file(self: &Arc<Self>) -> SpoolFile {
        let mut file = self.file();
        file.reply = true;
        file
    }

    /// Room for one more reply to hold its full share of memory.
    pub fn reply_room(&self) -> Option<OwnedSemaphorePermit> {
        self.reply_room.clone().try_acquire_owned().ok()
    }

    async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce() -> T + Send + 'static,
    ) -> Result<T, Refused> {
        self.gate
            .run_counting(SPOOL_DEADLINE, || {}, work)
            .await
            .ok_or_else(|| Refused::Failed(io::ErrorKind::TimedOut.into()))
    }
}

/// One body in a file.
pub(crate) struct SpoolFile {
    spool: Arc<Spool>,
    file: Option<Arc<File>>,
    len: usize,
    /// What this file has counted against the limit.
    taken: u64,
    /// The same for a request body, as the share of its client.
    share: Option<Lease>,
    reply: bool,
}

impl SpoolFile {
    pub fn len(&self) -> usize {
        self.len
    }

    /// Writes `buf` to the end of the file and empties it; its room is kept for the next piece.
    pub async fn append(&mut self, buf: &mut Vec<u8>) -> Result<(), Refused> {
        let n = buf.len() as u64;
        self.taken += n;
        let used = self.spool.used.fetch_add(n, Ordering::Relaxed) + n;
        let limits = &self.spool.settings;
        if self.reply {
            let replies = self.spool.replies.fetch_add(n, Ordering::Relaxed) + n;
            if self.len as u64 + n > limits.reply_bytes || replies > limits.disk_bytes / 2 {
                return Err(Refused::Full);
            }
        }
        let taken = self.taken as usize;
        let within_share = self.share.as_mut().is_none_or(|share| share.take(taken));
        if !within_share {
            return Err(Refused::Full);
        }
        if used > limits.disk_bytes {
            self.spool.note_refused();
            return Err(Refused::Full);
        }
        let (spool, file, at) = (self.spool.clone(), self.file.clone(), self.len as u64);
        // Shared, so that the bytes are still here when the write fails or does not end.
        let data = Arc::new(std::mem::take(buf));
        let theirs = data.clone();
        let written = self
            .spool
            .run(move || write_at(&spool.settings, file, at, &theirs))
            .await;
        if !matches!(written, Ok(Ok(_))) {
            self.spool.note_refused();
        }
        *buf = Arc::try_unwrap(data).unwrap_or_else(|shared| shared.to_vec());
        self.file = Some(written??);
        self.len += buf.len();
        buf.clear();
        Ok(())
    }

    fn file(&self) -> io::Result<Arc<File>> {
        self.file
            .clone()
            .ok_or_else(|| io::ErrorKind::NotFound.into())
    }

    /// The bytes from `at` on, one [`PIECE`] at the most.
    pub async fn read(&self, at: usize) -> Result<Vec<u8>, Refused> {
        let (file, n) = (self.file()?, PIECE.min(self.len.saturating_sub(at)));
        // Made here: the threads that read files are many and mostly idle, and the allocator holds
        // what one of them made, and another freed, until that one allocates again.
        let mut piece = vec![0; n];
        let read = move || file.read_exact_at(&mut piece, at as u64).map(|()| piece);
        Ok(self.spool.run(read).await??)
    }

    /// The whole body in memory, once the budget for inspection has room for it. The room is
    /// taken for as long as the returned permit lives.
    async fn load(&self) -> Result<(Vec<u8>, OwnedSemaphorePermit), Refused> {
        self.load_in(self.inspect_room().await).await
    }

    /// The room that [`SpoolFile::load`] waits for.
    async fn inspect_room(&self) -> OwnedSemaphorePermit {
        self.spool
            .inspect
            .clone()
            .acquire_many_owned(self.spool.inspect_kib_of(self.len))
            .await
            .expect("never closed")
    }

    async fn load_in(
        &self,
        mut room: OwnedSemaphorePermit,
    ) -> Result<(Vec<u8>, OwnedSemaphorePermit), Refused> {
        let data = self.spool.buffer(self.len, &mut room)?;
        Ok((self.read_into(data).await?, room))
    }

    /// What was written, back in memory, in a vector with room for `more` bytes after it.
    pub async fn read_back(&self, more: usize) -> Result<Vec<u8>, Refused> {
        let mut data = Vec::new();
        data.try_reserve(self.len + more)
            .map_err(|_| Refused::NoMemory)?;
        self.read_into(data).await
    }

    async fn read_into(&self, mut data: Vec<u8>) -> Result<Vec<u8>, Refused> {
        while data.len() < self.len {
            let (file, from) = (self.file()?, data.len());
            let to = from + LOAD_PIECE.min(self.len - from);
            let read = move || {
                data.resize(to, 0);
                file.read_exact_at(&mut data[from..], from as u64)
                    .map(|()| data)
            };
            data = self.spool.run(read).await??;
        }
        Ok(data)
    }

    /// Takes back the buffer [`SpoolFile::load`] filled and gives up its room, in that order, so
    /// that the body waiting for the room finds the buffer and no new one is made beside it. All
    /// are freed once no body is in a file any more. Not sooner: a short inspection leaves no body
    /// being inspected between one upload and the next, and each new buffer of this length is new
    /// memory while the allocator still holds the old one.
    pub fn recycle(&self, mut data: Vec<u8>, room: OwnedSemaphorePermit) {
        data.clear();
        let mut kept = self
            .spool
            .buffers
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        // Never one that is longer than the budget, which a body alone may be.
        if data.capacity() <= self.spool.settings.inspect_bytes {
            kept.push(data);
        }
        drop(room);
    }
}

impl Drop for SpoolFile {
    fn drop(&mut self) {
        if self.reply {
            self.spool.replies.fetch_sub(self.taken, Ordering::Relaxed);
        }
        if self.spool.used.fetch_sub(self.taken, Ordering::Relaxed) == self.taken {
            // A body that did not give its buffer back may have left another one here.
            self.spool
                .buffers
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .clear();
        }
        // Closing a large file that has no name frees its blocks: not on a worker thread, and on
        // a disk that stopped answering not on more threads than the slots.
        if let Some(file) = self.file.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let closes = self.spool.closes.clone();
            runtime.spawn(async move {
                let slot = closes.acquire_owned().await;
                tokio::task::spawn_blocking(move || drop((file, slot)));
            });
        }
    }
}

fn write_at(
    settings: &BodySpool,
    file: Option<Arc<File>>,
    at: u64,
    data: &[u8],
) -> Result<Arc<File>, Refused> {
    let file = match file {
        Some(file) => file,
        None => Arc::new(unnamed_file(&settings.dir)?),
    };
    let (free, size) = (settings.free_space)(&file)?;
    if short_of_space(free, size, settings.disk_margin, data.len() as u64) {
        return Err(Refused::Full);
    }
    file.write_all_at(data, at)?;
    Ok(file)
}

/// Whether `add` more bytes would leave less free than the file system keeps: `margin`, or 5 % of
/// its `size` where that is less.
fn short_of_space(free: u64, size: u64, margin: u64, add: u64) -> bool {
    free < margin.min(size / 20).saturating_add(add)
}

fn read_write() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.read(true).write(true).mode(0o600);
    options
}

/// A new file of `dir` that has no name.
fn unnamed_file(dir: &Path) -> io::Result<File> {
    read_write()
        .custom_flags(libc::O_TMPFILE)
        .open(dir)
        // A file system without O_TMPFILE.
        .or_else(|_| named_then_removed(dir))
}

fn named_then_removed(dir: &Path) -> io::Result<File> {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = dir.join(format!(".body-{}-{n}", std::process::id()));
    let file = read_write().create_new(true).open(&path)?;
    std::fs::remove_file(&path)?;
    Ok(file)
}

/// The body of a request: in memory, or in a file when it was too long for that.
pub(crate) enum Payload {
    Memory(Vec<u8>),
    File(SpoolFile),
}

impl Default for Payload {
    fn default() -> Payload {
        Payload::Memory(Vec::new())
    }
}

/// The body in memory, the file it came from, and the room it takes of the inspection budget.
pub(crate) type Loaded = (Vec<u8>, Option<SpoolFile>, Option<OwnedSemaphorePermit>);

impl Payload {
    pub fn len(&self) -> usize {
        match self {
            Payload::Memory(data) => data.len(),
            Payload::File(file) => file.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Waits for the room that a body in a file takes in memory.
    pub async fn inspect_room(&self) -> Option<OwnedSemaphorePermit> {
        match self {
            Payload::Memory(_) => None,
            Payload::File(file) => Some(file.inspect_room().await),
        }
    }

    /// The body in memory, in the `room` that [`Payload::inspect_room`] gave.
    pub async fn into_memory(self, room: Option<OwnedSemaphorePermit>) -> Result<Loaded, Refused> {
        match self {
            Payload::Memory(data) => Ok((data, None, None)),
            Payload::File(file) => {
                let (data, permit) = match room {
                    Some(room) => file.load_in(room).await?,
                    None => file.load().await?,
                };
                Ok((data, Some(file), Some(permit)))
            }
        }
    }
}

impl BodyPieces for Payload {
    fn len(&self) -> usize {
        Payload::len(self)
    }

    /// All that is left of a body in memory, the next piece of one in a file.
    async fn piece(&self, at: usize) -> io::Result<Cow<'_, [u8]>> {
        match self {
            Payload::Memory(data) => Ok(Cow::Borrowed(&data[at.min(data.len())..])),
            Payload::File(file) => file.read(at).await.map(Cow::Owned).map_err(|e| match e {
                Refused::Failed(e) => e,
                other => io::Error::other(other.to_string()),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt;

    use super::*;

    struct Dir(PathBuf);

    impl Dir {
        fn new(name: &str) -> Dir {
            let path = std::env::temp_dir().join(format!("spool-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir(&path).unwrap();
            Dir(path)
        }

        fn names(&self) -> usize {
            std::fs::read_dir(&self.0).unwrap().count()
        }

        fn spool(&self, change: impl FnOnce(&mut BodySpool)) -> Arc<Spool> {
            let mut settings = BodySpool::new(self.0.clone());
            change(&mut settings);
            Spool::new(settings)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn pattern(n: usize) -> Vec<u8> {
        (0..n).map(|i| (i % 251) as u8).collect()
    }

    async fn written(spool: &Arc<Spool>, body: &[u8]) -> SpoolFile {
        let mut file = spool.file();
        for part in body.chunks(100_000) {
            file.append(&mut part.to_vec()).await.unwrap();
        }
        file
    }

    #[tokio::test]
    async fn a_body_reads_back_from_a_private_file_with_no_name() {
        let dir = Dir::new("round");
        let spool = dir.spool(|_| {});
        let body = pattern(9 << 20);
        let file = written(&spool, &body).await;
        assert_eq!(dir.names(), 0, "nothing to leave behind");
        let meta = file.file().unwrap().metadata().unwrap();
        assert_eq!((meta.mode() & 0o777, meta.nlink()), (0o600, 0));
        let (data, _room) = file.load().await.unwrap();
        assert!(data == body);
        // Twice over, as a second attempt at the application reads it.
        let payload = Payload::File(file);
        for _ in 0..2 {
            let mut sent = Vec::new();
            while sent.len() < payload.len() {
                sent.extend_from_slice(&payload.piece(sent.len()).await.unwrap());
            }
            assert!(sent == body);
        }
        drop(payload);
        assert_eq!(spool.used.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn the_limit_is_shared_and_given_back() {
        let dir = Dir::new("limit");
        let spool = dir.spool(|s| s.disk_bytes = 250_000);
        let first = written(&spool, &pattern(200_000)).await;
        let mut second = spool.file();
        let refused = second.append(&mut pattern(100_000)).await;
        assert!(matches!(refused, Err(Refused::Full)), "{refused:?}");
        drop((first, second));
        written(&spool, &pattern(250_000)).await;
    }

    #[tokio::test]
    async fn replies_take_at_most_half_of_the_limit_between_them() {
        let dir = Dir::new("replies");
        let spool = dir.spool(|s| s.disk_bytes = 500_000);
        let mut first = spool.reply_file();
        first.append(&mut pattern(150_000)).await.unwrap();
        let mut second = spool.reply_file();
        let refused = second.append(&mut pattern(100_001)).await;
        assert!(matches!(refused, Err(Refused::Full)), "{refused:?}");
        drop(second);
        // The body of a request has the other half.
        written(&spool, &pattern(350_000)).await;
    }

    #[tokio::test]
    async fn no_write_takes_the_file_system_below_what_it_keeps_free() {
        let dir = Dir::new("free");
        // 100 KiB free of 1000 KiB: what it keeps free is 5 % of it, which is less than the margin.
        let spool = dir.spool(|s| s.free_space = |_| Ok((100 << 10, 1000 << 10)));
        let mut file = spool.file();
        assert!(file.append(&mut pattern(40 << 10)).await.is_ok());
        let mut more = pattern(60 << 10);
        assert!(matches!(file.append(&mut more).await, Err(Refused::Full)));
        assert!(more == pattern(60 << 10), "the bytes are still here");
        assert!(file.read_back(0).await.unwrap() == pattern(40 << 10));
    }

    #[tokio::test]
    async fn an_inspected_buffer_serves_the_body_that_waits_for_its_room() {
        let dir = Dir::new("buffer");
        let spool = dir.spool(|s| s.inspect_bytes = 200 << 10);
        let file = Arc::new(written(&spool, &pattern(200 << 10)).await);
        let kept = || spool.buffers.lock().unwrap().len();
        let (first, room) = file.load().await.unwrap();
        let at = first.as_ptr() as usize;
        let waiting = tokio::spawn({
            let file = file.clone();
            async move {
                let (data, room) = file.load().await.unwrap();
                let same = data.as_ptr() as usize == at && data == pattern(200 << 10);
                file.recycle(data, room);
                same
            }
        });
        // Until it waits for the room.
        tokio::task::yield_now().await;
        file.recycle(first, room);
        assert_eq!(kept(), 1);
        assert!(waiting.await.unwrap());
        assert_eq!(kept(), 1, "kept for the next body in a file");
        let other = written(&spool, &pattern(8)).await;
        drop(file);
        assert_eq!(kept(), 1, "another body is still in a file");
        drop(other);
        assert_eq!(kept(), 0, "nothing is kept once no body is in a file");
    }

    #[tokio::test]
    async fn a_kept_buffer_counts_all_of_its_length() {
        let dir = Dir::new("budget");
        let spool = dir.spool(|s| s.inspect_bytes = 256 << 10);
        let a = written(&spool, &pattern(128 << 10)).await;
        let b = written(&spool, &pattern(64 << 10)).await;
        let c = written(&spool, &pattern(80 << 10)).await;
        let (first, room) = a.load().await.unwrap();
        let _held = b.load().await.unwrap();
        a.recycle(first, room);
        // The buffer of `a` is long enough for `c`, and is counted in full.
        let (data, _room) = c.load().await.unwrap();
        assert!(data.capacity() >= 128 << 10, "the kept one");
        assert_eq!(spool.inspect.available_permits(), 256 - 64 - 128);
    }

    #[tokio::test]
    async fn nothing_stays_kept_once_no_body_is_in_a_file() {
        let dir = Dir::new("idle");
        let spool = dir.spool(|_| {});
        let a = written(&spool, &pattern(64 << 10)).await;
        let b = written(&spool, &pattern(64 << 10)).await;
        let (data, room) = a.load().await.unwrap();
        let (_, rewritten) = b.load().await.unwrap();
        a.recycle(data, room);
        // A body that is sent from memory gives up its room and no buffer.
        drop(rewritten);
        assert_eq!(spool.buffers.lock().unwrap().len(), 1);
        drop((a, b));
        assert_eq!(spool.buffers.lock().unwrap().len(), 0);
    }

    /// A close that hangs holds its thread, so the closes share a bound.
    #[tokio::test]
    async fn files_close_on_no_more_threads_than_their_slots() {
        let dir = Dir::new("close");
        let spool = dir.spool(|_| {});
        let open = || {
            std::fs::read_dir("/proc/self/fd")
                .unwrap()
                .filter_map(|fd| std::fs::read_link(fd.ok()?.path()).ok())
                .filter(|to| to.starts_with(&dir.0))
                .count()
        };
        let slots = spool.closes.available_permits() as u32;
        let taken = spool.closes.clone().acquire_many_owned(slots).await;
        drop(written(&spool, b"body").await);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(open(), 1, "it waits for a slot");
        drop(taken);
        for _ in 0..100 {
            if open() == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(open(), 0);
    }

    #[tokio::test]
    async fn a_disk_that_is_only_busy_is_waited_for() {
        let spool = Dir::new("busy").spool(|_| {});
        let slow =
            || std::thread::sleep(crate::static_files::DISK_DEADLINE + Duration::from_millis(200));
        spool.run(slow).await.unwrap();
    }

    #[test]
    fn the_file_system_keeps_its_margin() {
        const G: u64 = 1 << 30;
        assert!(!short_of_space(2 * G, 100 * G, G, 1000));
        assert!(short_of_space(G, 100 * G, G, 1000));
        // A small file system keeps 5 % of itself.
        assert!(!short_of_space(G / 2, 8 * G, G, 1000));
        assert!(short_of_space(8 * G / 20, 8 * G, G, 1000));
    }

    #[tokio::test]
    async fn bodies_wait_for_room_to_be_inspected() {
        let dir = Dir::new("room");
        let spool = dir.spool(|s| s.inspect_bytes = 100 << 10);
        let (a, b) = (
            written(&spool, &pattern(60 << 10)).await,
            written(&spool, &pattern(60 << 10)).await,
        );
        // A body longer than the whole budget takes all of it and is not stuck.
        let big = written(&spool, &pattern(300 << 10)).await;
        let held = a.load().await.unwrap();
        let wait = Duration::from_millis(100);
        assert!(tokio::time::timeout(wait, b.load()).await.is_err());
        drop(held);
        // It has its room at once; the disk may take its time.
        let read = tokio::time::timeout(Duration::from_secs(10), b.load()).await;
        drop(read.unwrap().unwrap());
        assert_eq!(big.load().await.unwrap().0.len(), 300 << 10);
    }

    #[test]
    fn the_file_of_a_file_system_without_tmpfile_is_removed_at_once() {
        let dir = Dir::new("named");
        let file = named_then_removed(&dir.0).unwrap();
        assert_eq!(dir.names(), 0);
        file.write_all_at(b"abc", 0).unwrap();
    }

    #[tokio::test]
    async fn a_directory_that_is_not_there_refuses() {
        let spool = Spool::new(BodySpool::new("/nonexistent/spool".into()));
        let refused = spool.file().append(&mut pattern(10)).await;
        assert!(matches!(refused, Err(Refused::Failed(_))), "{refused:?}");
    }
}
