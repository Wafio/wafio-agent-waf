//! FastCGI client for PHP-FPM over a Unix socket or TCP.
//!
//! ```text
//! fcgi:unix:/run/php/php-fpm.sock?root=/var/www/html&index=index.php
//! fcgi://127.0.0.1:9000?root=/var/www/html&index=index.php
//! ```
//!
//! Off by default, as nginx without `fastcgi_keep_conn`: every request gets its own connection with request
//! id 1, FCGI_BEGIN_REQUEST carries no FCGI_KEEP_CONN, and the agent closes the connection when the reply is
//! read or the request fails. Nothing is pooled; the semaphore still caps the open connections, and a request
//! waits up to `slot_wait` for a free slot.
//!
//! `keep_conn` (the bundle key `fcgi_keep_conn`) turns the pool on for one app. Every open connection then
//! keeps FCGI_KEEP_CONN and pins one PHP-FPM worker. Idle connections are a LIFO stack; one past its idle TTL
//! is closed with its slot released (never re-dialled in its place); a reaper closes idle ones without
//! traffic; a closed pool closes connections as they come back. Turn it on only when PHP is at least 8.2.36,
//! 8.3.37, 8.4.28 or 8.5.13 for its 8.2, 8.3, 8.4 or 8.5 series (GHSA-qc49-hpvq-g2w6): older PHP-FPM parses
//! request body bytes the application left unread as a second request on a kept connection. Two checks
//! narrow that risk and do not replace the PHP update: every request carries a random id and every reply
//! record must carry it, and a connection with input waiting is never pooled or reused.
//!
//! A reply is held whole up to the length the caller asks for. A longer body is read as it is taken
//! ([`FastCgiBody`]), so PHP-FPM waits while the taker does.
//!
//! Neither mode sends a request again after a failed write: PHP-FPM starts the script before it has read
//! the whole body, so a second copy could run a POST twice. Request headers are `(name, value)` lines,
//! grouped by exact name in first-appearance order.

use std::borrow::Cow;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use crate::fair_slots::{FairSlots, Slot};
use tokio::io::{AsyncBufRead, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::time::timeout_at;

use wafio_bytetext::strings::{to_lowercase, to_uppercase, trim_whitespace};

// FastCGI record types.
pub const FCGI_BEGIN_REQUEST: u8 = 1;
pub const FCGI_END_REQUEST: u8 = 3;
pub const FCGI_PARAMS: u8 = 4;
pub const FCGI_STDIN: u8 = 5;
pub const FCGI_STDOUT: u8 = 6;
pub const FCGI_STDERR: u8 = 7;

/// FCGI_RESPONDER role.
pub const FCGI_RESPONDER: u8 = 1;
/// Flag that asks PHP-FPM to keep the connection open after the request. Set only for an app with
/// `fcgi_keep_conn`.
pub const FCGI_KEEP_CONN: u8 = 1;
pub const FCGI_VERSION: u8 = 1;
pub const FCGI_HEADER_SIZE: usize = 8;

/// The most parts of a script path, from the doc root on, that
/// [`FastCgiConnectionPool::runs_no_script`] looks at.
const SCRIPT_PATH_PARTS: usize = 64;
pub const FCGI_MAX_CONTENT: usize = 65535;

/// The request id when connections are not kept: one request for each connection.
const FCGI_REQUEST_ID: u16 = 1;

/// A byte stream to PHP-FPM.
pub trait FcgiStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> FcgiStream for T {}

type DialFuture = Pin<Box<dyn Future<Output = io::Result<Box<dyn FcgiStream>>> + Send>>;
type DialFn = Box<dyn Fn() -> DialFuture + Send + Sync>;

/// Header lines as `(name, value)`.
pub type HeaderLines = [(Vec<u8>, Vec<u8>)];

/// One connection to PHP-FPM, owned by one request at a time. Dropping it
/// closes the socket and releases its pool slot.
pub struct FastCgiConnection {
    /// Unique per dial; tests compare identities with it.
    pub id: u64,
    buffered_stream: BufReader<Box<dyn FcgiStream>>,
    last_used_at: Instant,
    slot: Slot,
}

impl FastCgiConnection {
    /// Whether bytes are waiting to be read, or the peer closed or broke the connection. It never
    /// waits: a reply left on the connection would go to the next request. The probe runs outside
    /// the task budget, which makes every tokio stream poll as Pending once it is spent.
    fn has_unread_input(&mut self) -> bool {
        let probe = std::future::poll_fn(|cx| {
            Poll::Ready(
                Pin::new(&mut self.buffered_stream)
                    .poll_fill_buf(cx)
                    .is_ready(),
            )
        });
        let mut probe = std::pin::pin!(tokio::task::coop::unconstrained(probe));
        let mut cx = Context::from_waker(Waker::noop());
        matches!(probe.as_mut().poll(&mut cx), Poll::Ready(true))
    }
}

/// Per-app deadlines; zero fields take the defaults.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FastCgiDeadlines {
    /// Waiting for PHP-FPM to produce a response.
    pub read: Duration,
    /// Sending the request to PHP-FPM.
    pub write: Duration,
    /// Opening the socket.
    pub dial: Duration,
    /// Waiting for a free slot when connection_limit is reached.
    pub slot_wait: Duration,
    /// How long a pooled connection may sit idle.
    pub max_idle_age: Duration,
    /// No read/write deadlines; dial, pool wait and idle TTL stay bounded.
    pub unlimited: bool,
}

impl FastCgiDeadlines {
    pub fn fill_default_deadlines(&mut self) {
        if self.unlimited {
            self.read = Duration::ZERO;
            self.write = Duration::ZERO;
        } else {
            if self.read.is_zero() {
                self.read = Duration::from_secs(30);
            }
            if self.write.is_zero() {
                self.write = Duration::from_secs(30);
            }
        }
        if self.dial.is_zero() {
            self.dial = Duration::from_secs(5);
        }
        if self.slot_wait.is_zero() {
            self.slot_wait = Duration::from_secs(5);
        }
        if self.max_idle_age.is_zero() {
            self.max_idle_age = Duration::from_secs(60);
        }
    }
}

struct PoolState {
    /// LIFO stack, newest last (so oldest first).
    idle: Vec<FastCgiConnection>,
    closed: bool,
    idle_reaper: Option<tokio::task::JoinHandle<()>>,
}

/// The connection pool of one FastCGI upstream.
pub struct FastCgiConnectionPool {
    network: String,
    address: String,
    pub site_root: Vec<u8>,
    pub index: Vec<u8>,
    connection_limit: usize,
    /// Send FCGI_KEEP_CONN and pool the connection after a reply; off closes it.
    keep_conn: bool,
    dial: DialFn,
    timeouts: FastCgiDeadlines,
    slots: Arc<FairSlots>,
    state: Mutex<PoolState>,
    next_connection_id: AtomicU64,
}

/// The parsed response from PHP-FPM. Headers are grouped
/// by exact name in first-appearance order.
#[derive(Debug, Default)]
pub struct FastCgiReply {
    pub status: i64,
    pub headers: Vec<(Vec<u8>, Vec<Vec<u8>>)>,
    pub body: Vec<u8>,
    /// Set for a body longer than the caller holds: all of it is read from here, `body` is empty.
    pub rest: Option<FastCgiBody>,
}

/// A reply body that is read from PHP-FPM as it is taken. It owns the connection and its pool slot:
/// only a reply read to its END_REQUEST goes back to the pool. A body dropped before that closes
/// the connection, which ends the script at its next write.
pub struct FastCgiBody {
    pool: Arc<FastCgiConnectionPool>,
    /// `None` once the reply ended, failed or was left in the middle of a read.
    connection: Option<FastCgiConnection>,
    request_id: u16,
    /// The records read before the body was known to be long, not taken yet.
    held: VecDeque<Vec<u8>>,
    length: Option<u64>,
    /// Bytes still due of `length`.
    due: u64,
}

impl std::fmt::Debug for FastCgiBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FastCgiBody")
            .field("length", &self.length)
            .finish_non_exhaustive()
    }
}

impl FastCgiBody {
    /// The exact length of the body, when the reply declared one.
    pub fn length(&self) -> Option<u64> {
        self.length
    }

    /// Whether pieces that were read before the body was known to be long are still to be taken.
    pub fn is_held(&self) -> bool {
        !self.held.is_empty()
    }

    /// The next piece of the body; `None` at the end of the reply. PHP-FPM may be quiet for the
    /// read deadline before each piece. A reply that breaks off or ends short of its declared
    /// length is an error; bytes past that length are dropped.
    pub async fn next(&mut self) -> Result<Option<Vec<u8>>, String> {
        while let Some(piece) = self.held.pop_front() {
            let piece = self.within_length(piece);
            if !piece.is_empty() {
                return Ok(Some(piece));
            }
        }
        // Out of `self` while it is read: an error or a dropped future closes it.
        let Some(mut c) = self.connection.take() else {
            return Err("fcgi: the reply is over".into());
        };
        let deadline = self.pool.deadline(self.pool.timeouts.read);
        loop {
            match read_record(&mut c.buffered_stream, deadline, self.request_id).await? {
                (FCGI_STDOUT, content) => {
                    let content = self.within_length(content);
                    if !content.is_empty() {
                        self.connection = Some(c);
                        return Ok(Some(content));
                    }
                }
                (FCGI_END_REQUEST, end) => {
                    request_completed(&end)?;
                    if self.due > 0 {
                        return Err(format!(
                            "fcgi: the reply ended {} bytes short of its Content-Length",
                            self.due
                        ));
                    }
                    self.pool.put(c);
                    return Ok(None);
                }
                _ => {}
            }
        }
    }

    fn within_length(&mut self, mut piece: Vec<u8>) -> Vec<u8> {
        if self.length.is_some() {
            piece.truncate(usize::try_from(self.due).unwrap_or(usize::MAX));
            self.due -= piece.len() as u64;
        }
        piece
    }
}

impl FastCgiConnectionPool {
    /// `network` "unix" or "tcp"; `max_conns` ≤ 0 → 256.
    pub fn new(
        network: &str,
        addr: &str,
        max_conns: i64,
        mut to: FastCgiDeadlines,
    ) -> Arc<FastCgiConnectionPool> {
        to.fill_default_deadlines();
        let max_conns = if max_conns <= 0 {
            256
        } else {
            max_conns as usize
        };
        let (net, ad, dial_to) = (network.to_string(), addr.to_string(), to.dial);
        let dial: DialFn = Box::new(move || {
            let (net, ad) = (net.clone(), ad.clone());
            Box::pin(async move {
                let fut = async {
                    let s: Box<dyn FcgiStream> = if net == "unix" {
                        Box::new(tokio::net::UnixStream::connect(&ad).await?)
                    } else {
                        Box::new(tokio::net::TcpStream::connect(ad.as_str()).await?)
                    };
                    Ok::<Box<dyn FcgiStream>, io::Error>(s)
                };
                match tokio::time::timeout(dial_to, fut).await {
                    Ok(r) => r,
                    Err(_) => Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        format!("connect {net} {ad}: timed out"),
                    )),
                }
            }) as DialFuture
        });
        Arc::new(FastCgiConnectionPool {
            network: network.to_string(),
            address: addr.to_string(),
            site_root: Vec::new(),
            index: Vec::new(),
            connection_limit: max_conns,
            keep_conn: false,
            dial,
            timeouts: to,
            slots: FairSlots::new(max_conns),
            state: Mutex::new(PoolState {
                idle: Vec::new(),
                closed: false,
                idle_reaper: None,
            }),
            next_connection_id: AtomicU64::new(1),
        })
    }

    /// Replaces the dialer; tests only.
    pub fn with_dial(
        mut self: Arc<Self>,
        dial: impl Fn() -> DialFuture + Send + Sync + 'static,
    ) -> Arc<FastCgiConnectionPool> {
        Arc::get_mut(&mut self)
            .expect("with_dial before sharing the pool")
            .dial = Box::new(dial);
        self
    }

    /// "unix" or "tcp".
    pub fn network(&self) -> &str {
        &self.network
    }

    /// Socket path or host:port.
    pub fn address(&self) -> &str {
        &self.address
    }

    /// The resolved deadlines.
    pub fn timeouts(&self) -> FastCgiDeadlines {
        self.timeouts
    }

    /// Open connections (slots in use).
    pub fn open_connection_count(&self) -> usize {
        self.connection_limit - self.slots.free()
    }

    /// Idle connections waiting in the pool.
    pub fn idle_count(&self) -> usize {
        self.lock().idle.len()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, PoolState> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    #[cfg(test)]
    async fn get(self: &Arc<Self>) -> Result<FastCgiConnection, String> {
        self.get_for(b"").await
    }

    /// The most recently used idle connection, or a new dial, for the client at `remote`.
    /// Stale idle connections are closed and give their slot back.
    async fn get_for(self: &Arc<Self>, remote: &[u8]) -> Result<FastCgiConnection, String> {
        let mut stale = Vec::new();
        let found = {
            let mut st = self.lock();
            let mut found = None;
            while let Some(mut top) = st.idle.pop() {
                if top.last_used_at.elapsed() > self.timeouts.max_idle_age || top.has_unread_input()
                {
                    stale.push(top);
                    continue;
                }
                found = Some(top);
                break;
            }
            found
        };
        drop(stale);
        if let Some(mut c) = found {
            c.slot.move_to(remote);
            return Ok(c);
        }
        let slot = match self.slots.try_acquire(remote) {
            Some(s) => s,
            None => {
                let free = self.slots.acquire(remote);
                let wait = tokio::time::timeout(self.timeouts.slot_wait, free);
                match crate::queue::queued(wait).await {
                    Ok(s) => s,
                    Err(_) => {
                        return Err(format!(
                            "fcgi pool exhausted (max {} conns)",
                            self.connection_limit
                        ));
                    }
                }
            }
        };
        let conn = (self.dial)()
            .await
            .map_err(|e| format!("fcgi dial {}:{}: {e}", self.network, self.address))?;
        Ok(FastCgiConnection {
            id: self.next_connection_id.fetch_add(1, Ordering::Relaxed),
            buffered_stream: BufReader::with_capacity(16384, conn),
            last_used_at: Instant::now(),
            slot,
        })
    }

    /// Returns a healthy connection to the idle stack (closed when the pool is closed or full,
    /// when it does not keep connections or when input is waiting on it) and arms the reaper.
    pub fn put(self: &Arc<Self>, mut c: FastCgiConnection) {
        if !self.keep_conn || c.has_unread_input() {
            return;
        }
        c.last_used_at = Instant::now();
        let mut st = self.lock();
        if st.closed || st.idle.len() >= self.connection_limit {
            drop(st);
            drop(c);
            return;
        }
        st.idle.push(c);
        if st.idle_reaper.is_none() {
            st.idle_reaper = self.schedule_reap(self.timeouts.max_idle_age);
        }
    }

    fn schedule_reap(self: &Arc<Self>, after: Duration) -> Option<tokio::task::JoinHandle<()>> {
        let handle = tokio::runtime::Handle::try_current().ok()?;
        let pool = self.clone();
        Some(handle.spawn(async move {
            tokio::time::sleep(after).await;
            pool.reap();
        }))
    }

    /// Closes idle connections past the idle TTL (a prefix: the
    /// stack is oldest first) and re-arms for the oldest remaining one.
    fn reap(self: &Arc<Self>) {
        let stale: Vec<FastCgiConnection> = {
            let mut st = self.lock();
            let now = Instant::now();
            let n = st
                .idle
                .iter()
                .take_while(|c| {
                    now.saturating_duration_since(c.last_used_at) >= self.timeouts.max_idle_age
                })
                .count();
            let stale = st.idle.drain(..n).collect();
            st.idle_reaper = None;
            if !st.closed && !st.idle.is_empty() {
                let due = (st.idle[0].last_used_at + self.timeouts.max_idle_age)
                    .saturating_duration_since(now);
                st.idle_reaper = self.schedule_reap(due);
            }
            stale
        };
        drop(stale);
    }

    /// Closes idle connections; ones still serving a request are
    /// closed when they come back. Safe to call more than once.
    pub fn close(&self) {
        let idle = {
            let mut st = self.lock();
            st.closed = true;
            if let Some(t) = st.idle_reaper.take() {
                t.abort();
            }
            std::mem::take(&mut st.idle)
        };
        drop(idle);
    }

    /// Whether `path` names a script: it ends with `.php`, or like the index file does
    /// (`.pl` for `index.pl`).
    pub fn names_script(&self, path: &[u8]) -> bool {
        let index = self.index_file();
        let ending = match index.iter().rposition(|&c| c == b'.') {
            Some(dot) => &index[dot..],
            None => &b".php"[..],
        };
        path.ends_with(b".php") || path.ends_with(ending)
    }

    /// The script that `path` names, when it names one: `/a.php` for `/a.php`, for `/a.php/` and
    /// for `/a.php/b.php`. PHP-FPM goes back along a path that is no file and runs the first file
    /// it finds, so the last one runs `a.php`.
    pub fn script_on<'a>(&self, path: &'a [u8]) -> Option<&'a [u8]> {
        if !self.names_script(path.strip_suffix(b"/").unwrap_or(path)) {
            return None;
        }
        let slashes = (1..path.len()).filter(|&i| path[i] == b'/');
        slashes
            .chain([path.len()])
            .map(|end| &path[..end])
            .find(|start| self.names_script(start))
    }

    /// The file name of the index: `index.php` for `blog/index.php`.
    pub fn index_file(&self) -> &[u8] {
        match self.index.iter().rposition(|&c| c == b'/') {
            Some(slash) => &self.index[slash + 1..],
            None => &self.index,
        }
    }

    /// Whether the folder `path` (decoded, below the site root) holds the index file, as far as
    /// this process can see: a site root in a container or under a folder the service hides holds
    /// nothing. Links are followed, as the FastCGI server does. Reads the disk.
    pub fn has_folder_index(&self, path: &[u8]) -> bool {
        use std::os::unix::ffi::OsStrExt;
        if self.site_root.is_empty() {
            return false;
        }
        let file = join_paths(&[&self.site_root, &normalize_path(path), self.index_file()]);
        std::fs::metadata(std::ffi::OsStr::from_bytes(&file)).is_ok_and(|m| m.is_file())
    }

    /// Whether `target`, as [`Self::build_cgi_variables`] gets it, names a script that is not there
    /// and leads through a file that is no script, which the server would then take for the script
    /// (`cgi.fix_pathinfo`). `false` for files this process cannot see. Reads the disk, once for each
    /// folder of the path that exists; a path with more than [`SCRIPT_PATH_PARTS`] of them is `true`.
    pub fn runs_no_script(&self, target: &[u8]) -> bool {
        self.runs_no_script_with(target, |name| std::fs::metadata(name))
    }

    fn runs_no_script_with(
        &self,
        target: &[u8],
        mut stat: impl FnMut(&std::ffi::OsStr) -> std::io::Result<std::fs::Metadata>,
    ) -> bool {
        use std::os::unix::ffi::OsStrExt;
        let path = target.split(|&c| c == b'?').next().unwrap_or_default();
        let file = join_paths(&[&self.site_root, &normalize_path(path)]);
        if self.site_root.is_empty() || !self.names_script(&file) {
            return false;
        }
        let root = normalize_path(&self.site_root).len();
        let mut ends = (root..file.len())
            .filter(|&i| file[i] == b'/')
            .chain([file.len()]);
        // The first part that is no folder decides: nothing is below a file or a missing name.
        for end in ends.by_ref().take(SCRIPT_PATH_PARTS) {
            match stat(std::ffi::OsStr::from_bytes(&file[..end])) {
                Ok(m) if m.is_dir() => {}
                // PHP-FPM runs a `.phar` archive by default, and applications are shipped as one.
                Ok(m) => {
                    return m.is_file()
                        && !self.names_script(&file[..end])
                        && !file[..end].ends_with(b".phar");
                }
                Err(_) => return false,
            }
        }
        // More folders than are looked at.
        ends.next().is_some()
    }

    /// The CGI/1.1 environment of one request. `script` is the script to run when the path names
    /// a folder (decoded, below the site root); `None` takes it from the path: the script it
    /// names, else the index of the site root.
    #[allow(clippy::too_many_arguments)]
    pub fn build_cgi_variables(
        &self,
        method: &[u8],
        request_uri: &[u8],
        script: Option<&[u8]>,
        host: &[u8],
        remote_addr: &[u8],
        headers: &HeaderLines,
        content_type: &[u8],
        content_length: usize,
    ) -> Vec<(Vec<u8>, Vec<u8>)> {
        let q = request_uri.iter().position(|&c| c == b'?');
        let path_part = match q {
            Some(i) => &request_uri[..i],
            None => request_uri,
        };
        let query_string: &[u8] = match q {
            Some(i) => &request_uri[i + 1..],
            None => b"",
        };
        let script_filename;
        let script_name;
        if let Some(script) = script {
            script_filename = join_paths(&[&self.site_root, &normalize_path(script)]);
            script_name = script.to_vec();
        } else if !self.site_root.is_empty() {
            let mut candidate = join_paths(&[
                self.site_root.as_slice(),
                normalize_path(path_part).as_slice(),
            ]);
            if !self.names_script(&candidate) {
                candidate = join_paths(&[self.site_root.as_slice(), self.index.as_slice()]);
                script_name = [b"/".as_slice(), self.index.as_slice()].concat();
            } else {
                script_name = path_part.to_vec();
            }
            script_filename = candidate;
        } else {
            script_filename = b"/index.php".to_vec();
            script_name = path_part.to_vec();
        }
        let (mut server_name, mut server_port) = (host.to_vec(), b"80".to_vec());
        if let Ok((h, p)) = crate::url_parse::split_host_and_port(host) {
            server_name = h;
            server_port = p;
        }
        let grouped = group_headers(headers);
        let mut https_on: &[u8] = b"";
        let forwarded_proto = grouped
            .iter()
            .find(|(k, vs)| {
                wafio_domain::text_helpers::eq_ignore_case(k, b"X-Forwarded-Proto")
                    && !vs.is_empty()
            })
            .map(|(_, vs)| to_lowercase(vs[0]))
            .unwrap_or_default();
        if forwarded_proto == b"https" {
            https_on = b"on";
            if server_port == b"80" {
                server_port = b"443".to_vec();
            }
        }
        let p = |k: &str, v: &[u8]| (k.as_bytes().to_vec(), v.to_vec());
        let mut params = vec![
            p("SCRIPT_FILENAME", &script_filename),
            p("SCRIPT_NAME", &script_name),
            p("REQUEST_URI", request_uri),
            p("DOCUMENT_ROOT", &self.site_root),
            p("REQUEST_METHOD", method),
            p("QUERY_STRING", query_string),
            p("HTTP_HOST", host),
            p("SERVER_NAME", &server_name),
            p("SERVER_PORT", &server_port),
            p("SERVER_PROTOCOL", b"HTTP/1.1"),
            p("SERVER_SOFTWARE", b"wafio-waf-agent"),
            p("GATEWAY_INTERFACE", b"CGI/1.1"),
            p("REDIRECT_STATUS", b"200"),
            p("REMOTE_ADDR", remote_addr),
            p("REMOTE_PORT", b"0"),
        ];
        if !https_on.is_empty() {
            params.push(p("HTTPS", https_on));
        }
        if !content_type.is_empty() {
            params.push(p("CONTENT_TYPE", content_type));
        }
        if content_length > 0 {
            params.push(p("CONTENT_LENGTH", content_length.to_string().as_bytes()));
        }
        for (k, vs) in &grouped {
            let upper = cgi_header_param(k);
            // Skip headers already mapped to CGI vars. `HTTP_PROXY` is httpoxy (CVE-2016-5385: a
            // `Proxy:` header becomes the client library's proxy setting); nginx's fastcgi_params
            // clears it too.
            if matches!(
                upper.as_slice(),
                b"HTTP_CONTENT_TYPE" | b"HTTP_CONTENT_LENGTH" | b"HTTP_HOST" | b"HTTP_PROXY"
            ) {
                continue;
            }
            params.push((upper, vs.join(&b", "[..])));
        }
        params
    }

    /// One request over FastCGI. A failed write is not retried: PHP-FPM starts the script before it has read
    /// the whole body, so a retry could run a POST twice. Without `keep_conn` the connection is closed when
    /// this returns; with it, a connection that carried a good reply goes back to the idle stack and any other
    /// is closed. `whole` says of a length whether a body that long is held here: it is asked with the length
    /// the reply declares and as the body grows. After a no the body comes in [`FastCgiReply::rest`], which
    /// keeps the connection until it ends.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_request(
        self: &Arc<Self>,
        method: &[u8],
        request_uri: &[u8],
        script: Option<&[u8]>,
        host: &[u8],
        remote_addr: &[u8],
        headers: &HeaderLines,
        body: &(impl BodyPieces + ?Sized),
        whole: impl FnMut(usize) -> bool,
    ) -> Result<FastCgiReply, String> {
        // Random on a kept connection: the reply to a request smuggled in a body carries an id its
        // sender chose, and it must not match the id of a later request.
        let req_id = if self.keep_conn {
            (crate::ws_frame::random_u64() as u16).max(1)
        } else {
            FCGI_REQUEST_ID
        };
        let mut c = self.get_for(remote_addr).await?;
        self.execute(
            &mut c,
            req_id,
            method,
            request_uri,
            script,
            host,
            remote_addr,
            headers,
            body,
        )
        .await?;
        self.collect_reply(c, req_id, method == b"HEAD", whole)
            .await
    }

    fn deadline(&self, d: Duration) -> Option<tokio::time::Instant> {
        if self.timeouts.unlimited {
            None
        } else {
            Some(tokio::time::Instant::now() + d)
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn execute(
        &self,
        c: &mut FastCgiConnection,
        req_id: u16,
        method: &[u8],
        request_uri: &[u8],
        script: Option<&[u8]>,
        host: &[u8],
        remote_addr: &[u8],
        headers: &HeaderLines,
        body: &(impl BodyPieces + ?Sized),
    ) -> Result<(), String> {
        let deadline = self.deadline(self.timeouts.write);
        let joined = |name: &[u8]| -> Vec<u8> {
            headers
                .iter()
                .filter(|(k, _)| k == name)
                .flat_map(|(_, v)| v.iter().copied())
                .collect()
        };
        let mut content_type = joined(b"Content-Type");
        if content_type.is_empty() {
            content_type = joined(b"content-type");
        }
        let w = c.buffered_stream.get_mut();
        let flags = if self.keep_conn { FCGI_KEEP_CONN } else { 0 };
        let begin = [0, FCGI_RESPONDER, flags, 0, 0, 0, 0, 0];
        send_record(w, deadline, req_id, FCGI_BEGIN_REQUEST, &begin).await?;
        let params = self.build_cgi_variables(
            method,
            request_uri,
            script,
            host,
            remote_addr,
            headers,
            &content_type,
            body.len(),
        );
        send_record(
            w,
            deadline,
            req_id,
            FCGI_PARAMS,
            &encode_name_value_pairs(&params),
        )
        .await?;
        send_empty_record(w, deadline, req_id, FCGI_PARAMS).await?;
        let mut at = 0;
        while at < body.len() {
            let piece = body
                .piece(at)
                .await
                .map_err(|e| format!("fcgi: read the request body: {e}"))?;
            if piece.is_empty() {
                return Err("fcgi: the request body ended early".into());
            }
            at += piece.len();
            send_record(w, deadline, req_id, FCGI_STDIN, &piece).await?;
        }
        send_empty_record(w, deadline, req_id, FCGI_STDIN).await
    }

    /// Reads STDOUT / STDERR / END_REQUEST records until the reply ends, or until `whole` refuses
    /// the length its body has or says it has: the rest then stays on the connection. An answer with
    /// `no_body` has nothing to take piece by piece.
    async fn collect_reply(
        self: &Arc<Self>,
        mut c: FastCgiConnection,
        req_id: u16,
        mut no_body: bool,
        mut whole: impl FnMut(usize) -> bool,
    ) -> Result<FastCgiReply, String> {
        let deadline = self.deadline(self.timeouts.read);
        // STDOUT up to the blank line that ends the head; then the body, record by record, so that
        // what is handed on is freed piece by piece.
        let mut head = Vec::new();
        let mut pieces = VecDeque::new();
        let (mut headed, mut declares_more, mut len) = (false, false, 0);
        loop {
            match read_record(&mut c.buffered_stream, deadline, req_id).await? {
                (FCGI_STDOUT, content) if headed => {
                    len += content.len();
                    pieces.push_back(content);
                }
                (FCGI_STDOUT, content) => {
                    head.extend_from_slice(&content);
                    len = head.len();
                    if let Some(at) = body_start(&head) {
                        headed = true;
                        let start = head.split_off(at);
                        len = start.len();
                        pieces.push_back(start);
                        let parsed = parse_cgi_reply(&head);
                        // 1xx, 204 and 304 send no body.
                        if matches!(parsed.status, 100..=199 | 204 | 304) {
                            no_body = true;
                        }
                        declares_more = !no_body
                            && declared_length(&parsed)
                                .is_some_and(|n| !whole(usize::try_from(n).unwrap_or(usize::MAX)));
                    }
                }
                (FCGI_END_REQUEST, end) => {
                    request_completed(&end)?;
                    self.put(c);
                    let mut reply = parse_cgi_reply(&head);
                    if headed {
                        reply.body = Vec::from(pieces).concat();
                    }
                    return Ok(reply);
                }
                // PHP errors (STDERR) go to the PHP-FPM log.
                _ => continue,
            }
            if no_body || (!declares_more && whole(len)) {
                continue;
            }
            // A reply with no blank line so far is all body.
            if !headed {
                pieces.push_back(std::mem::take(&mut head));
            }
            let mut reply = parse_cgi_reply(&head);
            // A length the body passed while it was still being held is not its length.
            let length = declared_length(&reply).filter(|&n| n >= len as u64);
            reply.rest = Some(FastCgiBody {
                pool: self.clone(),
                connection: Some(c),
                request_id: req_id,
                held: pieces,
                length,
                due: length.unwrap_or(0),
            });
            return Ok(reply);
        }
    }
}

/// The next record of the reply to request `req_id`: its type and content. A record for another
/// request id means the connection no longer carries our reply, so it is an error and the caller
/// closes the connection.
async fn read_record<R: AsyncRead + Unpin>(
    r: &mut R,
    deadline: Option<tokio::time::Instant>,
    req_id: u16,
) -> Result<(u8, Vec<u8>), String> {
    let mut hdr = [0u8; FCGI_HEADER_SIZE];
    read_exact(r, deadline, &mut hdr)
        .await
        .map_err(|e| format!("fcgi: read header: {e}"))?;
    let record_request_id = u16::from_be_bytes([hdr[2], hdr[3]]);
    if record_request_id != req_id {
        return Err(format!(
            "fcgi: reply record for request {record_request_id}, expected {req_id}"
        ));
    }
    let content_len = usize::from(hdr[4]) << 8 | usize::from(hdr[5]);
    let padding_len = usize::from(hdr[6]);
    let mut content = vec![0u8; content_len];
    if content_len > 0 {
        read_exact(r, deadline, &mut content)
            .await
            .map_err(|e| format!("fcgi: read content: {e}"))?;
    }
    if padding_len > 0 {
        let mut pad = [0u8; 255];
        read_exact(r, deadline, &mut pad[..padding_len])
            .await
            .map_err(|e| format!("fcgi: discard padding: {e}"))?;
    }
    Ok((hdr[1], content))
}

/// An END_REQUEST whose protocol status is not FCGI_REQUEST_COMPLETE: the server did not run the
/// request to its end.
fn request_completed(end_request: &[u8]) -> Result<(), String> {
    match end_request.get(4) {
        Some(&status) if status != 0 => Err(format!(
            "fcgi: request not completed, protocol status {status}"
        )),
        _ => Ok(()),
    }
}

/// Where the body of a CGI reply starts: after its first blank line.
fn body_start(data: &[u8]) -> Option<usize> {
    let crlf = find(data, b"\r\n\r\n").map(|i| i + 4);
    let lf = find(&data[..crlf.unwrap_or(data.len())], b"\n\n").map(|i| i + 2);
    lf.or(crlf)
}

/// The body length the application declared: its `Content-Length` lines agree, and no
/// `Transfer-Encoding` says otherwise.
fn declared_length(reply: &FastCgiReply) -> Option<u64> {
    let values = |name: &'static [u8]| {
        reply
            .headers
            .iter()
            .filter(move |(k, _)| k.eq_ignore_ascii_case(name))
            .flat_map(|(_, v)| v)
    };
    if values(b"Transfer-Encoding").next().is_some() {
        return None;
    }
    let mut lengths = values(b"Content-Length");
    let first = lengths.next()?;
    if !lengths.all(|v| v == first) || !first.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(first).ok()?.parse().ok()
}

/// A request body the client sends a piece at a time.
pub trait BodyPieces: Sync {
    fn len(&self) -> usize;

    /// The bytes from `at` on, as many as are at hand; empty only past the end.
    fn piece(&self, at: usize) -> impl Future<Output = io::Result<Cow<'_, [u8]>>> + Send;

    fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// A body in memory is one piece.
impl<T: AsRef<[u8]> + Sync + ?Sized> BodyPieces for T {
    fn len(&self) -> usize {
        self.as_ref().len()
    }

    async fn piece(&self, at: usize) -> io::Result<Cow<'_, [u8]>> {
        let body = self.as_ref();
        Ok(Cow::Borrowed(&body[at.min(body.len())..]))
    }
}

fn io_timeout() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "timed out")
}

async fn read_exact<R: AsyncRead + Unpin>(
    r: &mut R,
    deadline: Option<tokio::time::Instant>,
    buf: &mut [u8],
) -> io::Result<()> {
    let res = match deadline {
        None => r.read_exact(buf).await,
        Some(d) => timeout_at(d, r.read_exact(buf))
            .await
            .map_err(|_| io_timeout())?,
    };
    match res {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => Err(io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "unexpected EOF",
        )),
        Err(e) => Err(e),
    }
}

async fn write_all<W: AsyncWrite + Unpin + ?Sized>(
    w: &mut W,
    deadline: Option<tokio::time::Instant>,
    buf: &[u8],
) -> Result<(), String> {
    let res = match deadline {
        None => w.write_all(buf).await,
        Some(d) => timeout_at(d, w.write_all(buf))
            .await
            .map_err(|_| io_timeout().to_string())?,
    };
    res.map_err(|e| e.to_string())
}

/// Writes `body` as records of at most 65535 bytes, each padded
/// to a multiple of 8. An empty body writes nothing.
pub async fn send_record<W: AsyncWrite + Unpin + ?Sized>(
    w: &mut W,
    deadline: Option<tokio::time::Instant>,
    req_id: u16,
    typ: u8,
    mut body: &[u8],
) -> Result<(), String> {
    while !body.is_empty() {
        let chunk = &body[..body.len().min(FCGI_MAX_CONTENT)];
        let pad = (8 - chunk.len() % 8) % 8;
        let hdr = [
            FCGI_VERSION,
            typ,
            (req_id >> 8) as u8,
            req_id as u8,
            (chunk.len() >> 8) as u8,
            chunk.len() as u8,
            pad as u8,
            0,
        ];
        write_all(w, deadline, &hdr).await?;
        write_all(w, deadline, chunk).await?;
        if pad > 0 {
            write_all(w, deadline, &[0u8; 8][..pad]).await?;
        }
        body = &body[chunk.len()..];
    }
    Ok(())
}

/// Writes a stream terminator (zero content length).
pub async fn send_empty_record<W: AsyncWrite + Unpin + ?Sized>(
    w: &mut W,
    deadline: Option<tokio::time::Instant>,
    req_id: u16,
    typ: u8,
) -> Result<(), String> {
    write_all(
        w,
        deadline,
        &[
            FCGI_VERSION,
            typ,
            (req_id >> 8) as u8,
            req_id as u8,
            0,
            0,
            0,
            0,
        ],
    )
    .await
}

/// FastCGI name-value pair encoding.
pub fn encode_name_value_pairs(pairs: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
    let mut buf = Vec::new();
    let len = |buf: &mut Vec<u8>, n: usize| {
        if n < 128 {
            buf.push(n as u8);
        } else {
            buf.extend_from_slice(&((n as u32) | 0x8000_0000).to_be_bytes());
        }
    };
    for (k, v) in pairs {
        len(&mut buf, k.len());
        len(&mut buf, v.len());
        buf.extend_from_slice(k);
        buf.extend_from_slice(v);
    }
    buf
}

/// Parses CGI headers + body. `Status:` sets the status.
pub fn parse_cgi_reply(data: &[u8]) -> FastCgiReply {
    let (header_part, body) = data.split_at(body_start(data).unwrap_or(0));
    let mut resp = FastCgiReply {
        status: 200,
        headers: Vec::new(),
        body: body.to_vec(),
        rest: None,
    };
    for raw in header_part.split(|&c| c == b'\n') {
        let mut end = raw.len();
        while end > 0 && (raw[end - 1] == b'\r' || raw[end - 1] == b'\n') {
            end -= 1;
        }
        let line = &raw[..end];
        if line.is_empty() {
            break;
        }
        let Some(colon) = line.iter().position(|&c| c == b':') else {
            continue;
        };
        let k = trim_whitespace(&line[..colon]);
        let v = trim_whitespace(&line[colon + 1..]);
        if wafio_domain::text_helpers::eq_ignore_case(k, b"Status") {
            let code = v.split(|&c| c == b' ').next().unwrap_or(b"");
            if let Some(code) = std::str::from_utf8(code)
                .ok()
                .and_then(|s| s.parse::<i64>().ok())
            {
                resp.status = code;
            }
            continue;
        }
        match resp.headers.iter_mut().find(|(hk, _)| hk == k) {
            Some((_, vs)) => vs.push(v.to_vec()),
            None => resp.headers.push((k.to_vec(), vec![v.to_vec()])),
        }
    }
    resp
}

fn find(s: &[u8], sub: &[u8]) -> Option<usize> {
    memchr::memmem::find(s, sub)
}

/// The CGI parameter a request header becomes: `HTTP_` + upper-cased name, `-` turned into `_`
/// (`X-Real-IP`, `x_real_ip` and `X-Real_IP` all give `HTTP_X_REAL_IP`).
pub fn cgi_header_param(name: &[u8]) -> Vec<u8> {
    let dashed: Vec<u8> = name
        .iter()
        .map(|&c| if c == b'-' { b'_' } else { c })
        .collect();
    [b"HTTP_".as_slice(), &to_uppercase(&dashed)].concat()
}

fn group_headers(lines: &HeaderLines) -> Vec<(&[u8], Vec<&[u8]>)> {
    let mut out: Vec<(&[u8], Vec<&[u8]>)> = Vec::new();
    let mut at: HashMap<&[u8], usize> = HashMap::new();
    for (k, v) in lines {
        let i = *at.entry(k.as_slice()).or_insert_with(|| {
            out.push((k, Vec::new()));
            out.len() - 1
        });
        out[i].1.push(v);
    }
    out
}

/// Parses `fcgi:unix:/path.sock` or `fcgi://host[:port]`
/// (default port 9000), also without the slashes, as the dashboard wrote it up to v2.3.0. Explicit `doc_root` / `index` win over the legacy
/// `?root=` / `?index=` query; the index defaults to `index.php`. `keep_conn` keeps and pools the
/// connections; off closes each one after its reply.
pub fn parse_upstream_spec(
    upstream: &str,
    doc_root: &str,
    index: &str,
    keep_conn: bool,
    max_conns: i64,
    to: FastCgiDeadlines,
) -> Result<Arc<FastCgiConnectionPool>, String> {
    let Some(rest) = upstream.strip_prefix("fcgi:") else {
        return Err(format!(
            "not a FastCGI upstream: {}",
            wafio_domain::text_helpers::quote(upstream.as_bytes())
        ));
    };
    let network;
    let addr;
    let raw_query;
    if let Some(sock) = rest.strip_prefix("unix:") {
        let (mut sock_part, q) = match sock.find('?') {
            Some(i) => (&sock[..i], &sock[i + 1..]),
            None => (sock, ""),
        };
        sock_part = sock_part.trim_end_matches(':');
        if sock_part.is_empty() {
            return Err("fcgi unix: empty socket path".into());
        }
        network = "unix";
        addr = sock_part.to_string();
        raw_query = q.as_bytes().to_vec();
    } else {
        let slashes = if rest.starts_with('/') { "" } else { "//" };
        let u = crate::url_parse::parse(format!("fcgi:{slashes}{rest}").as_bytes())
            .map_err(|e| format!("fcgi upstream parse: {e}"))?;
        if u.host.is_empty() {
            return Err("fcgi upstream: missing host".into());
        }
        let mut h = String::from_utf8_lossy(&u.host).into_owned();
        if !h.contains(':') || h.ends_with(']') {
            h.push_str(":9000");
        }
        network = "tcp";
        addr = h;
        raw_query = u.raw_query;
    }
    let mut pool = FastCgiConnectionPool::new(network, &addr, max_conns, to);
    let p = Arc::get_mut(&mut pool).expect("fresh pool");
    p.keep_conn = keep_conn;
    let q = || wafio_bytetext::url::parse_query(&raw_query).0;
    if !doc_root.is_empty() {
        p.site_root = doc_root.as_bytes().to_vec();
    } else if !raw_query.is_empty() {
        p.site_root = wafio_bytetext::url::first_query_value(&q(), b"root").to_vec();
    }
    if !index.is_empty() {
        p.index = index.as_bytes().to_vec();
    } else if !raw_query.is_empty() {
        let v = wafio_bytetext::url::first_query_value(&q(), b"index").to_vec();
        if !v.is_empty() {
            p.index = v;
        }
    }
    if p.index.is_empty() {
        p.index = b"index.php".to_vec();
    }
    Ok(pool)
}

/// Lexically cleans a Unix path: collapses repeated slashes, `.` and `..`.
pub fn normalize_path(path: &[u8]) -> Vec<u8> {
    if path.is_empty() {
        return b".".to_vec();
    }
    let rooted = path[0] == b'/';
    let n = path.len();
    let mut out: Vec<u8> = Vec::with_capacity(n);
    let (mut r, mut dotdot) = (0, 0);
    if rooted {
        out.push(b'/');
        r = 1;
        dotdot = 1;
    }
    while r < n {
        if path[r] == b'/' || (path[r] == b'.' && (r + 1 == n || path[r + 1] == b'/')) {
            r += 1;
        } else if path[r] == b'.' && path[r + 1] == b'.' && (r + 2 == n || path[r + 2] == b'/') {
            r += 2;
            if out.len() > dotdot {
                let mut w = out.len() - 1;
                while w > dotdot && out[w] != b'/' {
                    w -= 1;
                }
                out.truncate(w);
            } else if !rooted {
                if !out.is_empty() {
                    out.push(b'/');
                }
                out.extend_from_slice(b"..");
                dotdot = out.len();
            }
        } else {
            if (rooted && out.len() != 1) || (!rooted && !out.is_empty()) {
                out.push(b'/');
            }
            while r < n && path[r] != b'/' {
                out.push(path[r]);
                r += 1;
            }
        }
    }
    if out.is_empty() {
        return b".".to_vec();
    }
    out
}

/// Joins the non-empty elements of a Unix path with '/' and cleans the result.
pub fn join_paths(elems: &[&[u8]]) -> Vec<u8> {
    let parts: Vec<&[u8]> = elems.iter().copied().filter(|e| !e.is_empty()).collect();
    if parts.is_empty() {
        return Vec::new();
    }
    normalize_path(&parts.join(&b'/'))
}

#[cfg(test)]
mod tests;
