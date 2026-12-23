//! What the response cache tests share: a scratch cache directory, an app with a cache in front of a
//! programmable upstream, and a few raw requests. Included by the test files that need it.
#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use wafio_proxy::{AppSpec, CacheHost, CacheSpec, Proxy, ProxyOptions};

use crate::common::*;

/// A scratch directory, removed at the end of the test.
pub struct Dir(pub PathBuf);

impl Dir {
    pub fn new(tag: &str) -> Dir {
        static N: AtomicU32 = AtomicU32::new(0);
        let n = N.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("wafio-cache-it-{tag}-{}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Dir(dir.canonicalize().unwrap())
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The user the tests run as, who owns the scratch directories.
pub fn uid() -> u32 {
    nix::unistd::geteuid().as_raw()
}

/// A response of an upstream: the status line text, header lines and the body, with the length.
pub fn http(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status}\r\nContent-Length: {}\r\n{headers}\r\n",
        body.len()
    )
    .into_bytes();
    out.extend_from_slice(body);
    out
}

/// A response of an upstream to `seen`: as [`http`], without the body for `HEAD`.
pub fn reply_to(seen: &Seen, status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
    let mut out = http(status, headers, body);
    if seen.line.starts_with("HEAD ") {
        out.truncate(out.len() - body.len());
    }
    out
}

/// An upstream that answers every request with `status` and `headers` and a body that says how many
/// requests it has had: `answer 1`, `answer 2`.
pub async fn counting(status: &'static str, headers: &'static str) -> TestUpstream {
    let n = Arc::new(AtomicUsize::new(0));
    raw_upstream(move |seen| {
        let i = n.fetch_add(1, Ordering::SeqCst) + 1;
        (
            reply_to(seen, status, headers, format!("answer {i}").as_bytes()),
            false,
        )
    })
    .await
}

/// [`counting`] whose first answer says `first` of its life and whose later ones ten minutes. A
/// life is counted in whole seconds from before the copy is written, which a busy disk can take a
/// second over: a test that expects the copy of a later answer does not race its end.
pub async fn then_long(first: &'static str) -> TestUpstream {
    let n = Arc::new(AtomicUsize::new(0));
    raw_upstream(move |seen| {
        let i = n.fetch_add(1, Ordering::SeqCst) + 1;
        let control = if i == 1 { first } else { "public, max-age=600" };
        let headers = format!("Content-Type: text/html\r\nCache-Control: {control}\r\n");
        (
            reply_to(seen, "200 OK", &headers, format!("answer {i}").as_bytes()),
            false,
        )
    })
    .await
}

/// The answer of a page that every visitor gets and that may be kept ten minutes.
pub const PUBLIC: &str =
    "Content-Type: text/html\r\nCache-Control: public, max-age=600\r\nX-Up: 1\r\n";

pub fn spec() -> CacheSpec {
    CacheSpec::default()
}

/// A proxy with one app, `shop`, whose cache is `spec`, with the directory and its store.
pub struct Site {
    pub h: Harness,
    pub addr: SocketAddr,
    pub up: TestUpstream,
    pub host: Arc<CacheHost>,
    pub dir: Dir,
}

pub fn app_for(up: &TestUpstream, port: u16, spec: Option<CacheSpec>) -> AppSpec {
    let mut a = app("shop", port, &format!("http://{}", up.addr));
    a.cache = spec;
    a
}

/// Opens a cache directory of its own, applies the app and waits until answers are stored.
pub async fn site(up: TestUpstream, spec: CacheSpec, edit: impl FnOnce(&mut AppSpec)) -> Site {
    let dir = Dir::new("site");
    let host = CacheHost::open(&dir.0, uid()).unwrap();
    let port = free_port();
    let mut a = app_for(&up, port, Some(spec));
    edit(&mut a);
    let (h, addr) = serve_with(&host, a);
    assert!(
        host.wait_writable(Duration::from_secs(10)),
        "the cache is ready to store"
    );
    Site {
        h,
        addr,
        up,
        host,
        dir,
    }
}

/// The cache host behind each address a test serves on, so a request can wait for the copy of its
/// answer, which is written after the answer has gone out.
static HOSTS: Mutex<Vec<(SocketAddr, Weak<CacheHost>)>> = Mutex::new(Vec::new());

/// A proxy over `host` that serves `app`.
pub fn serve_with(host: &Arc<CacheHost>, app: AppSpec) -> (Harness, SocketAddr) {
    serve_with_slots(host, app, None)
}

/// [`serve_with`] with the number of disk slots the proxy has.
pub fn serve_with_slots(
    host: &Arc<CacheHost>,
    app: AppSpec,
    slots: Option<usize>,
) -> (Harness, SocketAddr) {
    let events: Events = Arc::default();
    let ev = events.clone();
    let mut opts = ProxyOptions::new(Arc::new(move |e| ev.lock().unwrap().push(e)));
    opts.cache = Some(host.clone());
    if let Some(slots) = slots {
        opts.disk_slots = slots;
    }
    let addr = format!("127.0.0.1:{}", app.listen_port).parse().unwrap();
    HOSTS.lock().unwrap().push((addr, Arc::downgrade(host)));
    let proxy = Proxy::new(opts);
    proxy.apply(vec![app]).unwrap();
    (Harness { proxy, events }, addr)
}

/// Waits until no copy is being written for the proxy at `addr`.
pub async fn copies_written(addr: SocketAddr) {
    let host = HOSTS
        .lock()
        .unwrap()
        .iter()
        .rev()
        .find(|(a, _)| *a == addr)
        .and_then(|(_, h)| h.upgrade());
    let Some(host) = host else { return };
    for _ in 0..2000 {
        if host.stores_in_flight() == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("a copy is still being written after ten seconds");
}

/// [`one`] for a test that expects the copy of the answer to be there for its next request: it
/// returns when the copy is written.
pub async fn fetch(addr: SocketAddr, raw: &[u8]) -> ReplyParts {
    let reply = one(addr, raw).await;
    copies_written(addr).await;
    reply
}

/// The same proxy with the app replaced (a new bundle).
pub fn apply(h: &Harness, app: AppSpec) {
    h.proxy.apply(vec![app]).unwrap();
}

/// The files of the answers below a cache directory (not the lock, not `tmp/`).
pub fn answer_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(apps) = std::fs::read_dir(dir) else {
        return out;
    };
    // The proxy may be removing a directory while it is walked here.
    for app in apps.flatten().filter(|a| a.path().is_dir()) {
        for shard in std::fs::read_dir(app.path())
            .into_iter()
            .flatten()
            .flatten()
        {
            let name = shard.file_name();
            if name == "tmp" || !shard.path().is_dir() {
                continue;
            }
            for file in std::fs::read_dir(shard.path())
                .into_iter()
                .flatten()
                .flatten()
            {
                out.push(file.path());
            }
        }
    }
    out.sort();
    out
}

/// Waits until the copy that ends in `body` is on disk. A refresh in the background queues its
/// copy some time after the application was asked, where [`copies_written`] does not see it yet.
pub async fn copy_of(dir: &Path, body: &[u8]) -> bool {
    let ends = |f: &PathBuf| std::fs::read(f).is_ok_and(|kept| kept.ends_with(body));
    until(|| answer_files(dir).iter().any(ends)).await
}

pub fn x_cache(r: &ReplyParts) -> &str {
    r.header("x-cache").unwrap_or("")
}

/// A request with extra header lines.
pub fn request(method: &str, path: &str, extra: &[&str]) -> Vec<u8> {
    let mut raw = format!("{method} {path} HTTP/1.1\r\nHost: app.test\r\n");
    for line in extra {
        raw.push_str(line);
        raw.push_str("\r\n");
    }
    raw.push_str("\r\n");
    raw.into_bytes()
}

pub fn with(path: &str, extra: &[&str]) -> Vec<u8> {
    request("GET", path, extra)
}

/// A `HEAD` request and the head that answers it (nothing follows).
pub async fn head_of(addr: SocketAddr, path: &str, extra: &[&str]) -> ReplyParts {
    let mut c = BufReader::new(TcpStream::connect(addr).await.unwrap());
    c.get_mut()
        .write_all(&request("HEAD", path, extra))
        .await
        .unwrap();
    let (first, headers) = read_head(&mut c).await.unwrap().unwrap();
    ReplyParts {
        status: first.split(' ').nth(1).unwrap().parse().unwrap(),
        headers,
        body: Vec::new(),
    }
}

/// What an upstream saw, by request line.
pub fn lines(up: &TestUpstream) -> Vec<String> {
    up.seen
        .lock()
        .unwrap()
        .iter()
        .map(|s| s.line.clone())
        .collect()
}

/// When each request reached an upstream.
pub type Arrivals = Arc<Mutex<Vec<Instant>>>;

/// [`raw_upstream`] that answers `delay` after the request came, and notes when each came. The
/// connection stays open for the next request.
pub async fn slow_upstream(
    delay: Duration,
    reply: impl Fn(&Seen) -> Vec<u8> + Send + Sync + 'static,
) -> (TestUpstream, Arrivals) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = TestUpstream {
        addr: l.local_addr().unwrap(),
        accepts: Arc::default(),
        seen: Arc::default(),
    };
    let arrivals = Arrivals::default();
    let (u, reply, at) = (up.clone(), Arc::new(reply), arrivals.clone());
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { return };
            u.accepts.fetch_add(1, Ordering::SeqCst);
            let (seen, reply, at) = (u.seen.clone(), reply.clone(), at.clone());
            tokio::spawn(async move {
                let mut r = BufReader::new(s);
                while let Ok(Some((line, headers))) = read_head(&mut r).await {
                    let n = header(&headers, "content-length").map_or(0, |v| v.parse().unwrap());
                    let mut b = vec![0; n];
                    if r.read_exact(&mut b).await.is_err() {
                        return;
                    }
                    at.lock().unwrap().push(Instant::now());
                    let sn = Seen {
                        line,
                        headers,
                        body: b,
                    };
                    let bytes = reply(&sn);
                    seen.lock().unwrap().push(sn);
                    tokio::time::sleep(delay).await;
                    if r.get_mut().write_all(&bytes).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (up, arrivals)
}

/// `n` requests made at once, each on a connection of its own; the replies in no set order.
pub async fn burst(addr: SocketAddr, n: usize, raw: Vec<u8>) -> Vec<ReplyParts> {
    let tasks: Vec<_> = (0..n)
        .map(|_| {
            let raw = raw.clone();
            tokio::spawn(async move { one(addr, &raw).await })
        })
        .collect();
    let mut out = Vec::with_capacity(n);
    for task in tasks {
        out.push(task.await.unwrap());
    }
    out
}

/// How many of `replies` carry `X-Cache: label`.
pub fn labelled(replies: &[ReplyParts], label: &str) -> usize {
    replies.iter().filter(|r| x_cache(r) == label).count()
}

/// Waits (at most five seconds) until `ready` says yes.
pub async fn until(mut ready: impl FnMut() -> bool) -> bool {
    for _ in 0..500 {
        if ready() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}
