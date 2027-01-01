//! Fake upstreams, a raw HTTP/1.1 client (no HTTP client crate in the workspace) and a proxy
//! harness built through the public API (`Proxy::apply` with `AppSpec`s).
#![allow(dead_code)]

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use wafio_proxy::{AppAnalysisSetup, AppSpec, DecisionEvent, Proxy, ProxyOptions};

/// What an upstream received: request line, headers (lower-cased names, arrival order), body.
#[derive(Clone, Debug)]
pub struct Seen {
    pub line: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Seen {
    pub fn header(&self, name: &str) -> Option<&str> {
        header(&self.headers, name)
    }
    pub fn all(&self, name: &str) -> Vec<&str> {
        self.headers
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
}

#[derive(Clone)]
pub struct TestUpstream {
    pub addr: SocketAddr,
    pub accepts: Arc<AtomicUsize>,
    pub seen: Arc<Mutex<Vec<Seen>>>,
}

impl TestUpstream {
    pub fn accepts(&self) -> usize {
        self.accepts.load(Ordering::SeqCst)
    }
    pub fn last(&self) -> Seen {
        self.seen
            .lock()
            .unwrap()
            .last()
            .cloned()
            .expect("upstream saw a request")
    }
    pub fn count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
}

/// HTTP/1.1 keep-alive upstream answering `200` with `extra` header lines and `body`.
pub async fn http_upstream_with(extra: &'static str, body: &'static [u8]) -> TestUpstream {
    http_upstream_delayed(extra, body, Duration::ZERO).await
}

/// As `http_upstream_with`, answering after `delay`.
pub async fn http_upstream_delayed(
    extra: &'static str,
    body: &'static [u8],
    delay: Duration,
) -> TestUpstream {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = TestUpstream {
        addr: l.local_addr().unwrap(),
        accepts: Arc::default(),
        seen: Arc::default(),
    };
    let u = up.clone();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { return };
            u.accepts.fetch_add(1, Ordering::SeqCst);
            let seen = u.seen.clone();
            tokio::spawn(async move {
                let mut r = BufReader::new(s);
                while let Ok(Some((line, headers))) = read_head(&mut r).await {
                    let n = header(&headers, "content-length").map_or(0, |v| v.parse().unwrap());
                    let mut b = vec![0; n];
                    if r.read_exact(&mut b).await.is_err() {
                        return;
                    }
                    seen.lock().unwrap().push(Seen {
                        line,
                        headers,
                        body: b,
                    });
                    tokio::time::sleep(delay).await;
                    let mut resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nX-Up: 1\r\n{extra}\r\n",
                        body.len()
                    )
                    .into_bytes();
                    resp.extend_from_slice(body);
                    if r.get_mut().write_all(&resp).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    up
}

/// An upstream that answers each request with the raw bytes `reply` returns for it (`true` =
/// close the connection afterwards): for answers `http_upstream_with` cannot make (HTTP/1.0,
/// 204, close-delimited bodies).
pub async fn raw_upstream(
    reply: impl Fn(&Seen) -> (Vec<u8>, bool) + Send + Sync + 'static,
) -> TestUpstream {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = TestUpstream {
        addr: l.local_addr().unwrap(),
        accepts: Arc::default(),
        seen: Arc::default(),
    };
    let (u, reply) = (up.clone(), Arc::new(reply));
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { return };
            u.accepts.fetch_add(1, Ordering::SeqCst);
            let (seen, reply) = (u.seen.clone(), reply.clone());
            tokio::spawn(async move {
                let mut r = BufReader::new(s);
                while let Ok(Some((line, headers))) = read_head(&mut r).await {
                    let n = header(&headers, "content-length").map_or(0, |v| v.parse().unwrap());
                    let mut b = vec![0; n];
                    if r.read_exact(&mut b).await.is_err() {
                        return;
                    }
                    let sn = Seen {
                        line,
                        headers,
                        body: b,
                    };
                    let (bytes, close) = reply(&sn);
                    seen.lock().unwrap().push(sn);
                    if r.get_mut().write_all(&bytes).await.is_err() || close {
                        return;
                    }
                }
            });
        }
    });
    up
}

pub async fn http_upstream() -> TestUpstream {
    http_upstream_with("", b"ok").await
}

pub fn header<'a>(h: &'a [(String, String)], name: &str) -> Option<&'a str> {
    h.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Reads a request or response head: (first line, headers). `None` on clean EOF.
pub async fn read_head<R: tokio::io::AsyncBufRead + Unpin>(
    r: &mut R,
) -> io::Result<Option<(String, Vec<(String, String)>)>> {
    let mut line = String::new();
    if r.read_line(&mut line).await? == 0 {
        return Ok(None);
    }
    let first = line.trim_end().to_string();
    let mut headers = Vec::new();
    loop {
        line.clear();
        if r.read_line(&mut line).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let l = line.trim_end();
        if l.is_empty() {
            return Ok(Some((first, headers)));
        }
        let (k, v) = l.split_once(':').unwrap();
        headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
    }
}

#[derive(Debug)]
pub struct ReplyParts {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl ReplyParts {
    pub fn header(&self, name: &str) -> Option<&str> {
        header(&self.headers, name)
    }
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

pub async fn read_reply<R: tokio::io::AsyncBufRead + Unpin>(r: &mut R) -> io::Result<ReplyParts> {
    let (first, headers) = read_head(r).await?.ok_or(io::ErrorKind::UnexpectedEof)?;
    let status = first.split(' ').nth(1).unwrap().parse().unwrap();
    let mut body = Vec::new();
    if let Some(n) = header(&headers, "content-length") {
        body.resize(n.parse().unwrap(), 0);
        r.read_exact(&mut body).await?;
    } else if status != 101 && status != 100 && status != 204 && status != 304 {
        r.read_to_end(&mut body).await?;
    }
    Ok(ReplyParts {
        status,
        headers,
        body,
    })
}

/// One response exactly as it came, with the `Date` value blanked (`Date: <date>`): the head, then
/// the body by `Content-Length`, to EOF without one, nothing when `head_only` (HEAD, 204, 304).
pub async fn read_raw(r: &mut BufReader<TcpStream>, head_only: bool) -> io::Result<String> {
    let read = async {
        let (mut raw, mut len) = (Vec::new(), None);
        loop {
            let mut line = Vec::new();
            if r.read_until(b'\n', &mut line).await? == 0 {
                return Err(io::ErrorKind::UnexpectedEof.into());
            }
            if line.len() > 5 && line[..5].eq_ignore_ascii_case(b"date:") {
                line = b"Date: <date>\r\n".to_vec();
            }
            if line.len() > 15 && line[..15].eq_ignore_ascii_case(b"content-length:") {
                len = String::from_utf8_lossy(&line[15..])
                    .trim()
                    .parse::<usize>()
                    .ok();
            }
            let end = line == b"\r\n";
            raw.extend_from_slice(&line);
            if end {
                break;
            }
        }
        match (head_only, len) {
            (true, _) => {}
            (false, Some(n)) => {
                let at = raw.len();
                raw.resize(at + n, 0);
                r.read_exact(&mut raw[at..]).await?;
            }
            (false, None) => {
                r.read_to_end(&mut raw).await?;
            }
        }
        Ok(String::from_utf8_lossy(&raw).into_owned())
    };
    tokio::time::timeout(Duration::from_secs(5), read)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "response"))?
}

/// The server closed the connection (EOF within two seconds).
pub async fn at_eof(r: &mut BufReader<TcpStream>) -> bool {
    matches!(
        tokio::time::timeout(Duration::from_secs(2), r.read(&mut [0u8; 1])).await,
        Ok(Ok(0))
    )
}

/// A client connection (keep-alive).
pub struct Client(pub BufReader<TcpStream>);

impl Client {
    pub async fn connect(addr: SocketAddr) -> io::Result<Client> {
        Ok(Client(BufReader::new(TcpStream::connect(addr).await?)))
    }

    pub async fn send(&mut self, raw: &[u8]) -> io::Result<ReplyParts> {
        self.0.get_mut().write_all(raw).await?;
        read_reply(&mut self.0).await
    }
}

pub async fn one(addr: SocketAddr, raw: &[u8]) -> ReplyParts {
    Client::connect(addr)
        .await
        .unwrap()
        .send(raw)
        .await
        .unwrap()
}

pub fn get(path: &str) -> Vec<u8> {
    format!("GET {path} HTTP/1.1\r\nHost: app.test\r\n\r\n").into_bytes()
}

pub fn post(path: &str, ct: &str, body: &[u8]) -> Vec<u8> {
    let mut r = format!("POST {path} HTTP/1.1\r\nHost: app.test\r\nContent-Type: {ct}\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    r.extend_from_slice(body);
    r
}

/// Rules JSON of every test app: the defaults.
pub const RULES: &str = r#"{}"#;

pub fn analysis_setup(rules: &str) -> Arc<AppAnalysisSetup> {
    Arc::new(wafio_proxy::testing::analysis_setup(rules.as_bytes()))
}

/// Custom rules that block the paths with exactly these names.
pub fn closed_scripts(paths: &[&str]) -> Vec<wafio_engine_rules::CustomGuiRule> {
    let rule = |path: &&str| wafio_engine_rules::CustomGuiRule {
        id: format!("closed {path}"),
        enabled: true,
        action: "block".into(),
        conditions: vec![wafio_engine_rules::RuleCondition {
            field: "path".into(),
            operator: "equals".into(),
            value: path.to_string(),
            ..Default::default()
        }],
        ..Default::default()
    };
    paths.iter().map(rule).collect()
}

/// The sockets that keep the ports of [`free_port`] taken until the test process ends.
static RESERVED_PORTS: Mutex<Vec<tokio::net::TcpSocket>> = Mutex::new(Vec::new());

/// A local port that stays reserved for the caller. A port that was bound and released could be
/// handed to another test's bind to port 0 or outgoing connection before the proxy bound it. The
/// port stays bound with SO_REUSEADDR and never listens: Linux then gives it to no bind to port 0
/// and no outgoing connection, refuses connections to it, and still lets the proxy, which also
/// binds with SO_REUSEADDR, bind and listen on it.
pub fn free_port() -> u16 {
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_reuseaddr(true).unwrap();
    sock.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let port = sock.local_addr().unwrap().port();
    RESERVED_PORTS.lock().unwrap().push(sock);
    port
}

pub fn app(id: &str, port: u16, upstream: &str) -> AppSpec {
    AppSpec {
        app_id: id.into(),
        listen_host: "127.0.0.1".into(),
        listen_port: port,
        upstream: upstream.into(),
        mode: "block".into(),
        proxy_config: Vec::new(),
        rules_json: Vec::new(),
        fcgi_doc_root: String::new(),
        fcgi_index: String::new(),
        fcgi_keep_conn: false,
        maintenance: Vec::new(),
        analysis: analysis_setup(RULES),
        tls: None,
        compression: None,
        static_files: None,
        cache: None,
        session_cookies: Vec::new(),
    }
}

pub type Events = Arc<Mutex<Vec<DecisionEvent>>>;

pub struct Harness {
    pub proxy: Proxy,
    pub events: Events,
}

impl Harness {
    pub fn new() -> Harness {
        let events: Events = Arc::default();
        let ev = events.clone();
        let proxy = Proxy::new(ProxyOptions::new(Arc::new(move |e| {
            ev.lock().unwrap().push(e)
        })));
        Harness { proxy, events }
    }

    /// Serves `apps`; returns the address of the first.
    pub fn serve(apps: Vec<AppSpec>) -> (Harness, SocketAddr) {
        Harness::serve_with(apps, |_| {})
    }

    /// [`Harness::serve`] with options of the caller's.
    pub fn serve_with(
        apps: Vec<AppSpec>,
        change: impl FnOnce(&mut ProxyOptions),
    ) -> (Harness, SocketAddr) {
        let events: Events = Arc::default();
        let ev = events.clone();
        let mut options = ProxyOptions::new(Arc::new(move |e| ev.lock().unwrap().push(e)));
        change(&mut options);
        let h = Harness {
            proxy: Proxy::new(options),
            events,
        };
        let addr = format!("127.0.0.1:{}", apps[0].listen_port)
            .parse()
            .unwrap();
        h.proxy.apply(apps).unwrap();
        (h, addr)
    }

    pub fn events(&self) -> Vec<DecisionEvent> {
        self.events.lock().unwrap().clone()
    }

    pub fn last_event(&self) -> DecisionEvent {
        self.events().last().cloned().expect("a decision event")
    }
}

pub fn s(b: &[u8]) -> &str {
    std::str::from_utf8(b).unwrap()
}

pub async fn settle() {
    tokio::time::sleep(Duration::from_millis(100)).await;
}

#[derive(Clone, Default)]
pub struct Fake {
    pub accepts: Arc<AtomicUsize>,
    pub open: Arc<AtomicUsize>,
    /// The flags byte of each FCGI_BEGIN_REQUEST.
    pub begin_flags: Arc<Mutex<Vec<u8>>>,
    pub params: Arc<Mutex<Vec<HashMap<String, String>>>>,
}

/// Minimal FastCGI responder: echoes stdin and the request id, `X-Conn: <connection number>`. It
/// never closes a connection itself, so `open` falls only when the agent closes one.
pub async fn fake_fcgi() -> (SocketAddr, Fake) {
    fake_fcgi_with(
        "Status: 201 Created\r\nX-Conn: {id}\r\nContent-Type: text/plain\r\n\r\n",
        b"",
    )
    .await
}

/// [`fake_fcgi`] that answers with the CGI head `head` (`{id}` is the connection number) and then
/// what it read from stdin and `body`.
pub async fn fake_fcgi_with(head: &'static str, body: &'static [u8]) -> (SocketAddr, Fake) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let f = Fake::default();
    let f2 = f.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let id = f2.accepts.fetch_add(1, Ordering::SeqCst) + 1;
            f2.open.fetch_add(1, Ordering::SeqCst);
            let f3 = f2.clone();
            tokio::spawn(async move {
                'conn: loop {
                    let (mut params, mut stdin) = (Vec::new(), Vec::new());
                    let mut rid = [0, 1];
                    loop {
                        let mut h = [0u8; 8];
                        if s.read_exact(&mut h).await.is_err() {
                            break 'conn;
                        }
                        let len = (h[4] as usize) << 8 | h[5] as usize;
                        let mut c = vec![0; len + h[6] as usize];
                        s.read_exact(&mut c).await.unwrap();
                        c.truncate(len);
                        match (h[1], len) {
                            (1, _) => {
                                f3.begin_flags.lock().unwrap().push(c[2]);
                                rid = [h[2], h[3]];
                            }
                            (4, _) => params.extend_from_slice(&c),
                            (5, 0) => break,
                            (5, _) => stdin.extend_from_slice(&c),
                            _ => {}
                        }
                    }
                    f3.params.lock().unwrap().push(decode_params(&params));
                    let mut out = head.replace("{id}", &id.to_string()).into_bytes();
                    out.extend_from_slice(&stdin);
                    out.extend_from_slice(body);
                    let mut w = Vec::new();
                    for chunk in out.chunks(65535) {
                        w.extend_from_slice(&[
                            1,
                            6,
                            rid[0],
                            rid[1],
                            (chunk.len() >> 8) as u8,
                            chunk.len() as u8,
                            0,
                            0,
                        ]);
                        w.extend_from_slice(chunk);
                    }
                    w.extend_from_slice(&[1, 6, rid[0], rid[1], 0, 0, 0, 0]);
                    w.extend_from_slice(&[
                        1, 3, rid[0], rid[1], 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    ]);
                    if s.write_all(&w).await.is_err() {
                        break;
                    }
                }
                f3.open.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    (addr, f)
}

fn decode_params(mut b: &[u8]) -> HashMap<String, String> {
    let mut m = HashMap::new();
    let len = |b: &mut &[u8]| {
        if b[0] < 128 {
            let n = b[0] as usize;
            *b = &b[1..];
            n
        } else {
            let n = (u32::from_be_bytes([b[0], b[1], b[2], b[3]]) & 0x7fff_ffff) as usize;
            *b = &b[4..];
            n
        }
    };
    while !b.is_empty() {
        let (k, v) = (len(&mut b), len(&mut b));
        m.insert(
            String::from_utf8_lossy(&b[..k]).into(),
            String::from_utf8_lossy(&b[k..k + v]).into(),
        );
        b = &b[k + v..];
    }
    m
}

/// `a` with FastCGI connections kept open between requests.
pub fn keeping_connections(mut a: wafio_proxy::AppSpec) -> wafio_proxy::AppSpec {
    a.fcgi_keep_conn = true;
    a
}

pub fn fcgi_app(
    port: u16,
    upstream: String,
    doc_root: &str,
    proxy_config: &str,
) -> wafio_proxy::AppSpec {
    let mut a = app("php", port, &upstream);
    a.fcgi_doc_root = doc_root.into();
    a.proxy_config = proxy_config.as_bytes().to_vec();
    a
}

/// What [`download_fcgi`] has seen.
#[derive(Clone, Default)]
pub struct Download {
    pub accepts: Arc<AtomicUsize>,
    /// Replies the agent stopped taking: its connection broke while they were written.
    pub broken: Arc<AtomicUsize>,
}

pub fn pattern_into(buf: &mut [u8], from: usize) {
    for (i, b) in buf.iter_mut().enumerate() {
        *b = ((from + i) % 251) as u8;
    }
}

fn record(out: &mut Vec<u8>, kind: u8, id: [u8; 2], data: &[u8]) {
    let len = (data.len() as u16).to_be_bytes();
    out.extend_from_slice(&[1, kind, id[0], id[1], len[0], len[1], 0, 0]);
    out.extend_from_slice(data);
}

/// A FastCGI responder whose reply is the CGI head `head` and `len` patterned bytes, written as
/// the agent takes them and never held. With `sent` below `len` it closes the connection there,
/// without END_REQUEST.
pub async fn download_fcgi(head: String, len: usize, sent: usize) -> (SocketAddr, Download) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Download::default();
    let s2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            s2.accepts.fetch_add(1, Ordering::SeqCst);
            let (broken, head) = (s2.broken.clone(), head.clone());
            tokio::spawn(async move {
                loop {
                    let mut id = [0, 1];
                    loop {
                        let mut h = [0u8; 8];
                        if s.read_exact(&mut h).await.is_err() {
                            return;
                        }
                        let n = (h[4] as usize) << 8 | h[5] as usize;
                        let mut c = vec![0; n + h[6] as usize];
                        s.read_exact(&mut c).await.unwrap();
                        match h[1] {
                            1 => id = [h[2], h[3]],
                            5 if n == 0 => break,
                            _ => {}
                        }
                    }
                    let mut out = Vec::with_capacity(1 << 16);
                    record(&mut out, 6, id, head.as_bytes());
                    let mut data = vec![0; 64_000];
                    let mut at = 0;
                    while at < sent {
                        let n = data.len().min(sent - at);
                        pattern_into(&mut data[..n], at);
                        record(&mut out, 6, id, &data[..n]);
                        if s.write_all(&out).await.is_err() {
                            broken.fetch_add(1, Ordering::SeqCst);
                            return;
                        }
                        out.clear();
                        at += n;
                    }
                    if sent < len {
                        return;
                    }
                    record(&mut out, 6, id, &[]);
                    record(&mut out, 3, id, &[0; 8]);
                    if s.write_all(&out).await.is_err() {
                        broken.fetch_add(1, Ordering::SeqCst);
                        return;
                    }
                }
            });
        }
    });
    (addr, seen)
}

/// The body of one response as it came: its patterned bytes, checked and not kept.
#[derive(Debug)]
pub struct Downloaded {
    pub headers: Vec<(String, String)>,
    pub len: usize,
    /// It reached its `Content-Length` or its last chunk; else the connection ended first.
    pub complete: bool,
}

/// Reads the body after `headers`, by `Content-Length` or in chunks, pausing for `pause` once
/// after the first mebibyte.
pub async fn download_body(
    r: &mut BufReader<TcpStream>,
    headers: Vec<(String, String)>,
    pause: Duration,
) -> Downloaded {
    let length: Option<usize> = header(&headers, "content-length").map(|v| v.parse().unwrap());
    let chunked = header(&headers, "transfer-encoding") == Some("chunked");
    assert_ne!(length.is_some(), chunked, "one framing: {headers:?}");
    let (mut got, mut paused) = (0, false);
    let mut buf = vec![0; 1 << 16];
    let mut want = Vec::with_capacity(1 << 16);
    let complete = 'body: loop {
        let mut left = match length {
            Some(n) => n,
            None => {
                let mut line = String::new();
                if r.read_line(&mut line).await.unwrap_or(0) == 0 {
                    break false;
                }
                usize::from_str_radix(line.trim_end(), 16).expect("a chunk size")
            }
        };
        let last = chunked && left == 0;
        while left > 0 {
            let room = buf.len().min(left);
            let n = match r.read(&mut buf[..room]).await {
                Ok(0) | Err(_) => break 'body false,
                Ok(n) => n,
            };
            want.resize(n, 0);
            pattern_into(&mut want, got);
            assert!(buf[..n] == want[..], "wrong bytes near {got}");
            (got, left) = (got + n, left - n);
            if !paused && got >= 1 << 20 {
                paused = true;
                tokio::time::sleep(pause).await;
            }
        }
        if chunked && r.read_exact(&mut [0; 2]).await.is_err() {
            break false;
        }
        if last || !chunked {
            break true;
        }
    };
    Downloaded {
        headers,
        len: got,
        complete,
    }
}

/// Sends `raw` and reads the answer with [`download_body`].
pub async fn download(c: &mut Client, raw: &[u8], pause: Duration) -> Downloaded {
    c.0.get_mut().write_all(raw).await.unwrap();
    let (line, headers) = read_head(&mut c.0).await.unwrap().expect("a response");
    assert!(line.starts_with("HTTP/1.1 200"), "{line}");
    download_body(&mut c.0, headers, pause).await
}
