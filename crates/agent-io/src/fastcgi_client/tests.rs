//! Pool, timeout and upstream host tests, plus protocol tests against a fake FastCGI
//! responder.

use std::sync::atomic::AtomicBool;
use std::task::{Context, Poll};

use tokio::io::ReadBuf;
use tokio::net::TcpListener;

use super::*;

/// No-op connection for pool accounting: has no input to read, accepts writes (or fails them),
/// records when it is dropped (closed).
struct FakeConn {
    closed: Arc<AtomicBool>,
    broken_write: bool,
}

impl Drop for FakeConn {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::SeqCst);
    }
}

impl AsyncRead for FakeConn {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        _: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Pending
    }
}

impl AsyncWrite for FakeConn {
    fn poll_write(self: Pin<&mut Self>, _: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
        if self.broken_write {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        Poll::Ready(Ok(b.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A pool whose dial hands out fake connections; the flags record closes.
type CloseFlags = Arc<Mutex<Vec<Arc<AtomicBool>>>>;

fn fake_pool_with(
    max_conns: i64,
    keep_conn: bool,
    broken_write: bool,
    deadlines: FastCgiDeadlines,
) -> (Arc<FastCgiConnectionPool>, CloseFlags) {
    let flags: CloseFlags = Arc::default();
    let f = flags.clone();
    let mut pool =
        FastCgiConnectionPool::new("tcp", "fake-addr", max_conns, deadlines).with_dial(move || {
            let closed = Arc::new(AtomicBool::new(false));
            f.lock().unwrap().push(closed.clone());
            Box::pin(async move {
                Ok(Box::new(FakeConn {
                    closed,
                    broken_write,
                }) as Box<dyn FcgiStream>)
            })
        });
    Arc::get_mut(&mut pool).expect("unshared pool").keep_conn = keep_conn;
    (pool, flags)
}

/// A pool that closes every connection after its reply (the default).
fn fake_pool(max_conns: i64) -> (Arc<FastCgiConnectionPool>, CloseFlags) {
    fake_pool_with(max_conns, false, false, FastCgiDeadlines::default())
}

/// A pool with `keep_conn`; an idle connection lives `ttl`.
fn kept_pool(max_conns: i64, ttl: Duration) -> (Arc<FastCgiConnectionPool>, CloseFlags) {
    let deadlines = FastCgiDeadlines {
        max_idle_age: ttl,
        ..Default::default()
    };
    fake_pool_with(max_conns, true, false, deadlines)
}

fn force_stale(p: &FastCgiConnectionPool) {
    let mut st = p.lock();
    let n = st.idle.len();
    st.idle[n - 1].last_used_at = Instant::now() - Duration::from_secs(120);
}

#[tokio::test]
async fn dropping_a_connection_closes_it_and_frees_its_slot() {
    let (p, flags) = fake_pool(1);
    let first = p.get().await.unwrap();
    let first_id = first.id;
    assert_eq!(p.open_connection_count(), 1);
    drop(first);
    assert!(
        flags.lock().unwrap()[0].load(Ordering::SeqCst),
        "dropped connection was not closed"
    );
    assert_eq!(p.open_connection_count(), 0);
    let second = p.get().await.unwrap();
    assert_ne!(second.id, first_id);
    assert_eq!(
        flags.lock().unwrap().len(),
        2,
        "a new connection was dialled"
    );
}

#[tokio::test]
async fn pool_exhausted_after_wait() {
    let (p, _) = fake_pool(1);
    let p = {
        let mut p = p;
        Arc::get_mut(&mut p).unwrap().timeouts.slot_wait = Duration::from_millis(30);
        p
    };
    let _held = p.get().await.unwrap();
    assert_eq!(
        p.get().await.err().unwrap(),
        "fcgi pool exhausted (max 1 conns)"
    );
}

/// A write that fails is not retried, with or without `keep_conn`: the one connection is closed,
/// its slot is free and the error is the write error. PHP-FPM may already be running the script, so a
/// second copy could run it twice.
#[tokio::test]
async fn a_failed_write_is_not_retried() {
    for keep_conn in [false, true] {
        let (pool, flags) = fake_pool_with(1, keep_conn, true, FastCgiDeadlines::default());
        let err = pool
            .send_request(b"POST", b"/", None, b"h", b"r", &[], b"body", |_| true)
            .await
            .unwrap_err();
        assert_eq!(err, "broken pipe");
        let all = flags.lock().unwrap();
        assert_eq!(
            all.len(),
            1,
            "the request was sent again, keep_conn {keep_conn}"
        );
        assert!(
            all[0].load(Ordering::SeqCst),
            "the connection was left open, keep_conn {keep_conn}"
        );
        assert_eq!((pool.open_connection_count(), pool.idle_count()), (0, 0));
    }
}

#[tokio::test]
async fn a_pool_without_keep_conn_closes_a_returned_connection() {
    let (p, flags) = fake_pool(4);
    let c = p.get().await.unwrap();
    p.put(c);
    assert!(flags.lock().unwrap()[0].load(Ordering::SeqCst));
    assert_eq!((p.open_connection_count(), p.idle_count()), (0, 0));
}

#[tokio::test]
async fn stale_idle_no_slot_leak() {
    const MAX: i64 = 8;
    let (p, _) = kept_pool(MAX, Duration::from_secs(60));
    for i in 0..MAX + 4 {
        let c = p
            .get()
            .await
            .unwrap_or_else(|e| panic!("get() iteration {i}: {e}"));
        p.put(c);
        force_stale(&p);
        assert_eq!(p.open_connection_count(), 1, "iteration {i}");
    }
    p.close();
    assert_eq!(p.open_connection_count(), 0);
}

#[tokio::test]
async fn fresh_idle_reuses_slot() {
    let (p, _) = kept_pool(4, Duration::from_secs(60));
    let first = p.get().await.unwrap();
    let id = first.id;
    p.put(first);
    let c = p.get().await.unwrap();
    assert_eq!(c.id, id, "fresh idle connection was not reused");
    assert_eq!(p.open_connection_count(), 1);
    p.close();
}

#[tokio::test]
async fn lifo() {
    let (p, _) = kept_pool(4, Duration::from_secs(60));
    let mut conns = Vec::new();
    for _ in 0..3 {
        conns.push(p.get().await.unwrap());
    }
    let last = conns[2].id;
    for c in conns {
        p.put(c);
    }
    assert_eq!(p.get().await.unwrap().id, last);
    p.close();
}

#[tokio::test]
async fn shrinks_after_burst() {
    let ttl = Duration::from_millis(250);
    let (p, flags) = kept_pool(16, ttl);
    let mut burst = Vec::new();
    for _ in 0..10 {
        burst.push(p.get().await.unwrap());
    }
    for c in burst {
        p.put(c);
    }
    let end = Instant::now() + 4 * ttl;
    while Instant::now() < end {
        let c = p.get().await.unwrap();
        p.put(c);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(
        p.open_connection_count(),
        1,
        "open connections under light traffic"
    );
    let closed = flags.lock().unwrap()[..10]
        .iter()
        .filter(|f| f.load(Ordering::SeqCst))
        .count();
    assert!(closed >= 9, "burst connections closed: {closed}");
    let deadline = Instant::now() + 20 * ttl;
    while p.open_connection_count() != 0 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!((p.open_connection_count(), p.idle_count()), (0, 0));
    p.close();
}

#[tokio::test]
async fn put_after_close() {
    let (p, flags) = kept_pool(4, Duration::from_secs(60));
    let c = p.get().await.unwrap();
    p.close();
    p.put(c);
    assert!(
        flags.lock().unwrap()[0].load(Ordering::SeqCst),
        "connection returned after close was not closed"
    );
    assert_eq!((p.open_connection_count(), p.idle_count()), (0, 0));
}

#[test]
fn honours_configured_timeouts() {
    let s = Duration::from_secs;
    let p = FastCgiConnectionPool::new(
        "tcp",
        "fake-addr",
        4,
        FastCgiDeadlines {
            read: s(180),
            write: s(120),
            dial: s(3),
            slot_wait: s(7),
            max_idle_age: s(15),
            unlimited: false,
        },
    );
    assert_eq!(
        p.timeouts(),
        FastCgiDeadlines {
            read: s(180),
            write: s(120),
            dial: s(3),
            slot_wait: s(7),
            max_idle_age: s(15),
            unlimited: false
        }
    );
    let d = FastCgiConnectionPool::new(
        "unix",
        "/run/php/php8.4-fpm.sock",
        8,
        FastCgiDeadlines::default(),
    )
    .timeouts();
    assert_eq!(
        d,
        FastCgiDeadlines {
            read: s(30),
            write: s(30),
            dial: s(5),
            slot_wait: s(5),
            max_idle_age: s(60),
            unlimited: false
        }
    );
    let partial = FastCgiConnectionPool::new(
        "tcp",
        "fake-addr",
        2,
        FastCgiDeadlines {
            read: s(200),
            ..Default::default()
        },
    )
    .timeouts();
    assert_eq!((partial.read, partial.write), (s(200), s(30)));
    let u = FastCgiConnectionPool::new(
        "unix",
        "/x.sock",
        8,
        FastCgiDeadlines {
            unlimited: true,
            read: s(9),
            ..Default::default()
        },
    )
    .timeouts();
    assert_eq!(
        u,
        FastCgiDeadlines {
            read: Duration::ZERO,
            write: Duration::ZERO,
            dial: s(5),
            slot_wait: s(5),
            max_idle_age: s(60),
            unlimited: true
        }
    );
    assert_eq!(
        FastCgiConnectionPool::new("tcp", "x", 0, FastCgiDeadlines::default()).connection_limit,
        256
    );
}

fn as_map(params: &[(Vec<u8>, Vec<u8>)]) -> std::collections::HashMap<String, String> {
    params
        .iter()
        .map(|(k, v)| {
            (
                String::from_utf8_lossy(k).into_owned(),
                String::from_utf8_lossy(v).into_owned(),
            )
        })
        .collect()
}

fn lines(h: &[(&str, &str)]) -> Vec<(Vec<u8>, Vec<u8>)> {
    h.iter()
        .map(|(k, v)| (k.as_bytes().to_vec(), v.as_bytes().to_vec()))
        .collect()
}

#[test]
fn build_cgi_variables_sets_http_host() {
    let mut p = FastCgiConnectionPool::new("tcp", "x", 1, FastCgiDeadlines::default());
    let pm = Arc::get_mut(&mut p).unwrap();
    pm.site_root = b"/srv/site".to_vec();
    pm.index = b"index.php".to_vec();
    let params = p.build_cgi_variables(
        b"GET",
        b"/?a=1",
        None,
        b"www.example.com",
        b"203.0.113.7",
        &lines(&[("X-Forwarded-Proto", "https"), ("User-Agent", "t")]),
        b"",
        0,
    );
    let m = as_map(&params);
    assert_eq!(m["HTTP_HOST"], "www.example.com");
    assert_eq!(m["SERVER_NAME"], "www.example.com");
    assert_eq!(
        (m["HTTPS"].as_str(), m["SERVER_PORT"].as_str()),
        ("on", "443")
    );
    assert_eq!(params.iter().filter(|(k, _)| k == b"HTTP_HOST").count(), 1);
    assert_eq!(m["SCRIPT_FILENAME"], "/srv/site/index.php");
    assert_eq!(m["SCRIPT_NAME"], "/index.php");
    assert_eq!(m["QUERY_STRING"], "a=1");
    assert_eq!(m["HTTP_USER_AGENT"], "t");
    assert_eq!(m["HTTP_X_FORWARDED_PROTO"], "https");
}

/// httpoxy: a `Proxy:` header must never reach PHP as `HTTP_PROXY`.
#[test]
fn build_cgi_variables_drops_httpoxy_proxy_header() {
    let p = FastCgiConnectionPool::new("tcp", "x", 1, FastCgiDeadlines::default());
    let h = lines(&[
        ("Proxy", "http://evil.example:8080"),
        ("proxy", "x"),
        ("X-Proxy", "ok"),
    ]);
    let m = as_map(&p.build_cgi_variables(b"GET", b"/", None, b"h", b"1.2.3.4", &h, b"", 0));
    assert!(!m.contains_key("HTTP_PROXY"), "{m:?}");
    assert_eq!(m["HTTP_X_PROXY"], "ok");
}

#[test]
fn cgi_header_param_folds_case_and_dashes() {
    for n in ["X-Real-IP", "x_real_ip", "X-Real_IP", "X_REAL-ip"] {
        assert_eq!(cgi_header_param(n.as_bytes()), b"HTTP_X_REAL_IP", "{n}");
    }
}

#[test]
fn build_cgi_variables_script_and_headers() {
    let mut p = FastCgiConnectionPool::new("tcp", "x", 1, FastCgiDeadlines::default());
    Arc::get_mut(&mut p).unwrap().site_root = b"/srv".to_vec();
    Arc::get_mut(&mut p).unwrap().index = b"index.php".to_vec();
    let h = lines(&[
        ("Host", "h"),
        ("Content-Type", "a/b"),
        ("X-A", "1"),
        ("X-A", "2"),
        ("x-a", "3"),
    ]);
    let params = p.build_cgi_variables(
        b"POST",
        b"/../../etc/x.php?q",
        None,
        b"h:8080",
        b"1.2.3.4",
        &h,
        b"a/b",
        5,
    );
    let m = as_map(&params);
    assert_eq!(m["SCRIPT_FILENAME"], "/srv/etc/x.php");
    assert_eq!(m["SCRIPT_NAME"], "/../../etc/x.php");
    assert_eq!(
        (m["SERVER_NAME"].as_str(), m["SERVER_PORT"].as_str()),
        ("h", "8080")
    );
    assert_eq!(
        (m["CONTENT_TYPE"].as_str(), m["CONTENT_LENGTH"].as_str()),
        ("a/b", "5")
    );
    // "X-A" and "x-a" are separate header names: two HTTP_X_A params
    let xa: Vec<&[u8]> = params
        .iter()
        .filter(|(k, _)| k == b"HTTP_X_A")
        .map(|(_, v)| v.as_slice())
        .collect();
    assert_eq!(xa, vec![&b"1, 2"[..], &b"3"[..]]);
    assert!(!m.contains_key("HTTP_CONTENT_TYPE") && !m.contains_key("HTTPS"));
    let mut bare = FastCgiConnectionPool::new("tcp", "x", 1, FastCgiDeadlines::default());
    Arc::get_mut(&mut bare).unwrap().index = b"index.php".to_vec();
    let m = as_map(&bare.build_cgi_variables(b"GET", b"/a/b", None, b"h", b"r", &[], b"", 0));
    assert_eq!(
        (m["SCRIPT_FILENAME"].as_str(), m["SCRIPT_NAME"].as_str()),
        ("/index.php", "/a/b")
    );
}

fn pool_at(root: &str, index: &str) -> Arc<FastCgiConnectionPool> {
    parse_upstream_spec(
        "fcgi:unix:/run/app.sock",
        root,
        index,
        false,
        1,
        FastCgiDeadlines::default(),
    )
    .unwrap()
}

/// A script is known by the ending of the index file, so a server of another language runs its own
/// files; `.php` always counts, as it did before.
#[test]
fn the_ending_of_the_index_file_says_what_a_script_is() {
    for (index, path, script) in [
        ("index.php", "/a.php", true),
        ("index.php", "/a.pl", false),
        ("index.pl", "/a.pl", true),
        ("index.pl", "/a.php", true),
        ("index.pl", "/a.plx", false),
        ("cgi/start.fcgi", "/a.fcgi", true),
        ("app", "/a.php", true),
        ("app", "/app", false),
        ("v1.2/app", "/x.2/app", false),
    ] {
        let p = pool_at("/srv", index);
        assert_eq!(p.names_script(path.as_bytes()), script, "{index} {path}");
        let m =
            as_map(&p.build_cgi_variables(b"GET", path.as_bytes(), None, b"h", b"r", &[], b"", 0));
        let runs = if script {
            path.to_owned()
        } else {
            format!("/{index}")
        };
        assert_eq!(
            (m["SCRIPT_NAME"].as_str(), m["SCRIPT_FILENAME"].as_str()),
            (runs.as_str(), format!("/srv{runs}").as_str()),
            "{index} {path}"
        );
    }
}

#[test]
fn the_script_on_a_path_is_the_first_one_it_passes() {
    for (index, path, script) in [
        ("index.php", "/a.php", Some("/a.php")),
        ("index.php", "/a.php/", Some("/a.php")),
        ("index.php", "/a.php/b.php", Some("/a.php")),
        ("index.php", "/a.php/b.php/c/d.php/", Some("/a.php")),
        ("index.php", "/x.y/a.php/b.php", Some("/x.y/a.php")),
        ("index.pl", "/a.pl/b.php", Some("/a.pl")),
        // The index of the site root answers these.
        ("index.php", "/a.php/b", None),
        ("index.php", "/a.pl/", None),
        ("index.php", "/a/", None),
        ("index.php", "/", None),
    ] {
        let p = pool_at("/srv", index);
        let got = p.script_on(path.as_bytes());
        assert_eq!(got, script.map(str::as_bytes), "{index} {path}");
    }
}

#[test]
fn a_script_path_is_refused_when_a_file_that_is_no_script_is_on_its_way() {
    let dir = crate::test_dir::TestDir::new(&format!("wafio-fcgi-through-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("site/up/v1.0")).unwrap();
    for file in [
        "up/a.jpg",
        "up/noext",
        "up/v1.0/b.php",
        "index.php",
        "app.phar",
    ] {
        std::fs::write(dir.join(format!("site/{file}")), "x").unwrap();
    }
    let p = pool_at(&dir.join("site").display().to_string(), "index.php");
    for (target, refused) in [
        ("/up/a.jpg/x.php", true),
        ("/up/a.jpg/x.php/", true),
        ("/up/a.jpg/x/y.php?q=/index.php", true),
        ("/up/a.jpg/x.php/index.php", true),
        ("/up/noext/x.php", true),
        ("/index.php", false),
        ("/index.php/x.php", false),
        ("/app.phar/x.php", false),
        ("/up/v1.0/b.php", false),
        ("/up/v1.0/missing.php", false),
        ("/none/x.php", false),
        // The index of the site root answers this one.
        ("/up/a.jpg/x", false),
    ] {
        assert_eq!(p.runs_no_script(target.as_bytes()), refused, "{target}");
    }
    assert!(!pool_at("/nonexistent", "index.php").runs_no_script(b"/up/a.jpg/x.php"));
}

/// A long path costs no more looks at the disk than the folders of it that exist, and at most 64.
#[test]
fn a_long_script_path_is_looked_at_a_bounded_number_of_times() {
    let dir = crate::test_dir::TestDir::new(&format!("wafio-fcgi-deep-{}", std::process::id()));
    let deep = "/d".repeat(80);
    std::fs::create_dir_all(dir.join(format!("site{deep}"))).unwrap();
    let p = pool_at(&dir.join("site").display().to_string(), "index.php");
    let looks = |path: String| {
        let mut n = 0;
        let refused = p.runs_no_script_with(path.as_bytes(), |name| {
            n += 1;
            std::fs::metadata(name)
        });
        (refused, n)
    };
    // The doc root and the first name, which is missing.
    let missing = format!("/none{}/x.php", "/a".repeat(3000));
    assert_eq!(looks(missing), (false, 2));
    assert_eq!(looks(format!("{deep}/x.php")), (true, 64));
    assert_eq!(looks(format!("{}/x.php", "/d".repeat(60))), (false, 62));
}

#[test]
fn a_folder_script_sets_the_script_and_leaves_the_request_uri() {
    let p = pool_at("/srv", "index.php");
    let script = Some(&b"/caf\xc3\xa9/index.php"[..]);
    let m =
        as_map(&p.build_cgi_variables(b"GET", b"/caf%C3%A9/?a=1", script, b"h", b"r", &[], b"", 0));
    assert_eq!(m["SCRIPT_FILENAME"], "/srv/caf\u{e9}/index.php");
    assert_eq!(m["SCRIPT_NAME"], "/caf\u{e9}/index.php");
    assert_eq!(
        (m["REQUEST_URI"].as_str(), m["QUERY_STRING"].as_str()),
        ("/caf%C3%A9/?a=1", "a=1")
    );
}

#[test]
fn a_folder_index_is_a_file_below_the_site_root() {
    let dir = crate::test_dir::TestDir::new(&format!("wafio-fcgi-index-{}", std::process::id()));
    std::fs::create_dir_all(dir.join("site/blog")).unwrap();
    std::fs::create_dir_all(dir.join("site/odd/index.php")).unwrap();
    std::fs::create_dir_all(dir.join("out")).unwrap();
    std::fs::write(dir.join("site/blog/index.php"), "").unwrap();
    std::fs::write(dir.join("out/index.php"), "").unwrap();
    std::os::unix::fs::symlink(dir.join("out"), dir.join("site/linked")).unwrap();
    let root = dir.join("site");
    // The index of the app may sit in a folder itself: only its name counts below another.
    for index in ["index.php", "blog/index.php"] {
        let p = pool_at(root.to_str().unwrap(), index);
        for (path, found) in [
            (&b"/blog/"[..], true),
            (b"/blog", true),
            (b"/linked/", true),
            (b"/odd/", false),
            (b"/none/", false),
            (b"/blog/index.php/", false),
            (b"/../out/", false),
            (b"/blog/../../out/", false),
            (b"/blog\0/", false),
        ] {
            assert_eq!(p.has_folder_index(path), found, "{path:?}");
        }
        let long = [&b"/"[..], &[b'a'; 5000]].concat();
        assert!(!p.has_folder_index(&long));
    }
    assert!(!pool_at("", "index.php").has_folder_index(b"/blog/"));
}

#[test]
fn encode_name_value_pairs_lengths() {
    let long = vec![b'v'; 200];
    let enc = encode_name_value_pairs(&[(b"K".to_vec(), long.clone())]);
    assert_eq!(&enc[..6], &[1, 0x80, 0, 0, 200, b'K']);
    assert_eq!(enc.len(), 1 + 4 + 1 + 200);
    assert_eq!(
        encode_name_value_pairs(&[(b"A".to_vec(), b"bc".to_vec())]),
        vec![1, 2, b'A', b'b', b'c']
    );
}

#[tokio::test]
async fn write_record_chunks_and_pads() {
    let mut out: Vec<u8> = Vec::new();
    let body = vec![7u8; FCGI_MAX_CONTENT + 3];
    send_record(&mut out, None, 1, FCGI_STDIN, &body)
        .await
        .unwrap();
    // first record: 65535 bytes, 1 byte padding
    assert_eq!(&out[..8], &[1, FCGI_STDIN, 0, 1, 0xff, 0xff, 1, 0]);
    let second = 8 + FCGI_MAX_CONTENT + 1;
    assert_eq!(&out[second..second + 8], &[1, FCGI_STDIN, 0, 1, 0, 3, 5, 0]);
    assert_eq!(out.len(), second + 8 + 3 + 5);
    let mut empty: Vec<u8> = Vec::new();
    send_record(&mut empty, None, 1, FCGI_STDIN, b"")
        .await
        .unwrap();
    assert!(empty.is_empty());
}

#[test]
fn parse_stdout_variants() {
    let r = parse_cgi_reply(
        b"Status: 404 Not Found\r\nX-A: 1\r\nX-A: 2\r\nContent-type: text/html\r\n\r\n<p>hi</p>",
    );
    assert_eq!(r.status, 404);
    assert_eq!(
        r.headers,
        vec![
            (b"X-A".to_vec(), vec![b"1".to_vec(), b"2".to_vec()]),
            (b"Content-type".to_vec(), vec![b"text/html".to_vec()])
        ]
    );
    assert_eq!(r.body, b"<p>hi</p>");
    let r = parse_cgi_reply(b"Location: /x\n\nbody");
    assert_eq!((r.status, r.body.as_slice()), (200, &b"body"[..]));
    // The first blank line ends the head, whatever follows it in the body.
    let r = parse_cgi_reply(b"A: 1\n\none\r\n\r\ntwo");
    assert_eq!(r.body, b"one\r\n\r\ntwo");
    let r = parse_cgi_reply(b"no header boundary");
    assert_eq!(
        (r.headers.len(), r.body.as_slice()),
        (0, &b"no header boundary"[..])
    );
    let r = parse_cgi_reply(b"Status: abc\r\nnocolon\r\nA: b\r\n\r\n");
    assert_eq!((r.status, r.headers.len()), (200, 1));
    let r = parse_cgi_reply(b"A: 1\n\r\nB: 2\n\nx");
    assert_eq!(r.headers.len(), 1, "a bare CR line ends the headers");
}

#[test]
fn parse_upstream_forms() {
    let p = parse_upstream_spec(
        "fcgi:unix:/run/php/fpm.sock?root=/var/www&index=app.php",
        "",
        "",
        false,
        4,
        FastCgiDeadlines::default(),
    )
    .unwrap();
    assert_eq!(
        (p.network.as_str(), p.address.as_str()),
        ("unix", "/run/php/fpm.sock")
    );
    assert_eq!(
        (p.site_root.as_slice(), p.index.as_slice()),
        (&b"/var/www"[..], &b"app.php"[..])
    );
    let p = parse_upstream_spec(
        "fcgi:unix:/run/php/fpm.sock:",
        "/srv",
        "i.php",
        false,
        4,
        FastCgiDeadlines::default(),
    )
    .unwrap();
    assert_eq!(
        (
            p.address.as_str(),
            p.site_root.as_slice(),
            p.index.as_slice()
        ),
        ("/run/php/fpm.sock", &b"/srv"[..], &b"i.php"[..])
    );
    let p = parse_upstream_spec(
        "fcgi://127.0.0.1",
        "",
        "",
        false,
        4,
        FastCgiDeadlines::default(),
    )
    .unwrap();
    assert_eq!(
        (p.network.as_str(), p.address.as_str(), p.index.as_slice()),
        ("tcp", "127.0.0.1:9000", &b"index.php"[..])
    );
    let p = parse_upstream_spec(
        "fcgi://php:9001?root=/a",
        "",
        "",
        false,
        4,
        FastCgiDeadlines::default(),
    )
    .unwrap();
    assert_eq!(
        (p.address.as_str(), p.site_root.as_slice()),
        ("php:9001", &b"/a"[..])
    );
    for (stored, want) in [
        ("fcgi:127.0.0.1:9001", "127.0.0.1:9001"),
        ("fcgi:php", "php:9000"),
        ("fcgi:[::1]:9001", "[::1]:9001"),
    ] {
        let p = parse_upstream_spec(stored, "", "", false, 4, FastCgiDeadlines::default()).unwrap();
        assert_eq!(
            (p.network.as_str(), p.address.as_str()),
            ("tcp", want),
            "{stored}"
        );
    }
    for bad in [
        "http://x",
        "fcgi:unix:",
        "fcgi:unix::",
        "fcgi:",
        "fcgi:/path",
        "fcgi:///path",
    ] {
        assert!(
            parse_upstream_spec(bad, "", "", false, 1, FastCgiDeadlines::default()).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn normalize_path_matches_reference() {
    for (input, want) in [
        ("", "."),
        ("/", "/"),
        ("a/b/../c", "a/c"),
        ("/../../etc/passwd", "/etc/passwd"),
        ("../a", "../a"),
        ("a/../..", ".."),
        ("//a//b/./", "/a/b"),
        ("/a/b/..", "/a"),
    ] {
        assert_eq!(
            String::from_utf8(normalize_path(input.as_bytes())).unwrap(),
            want,
            "{input:?}"
        );
    }
    assert_eq!(join_paths(&[b"/srv", b"/x.php"]), b"/srv/x.php");
    assert_eq!(join_paths(&[b"", b""]), b"");
}

/// A fake PHP-FPM that never closes a connection itself, so a closed connection is one the client
/// closed. It answers each request with STDERR, STDOUT and END_REQUEST records that carry the request
/// id `reply_id(record type, id of the request)`, and reports the params and stdin.
struct FakeFpm {
    addr: std::net::SocketAddr,
    /// Connections accepted.
    accepted: Arc<AtomicU64>,
    /// Connections that ended, whoever ended them.
    closed: Arc<AtomicU64>,
    /// The flags byte of each FCGI_BEGIN_REQUEST.
    begin_flags: Arc<Mutex<Vec<u8>>>,
    /// The request id of each FCGI_BEGIN_REQUEST.
    begin_ids: Arc<Mutex<Vec<u16>>>,
    requests: tokio::sync::mpsc::UnboundedReceiver<(Vec<u8>, Vec<u8>)>,
}

async fn fake_responder(reply_id: impl Fn(u8, u16) -> u16 + Send + Sync + 'static) -> FakeFpm {
    fake_responder_with(false, reply_id).await
}

/// With `smuggle`, a second, complete reply for request 1 follows END_REQUEST in the same write, as
/// when an unfixed PHP-FPM runs the body bytes the application left unread as a request.
async fn fake_responder_with(
    smuggle: bool,
    reply_id: impl Fn(u8, u16) -> u16 + Send + Sync + 'static,
) -> FakeFpm {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let accepted = Arc::new(AtomicU64::new(0));
    let closed = Arc::new(AtomicU64::new(0));
    let begin_flags: Arc<Mutex<Vec<u8>>> = Arc::default();
    let begin_ids: Arc<Mutex<Vec<u16>>> = Arc::default();
    let (acc, clo) = (accepted.clone(), closed.clone());
    let (flags, ids) = (begin_flags.clone(), begin_ids.clone());
    let (tx, requests) = tokio::sync::mpsc::unbounded_channel();
    let reply_id = Arc::new(reply_id);
    tokio::spawn(async move {
        loop {
            let (mut c, _) = ln.accept().await.unwrap();
            acc.fetch_add(1, Ordering::SeqCst);
            let (tx, clo, flags, ids, reply_id) = (
                tx.clone(),
                clo.clone(),
                flags.clone(),
                ids.clone(),
                reply_id.clone(),
            );
            tokio::spawn(async move {
                loop {
                    let (mut params, mut stdin) = (Vec::new(), Vec::new());
                    let mut id = 0u16;
                    loop {
                        let mut h = [0u8; 8];
                        if c.read_exact(&mut h).await.is_err() {
                            clo.fetch_add(1, Ordering::SeqCst);
                            return;
                        }
                        assert_eq!(h[0], FCGI_VERSION);
                        let len = usize::from(h[4]) << 8 | usize::from(h[5]);
                        let mut content = vec![0u8; len + usize::from(h[6])];
                        c.read_exact(&mut content).await.unwrap();
                        content.truncate(len);
                        match h[1] {
                            FCGI_BEGIN_REQUEST => {
                                id = u16::from_be_bytes([h[2], h[3]]);
                                ids.lock().unwrap().push(id);
                                flags.lock().unwrap().push(content[2]);
                            }
                            FCGI_PARAMS => params.extend(content),
                            FCGI_STDIN if len == 0 => break,
                            FCGI_STDIN => stdin.extend(content),
                            t => panic!("record type {t}"),
                        }
                    }
                    tx.send((params, stdin.clone())).unwrap();
                    let mut out: Vec<u8> = Vec::new();
                    send_record(
                        &mut out,
                        None,
                        reply_id(FCGI_STDERR, id),
                        FCGI_STDERR,
                        b"PHP notice",
                    )
                    .await
                    .unwrap();
                    let mut stdout = b"Status: 201 Created\r\nX-Echo: yes\r\n\r\n".to_vec();
                    stdout.extend_from_slice(&stdin);
                    send_record(
                        &mut out,
                        None,
                        reply_id(FCGI_STDOUT, id),
                        FCGI_STDOUT,
                        &stdout,
                    )
                    .await
                    .unwrap();
                    send_empty_record(&mut out, None, reply_id(FCGI_STDOUT, id), FCGI_STDOUT)
                        .await
                        .unwrap();
                    send_record(
                        &mut out,
                        None,
                        reply_id(FCGI_END_REQUEST, id),
                        FCGI_END_REQUEST,
                        &[0; 8],
                    )
                    .await
                    .unwrap();
                    if smuggle {
                        let late = b"Status: 200 OK\r\n\r\nsmuggled";
                        send_record(&mut out, None, 1, FCGI_STDOUT, late)
                            .await
                            .unwrap();
                        send_record(&mut out, None, 1, FCGI_END_REQUEST, &[0; 8])
                            .await
                            .unwrap();
                    }
                    let _ = c.write_all(&out).await;
                }
            });
        }
    });
    FakeFpm {
        addr,
        accepted,
        closed,
        begin_flags,
        begin_ids,
        requests,
    }
}

/// Waits until the counter reaches `want` (or five seconds pass).
async fn wait_for(n: &AtomicU64, want: u64) {
    let end = Instant::now() + Duration::from_secs(5);
    while n.load(Ordering::SeqCst) < want && Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

fn decode_params(mut b: &[u8]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    let len = |b: &mut &[u8]| -> usize {
        if b[0] < 128 {
            let n = usize::from(b[0]);
            *b = &b[1..];
            n
        } else {
            let n = (u32::from_be_bytes([b[0], b[1], b[2], b[3]]) & 0x7fff_ffff) as usize;
            *b = &b[4..];
            n
        }
    };
    while !b.is_empty() {
        let (kl, vl) = (len(&mut b), len(&mut b));
        out.push((b[..kl].to_vec(), b[kl..kl + vl].to_vec()));
        b = &b[kl + vl..];
    }
    out
}

#[tokio::test]
async fn do_request_against_fake_responder() {
    let mut fpm = fake_responder(|_, _| FCGI_REQUEST_ID).await;
    let pool = parse_upstream_spec(
        &format!("fcgi://{}", fpm.addr),
        "/srv",
        "",
        false,
        4,
        FastCgiDeadlines::default(),
    )
    .unwrap();
    let body = vec![b'x'; 70_000];
    let headers = lines(&[
        ("Content-Type", "text/plain"),
        ("X-Forwarded-For", "1.2.3.4"),
    ]);
    let resp = pool
        .send_request(
            b"POST",
            b"/up.php?a=1",
            None,
            b"site",
            b"203.0.113.9",
            &headers,
            &body,
            |_| true,
        )
        .await
        .unwrap();
    assert_eq!(resp.status, 201);
    assert_eq!(
        resp.headers,
        vec![(b"X-Echo".to_vec(), vec![b"yes".to_vec()])]
    );
    assert_eq!(resp.body, body);
    let (params, stdin) = fpm.requests.recv().await.unwrap();
    assert_eq!(stdin, body);
    let m = as_map(&decode_params(&params));
    assert_eq!(m["SCRIPT_FILENAME"], "/srv/up.php");
    assert_eq!(m["CONTENT_LENGTH"], "70000");
    assert_eq!(m["CONTENT_TYPE"], "text/plain");
    assert_eq!(m["HTTP_X_FORWARDED_FOR"], "1.2.3.4");
    assert_eq!(m["REMOTE_ADDR"], "203.0.113.9");
    assert_eq!(pool.open_connection_count(), 0);
}

#[tokio::test]
async fn each_request_gets_its_own_connection_and_flags_zero() {
    let fpm = fake_responder(|_, _| FCGI_REQUEST_ID).await;
    let pool =
        FastCgiConnectionPool::new("tcp", &fpm.addr.to_string(), 4, FastCgiDeadlines::default());
    for _ in 0..2 {
        let resp = pool
            .send_request(
                b"GET",
                b"/",
                None,
                b"site",
                b"203.0.113.9",
                &[],
                b"",
                |_| true,
            )
            .await
            .unwrap();
        assert_eq!(resp.status, 201);
    }
    assert_eq!(
        fpm.accepted.load(Ordering::SeqCst),
        2,
        "two requests, two connections"
    );
    assert_eq!(
        *fpm.begin_flags.lock().unwrap(),
        [0, 0],
        "FCGI_BEGIN_REQUEST flags"
    );
    assert_eq!(
        *fpm.begin_ids.lock().unwrap(),
        [FCGI_REQUEST_ID; 2],
        "without keep_conn every request is request 1"
    );
    wait_for(&fpm.closed, 2).await;
    assert_eq!(
        fpm.closed.load(Ordering::SeqCst),
        2,
        "the client closes each connection after its reply"
    );
    assert_eq!(pool.open_connection_count(), 0);
}

/// A reply record for another request fails the request, whichever record it is, and the
/// connection is closed.
#[tokio::test]
async fn a_record_for_another_request_fails_the_request() {
    for (record, other) in [(FCGI_STDERR, 2), (FCGI_STDOUT, 0), (FCGI_END_REQUEST, 7)] {
        let fpm =
            fake_responder(move |t, _| if t == record { other } else { FCGI_REQUEST_ID }).await;
        let pool = FastCgiConnectionPool::new(
            "tcp",
            &fpm.addr.to_string(),
            2,
            FastCgiDeadlines::default(),
        );
        let err = pool
            .send_request(b"GET", b"/", None, b"h", b"r", &[], b"", |_| true)
            .await
            .unwrap_err();
        assert_eq!(
            err,
            format!("fcgi: reply record for request {other}, expected 1"),
            "record type {record}"
        );
        assert_eq!(pool.open_connection_count(), 0, "record type {record}");
        wait_for(&fpm.closed, 1).await;
        assert_eq!(
            fpm.closed.load(Ordering::SeqCst),
            1,
            "connection left open, record type {record}"
        );
    }
}

/// A pool with `keep_conn` in front of `fpm`.
fn kept_upstream(fpm: &FakeFpm) -> Arc<FastCgiConnectionPool> {
    parse_upstream_spec(
        &format!("fcgi://{}", fpm.addr),
        "/srv",
        "",
        true,
        4,
        FastCgiDeadlines::default(),
    )
    .unwrap()
}

/// One GET through `pool`.
async fn get_once(pool: &Arc<FastCgiConnectionPool>) -> Result<FastCgiReply, String> {
    pool.send_request(
        b"GET",
        b"/",
        None,
        b"site",
        b"203.0.113.9",
        &[],
        b"",
        |_| true,
    )
    .await
}

#[tokio::test]
async fn a_kept_connection_is_reused_and_every_request_has_its_own_random_id() {
    let fpm = fake_responder(|_, id| id).await;
    let pool = kept_upstream(&fpm);
    let body = vec![b'x'; 70_000];
    let first = pool
        .send_request(
            b"POST",
            b"/up.php",
            None,
            b"site",
            b"203.0.113.9",
            &[],
            &body,
            |_| true,
        )
        .await
        .unwrap();
    assert_eq!((first.status, first.body), (201, body));
    for _ in 0..7 {
        assert_eq!(get_once(&pool).await.unwrap().status, 201);
    }
    assert_eq!(
        fpm.accepted.load(Ordering::SeqCst),
        1,
        "FCGI_KEEP_CONN connection not reused"
    );
    assert_eq!(*fpm.begin_flags.lock().unwrap(), [FCGI_KEEP_CONN; 8]);
    let ids = fpm.begin_ids.lock().unwrap().clone();
    assert!(ids.iter().all(|&id| id != 0), "{ids:?}");
    assert!(
        ids.iter().any(|&id| id != ids[0]),
        "the request id never changed: {ids:?}"
    );
    assert_eq!((pool.open_connection_count(), pool.idle_count()), (1, 1));
    assert_eq!(fpm.closed.load(Ordering::SeqCst), 0);
    pool.close();
    wait_for(&fpm.closed, 1).await;
    assert_eq!(
        fpm.closed.load(Ordering::SeqCst),
        1,
        "close() left the idle connection open"
    );
    assert_eq!(pool.open_connection_count(), 0);
}

/// A kept connection that has input left after the reply is closed instead of pooled, so the next
/// request cannot read a reply that belongs to a request the application never got from the client.
#[tokio::test]
async fn a_kept_connection_with_unread_input_is_closed_not_pooled() {
    let fpm = fake_responder_with(true, |_, id| id).await;
    let pool = kept_upstream(&fpm);
    let first = get_once(&pool).await.unwrap();
    assert_eq!((first.status, first.body.len()), (201, 0));
    assert_eq!(
        (pool.open_connection_count(), pool.idle_count()),
        (0, 0),
        "a connection with input waiting is closed, not pooled"
    );
    let second = get_once(&pool).await.unwrap();
    assert_eq!((second.status, second.body.len()), (201, 0));
    assert_eq!(fpm.accepted.load(Ordering::SeqCst), 2);
}

/// A reply record with another request id fails the request, whichever record it is, and the kept
/// connection is closed.
#[tokio::test]
async fn a_reply_for_another_request_id_fails_a_kept_connection() {
    for record in [FCGI_STDERR, FCGI_STDOUT, FCGI_END_REQUEST] {
        let fpm =
            fake_responder(move |t, id| if t == record { id.wrapping_add(1) } else { id }).await;
        let pool = kept_upstream(&fpm);
        let err = get_once(&pool).await.unwrap_err();
        let id = fpm.begin_ids.lock().unwrap()[0];
        assert_eq!(
            err,
            format!(
                "fcgi: reply record for request {}, expected {id}",
                id.wrapping_add(1)
            ),
            "record type {record}"
        );
        assert_eq!((pool.open_connection_count(), pool.idle_count()), (0, 0));
        wait_for(&fpm.closed, 1).await;
        assert_eq!(
            fpm.closed.load(Ordering::SeqCst),
            1,
            "connection left open, record type {record}"
        );
    }
}

/// Waits until the oldest idle connection of `pool` has input to read.
async fn wait_for_input(pool: &FastCgiConnectionPool) {
    let t = Instant::now();
    while !pool.lock().idle[0].has_unread_input() {
        assert!(t.elapsed() < Duration::from_secs(2), "no input arrived");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

#[tokio::test]
async fn an_idle_connection_that_got_input_or_was_closed_is_not_reused() {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut pool = FastCgiConnectionPool::new(
        "tcp",
        &ln.local_addr().unwrap().to_string(),
        4,
        FastCgiDeadlines::default(),
    );
    Arc::get_mut(&mut pool).unwrap().keep_conn = true;
    let c = pool.get().await.unwrap();
    let (mut peer, _) = ln.accept().await.unwrap();
    let first = c.id;
    pool.put(c);
    assert_eq!(pool.idle_count(), 1, "a connection with no input is pooled");
    peer.write_all(b"x").await.unwrap();
    wait_for_input(&pool).await;
    let c = pool.get().await.unwrap();
    assert_ne!(c.id, first, "a connection with input was reused");
    assert_eq!(pool.open_connection_count(), 1);

    let (peer, _) = ln.accept().await.unwrap();
    let second = c.id;
    pool.put(c);
    drop(peer);
    wait_for_input(&pool).await;
    let c = pool.get().await.unwrap();
    assert_ne!(c.id, second, "a connection the peer closed was reused");
    assert_eq!(pool.open_connection_count(), 1);
    drop(c);
}

/// A task that spent its budget on ready reads polls every tokio stream as Pending. The check for
/// waiting input must not read that as "no input".
#[tokio::test]
async fn input_is_seen_after_the_task_budget_is_spent() {
    let (near, mut far) = tokio::io::duplex(64);
    let near = Mutex::new(Some(near));
    let mut pool = FastCgiConnectionPool::new("tcp", "fake-addr", 4, FastCgiDeadlines::default())
        .with_dial(move || {
            let stream = near.lock().unwrap().take().expect("dialled once");
            Box::pin(async move { Ok(Box::new(stream) as Box<dyn FcgiStream>) })
        });
    Arc::get_mut(&mut pool).unwrap().keep_conn = true;
    let conn = pool.get().await.unwrap();
    far.write_all(b"x").await.unwrap();
    let mut conn = Some(conn);
    std::future::poll_fn(|cx| {
        let mut source = tokio::io::repeat(0);
        let mut byte = [0u8; 1];
        for _ in 0..1000 {
            let _ = Pin::new(&mut source).poll_read(cx, &mut ReadBuf::new(&mut byte));
        }
        assert!(
            !tokio::task::coop::has_budget_remaining(),
            "the task budget was not spent"
        );
        pool.put(conn.take().unwrap());
        Poll::Ready(())
    })
    .await;
    assert_eq!(pool.idle_count(), 0, "a connection with input was pooled");
}

#[tokio::test]
async fn read_timeout_and_dial_error() {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        let (_c, _) = ln.accept().await.unwrap();
        tokio::time::sleep(Duration::from_secs(5)).await;
    });
    let pool = FastCgiConnectionPool::new(
        "tcp",
        &addr.to_string(),
        2,
        FastCgiDeadlines {
            read: Duration::from_millis(100),
            ..Default::default()
        },
    );
    let err = pool
        .send_request(b"GET", b"/", None, b"h", b"r", &[], b"", |_| true)
        .await
        .unwrap_err();
    assert_eq!(err, "fcgi: read header: timed out");
    assert_eq!(
        pool.open_connection_count(),
        0,
        "a failed connection keeps no slot"
    );
    let dead = FastCgiConnectionPool::new(
        "unix",
        "/nonexistent/php.sock",
        2,
        FastCgiDeadlines::default(),
    );
    let err = dead
        .send_request(b"GET", b"/", None, b"h", b"r", &[], b"", |_| true)
        .await
        .unwrap_err();
    assert!(
        err.starts_with("fcgi dial unix:/nonexistent/php.sock: "),
        "{err}"
    );
    assert_eq!(dead.open_connection_count(), 0);
}

// ---- replies longer than the caller holds ----

/// What the replies below are held up to.
const WHOLE: usize = 100_000;
const HEAD: &str = "Content-Type: application/zip\r\n\r\n";

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

/// The records of one reply to request `id`: `stdout` in records of an odd length, so that they
/// are padded, each behind a STDERR record, and END_REQUEST with `end` as its protocol status
/// (`None`: the reply stops without one).
async fn records(id: u16, stdout: &[u8], end: Option<u8>) -> Vec<u8> {
    let mut out = Vec::new();
    for part in stdout.chunks(30_001) {
        send_record(&mut out, None, id, FCGI_STDERR, b"PHP notice")
            .await
            .unwrap();
        send_record(&mut out, None, id, FCGI_STDOUT, part)
            .await
            .unwrap();
    }
    if let Some(status) = end {
        let body = [0, 0, 0, 0, status, 0, 0, 0];
        send_record(&mut out, None, id, FCGI_END_REQUEST, &body)
            .await
            .unwrap();
    }
    out
}

/// Answers every request with [`records`] of `stdout` and `end`. A connection stays open until
/// the client closes it, which `closed` counts; one whose reply has no END_REQUEST is closed at
/// once.
async fn replying(stdout: Vec<u8>, end: Option<u8>) -> (std::net::SocketAddr, Arc<AtomicU64>) {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    let closed: Arc<AtomicU64> = Arc::default();
    let clo = closed.clone();
    tokio::spawn(async move {
        loop {
            let (mut c, _) = ln.accept().await.unwrap();
            let (stdout, clo) = (stdout.clone(), clo.clone());
            tokio::spawn(async move {
                let mut id = 0;
                loop {
                    let mut h = [0u8; 8];
                    if c.read_exact(&mut h).await.is_err() {
                        clo.fetch_add(1, Ordering::SeqCst);
                        return;
                    }
                    let len = usize::from(h[4]) << 8 | usize::from(h[5]);
                    let mut content = vec![0u8; len + usize::from(h[6])];
                    c.read_exact(&mut content).await.unwrap();
                    match h[1] {
                        FCGI_BEGIN_REQUEST => id = u16::from_be_bytes([h[2], h[3]]),
                        FCGI_STDIN if len == 0 => {
                            let sent = c.write_all(&records(id, &stdout, end).await).await;
                            if sent.is_err() || end.is_none() {
                                return;
                            }
                        }
                        _ => {}
                    }
                }
            });
        }
    });
    (addr, closed)
}

async fn long_reply(
    stdout: Vec<u8>,
    end: Option<u8>,
    method: &[u8],
) -> (
    Arc<FastCgiConnectionPool>,
    Arc<AtomicU64>,
    Result<FastCgiReply, String>,
) {
    let (addr, closed) = replying(stdout, end).await;
    let pool = parse_upstream_spec(
        &format!("fcgi://{addr}"),
        "/srv",
        "",
        true,
        1,
        FastCgiDeadlines::default(),
    )
    .unwrap();
    let reply = pool
        .send_request(method, b"/", None, b"h", b"r", &[], b"", |n| n <= WHOLE)
        .await;
    (pool, closed, reply)
}

/// The body and how it ended.
async fn drain(mut rest: FastCgiBody) -> (Vec<u8>, Result<(), String>) {
    let mut body = Vec::new();
    loop {
        match rest.next().await {
            Ok(Some(piece)) => body.extend_from_slice(&piece),
            Ok(None) => return (body, Ok(())),
            Err(e) => return (body, Err(e)),
        }
    }
}

#[tokio::test]
async fn a_body_at_the_limit_is_held_whole_and_a_longer_one_comes_in_pieces() {
    for len in [WHOLE, WHOLE + 1, 4 * WHOLE] {
        let stdout = [HEAD.as_bytes(), &pattern(len)].concat();
        let (pool, _closed, reply) = long_reply(stdout, Some(0), b"GET").await;
        let mut reply = reply.unwrap();
        assert_eq!(reply.headers[0].1, [b"application/zip".to_vec()]);
        let body = match reply.rest.take() {
            None => {
                assert_eq!(len, WHOLE, "held whole");
                reply.body
            }
            Some(rest) => {
                assert!(len > WHOLE, "held in pieces at {len}");
                assert_eq!((reply.body.len(), rest.length()), (0, None));
                // The connection is the body's until the reply ends.
                assert_eq!((pool.open_connection_count(), pool.idle_count()), (1, 0));
                let (body, end) = drain(rest).await;
                end.unwrap();
                body
            }
        };
        assert!(body == pattern(len), "{len}: {} bytes differ", body.len());
        assert_eq!(pool.idle_count(), 1, "{len}: the connection is kept");
    }
}

#[tokio::test]
async fn a_declared_length_is_the_length_of_the_body() {
    let head = |n: usize| format!("Content-length: {n}\r\n\r\n").into_bytes();
    let len = 3 * WHOLE;
    // Said and sent; said and more sent; said and less sent.
    for sent in [len, len + 10, len - 10] {
        let stdout = [head(len), pattern(sent)].concat();
        let (pool, closed, reply) = long_reply(stdout, Some(0), b"GET").await;
        let rest = reply.unwrap().rest.expect("longer than is held");
        assert_eq!(rest.length(), Some(len as u64));
        let (body, end) = drain(rest).await;
        assert!(body == pattern(len.min(sent)), "{sent}: {}", body.len());
        if sent < len {
            assert_eq!(
                end.unwrap_err(),
                "fcgi: the reply ended 10 bytes short of its Content-Length"
            );
            wait_for(&closed, 1).await;
            assert_eq!((pool.open_connection_count(), pool.idle_count()), (0, 0));
        } else {
            end.unwrap();
            assert_eq!(pool.idle_count(), 1, "{sent}");
        }
    }
    // A length within the limit says nothing about a longer body: it goes out without one.
    let stdout = [head(10), pattern(len)].concat();
    let (_pool, _closed, reply) = long_reply(stdout, Some(0), b"GET").await;
    let rest = reply.unwrap().rest.unwrap();
    assert_eq!(rest.length(), None);
    assert!(drain(rest).await.0 == pattern(len));
}

#[tokio::test]
async fn a_reply_that_is_cut_or_not_completed_is_an_error_and_its_connection_closes() {
    let stdout = [HEAD.as_bytes(), &pattern(3 * WHOLE)].concat();
    for (end, want) in [
        (None, "fcgi: read header: unexpected EOF"),
        (Some(2), "fcgi: request not completed, protocol status 2"),
    ] {
        let (pool, _closed, reply) = long_reply(stdout.clone(), end, b"GET").await;
        let (_, ended) = drain(reply.unwrap().rest.unwrap()).await;
        assert_eq!(ended.unwrap_err(), want);
        assert_eq!((pool.open_connection_count(), pool.idle_count()), (0, 0));
    }
    // The same for a reply that is held whole.
    let (pool, _closed, reply) = long_reply(HEAD.into(), Some(2), b"GET").await;
    assert_eq!(
        reply.unwrap_err(),
        "fcgi: request not completed, protocol status 2"
    );
    assert_eq!((pool.open_connection_count(), pool.idle_count()), (0, 0));
}

#[tokio::test]
async fn a_body_dropped_before_its_end_closes_the_connection() {
    let stdout = [HEAD.as_bytes(), &pattern(20 * WHOLE)].concat();
    let (pool, closed, reply) = long_reply(stdout, Some(0), b"GET").await;
    let mut rest = reply.unwrap().rest.unwrap();
    assert!(rest.next().await.unwrap().is_some());
    drop(rest);
    wait_for(&closed, 1).await;
    assert_eq!(closed.load(Ordering::SeqCst), 1);
    assert_eq!((pool.open_connection_count(), pool.idle_count()), (0, 0));
}

/// An answer that sends no body has none to hand out in pieces.
#[tokio::test]
async fn head_and_304_answers_are_held_whole() {
    let long = pattern(2 * WHOLE);
    for (method, head) in [
        (&b"HEAD"[..], HEAD),
        (&b"GET"[..], "Status: 304 Not Modified\r\n\r\n"),
    ] {
        let stdout = [head.as_bytes(), &long].concat();
        let (_pool, _closed, reply) = long_reply(stdout, Some(0), method).await;
        let reply = reply.unwrap();
        assert!(reply.rest.is_none() && reply.body == long);
    }
}
