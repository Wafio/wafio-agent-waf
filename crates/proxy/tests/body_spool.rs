//! Request bodies past the memory threshold go to temporary files: the same verdicts, the same
//! bytes at the application, nothing left behind, and `503` past the disk limit.

mod common;

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::*;
use tokio::io::AsyncWriteExt;
use wafio_agent_pages::field_paths::{RequestFieldRule, transform_request_body};
use wafio_proxy::{AppSpec, BodySpool, Proxy, ProxyOptions};

const KIB: usize = 1 << 10;
/// Longer than what one body keeps in memory here, and than one piece of a file.
const LONG: usize = 300 * KIB;
const MARKER: &str = "wafio-test-sql";
const KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

struct Dir(PathBuf);

impl Dir {
    fn new(name: &str) -> Dir {
        let path = std::env::temp_dir().join(format!("body-spool-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).unwrap();
        Dir(path)
    }

    fn names(&self) -> usize {
        std::fs::read_dir(&self.0).unwrap().count()
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn files_in(dir: &Dir) -> BodySpool {
    let mut spool = BodySpool::new(dir.0.clone());
    spool.memory_per_body = 8 * KIB;
    spool.resident_bytes = 0;
    spool
}

/// Serves `apps` with the fake engine; returns the address of the first.
fn serve(apps: Vec<AppSpec>, spool: Option<BodySpool>) -> (Harness, SocketAddr) {
    wafio_engine_fake::install();
    let events: Events = Arc::default();
    let seen = events.clone();
    let mut opts = ProxyOptions::new(Arc::new(move |e| seen.lock().unwrap().push(e)));
    opts.body_spool = spool;
    let proxy = Proxy::new(opts);
    let addr = format!("127.0.0.1:{}", apps[0].listen_port)
        .parse()
        .unwrap();
    proxy.apply(apps).unwrap();
    (Harness { proxy, events }, addr)
}

fn spooled_app(upstream: &str, rules: &str) -> AppSpec {
    let mut a = app("a1", free_port(), upstream);
    a.analysis = analysis_setup(rules);
    a
}

/// `n` letters that differ from place to place, so a lost or repeated piece shows.
fn letters(n: usize) -> Vec<u8> {
    (0..n).map(|i| b'a' + (i / 7 % 26) as u8).collect()
}

fn chunked(path: &str, ct: &str, body: &[u8]) -> Vec<u8> {
    let mut r = format!(
        "POST {path} HTTP/1.1\r\nHost: app.test\r\nContent-Type: {ct}\r\nTransfer-Encoding: chunked\r\n\r\n"
    )
    .into_bytes();
    for part in body.chunks(5000) {
        r.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
        r.extend_from_slice(part);
        r.extend_from_slice(b"\r\n");
    }
    r.extend_from_slice(b"0\r\n\r\n");
    r
}

#[tokio::test]
async fn a_long_body_reaches_the_application_whole_and_leaves_nothing() {
    let dir = Dir::new("whole");
    let up = http_upstream().await;
    let (_h, addr) = serve(
        vec![spooled_app(&format!("http://{}", up.addr), "{}")],
        Some(files_in(&dir)),
    );
    let body = letters(LONG);
    let mut c = Client::connect(addr).await.unwrap();
    for raw in [
        post("/u", "text/plain", &body),
        chunked("/u", "text/plain", &body),
    ] {
        assert_eq!(c.send(&raw).await.unwrap().status, 200);
        let seen = up.last();
        assert!(seen.body == body, "{} bytes", seen.body.len());
        assert_eq!(
            seen.header("content-length"),
            Some(LONG.to_string().as_str())
        );
    }
    // What follows a long body on the connection is the next request and nothing of the body.
    let both = [post("/first", "text/plain", &body), get("/next")].concat();
    c.0.get_mut().write_all(&both).await.unwrap();
    for _ in 0..2 {
        assert_eq!(read_reply(&mut c.0).await.unwrap().status, 200);
    }
    assert_eq!(up.count(), 4);
    assert_eq!(up.last().line, "GET /next HTTP/1.1");
    assert_eq!(dir.names(), 0);
}

#[tokio::test]
async fn a_long_body_reaches_a_fastcgi_application_whole() {
    let dir = Dir::new("fcgi");
    let (fcgi, fake) = fake_fcgi().await;
    let mut a = spooled_app(&format!("fcgi://{fcgi}"), "{}");
    a.fcgi_doc_root = "/srv".into();
    a.fcgi_index = "index.php".into();
    let (_h, addr) = serve(vec![a], Some(files_in(&dir)));
    let body = letters(LONG);
    let resp = one(addr, &post("/u.php", "text/plain", &body)).await;
    assert_eq!(resp.status, 201);
    assert!(resp.body == body, "{} bytes", resp.body.len());
    let params = fake.params.lock().unwrap().last().cloned().unwrap();
    assert_eq!(params["CONTENT_LENGTH"], LONG.to_string());
}

/// The status and what the event says of one upload.
async fn verdict(
    spool: Option<BodySpool>,
    ct: &str,
    body: &[u8],
    in_chunks: bool,
    limit: &str,
) -> (u16, String) {
    let up = http_upstream().await;
    let rules = &format!(r#"{{"request_body_limit":"{limit}"}}"#);
    let (h, addr) = serve(
        vec![spooled_app(&format!("http://{}", up.addr), rules)],
        spool,
    );
    let raw = if in_chunks {
        chunked("/u", ct, body)
    } else {
        post("/u", ct, body)
    };
    let status = one(addr, &raw).await.status;
    settle().await;
    let e = h.events().last().map_or_else(String::new, |e| {
        format!(
            "{} {:?} {} {} {} {}",
            s(&e.action),
            e.categories,
            s(&e.match_source),
            e.body_size,
            s(&e.coverage),
            String::from_utf8_lossy(&e.body_preview),
        )
    });
    assert_eq!(up.count(), usize::from(status == 200), "{ct}");
    (status, e)
}

#[tokio::test]
async fn a_body_in_a_file_gets_the_verdict_of_a_body_in_memory() {
    let dir = Dir::new("same");
    let pad = String::from_utf8(letters(LONG)).unwrap();
    let cases = [
        (
            "application/x-www-form-urlencoded",
            format!("a={pad}&q={MARKER}"),
            403,
        ),
        (
            "application/json",
            format!(r#"{{"a":"{pad}","q":"{MARKER}"}}"#),
            403,
        ),
        (
            "multipart/form-data; boundary=XX",
            format!(
                "--XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\n\r\n{pad}\r\n\
                 --XX\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n{MARKER}\r\n--XX--\r\n"
            ),
            403,
        ),
        ("text/plain", pad.clone(), 200),
    ];
    for (ct, body, want) in cases {
        for in_chunks in [false, true] {
            let memory = verdict(None, ct, body.as_bytes(), in_chunks, "64M").await;
            let spool = Some(files_in(&dir));
            let file = verdict(spool, ct, body.as_bytes(), in_chunks, "64M").await;
            assert_eq!(memory.0, want, "{ct}: {}", memory.1);
            assert_eq!(file, memory, "{ct} chunked={in_chunks}");
        }
    }
    // A chunked body passes the policy limit after its start went to the file: the refusal
    // records that start.
    let memory = verdict(None, "text/plain", pad.as_bytes(), true, "100K").await;
    let spool = Some(files_in(&dir));
    let file = verdict(spool, "text/plain", pad.as_bytes(), true, "100K").await;
    assert!(
        memory.0 == 403 && memory.1.contains("aaaaaaab"),
        "{}",
        memory.1
    );
    assert_eq!(file, memory);
    assert_eq!(dir.names(), 0);
}

#[tokio::test]
async fn past_the_disk_limit_is_503_and_the_next_body_is_served() {
    let dir = Dir::new("limit");
    let up = http_upstream().await;
    let mut spool = files_in(&dir);
    spool.disk_bytes = 100 * KIB as u64;
    let (_h, addr) = serve(
        vec![spooled_app(&format!("http://{}", up.addr), "{}")],
        Some(spool),
    );
    for raw in [
        post("/u", "text/plain", &letters(LONG)),
        chunked("/u", "text/plain", &letters(LONG)),
    ] {
        let mut c = Client::connect(addr).await.unwrap();
        let resp = c.send(&raw).await.unwrap();
        assert_eq!(
            (resp.status, resp.header("connection")),
            (503, Some("close"))
        );
    }
    assert_eq!(up.count(), 0);
    // What the refused bodies took of the limit is free again.
    for _ in 0..2 {
        let resp = one(addr, &post("/u", "text/plain", &letters(90 * KIB))).await;
        assert_eq!(resp.status, 200);
    }
    assert_eq!(dir.names(), 0);
}

#[tokio::test]
async fn without_its_directory_only_short_bodies_pass() {
    let up = http_upstream().await;
    let mut spool = BodySpool::new("/nonexistent/body-spool".into());
    spool.memory_per_body = 8 * KIB;
    spool.resident_bytes = 0;
    let (_h, addr) = serve(
        vec![spooled_app(&format!("http://{}", up.addr), "{}")],
        Some(spool),
    );
    let long = one(addr, &post("/u", "text/plain", &letters(LONG))).await;
    assert_eq!(long.status, 503);
    let short = one(addr, &post("/u", "text/plain", &letters(4 * KIB))).await;
    assert_eq!(short.status, 200);
}

/// Without a directory a long body passes only while it fits the room for long bodies in memory,
/// which it gives back when it is done.
#[tokio::test]
async fn a_long_body_stays_in_memory_while_there_is_room_for_it() {
    let up = http_upstream().await;
    let mut spool = BodySpool::new("/nonexistent/body-spool".into());
    spool.memory_per_body = 8 * KIB;
    spool.resident_bytes = LONG + LONG / 2;
    let (_h, addr) = serve(
        vec![spooled_app(&format!("http://{}", up.addr), "{}")],
        Some(spool),
    );
    let raw = post("/u", "text/plain", &letters(LONG));
    let (start, end) = raw.split_at(raw.len() - 1);
    let mut first = Client::connect(addr).await.unwrap();
    first.0.get_mut().write_all(start).await.unwrap();
    settle().await;
    assert_eq!(one(addr, &raw).await.status, 503);
    assert_eq!(first.send(end).await.unwrap().status, 200);
    assert_eq!(one(addr, &raw).await.status, 200);
}

#[tokio::test]
async fn a_body_a_rule_decrypts_reaches_the_application_as_plaintext() {
    let dir = Dir::new("rewrite");
    let up = http_upstream().await;
    let rules = format!(
        r#"{{"path_exceptions":[{{"path":"/pay","match":"prefix",
        "field_rules":[{{"field":"card","action":"decrypt_aes","aes_key":"{KEY}"}}]}}]}}"#
    );
    let (_h, addr) = serve(
        vec![spooled_app(&format!("http://{}", up.addr), &rules)],
        Some(files_in(&dir)),
    );
    let pad = String::from_utf8(letters(LONG)).unwrap();
    let plain = format!(r#"{{"card":"4111111111111111","pad":"{pad}"}}"#);
    let encrypt = RequestFieldRule {
        field: "card".into(),
        action: "encrypt_aes".into(),
        cipher_key_hex: KEY.into(),
        ..Default::default()
    };
    let (coded, _) = transform_request_body(plain.as_bytes(), b"", "json", &[encrypt]);
    assert!(coded != plain.as_bytes(), "the field is coded");
    let resp = one(addr, &post("/pay", "application/json", &coded)).await;
    assert_eq!(resp.status, 200);
    assert!(
        up.last().body == plain.as_bytes(),
        "{}",
        up.last().body.len()
    );
}

#[tokio::test]
async fn an_app_can_keep_its_bodies_off_the_disk() {
    // A spool that refuses every write: a body that goes to a file gets 503.
    let dir = Dir::new("off");
    let mut spool = files_in(&dir);
    spool.disk_bytes = 0;
    let up = http_upstream().await;
    let body = letters(LONG);
    for (config, want) in [("{}", 503), (r#"{"body_spool":false}"#, 200)] {
        let mut a = spooled_app(&format!("http://{}", up.addr), "{}");
        a.proxy_config = config.as_bytes().to_vec();
        let (_h, addr) = serve(vec![a], Some(spool.clone()));
        for raw in [
            post("/u", "text/plain", &body),
            chunked("/u", "text/plain", &body),
        ] {
            assert_eq!(one(addr, &raw).await.status, want, "{config}");
        }
    }
    assert_eq!(up.count(), 2);
    assert!(up.last().body == body);
}

#[tokio::test]
async fn the_pages_of_a_very_long_body_are_given_back() {
    static RAN: AtomicUsize = AtomicUsize::new(0);
    let _ = wafio_proxy::AFTER_LONG_BODY.set(|| {
        RAN.fetch_add(1, Ordering::Relaxed);
    });
    let up = http_upstream().await;
    let (_h, addr) = serve(
        vec![spooled_app(&format!("http://{}", up.addr), "{}")],
        None,
    );
    // The other bodies of these tests are shorter, so only this test can run it.
    for (len, want) in [(LONG, 0), (17 << 20, 1)] {
        let resp = one(addr, &post("/u", "application/octet-stream", &vec![0; len])).await;
        assert_eq!(
            (resp.status, RAN.load(Ordering::Relaxed)),
            (200, want),
            "{len}"
        );
    }
}
