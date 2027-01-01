//! Request bodies past the memory threshold go to temporary files: the same verdicts, the same
//! bytes at the application and nothing left behind. Where a file cannot be written, the body
//! stays in memory.

mod common;

use std::fs::File;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::*;
use nix::libc;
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

/// What `BodySpool::free_space` says of a file system with no room left.
fn full(_: &File) -> io::Result<(u64, u64)> {
    Ok((0, 100 << 30))
}

/// Room for the first write of a file, none for the next: the file system turns full or
/// read-only while a body arrives.
fn turns_full(file: &File) -> io::Result<(u64, u64)> {
    let free = if file.metadata()?.len() == 0 { 50 } else { 0 };
    Ok((free << 30, 100 << 30))
}

fn turns_read_only(file: &File) -> io::Result<(u64, u64)> {
    if file.metadata()?.len() > 0 {
        return Err(io::Error::from_raw_os_error(libc::EROFS));
    }
    turns_full(file)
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
            let mut spool = files_in(&dir);
            spool.free_space = turns_full;
            let back = verdict(Some(spool), ct, body.as_bytes(), in_chunks, "64M").await;
            assert_eq!(back, memory, "{ct} chunked={in_chunks}, full half way");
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

/// Files only save memory. Whatever keeps one from being written, the body is served from memory,
/// as without files: before its first byte and half way through.
#[tokio::test]
async fn a_body_no_file_takes_stays_in_memory() {
    let dir = Dir::new("kept");
    let up = http_upstream().await;
    let body = letters(LONG);
    let mut cases = vec![];
    let mut small = files_in(&dir);
    small.disk_bytes = 100 * KIB as u64;
    cases.push(("past the limit of the files", small));
    cases.push((
        "no directory",
        BodySpool {
            dir: "/nonexistent/body-spool".into(),
            ..files_in(&dir)
        },
    ));
    for (name, free_space) in [
        ("no free space", full as fn(&File) -> io::Result<(u64, u64)>),
        ("full half way", turns_full),
        ("read-only half way", turns_read_only),
    ] {
        cases.push((
            name,
            BodySpool {
                free_space,
                ..files_in(&dir)
            },
        ));
    }
    for (name, spool) in cases {
        let (_h, addr) = serve(
            vec![spooled_app(&format!("http://{}", up.addr), "{}")],
            Some(spool),
        );
        let mut c = Client::connect(addr).await.unwrap();
        for raw in [
            post("/u", "text/plain", &body),
            chunked("/u", "text/plain", &body),
        ] {
            assert_eq!(c.send(&raw).await.unwrap().status, 200, "{name}");
            assert!(up.last().body == body, "{name}: {}", up.last().body.len());
        }
    }
    assert_eq!(dir.names(), 0);
}

static WRITES: AtomicUsize = AtomicUsize::new(0);

fn counted(_: &File) -> io::Result<(u64, u64)> {
    WRITES.fetch_add(1, Ordering::Relaxed);
    Ok((50 << 30, 100 << 30))
}

/// The room for long bodies in memory goes to bodies that arrive, not to heads, and is given back
/// when its body is done. Which bodies went to a file shows in the writes, which one test counts.
#[tokio::test]
async fn the_room_for_long_bodies_is_taken_by_their_bytes() {
    let dir = Dir::new("room");
    let up = http_upstream().await;
    let mut spool = files_in(&dir);
    spool.free_space = counted;
    spool.resident_bytes = LONG + LONG / 2;
    let (_h, addr) = serve(
        vec![spooled_app(&format!("http://{}", up.addr), "{}")],
        Some(spool),
    );
    let raw = post("/u", "text/plain", &letters(LONG));
    let written = || WRITES.load(Ordering::Relaxed);
    // Two clients send a head and nothing of its body.
    let head = &raw[..raw.len() - LONG];
    let mut silent = [
        Client::connect(addr).await.unwrap(),
        Client::connect(addr).await.unwrap(),
    ];
    for c in &mut silent {
        c.0.get_mut().write_all(head).await.unwrap();
    }
    settle().await;
    assert_eq!(one(addr, &raw).await.status, 200);
    assert_eq!(written(), 0, "a head takes no room");
    // All of one body but its last byte is here: it has the room, the next one goes to a file.
    let (start, end) = raw.split_at(raw.len() - 1);
    let mut first = Client::connect(addr).await.unwrap();
    first.0.get_mut().write_all(start).await.unwrap();
    // A busy host takes its time to read that body.
    let mut after_second = 0;
    for _ in 0..100 {
        settle().await;
        assert_eq!(one(addr, &raw).await.status, 200);
        after_second = written();
        if after_second > 0 {
            break;
        }
    }
    assert!(after_second > 0, "no room is left");
    assert_eq!(first.send(end).await.unwrap().status, 200);
    assert_eq!(one(addr, &raw).await.status, 200);
    assert_eq!(written(), after_second, "the room is free again");
    // A body keeps its room until the application has it: while that waits, another goes to a
    // file.
    let slow = http_upstream_delayed("", b"ok", Duration::from_secs(2)).await;
    let mut spool = files_in(&dir);
    spool.free_space = counted;
    spool.resident_bytes = LONG + LONG / 2;
    let (_h, addr) = serve(
        vec![spooled_app(&format!("http://{}", slow.addr), "{}")],
        Some(spool),
    );
    let mut waiting = vec![];
    for _ in 0..2 {
        let mut c = Client::connect(addr).await.unwrap();
        c.0.get_mut().write_all(&raw).await.unwrap();
        waiting.push(c);
    }
    // The answer takes two seconds: either body keeps the room that long.
    for _ in 0..100 {
        if written() > after_second {
            break;
        }
        settle().await;
    }
    assert!(
        written() > after_second,
        "the first body still has the room"
    );
    for c in &mut waiting {
        assert_eq!(read_reply(&mut c.0).await.unwrap().status, 200);
    }
}

fn stuck(_: &File) -> io::Result<(u64, u64)> {
    std::thread::sleep(Duration::from_secs(2));
    Ok((50 << 30, 100 << 30))
}

/// The time to read a body ends while the disk does not answer: that is not the client's doing.
#[tokio::test]
async fn a_disk_that_stops_answering_is_503_and_not_the_clients_408() {
    let dir = Dir::new("stuck");
    let up = http_upstream().await;
    let mut spool = files_in(&dir);
    spool.free_space = stuck;
    let mut a = spooled_app(&format!("http://{}", up.addr), "{}");
    a.proxy_config = br#"{"timeouts":{"read_ms":500}}"#.to_vec();
    let (_h, addr) = serve(vec![a], Some(spool));
    let resp = one(addr, &post("/u", "text/plain", &letters(LONG))).await;
    assert_eq!(resp.status, 503);
}

/// A rule that encrypts a field rewrites the body in memory: what was read into a file does not go
/// to the application as it came.
#[tokio::test]
async fn a_body_a_rule_encrypts_reaches_the_application_encrypted() {
    let dir = Dir::new("encrypt");
    let up = http_upstream().await;
    let rules = format!(
        r#"{{"path_exceptions":[{{"path":"/pay","match":"prefix",
        "field_rules":[{{"field":"card","action":"encrypt_aes","aes_key":"{KEY}"}}]}}]}}"#
    );
    let (_h, addr) = serve(
        vec![spooled_app(&format!("http://{}", up.addr), &rules)],
        Some(files_in(&dir)),
    );
    let pad = String::from_utf8(letters(LONG)).unwrap();
    let plain = format!(r#"{{"card":"4111111111111111","pad":"{pad}"}}"#);
    let resp = one(addr, &post("/pay", "application/json", plain.as_bytes())).await;
    assert_eq!(resp.status, 200);
    let sent = up.last().body.clone();
    assert!(
        !String::from_utf8_lossy(&sent).contains("4111111111111111"),
        "the field is coded"
    );
    let decrypt = RequestFieldRule {
        field: "card".into(),
        action: "decrypt_aes".into(),
        cipher_key_hex: KEY.into(),
        ..Default::default()
    };
    let (back, _) = transform_request_body(&sent, b"", "json", &[decrypt]);
    assert!(back == plain.as_bytes(), "{}", back.len());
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

/// Of a very long body, 1 MiB arrives outside the room: from there on it holds the room.
#[tokio::test]
async fn a_very_long_body_takes_its_room_after_one_mib() {
    static SEEN: AtomicUsize = AtomicUsize::new(0);
    fn counted(_: &File) -> io::Result<(u64, u64)> {
        SEEN.fetch_add(1, Ordering::Relaxed);
        Ok((50 << 30, 100 << 30))
    }
    let n = 32 * KIB * KIB;
    let dir = Dir::new("sixteenth");
    let up = http_upstream().await;
    let mut spool = files_in(&dir);
    spool.free_space = counted;
    spool.resident_bytes = n;
    let (_h, addr) = serve(
        vec![spooled_app(&format!("http://{}", up.addr), "{}")],
        Some(spool),
    );
    let long = post("/u", "text/plain", &letters(n));
    // Less than a sixteenth of it, which is 2 MiB.
    let mut first = Client::connect(addr).await.unwrap();
    first
        .0
        .get_mut()
        .write_all(&long[..KIB * KIB + 64 * KIB])
        .await
        .unwrap();
    // While the room is free, the other body has it and no file is written.
    let other = post("/u", "text/plain", &letters(LONG));
    for _ in 0..50 {
        settle().await;
        assert_eq!(one(addr, &other).await.status, 200);
        if SEEN.load(Ordering::Relaxed) > 0 {
            return;
        }
    }
    panic!("the long body took no room");
}

/// While a body is in a file, the buffer one upload was inspected in serves the next. Each is
/// inspected as itself: its own verdict, and its own start in the event.
#[tokio::test]
async fn an_upload_in_a_used_buffer_is_inspected_as_itself() {
    static WRITES: AtomicUsize = AtomicUsize::new(0);
    fn counted(_: &File) -> io::Result<(u64, u64)> {
        WRITES.fetch_add(1, Ordering::Relaxed);
        Ok((50 << 30, 100 << 30))
    }
    let dir = Dir::new("reuse");
    let mut spool = files_in(&dir);
    spool.free_space = counted;
    let up = http_upstream().await;
    let (h, addr) = serve(
        vec![spooled_app(&format!("http://{}", up.addr), "{}")],
        Some(spool),
    );
    // An upload that stays half way, so its file stays open and the buffers are kept.
    let mut held = Client::connect(addr).await.unwrap();
    let half = post("/held", "text/plain", &letters(LONG));
    held.0.get_mut().write_all(&half[..LONG / 2]).await.unwrap();
    for _ in 0..500 {
        if WRITES.load(Ordering::Relaxed) > 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        WRITES.load(Ordering::Relaxed) > 0,
        "the held body is in a file"
    );
    let pad = String::from_utf8(letters(LONG)).unwrap();
    // All of one length, so each fits the buffer of the one before.
    let clean = "x".repeat(MARKER.len());
    for (name, last, want) in [("b", MARKER, 403), ("c", &clean, 200), ("d", MARKER, 403)] {
        let body = format!("{name}={pad}&q={last}");
        let raw = post("/u", "application/x-www-form-urlencoded", body.as_bytes());
        assert_eq!(one(addr, &raw).await.status, want, "{name}");
        if want == 403 {
            settle().await;
            let preview = h.events().pop().unwrap().body_preview;
            assert!(preview.starts_with(format!("{name}=").as_bytes()), "{name}");
        }
    }
}

#[tokio::test]
async fn an_app_can_keep_its_bodies_off_the_disk() {
    static OFF: AtomicUsize = AtomicUsize::new(0);
    fn counted(_: &File) -> io::Result<(u64, u64)> {
        OFF.fetch_add(1, Ordering::Relaxed);
        Ok((50 << 30, 100 << 30))
    }
    let dir = Dir::new("off");
    let mut spool = files_in(&dir);
    spool.free_space = counted;
    let up = http_upstream().await;
    let body = letters(LONG);
    for (config, to_files) in [(r#"{"body_spool":false}"#, false), ("{}", true)] {
        let mut a = spooled_app(&format!("http://{}", up.addr), "{}");
        a.proxy_config = config.as_bytes().to_vec();
        let (_h, addr) = serve(vec![a], Some(spool.clone()));
        for raw in [
            post("/u", "text/plain", &body),
            chunked("/u", "text/plain", &body),
        ] {
            assert_eq!(one(addr, &raw).await.status, 200, "{config}");
            assert!(up.last().body == body, "{config}");
        }
        assert_eq!(OFF.load(Ordering::Relaxed) > 0, to_files, "{config}");
    }
}

#[tokio::test]
async fn the_pages_of_a_very_long_body_are_given_back() {
    // Of this thread, which is the runtime of the test: those that read files hand back on their own.
    thread_local!(static RAN: std::cell::Cell<usize> = const { std::cell::Cell::new(0) });
    let _ = wafio_engine_rules::rule_memory::AFTER_BODY.set(|| RAN.set(RAN.get() + 1));
    let up = http_upstream().await;
    let (_h, addr) = serve(
        vec![spooled_app(&format!("http://{}", up.addr), "{}")],
        None,
    );
    // The other bodies of these tests are shorter, so only this test can run it.
    for (len, want) in [(LONG, 0), (17 << 20, 1)] {
        let resp = one(addr, &post("/u", "application/octet-stream", &vec![0; len])).await;
        assert_eq!((resp.status, RAN.get()), (200, want), "{len}");
    }
}
