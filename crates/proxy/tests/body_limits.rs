//! The two body limits: `max_body_bytes` of the app (`413`) and `request_body_limit` of the policy
//! (`403`), both decided before the body is read when its length is declared.

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use wafio_agent_pages::field_paths::{RequestFieldRule, transform_request_body};
use wafio_proxy::{AppSpec, DecisionEvent};

const KIB: usize = 1 << 10;
const MIB: usize = 1 << 20;
const POLICY: &str = r#"{"request_body_limit":"100K"}"#;

/// An app with a `max_body_bytes` of `max` and the policy `rules`.
fn limited(port: u16, up: &TestUpstream, max: usize, rules: &str) -> AppSpec {
    let mut a = app("a1", port, &format!("http://{}", up.addr));
    a.proxy_config = format!(r#"{{"max_body_bytes":{max}}}"#).into_bytes();
    a.analysis = analysis_setup(rules);
    a
}

/// The head of an upload; `length` `None` is a chunked one.
fn head(path: &str, length: Option<usize>, extra: &str) -> Vec<u8> {
    let framing = match length {
        Some(n) => format!("Content-Length: {n}"),
        None => "Transfer-Encoding: chunked".into(),
    };
    format!("POST {path} HTTP/1.1\r\nHost: app.test\r\nContent-Type: text/plain\r\n{framing}\r\n{extra}\r\n")
        .into_bytes()
}

fn chunk(data: &[u8]) -> Vec<u8> {
    [format!("{:x}\r\n", data.len()).as_bytes(), data, b"\r\n"].concat()
}

/// Status, `Connection` header.
async fn answered(c: &mut Client, raw: &[u8]) -> (u16, Option<String>) {
    let r = c.send(raw).await.unwrap();
    (r.status, r.header("connection").map(str::to_owned))
}

fn closed(status: u16) -> (u16, Option<String>) {
    (status, Some("close".into()))
}

fn refusal(e: &DecisionEvent) -> (i64, &str, Vec<&str>, &str) {
    (
        e.status,
        s(&e.action),
        e.categories.iter().map(|c| s(c)).collect(),
        s(&e.analyze_method),
    )
}

fn body_limit(status: i64) -> (i64, &'static str, Vec<&'static str>, &'static str) {
    (status, "block", vec!["BodyLimit"], "body_limit")
}

#[tokio::test]
async fn a_declared_length_over_max_body_bytes_gets_413_before_any_body() {
    for mode in ["block", "monitor"] {
        let up = http_upstream().await;
        let mut a = limited(free_port(), &up, MIB, POLICY);
        a.mode = mode.into();
        let (h, addr) = Harness::serve(vec![a]);
        let mut c = Client::connect(addr).await.unwrap();
        // Only the head: 1 GiB is announced and none of it is sent.
        assert_eq!(
            answered(&mut c, &head("/upload", Some(1 << 30), "")).await,
            closed(413),
            "{mode}"
        );
        assert!(at_eof(&mut c.0).await);
        let e = h.last_event();
        assert_eq!(refusal(&e), body_limit(413), "{mode}");
        assert_eq!(
            (
                e.body_size,
                s(&e.match_detail),
                s(&e.mode),
                h.events().len()
            ),
            (1 << 30, "max_body_bytes", mode, 1)
        );
        assert_eq!(up.count(), 0);
    }
}

#[tokio::test]
async fn a_policy_refusal_skips_the_rest_of_the_body_and_keeps_the_connection() {
    let up = http_upstream().await;
    let (h, addr) = Harness::serve(vec![limited(free_port(), &up, 8 * MIB, POLICY)]);
    // A body made of requests: none of it may be read as one.
    let smuggled = b"GET /smuggled HTTP/1.1\r\nHost: app.test\r\n\r\n";
    // The last byte is not a line end: one left unread would become part of the next method.
    let body = [&smuggled.repeat(MIB / smuggled.len())[..], b"x"].concat();

    let mut c = Client::connect(addr).await.unwrap();
    let start = [
        head("/upload", Some(body.len()), ""),
        body[..64 * KIB].to_vec(),
    ]
    .concat();
    // The answer comes with 64 KiB of the body sent.
    assert_eq!(answered(&mut c, &start).await, (403, None));
    let e = h.last_event();
    assert_eq!(refusal(&e), body_limit(403));
    assert_eq!(e.body_size, body.len() as i64);
    assert_eq!(
        e.request_body,
        &body[..4096],
        "the preview of a body read whole"
    );

    let rest = [body[64 * KIB..].to_vec(), get("/next")].concat();
    assert_eq!(answered(&mut c, &rest).await, (200, None));
    assert_eq!(
        (up.count(), up.last().line.as_str()),
        (1, "GET /next HTTP/1.1")
    );
}

#[tokio::test]
async fn a_client_that_waits_for_100_continue_gets_the_refusal_instead() {
    let up = http_upstream().await;
    let (h, addr) = Harness::serve(vec![limited(free_port(), &up, 8 * MIB, POLICY)]);
    for (length, status) in [(MIB, 403), (16 * MIB, 413)] {
        let mut c = Client::connect(addr).await.unwrap();
        let raw = head("/upload", Some(length), "Expect: 100-continue\r\n");
        assert_eq!(answered(&mut c, &raw).await, closed(status));
        assert_eq!(h.last_event().status, i64::from(status));
        // One that sends the body all the same is not reset.
        c.0.get_mut()
            .write_all(&vec![b'x'; 256 * KIB])
            .await
            .unwrap();
        assert_eq!(c.0.read(&mut [0; 1]).await.unwrap(), 0);
    }
    assert_eq!(up.count(), 0);
}

#[tokio::test]
async fn a_chunked_body_stops_at_the_limit() {
    let up = http_upstream().await;
    let (h, addr) = Harness::serve(vec![limited(free_port(), &up, MIB, POLICY)]);
    let part = [b'x'; 64 * KIB];
    // (what is sent, status, the length counted). No last chunk is ever sent.
    let cases = [
        (chunk(&part).repeat(2), 403, 128 * KIB),
        // One chunk announced far past the limit, of which the start arrives.
        ([&b"80000\r\n"[..], &part].concat(), 403, 512 * KIB),
        (b"200000\r\n".to_vec(), 413, 2 * MIB),
    ];
    for (sent, status, counted) in cases {
        let mut c = Client::connect(addr).await.unwrap();
        // The last case waits for the bytes the event keeps.
        let mut raw = [head("/upload", None, ""), sent].concat();
        if status == 413 {
            raw.extend_from_slice(&part);
        }
        assert_eq!(answered(&mut c, &raw).await, closed(status));
        let e = h.last_event();
        assert_eq!(refusal(&e), body_limit(i64::from(status)));
        assert_eq!(e.body_size, counted as i64);
        if status == 403 {
            assert_eq!(e.request_body, &part[..4096]);
        }
    }
    assert_eq!(up.count(), 0);
}

/// Sends `head` and `body` whole while the answer is read; the status line. A reset fails either.
async fn upload_all(addr: SocketAddr, head: Vec<u8>, body: Vec<u8>) -> String {
    let (mut from, mut to) = TcpStream::connect(addr).await.unwrap().into_split();
    let send = async move {
        to.write_all(&head).await.unwrap();
        for piece in body.chunks(64 * KIB) {
            to.write_all(piece).await.unwrap();
        }
        to.shutdown().await.unwrap();
    };
    let read = async move {
        let mut got = Vec::new();
        from.read_to_end(&mut got).await.unwrap();
        String::from_utf8_lossy(&got)
            .lines()
            .next()
            .unwrap()
            .to_owned()
    };
    tokio::join!(send, read).1
}

#[tokio::test]
async fn a_client_that_is_still_sending_reads_the_refusal_and_no_reset() {
    let up = http_upstream().await;
    let (_h, addr) = Harness::serve(vec![limited(free_port(), &up, 8 * MIB, POLICY)]);
    let big = vec![b'x'; 32 * MIB];
    let small = vec![b'x'; 4 * MIB];
    let one_chunk = [chunk(&big), chunk(b"")].concat();
    let many_chunks = [chunk(&small[..64 * KIB]).repeat(64), chunk(b"")].concat();
    for (head, body, status) in [
        (head("/u", Some(big.len()), ""), big, "413"),
        (head("/u", None, ""), one_chunk, "413"),
        (head("/u", None, ""), many_chunks, "403"),
        (
            head("/u", Some(small.len()), "Connection: close\r\n"),
            small,
            "403",
        ),
    ] {
        let line = upload_all(addr, head, body).await;
        assert!(line.contains(status), "{line}");
    }
}

/// A slow upload that the policy refuses still ends inside `read_ms` (60 s here): it is read to
/// its end, past the 30 s that hold without a timeout, so the client gets the answer and not a
/// reset, and a kept connection goes on. The test takes as long as the upload.
#[tokio::test]
async fn a_slow_refused_upload_is_read_for_as_long_as_the_request_may_take() {
    const PIECES: usize = 9;
    /// Under the 5 s the drain waits for more, and well over 30 s in all.
    const PAUSE: Duration = Duration::from_secs(4);
    let up = http_upstream().await;
    let (_h, addr) = Harness::serve(vec![limited(free_port(), &up, 8 * MIB, POLICY)]);
    let body = vec![b'x'; 200 * KIB];
    let (start, slow) = body.split_at(body.len() - PIECES);
    let kept = async {
        let mut c = Client::connect(addr).await.unwrap();
        let sent = [head("/u", Some(body.len()), ""), start.to_vec()].concat();
        assert_eq!(answered(&mut c, &sent).await, (403, None));
        for byte in slow {
            tokio::time::sleep(PAUSE).await;
            c.0.get_mut().write_all(&[*byte]).await.unwrap();
        }
        assert_eq!(answered(&mut c, &get("/next")).await, (200, None));
    };
    let closing = async {
        let (mut from, mut to) = TcpStream::connect(addr).await.unwrap().into_split();
        let send = async {
            let head = head("/u", Some(body.len()), "Connection: close\r\n");
            to.write_all(&[head, start.to_vec()].concat())
                .await
                .unwrap();
            for byte in slow {
                tokio::time::sleep(PAUSE).await;
                to.write_all(&[*byte]).await.unwrap();
            }
        };
        let read = async {
            let mut got = Vec::new();
            from.read_to_end(&mut got).await.unwrap();
            assert!(got.starts_with(b"HTTP/1.1 403"));
        };
        tokio::join!(send, read);
    };
    tokio::join!(kept, closing);
}

#[tokio::test]
async fn what_answers_first_is_unchanged() {
    let up = http_upstream().await;
    let rules = r#"{"request_body_limit":"100K","path_exceptions":[
        {"path":"/closed","block":{}},
        {"path":"/rare","rate_limit":{"max_requests":1,"window_sec":60}}]}"#;
    let (h, addr) = Harness::serve(vec![limited(free_port(), &up, MIB, rules)]);
    let over = vec![b'x'; 200 * KIB];
    let status = async |raw: Vec<u8>| one(addr, &raw).await.status;

    // `max_body_bytes` before the policy limit.
    assert_eq!(status(head("/u", Some(2 * MIB), "")).await, 413);
    // An invalid path escape before the policy limit.
    let bad = [head("/%zz", Some(over.len()), ""), over.clone()].concat();
    assert_eq!(status(bad).await, 400);
    // The policy limit before the path rules, which still decide for a body under it.
    assert_eq!(status(post("/closed", "text/plain", &over)).await, 403);
    assert_eq!(refusal(&h.last_event()), body_limit(403));
    assert_eq!(status(post("/closed", "text/plain", b"x")).await, 403);
    assert_ne!(h.last_event().categories, vec![b"BodyLimit".to_vec()]);
    // A request refused for its size does not count against a path's rate limit.
    for _ in 0..2 {
        assert_eq!(status(post("/rare", "text/plain", &over)).await, 403);
        assert_eq!(refusal(&h.last_event()), body_limit(403));
    }
    assert_eq!(status(post("/rare", "text/plain", b"x")).await, 200);
    assert_ne!(status(post("/rare", "text/plain", b"x")).await, 200);
    assert_eq!(up.count(), 1);
}

#[tokio::test]
async fn monitor_mode_reads_and_forwards_a_body_over_the_policy_limit() {
    let up = http_upstream().await;
    let mut a = limited(free_port(), &up, MIB, POLICY);
    a.mode = "monitor".into();
    let (h, addr) = Harness::serve(vec![a]);
    let body = vec![b'x'; 200 * KIB];
    assert_eq!(
        one(addr, &post("/u", "text/plain", &body)).await.status,
        200
    );
    assert_eq!(up.last().body, body);
    assert_eq!(s(&h.last_event().action), "monitor");
}

#[tokio::test]
async fn max_body_bytes_changes_on_a_live_listener() {
    let up = http_upstream().await;
    let port = free_port();
    let (h, addr) = Harness::serve(vec![limited(port, &up, KIB, "{}")]);
    let mut open = Client::connect(addr).await.unwrap();
    assert_eq!(answered(&mut open, &get("/")).await.0, 200);
    let upload = post("/u", "text/plain", &[b'x'; 2 * KIB]);
    assert_eq!(one(addr, &upload).await.status, 413);
    h.proxy.apply(vec![limited(port, &up, MIB, "{}")]).unwrap();
    // The connection that was open under the old limit takes the new one.
    assert_eq!(answered(&mut open, &upload).await.0, 200);
    h.proxy.apply(vec![limited(port, &up, KIB, "{}")]).unwrap();
    assert_eq!(answered(&mut open, &upload).await, closed(413));
}

#[tokio::test]
async fn the_policy_limit_counts_a_decrypted_body_by_its_plaintext() {
    const KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    let up = http_upstream().await;
    let rules = format!(
        r#"{{"request_body_limit":"100K","path_exceptions":[{{"path":"/pay","match":"prefix",
        "field_rules":[{{"field":"card","action":"decrypt_aes","aes_key":"{KEY}"}}]}}]}}"#
    );
    let (_h, addr) = Harness::serve(vec![limited(free_port(), &up, 8 * MIB, &rules)]);
    let encrypt = RequestFieldRule {
        field: "card".into(),
        action: "encrypt_aes".into(),
        cipher_key_hex: KEY.into(),
        ..Default::default()
    };
    let value = "4".repeat(92_000);
    let cases = [
        (
            "application/x-www-form-urlencoded",
            "form",
            format!("card={value}"),
        ),
        (
            "application/json",
            "json",
            format!(r#"{{"card":"{value}"}}"#),
        ),
    ];
    for (content_type, category, plain) in cases {
        let rule = std::slice::from_ref(&encrypt);
        let (sent, _) = transform_request_body(plain.as_bytes(), b"", category, rule);
        assert!(sent.len() > 100 * KIB, "{}", sent.len());
        let status = one(addr, &post("/pay", content_type, &sent)).await.status;
        assert_eq!(status, 200, "{category}");
        assert_eq!(up.last().body, plain.as_bytes(), "{category}");
        // Without a rule for the path the length on the wire counts.
        let status = one(addr, &post("/other", content_type, &sent)).await.status;
        assert_eq!(status, 403, "{category}");
    }
}
