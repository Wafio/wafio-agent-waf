//! `on_failure` of an `encrypt_aes` rule: what happens to a request whose field cannot be
//! encrypted.

mod common;

use std::io::Write;

use common::*;

const KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
const JSON: &str = "application/json";

fn rules(on_failure: &str) -> String {
    format!(
        r#"{{"path_exceptions":[{{"path":"/login","match":"prefix","field_rules":[
        {{"field":"password","action":"encrypt_aes","aes_key":"{KEY}"{on_failure}}}]}}]}}"#
    )
}

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn packed(body: &[u8]) -> Vec<u8> {
    let body = gzip(body);
    let head = format!(
        "POST /login HTTP/1.1\r\nHost: app.test\r\nContent-Type: {JSON}\r\n\
         Content-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    [head.into_bytes(), body].concat()
}

/// Requests whose `password` cannot be encrypted.
fn unreadable() -> Vec<(&'static str, Vec<u8>)> {
    let plain = br#"{"password":"hunter2-secret"}"#;
    vec![
        ("compressed", packed(plain)),
        (
            "broken JSON",
            post("/login", JSON, &plain[..plain.len() - 1]),
        ),
        ("unknown type", post("/login", "text/plain", plain)),
        (
            "multipart without a boundary",
            post("/login", "multipart/form-data", b"password=hunter2-secret"),
        ),
    ]
}

async fn rig(mode: &str, on_failure: &str) -> (TestUpstream, Harness, std::net::SocketAddr) {
    let up = http_upstream().await;
    let mut a = app("a1", free_port(), &format!("http://{}", up.addr));
    a.mode = mode.into();
    a.analysis = analysis_setup(&rules(on_failure));
    let (h, addr) = Harness::serve(vec![a]);
    (up, h, addr)
}

#[tokio::test]
async fn refuse_keeps_a_field_that_cannot_be_encrypted_from_the_application() {
    let (up, h, addr) = rig("block", r#","on_failure":"refuse""#).await;
    for (name, raw) in unreadable() {
        assert_eq!(one(addr, &raw).await.status, 403, "{name}");
        assert_eq!(up.count(), 0, "{name}");
        let e = h.last_event();
        assert_eq!(s(&e.action), "block", "{name}");
        assert_eq!(e.categories, [b"FieldEncryption".to_vec()], "{name}");
        assert!(s(&e.match_detail).contains(r#""password""#), "{name}");
        assert!(e.body_preview.is_empty(), "{name}");
        assert!(!format!("{e:?}").contains("hunter2"), "{name}");
    }
}

#[tokio::test]
async fn refuse_lets_through_what_is_encrypted_or_holds_no_such_field() {
    let (up, _h, addr) = rig("block", r#","on_failure":"refuse""#).await;
    let sent = post("/login", JSON, br#"{"password":"hunter2-secret"}"#);
    assert_eq!(one(addr, &sent).await.status, 200);
    assert!(!String::from_utf8_lossy(&up.last().body).contains("hunter2"));
    for raw in [
        post("/login", JSON, br#"{"user":"ana"}"#),
        post("/login", "application/x-www-form-urlencoded", b"user=ana"),
        get("/login"),
        // A path without the rule takes any body.
        post("/other", "text/plain", b"password=hunter2-secret"),
    ] {
        assert_eq!(one(addr, &raw).await.status, 200);
    }
}

#[tokio::test]
async fn refuse_in_monitor_mode_records_and_forwards() {
    let (up, h, addr) = rig("monitor", r#","on_failure":"refuse""#).await;
    for (name, raw) in unreadable() {
        assert_eq!(one(addr, &raw).await.status, 200, "{name}");
        let e = h.last_event();
        assert_eq!(s(&e.action), "monitor", "{name}");
        assert!(
            e.categories.contains(&b"FieldEncryption".to_vec()),
            "{name}"
        );
        assert!(s(&e.match_detail).contains(r#""password""#), "{name}");
        assert!(e.body_preview.is_empty(), "{name}");
    }
    assert_eq!(up.count(), 4);
}

#[tokio::test]
async fn without_the_key_the_request_goes_on_as_it_came() {
    for on_failure in ["", r#","on_failure":"forward""#] {
        let (up, h, addr) = rig("block", on_failure).await;
        for (name, raw) in unreadable() {
            assert_eq!(one(addr, &raw).await.status, 200, "{name}");
            assert!(raw.ends_with(&up.last().body), "{name}");
        }
        assert!(
            h.events()
                .iter()
                .all(|e| !e.categories.contains(&b"FieldEncryption".to_vec()))
        );
    }
}

#[tokio::test]
async fn a_rule_that_names_a_source_refuses_bodies_of_that_source_only() {
    let plain: &[u8] = br#"{"password":"hunter2-secret"}"#;
    let squeezed = |content_type: &str| {
        let body = gzip(plain);
        let head = format!(
            "POST /login HTTP/1.1\r\nHost: app.test\r\nContent-Type: {content_type}\r\n\
             Content-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        [head.into_bytes(), body].concat()
    };
    let others = [
        post("/login", "text/plain", br#"{"user":"ana"}"#),
        post("/login", "application/vnd.api+json", br#"{"user":"ana"}"#),
        post(
            "/login",
            "application/xml",
            b"<password>hunter2-secret</password>",
        ),
        squeezed("text/xml"),
    ];
    let untyped = [
        format!(
            "POST /login HTTP/1.1\r\nHost: app.test\r\nContent-Length: {}\r\n\r\n",
            plain.len()
        )
        .into_bytes(),
        plain.to_vec(),
    ]
    .concat();
    let marked = [b"\xef\xbb\xbf", plain].concat();
    let json = [
        post("/login", JSON, &plain[..plain.len() - 1]),
        squeezed(JSON),
        untyped.clone(),
        // The field is there, under a type that is not its own.
        post("/login", "text/plain", plain),
        post("/login", "application/vnd.api+json", plain),
        post("/login", "application/octet-stream", plain),
        post("/login", "application/x-www-form-urlencoded", plain),
        post("/login", "text/plain", &marked),
        post("/login", "application/vnd.api+json", &marked),
        // JSON by the name of its type, which the agent cannot read.
        post(
            "/login",
            "application/vnd.api+json",
            &plain[..plain.len() - 1],
        ),
        post("/login", "text/json", b"\xff\xfe{\0\"\0a\0\"\0:\x001\0}\0"),
        squeezed("application/vnd.api+json"),
    ];
    let form = [
        post("/login", "multipart/form-data", b"password=hunter2-secret"),
        squeezed("application/x-www-form-urlencoded"),
        untyped,
        post("/login", "text/plain", b"user=ana&password=hunter2-secret"),
        post("/login", JSON, b"user=ana&password=hunter2-secret"),
    ];
    for (source, refused, passed) in [
        ("body.json", &json[..], &form[..]),
        ("form", &form[..], &json[..]),
    ] {
        let keys = format!(r#","source":"{source}","on_failure":"refuse""#);
        let (_up, _h, addr) = rig("block", &keys).await;
        for (i, raw) in refused.iter().enumerate() {
            assert_eq!(one(addr, raw).await.status, 403, "{source} refused {i}");
        }
        for (i, raw) in others.iter().chain(&passed[..2]).enumerate() {
            assert_eq!(one(addr, raw).await.status, 200, "{source} passed {i}");
        }
    }
}
