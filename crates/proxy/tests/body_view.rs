//! Black-box: every way an application may read a request body is inspected, and the upstream
//! gets the bytes the client sent.

mod common;
#[path = "common/fake_engine.rs"]
mod fake_engine;

use std::io::Write;
use std::sync::Arc;

use common::*;
use flate2::Compression;
use wafio_engine_rules::{CustomGuiRule, RuleCondition};
use wafio_proxy::config::AppAnalysisSetup;

const MARKER: &str = "wafio-test-sql";
const FORM: &str = "application/x-www-form-urlencoded";
const REFUSE_UNINSPECTED: &str = r#"{"semantic_policies":{"on_uninspected":"block"}}"#;

/// A gzip member of `data` with `extra` in a header field that a decoder skips.
fn gzip(data: &[u8], extra: &str) -> Vec<u8> {
    let mut b = flate2::GzBuilder::new();
    if !extra.is_empty() {
        b = b.extra(extra.as_bytes());
    }
    let mut w = b.write(Vec::new(), Compression::default());
    w.write_all(data).unwrap();
    w.finish().unwrap()
}

fn request(ct: &str, coding: &str, body: &[u8]) -> Vec<u8> {
    let coding = if coding.is_empty() {
        String::new()
    } else {
        format!("Content-Encoding: {coding}\r\n")
    };
    let mut r = format!(
        "POST /u HTTP/1.1\r\nHost: app.test\r\nContent-Type: {ct}\r\n{coding}Content-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    r.extend_from_slice(body);
    r
}

/// The status of each request, against an app with `rules`.
async fn statuses(rules: &str, requests: &[(&str, &str, Vec<u8>)]) -> Vec<u16> {
    statuses_of(analysis_setup(rules), requests).await
}

async fn statuses_of(setup: Arc<AppAnalysisSetup>, requests: &[(&str, &str, Vec<u8>)]) -> Vec<u16> {
    let up = http_upstream().await;
    let port = free_port();
    let mut a = app("a1", port, &format!("http://{}", up.addr));
    a.analysis = setup;
    let (_h, proxy) = Harness::serve_with_fake_engine(vec![a]);
    let mut out = Vec::new();
    for (ct, coding, body) in requests {
        let status = one(proxy, &request(ct, coding, body)).await.status;
        if status == 200 {
            assert_eq!(&up.last().body, body, "{ct} {coding}");
        }
        out.push(status);
    }
    out
}

#[tokio::test]
async fn each_reading_of_a_compressed_body_is_inspected() {
    let multipart = format!(
        "\r\n--BB\r\nContent-Disposition: form-data; name=\"q\"\r\n\r\n{MARKER}\r\n--BB--\r\n"
    );
    // A stream that unpacks and then has one byte more.
    let mut longer = gzip(format!("q={MARKER}").as_bytes(), "");
    longer.push(0);
    // Each reading has the engine's field limit to itself.
    let many = "a=1&".repeat(5000);
    let requests = [
        (FORM, "gzip", gzip(format!("q={MARKER}").as_bytes(), "")),
        (FORM, "gzip", gzip(b"a=1", &format!("&q={MARKER}&z="))),
        (
            FORM,
            "gzip",
            gzip(many.as_bytes(), &format!("&q={MARKER}&z=")),
        ),
        (
            "multipart/form-data; boundary=BB",
            "gzip",
            gzip(b"a=1", &multipart),
        ),
        (FORM, "gzip", longer),
        (FORM, "gzip", gzip(b"a=a list of orders", "")),
    ];
    assert_eq!(
        statuses("{}", &requests).await,
        [403, 403, 403, 403, 403, 200]
    );
}

#[tokio::test]
async fn text_in_another_encoding_is_read_beside_the_bytes() {
    let utf32 = |text: &str| -> Vec<u8> {
        format!(r#"<?xml version="1.0"?><r>{text}</r>"#)
            .chars()
            .flat_map(|c| u32::from(c).to_be_bytes())
            .collect()
    };
    // Begins like UTF-16 and goes on as UTF-8.
    let mixed = [b"\n\0{\0".as_slice(), MARKER.as_bytes()].concat();
    let requests = [
        ("text/xml", "", utf32(MARKER)),
        ("text/plain", "", utf32(MARKER)),
        ("text/plain", "", mixed.clone()),
        ("application/json", "", mixed),
        ("text/xml", "", utf32("a list of orders")),
    ];
    assert_eq!(statuses("{}", &requests).await, [403, 403, 403, 403, 200]);
}

#[tokio::test]
async fn a_document_in_a_declared_file_is_logged_and_refused_only_on_request() {
    let xml = format!("<r>{MARKER}</r>").into_bytes();
    let page = format!("<html>{MARKER}</html>").into_bytes();
    let json = format!(r#"{{"q":"{MARKER}"}}"#).into_bytes();
    let utf32 = |text: &[u8]| -> Vec<u8> {
        let code = |&c: &u8| u32::from(c).to_be_bytes();
        text.iter().flat_map(code).collect()
    };
    let files = [
        ("application/pdf", "", utf32(&page)),
        ("application/octet-stream", "", page),
    ];
    assert_eq!(statuses("{}", &files).await, [200, 200]);
    assert_eq!(statuses(REFUSE_UNINSPECTED, &files).await, [403, 403]);
    // What the sniffer reads as data in text is judged in full.
    let sniffed = [
        ("application/octet-stream", "", json),
        ("application/pdf", "", utf32(&xml)),
        ("application/octet-stream", "", xml),
    ];
    assert_eq!(statuses("{}", &sniffed).await, [403, 403, 403]);
}

#[tokio::test]
async fn an_xml_body_in_a_code_page_that_is_not_read_counts_as_not_inspected() {
    // `<?xml version="1.0" encoding="ibm273"?>` in EBCDIC, and nothing that needs the code page.
    let body = b"\x4c\x6f\xa7\x94\x93\x40\xa5\x85\x99\xa2\x89\x96\x95\x7e\x7f\xf1\x4b\xf0\x7f\
        \x40\x85\x95\x83\x96\x84\x89\x95\x87\x7e\x7f\x89\x82\x94\xf2\xf7\xf3\x7f\x6f\x6e"
        .to_vec();
    let requests = [("text/xml", "", body)];
    assert_eq!(statuses("{}", &requests).await, [200]);
    assert_eq!(statuses(REFUSE_UNINSPECTED, &requests).await, [403]);
}

const MULTIPART: &str = "multipart/form-data; boundary=BB";

/// A gzip multipart form of these parts: name, file name (empty for a field), value.
fn form(parts: &[(&str, &str, &str)]) -> Vec<u8> {
    let mut body = String::new();
    for (name, file, value) in parts {
        let file = match *file {
            "" => String::new(),
            file => format!("; filename=\"{file}\""),
        };
        body += &format!(
            "--BB\r\nContent-Disposition: form-data; name=\"{name}\"{file}\r\n\r\n{value}\r\n"
        );
    }
    gzip(format!("{body}--BB--\r\n").as_bytes(), "")
}

#[tokio::test]
async fn a_login_in_a_compressed_or_utf16_form_is_one_try_of_its_account() {
    let rules = r#"{"path_exceptions":[{"path":"/u","match":"exact","login_protection":
        {"enabled":true,"max_attempts":1,"window_sec":60,"lockout_sec":60,
         "identifier_field":"user","methods":["POST"]}}]}"#;
    let login = |user: &str| {
        let body = form(&[("user", "", user), ("password", "", "secret")]);
        (MULTIPART, "gzip", body)
    };
    // A document in UTF-16 has two readings, and both name the account.
    let wide = || {
        let body = r#"{"user":"carol","password":"secret"}"#
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        ("application/json", "", body)
    };
    let requests = [login("alice"), login("alice"), login("bob"), wide(), wide()];
    assert_eq!(statuses(rules, &requests).await, [200, 403, 200, 200, 403]);
}

#[tokio::test]
async fn a_known_file_is_named_inside_a_compressed_upload() {
    let eicar = r"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    let upload = |file: &str| (MULTIPART, "gzip", form(&[("f", "a.exe", file)]));
    let status = |on_incomplete: &'static str| async move {
        let rules = format!(
            r#"{{"content_scan":{{"enabled":true,"mode":"block","on_incomplete":"{on_incomplete}","scan_multipart":true}}}}"#
        );
        let mut setup = wafio_proxy::testing::analysis_setup(rules.as_bytes());
        setup.analyze.malware_hash_engine = Some(wafio_application::default_malware_engine());
        statuses_of(Arc::new(setup), &[upload(eicar), upload("hello")]).await
    };
    assert_eq!(status("log").await, [403, 200]);
    // Another compressed upload is scanned as sent and unpacked, so nothing is left to refuse.
    assert_eq!(status("block").await, [403, 200]);
}

#[tokio::test]
async fn a_rule_on_a_form_field_reads_a_utf16_form() {
    let mut setup = wafio_proxy::testing::analysis_setup(b"{}");
    setup.analyze.custom_gui_rules = vec![CustomGuiRule {
        id: "role".into(),
        enabled: true,
        action: "block".into(),
        conditions: vec![RuleCondition {
            field: "form:role".into(),
            operator: "equals".into(),
            value: "admin".into(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    let wide = |value: &str| -> Vec<u8> {
        format!("role={value}")
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect()
    };
    let marked = [b"\xff\xfe".as_slice(), &wide("admin")].concat();
    let requests = [
        (FORM, "", wide("admin")),
        (FORM, "", marked),
        (FORM, "gzip", gzip(&wide("admin"), "")),
        (FORM, "", wide("reader")),
    ];
    assert_eq!(
        statuses_of(Arc::new(setup), &requests).await,
        [403, 403, 403, 200]
    );
}

#[tokio::test]
async fn a_form_in_utf7_is_read_as_the_charset_says() {
    let ct = "application/x-www-form-urlencoded; charset=utf-7";
    // The marker, each character of it in base64.
    let requests = [
        (
            ct,
            "",
            b"q=+AHcAYQBmAGkAbwAtAHQAZQBzAHQALQBzAHEAbA-".to_vec(),
        ),
        (ct, "", b"q=a+-b".to_vec()),
    ];
    assert_eq!(statuses("{}", &requests).await, [403, 200]);
}

#[tokio::test]
async fn the_event_shows_the_reading_that_decided() {
    let up = http_upstream().await;
    let port = free_port();
    let mut a = app("a1", port, &format!("http://{}", up.addr));
    a.analysis = analysis_setup("{}");
    let (h, proxy) = Harness::serve_with_fake_engine(vec![a]);
    let body = gzip(b"a=1", &format!("&q={MARKER}&z="));
    let status = one(proxy, &request(FORM, "gzip", &body)).await.status;
    assert_eq!(status, 403);
    let event = h.last_event();
    let preview = String::from_utf8_lossy(&event.body_preview).into_owned();
    let detail = String::from_utf8_lossy(&event.match_detail).into_owned();
    assert!(preview.contains(MARKER), "{preview}");
    assert!(
        detail.contains("body_as_sent:gzip") && !detail.contains("body_decoded"),
        "{detail}"
    );
}
