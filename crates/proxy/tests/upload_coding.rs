//! A listed file is found whatever the request says about the coding of its body: in the bytes as sent,
//! or in the copy that was unpacked.

mod common;

use std::io::Write;

use common::*;
use sha2::{Digest, Sha256};

const LISTED: &[u8] = b"evil-file-content-0001";
const OTHER: &[u8] = b"an ordinary file";

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(data).unwrap();
    e.finish().unwrap()
}

fn multipart(file: &[u8]) -> Vec<u8> {
    let head = b"--BB\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n";
    [&head[..], file, b"\r\n--BB--\r\n"].concat()
}

fn upload(content_type: &str, codings: &[&str], body: &[u8]) -> Vec<u8> {
    let codings: String = codings
        .iter()
        .map(|c| format!("Content-Encoding: {c}\r\n"))
        .collect();
    let mut r = format!("POST /up HTTP/1.1\r\nHost: app.test\r\nContent-Type: {content_type}\r\n{codings}Content-Length: {}\r\n\r\n", body.len()).into_bytes();
    r.extend_from_slice(body);
    r
}

#[tokio::test]
async fn a_listed_file_is_found_under_any_coding_line() {
    for on_incomplete in ["log", "block"] {
        let up = http_upstream().await;
        let port = free_port();
        let mut a = app("up", port, &format!("http://{}", up.addr));
        let hash: String = Sha256::digest(LISTED)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let mut setup = wafio_proxy::testing::analysis_setup(
            format!(r#"{{"content_scan":{{"enabled":true,"mode":"block","scan_multipart":true,"scan_raw_body":true,"custom_blocklist_hashes":["{hash}"],"on_incomplete":"{on_incomplete}"}}}}"#).as_bytes(),
        );
        setup.analyze.malware_hash_engine =
            Some(wafio_application::content_scan::default_malware_engine());
        a.analysis = std::sync::Arc::new(setup);
        let (_h, addr) = Harness::serve(vec![a]);
        // What a file that is not listed gets when the body cannot be unpacked.
        let not_scanned = if on_incomplete == "block" { 403 } else { 200 };
        for (content_type, wrap) in [
            (
                "application/octet-stream",
                (|f: &[u8]| f.to_vec()) as fn(&[u8]) -> Vec<u8>,
            ),
            ("multipart/form-data; boundary=BB", multipart),
        ] {
            // (coding lines, whether the body is sent compressed, status of a file that is not listed)
            let table: [(&[&str], bool, u16); 10] = [
                (&[], false, 200),
                (&["identity"], false, 200),
                (&["x"], false, not_scanned),
                (&["gzip"], false, not_scanned),
                (&["identity", "x"], false, not_scanned),
                (&["gzip"], true, 200),
                (&["identity", "gzip"], true, 200),
                (&["gzip", "identity"], true, 200),
                (&["identity, gzip"], true, 200),
                (&["", "gzip"], true, 200),
            ];
            for (codings, compressed, other) in table {
                for (file, want) in [(LISTED, 403), (OTHER, other)] {
                    let body = wrap(file);
                    let body = if compressed { gzip(&body) } else { body };
                    let got = one(addr, &upload(content_type, codings, &body))
                        .await
                        .status;
                    assert_eq!(
                        got,
                        want,
                        "{content_type} {codings:?} compressed {compressed} listed {} on_incomplete {on_incomplete}",
                        file == LISTED
                    );
                }
            }
        }
    }
}

/// Under `on_incomplete: block` an upload that was not looked up as every reader takes it is refused.
#[tokio::test]
async fn an_upload_that_was_not_looked_up_in_full_stays_marked() {
    let up = http_upstream().await;
    let port = free_port();
    let mut a = app("up", port, &format!("http://{}", up.addr));
    let hash: String = Sha256::digest(LISTED)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let mut setup = wafio_proxy::testing::analysis_setup(
        format!(r#"{{"content_scan":{{"enabled":true,"mode":"block","scan_multipart":true,"scan_raw_body":true,"custom_blocklist_hashes":["{hash}"],"on_incomplete":"block"}}}}"#).as_bytes(),
    );
    setup.analyze.malware_hash_engine =
        Some(wafio_application::content_scan::default_malware_engine());
    a.analysis = std::sync::Arc::new(setup);
    let (_h, addr) = Harness::serve(vec![a]);

    // A form in the extra field of the gzip header, its file behind more parts than are read.
    let fields = "--BB\r\nContent-Disposition: form-data; name=\"p\"\r\n\r\nv\r\n".repeat(130);
    let far = [b"\r\n", fields.as_bytes(), &multipart(LISTED)].concat();
    let mut extra = flate2::GzBuilder::new()
        .extra(far)
        .write(Vec::new(), flate2::Compression::default());
    extra.write_all(&multipart(OTHER)).unwrap();
    let extra = extra.finish().unwrap();
    let members = [gzip(LISTED), gzip(OTHER)].concat();
    let layers = gzip(&gzip(OTHER));
    let listed_layers = gzip(&gzip(LISTED));

    let octet = "application/octet-stream";
    let cases: [(&str, &str, &[u8]); 4] = [
        ("multipart/form-data; boundary=BB", "gzip", &extra),
        (octet, "gzip", &members),
        (octet, "gzip, gzip", &layers),
        (octet, "gzip, gzip", &listed_layers),
    ];
    let mut got = Vec::new();
    for (content_type, coding, body) in cases {
        got.push(
            one(addr, &upload(content_type, &[coding], body))
                .await
                .status,
        );
    }
    assert_eq!(got, [403; 4]);
}
