//! Black-box: a compressed body past a limit of unpacking (ratio, size cap, number of codings) is not
//! read in full, and `semantic_policies.on_decompress_limit` says whether it is refused.

mod common;
#[path = "common/fake_engine.rs"]
mod fake_engine;

use std::io::Write;

use common::*;
use flate2::Compression;
use flate2::write::GzEncoder;

const FORM: &str = "application/x-www-form-urlencoded";

fn gzip(data: &[u8]) -> Vec<u8> {
    let mut w = GzEncoder::new(Vec::new(), Compression::default());
    w.write_all(data).unwrap();
    w.finish().unwrap()
}

fn request(ct: &str, coding: &str, body: &[u8]) -> Vec<u8> {
    let mut r = format!(
        "POST /u HTTP/1.1\r\nHost: app.test\r\nContent-Type: {ct}\r\nContent-Encoding: {coding}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    r.extend_from_slice(body);
    r
}

/// A form of `len` bytes of one letter with the marker after them, far past what is read.
fn past_the_ratio() -> Vec<u8> {
    let form = format!("a={}&q=wafio-test-sql", "x".repeat(3 << 20));
    gzip(form.as_bytes())
}

fn rules(policy: &str, content_scan: bool) -> String {
    let policy = match policy {
        "" => String::new(),
        p => format!(r#""on_decompress_limit":"{p}""#),
    };
    format!(
        r#"{{"semantic_policies":{{{policy}}},"content_scan":{{"enabled":{content_scan},"mode":"block"}},"block_policy":{{"enabled":false}}}}"#
    )
}

/// The status of each request against an application with `rules` in `mode`, and the coverage of
/// the last decision.
async fn statuses(rules: &str, mode: &str, requests: &[Vec<u8>]) -> (Vec<u16>, String) {
    statuses_with("", rules, mode, requests).await
}

async fn statuses_with(
    proxy_config: &str,
    rules: &str,
    mode: &str,
    requests: &[Vec<u8>],
) -> (Vec<u16>, String) {
    let up = http_upstream().await;
    let mut a = app("a1", free_port(), &format!("http://{}", up.addr));
    a.analysis = analysis_setup(rules);
    a.mode = mode.into();
    a.proxy_config = proxy_config.as_bytes().to_vec();
    let (h, proxy) = Harness::serve_with_fake_engine(vec![a]);
    let mut out = Vec::new();
    for r in requests {
        out.push(one(proxy, r).await.status);
    }
    (out, s(&h.last_event().coverage).to_string())
}

/// A form of rows of 1000 bytes, `letters` of them pseudo-random: the fewer, the better it packs.
fn rows(total: usize, letters: usize) -> Vec<u8> {
    let mut seed = 1u64;
    let mut text = b"a=".to_vec();
    while text.len() < total {
        for _ in 0..letters {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            text.push(b'a' + ((seed >> 33) % 26) as u8);
        }
        text.extend(std::iter::repeat_n(b'a', 1000 - letters));
    }
    gzip(&text)
}

/// One request past each limit of unpacking.
fn past_a_limit() -> [(&'static str, Vec<u8>); 4] {
    // Both allow more than 8 MiB by their size on the wire: the size cap stops them, not the ratio.
    let low = rows(9 << 20, 30);
    assert!(low.len() * 50 > 9 << 20, "packed less than 50 times");
    let high = rows(24 << 20, 4);
    assert!(high.len() * 100 > 8 << 20 && high.len() * 100 < 24 << 20);
    let mut layered = b"a=1".to_vec();
    for _ in 0..4 {
        layered = gzip(&layered);
    }
    [
        ("ratio", request(FORM, "gzip", &past_the_ratio())),
        ("size cap, low ratio", request(FORM, "gzip", &low)),
        ("size cap, high ratio", request(FORM, "gzip", &high)),
        (
            "four codings",
            request(FORM, "gzip, gzip, gzip, gzip", &layered),
        ),
    ]
}

#[tokio::test]
async fn block_refuses_a_body_past_each_limit() {
    let (mut got, mut want) = (Vec::new(), Vec::new());
    for (limit, r) in past_a_limit() {
        for content_scan in [false, true] {
            let rules = rules("block", content_scan);
            let (status, coverage) = statuses(&rules, "block", std::slice::from_ref(&r)).await;
            assert_eq!(coverage, "body_decompress_limit", "{limit}");
            got.push((limit, content_scan, status[0]));
            want.push((limit, content_scan, 403));
        }
    }
    assert_eq!(got, want);
}

#[tokio::test]
async fn log_and_an_absent_key_forward_them() {
    for (limit, r) in past_a_limit() {
        for (policy, content_scan) in [("", false), ("", true), ("log", false), ("log", true)] {
            let rules = rules(policy, content_scan);
            let (got, coverage) = statuses(&rules, "block", std::slice::from_ref(&r)).await;
            assert_eq!(
                got,
                [200],
                "{limit}, {policy:?}, content scan {content_scan}"
            );
            assert_eq!(coverage, "body_decompress_limit", "{limit}");
        }
    }
}

#[tokio::test]
async fn monitor_mode_refuses_nothing() {
    let requests = past_a_limit().map(|(_, r)| r);
    let (got, _) = statuses(&rules("block", false), "monitor", &requests).await;
    assert_eq!(got, [200; 4]);
}

#[tokio::test]
async fn an_honest_packed_body_is_served() {
    let requests = [request(FORM, "gzip", &rows(1 << 20, 30))];
    for content_scan in [false, true] {
        let (got, coverage) = statuses(&rules("block", content_scan), "block", &requests).await;
        assert_eq!(
            (got, coverage.as_str()),
            (vec![200], ""),
            "content scan {content_scan}"
        );
    }
}

#[tokio::test]
async fn a_smaller_body_limit_of_the_application_is_the_cap() {
    let requests = [request(FORM, "gzip", &rows(2 << 20, 30))];
    let config = r#"{"max_body_bytes":1048576}"#;
    let (got, _) = statuses_with(config, &rules("block", false), "block", &requests).await;
    assert_eq!(got, [403]);
}

#[tokio::test]
async fn block_refuses_no_other_partly_read_body() {
    let requests = [
        request(FORM, "zstd", b"a=1"),
        request(FORM, "gzip", b"not a gzip stream"),
        // Binary content that stops at the limit leaves no text unread.
        request("application/octet-stream", "gzip", &gzip(&vec![0; 3 << 20])),
    ];
    for content_scan in [false, true] {
        let (got, _) = statuses(&rules("block", content_scan), "block", &requests).await;
        assert_eq!(got, [200; 3], "content scan {content_scan}");
    }
}

#[tokio::test]
async fn a_path_that_is_not_inspected_is_not_refused() {
    let rules = r#"{"semantic_policies":{"on_decompress_limit":"block"},"path_exceptions":[{"path":"/u","inspection_off":true}],"block_policy":{"enabled":false}}"#;
    let requests = [request(FORM, "gzip", &past_the_ratio())];
    assert_eq!(statuses(rules, "block", &requests).await.0, [200]);
}
