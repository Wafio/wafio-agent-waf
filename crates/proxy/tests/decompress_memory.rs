//! A body that the shared decode memory cuts is not refused by `on_decompress_limit`: that depends
//! on the server, not on the request. A test binary of its own, as the budget is one per process.

mod common;
#[path = "common/fake_engine.rs"]
mod fake_engine;

use std::io::Write;

use common::*;
use flate2::Compression;
use flate2::write::GzEncoder;

#[tokio::test]
async fn a_body_cut_by_the_shared_memory_is_not_refused() {
    let mut w = GzEncoder::new(Vec::new(), Compression::default());
    w.write_all(format!("a={}", "x".repeat(3 << 20)).as_bytes())
        .unwrap();
    let body = w.finish().unwrap();
    let mut r = format!(
        "POST /u HTTP/1.1\r\nHost: app.test\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
        body.len()
    )
    .into_bytes();
    r.extend_from_slice(&body);

    let up = http_upstream().await;
    let mut a = app("a1", free_port(), &format!("http://{}", up.addr));
    a.analysis = analysis_setup(
        r#"{"semantic_policies":{"on_decompress_limit":"block"},"block_policy":{"enabled":false}}"#,
    );
    let (h, proxy) = Harness::serve_with_fake_engine(vec![a]);
    assert_eq!(one(proxy, &r).await.status, 403, "past the ratio");
    // Room for less than the ratio allows.
    wafio_bodyinspect::set_inflight_decode_bytes(512 << 10);
    assert_eq!(one(proxy, &r).await.status, 200);
    assert_eq!(s(&h.last_event().coverage), "body_decompress_limit");
}
