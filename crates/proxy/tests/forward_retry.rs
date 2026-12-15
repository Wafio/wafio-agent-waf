//! At most one retry of a failed upstream exchange: never after a timeout, and a request that
//! reached the upstream whole only when its method is idempotent.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use common::*;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;

/// An upstream that reads each request whole, then closes the connection without an answer.
async fn hang_up_upstream() -> TestUpstream {
    raw_upstream(|_: &Seen| (Vec::new(), true)).await
}

fn serve(upstream: std::net::SocketAddr, proxy_config: &str) -> (Harness, std::net::SocketAddr) {
    let mut a = app("a1", free_port(), &format!("http://{upstream}"));
    a.proxy_config = proxy_config.as_bytes().to_vec();
    Harness::serve(vec![a])
}

#[tokio::test]
async fn a_post_the_upstream_received_is_not_sent_again() {
    let up = hang_up_upstream().await;
    let (_h, proxy) = serve(up.addr, "");
    let r = one(
        proxy,
        &post("/checkout", "application/x-www-form-urlencoded", b"order=1"),
    )
    .await;
    assert_eq!(r.status, 502, "{r:?}");
    assert_eq!(up.count(), 1);
}

#[tokio::test]
async fn an_idempotent_request_is_sent_once_more() {
    let up = hang_up_upstream().await;
    let (_h, proxy) = serve(up.addr, "");
    let r = one(proxy, &get("/")).await;
    assert_eq!(r.status, 502, "{r:?}");
    assert_eq!(up.count(), 2);
}

#[tokio::test]
async fn a_timed_out_request_is_not_sent_again() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let seen = requests.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                if s.read(&mut buf).await.unwrap_or(0) > 0 {
                    seen.fetch_add(1, Ordering::SeqCst);
                }
                tokio::time::sleep(Duration::from_secs(5)).await;
            });
        }
    });
    let (_h, proxy) = serve(addr, r#"{"timeouts":{"upstream_ms":300}}"#);
    let r = one(proxy, &get("/slow")).await;
    assert!(r.status >= 500, "{r:?}");
    // A second attempt would have reached the upstream by now.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(requests.load(Ordering::SeqCst), 1);
}
