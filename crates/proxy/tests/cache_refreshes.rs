//! How many stale copies of an app are fetched again at once.

#[path = "common/cache_site.rs"]
mod cache_site;
mod common;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use cache_site::*;
use common::*;
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::TcpListener;

/// An upstream that answers its first forty requests at once and holds each later one for three
/// seconds.
async fn slow_after_forty() -> TestUpstream {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = TestUpstream {
        addr: l.local_addr().unwrap(),
        accepts: Arc::default(),
        seen: Arc::default(),
    };
    let seen = up.seen.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let seen = seen.clone();
            tokio::spawn(async move {
                let mut r = BufReader::new(s);
                while let Ok(Some((line, headers))) = read_head(&mut r).await {
                    let n = {
                        let mut seen = seen.lock().unwrap();
                        let body = Vec::new();
                        seen.push(Seen {
                            line,
                            headers,
                            body,
                        });
                        seen.len()
                    };
                    if n > 40 {
                        tokio::time::sleep(Duration::from_secs(3)).await;
                    }
                    let answer = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nCache-Control: public, max-age=1, stale-while-revalidate=60\r\n\r\npage";
                    if r.get_mut().write_all(answer).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    up
}

/// Asks for the forty pages and returns how many are answered with a stale copy. One after the
/// other, so that no read of a copy waits for another's place on the disk.
async fn ask_all(addr: SocketAddr) -> usize {
    let mut stale = 0;
    for i in 0..40 {
        let reply = one(addr, &get(&format!("/p{i}"))).await;
        stale += usize::from(x_cache(&reply) == "STALE");
    }
    stale
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_refreshes_sixteen_pages_at_once_and_the_next_request_tries_the_others() {
    let s = site(slow_after_forty().await, spec(), |_| {}).await;
    // One after the other, so that every copy is made.
    for i in 0..40 {
        fetch(s.addr, &get(&format!("/p{i}"))).await;
    }
    tokio::time::sleep(Duration::from_millis(2100)).await;
    assert_eq!(ask_all(s.addr).await, 40, "none waits");
    for _ in 0..500 {
        if s.up.count() >= 56 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(s.up.count(), 56, "sixteen at once");
    // The application answers, the places come free and the next requests try again.
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(200)).await;
        ask_all(s.addr).await;
        if s.up.count() > 56 {
            break;
        }
    }
    assert!((57..=72).contains(&s.up.count()), "{}", s.up.count());
}
