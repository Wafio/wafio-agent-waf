//! A request whose rules may take long to read it is inspected off its worker thread.

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::*;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use wafio_engine_rules::{CustomGuiRule, RuleCondition};
use wafio_proxy::{Proxy, ProxyOptions};

async fn answered(addr: std::net::SocketAddr, raw: Vec<u8>) -> Instant {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(&raw).await.unwrap();
    let mut r = tokio::io::BufReader::new(s);
    assert_eq!(read_reply(&mut r).await.unwrap().status, 200);
    Instant::now()
}

#[test]
fn a_request_with_much_rule_text_does_not_hold_up_its_worker() {
    let client = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();
    let up = client.block_on(http_upstream());
    let server = wafio_proxy::runtime_builder()
        .worker_threads(1)
        .build()
        .unwrap();
    let mut setup = wafio_proxy::testing::analysis_setup(RULES.as_bytes());
    setup.analyze.custom_gui_rules = (0..200)
        .map(|i| CustomGuiRule {
            id: format!("r{i}"),
            enabled: true,
            action: "block".into(),
            conditions: vec![RuleCondition {
                field: "query".into(),
                operator: "regex".into(),
                value: format!("(?i)union.{{0,100}}exec{i}"),
                ..Default::default()
            }],
            ..Default::default()
        })
        .collect();
    let port = free_port();
    let proxy = {
        let _g = server.enter();
        let p = Proxy::new(ProxyOptions::new(Arc::new(|_| {})));
        let mut a = app("a1", port, &format!("http://{}", up.addr));
        a.analysis = Arc::new(setup);
        p.apply(vec![a]).unwrap();
        p
    };
    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    client.block_on(async {
        // Compiles the patterns.
        answered(addr, get("/s?a=1")).await;
        // Uneven gaps between the starts lead each pattern to a new state at nearly every byte.
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let query: String = (0..700)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                format!("union{}", "x".repeat((x % 7) as usize))
            })
            .collect();
        let started = Instant::now();
        let long = tokio::spawn(answered(addr, get(&format!("/s?{query}"))));
        tokio::time::sleep(Duration::from_millis(5)).await;
        let sent = Instant::now();
        let short = answered(addr, get("/s?a=1")).await - sent;
        let long = long.await.unwrap() - started;
        assert!(short < long / 2, "{short:?} while {long:?}");
    });
    drop(proxy);
    server.shutdown_background();
}
