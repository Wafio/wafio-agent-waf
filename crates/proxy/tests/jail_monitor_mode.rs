//! Black-box: the agent-wide jail counts what an app refuses, and nothing of an app in monitor mode.
//! The count is one of the whole process, so this file holds one test.

mod common;
#[path = "common/fake_engine.rs"]
mod fake_engine;

use std::sync::Arc;
use std::time::Duration;

use common::*;
use wafio_agent_io::ip_jail::JailTracker;
use wafio_agent_io::ip_jail_guard::{JAIL_EXEMPT_FORWARDED, jail_exemption_count};

const ATTACK: &[u8] =
    b"GET /item?id=wafio-test-sql HTTP/1.1\r\nHost: app.test\r\nX-Forwarded-For: 203.0.113.9\r\n\r\n";

#[tokio::test]
async fn an_app_in_monitor_mode_does_not_feed_the_jail() {
    let up = http_upstream().await;
    let minute = Duration::from_secs(60);
    let jail = Arc::new(JailTracker::new(1, minute, minute, 16, None));
    let served = |id: &str, mode: &str| {
        let mut setup = wafio_proxy::testing::analysis_setup(b"{}");
        setup.jail = Some(jail.clone());
        let mut a = app(id, free_port(), &format!("http://{}", up.addr));
        a.mode = mode.into();
        a.proxy_config = br#"{"trust_forwarded":true,"trusted_proxies":["127.0.0.1"]}"#.to_vec();
        a.analysis = Arc::new(setup);
        a
    };
    let (monitor, block) = (served("m", "monitor"), served("b", "block"));
    let block_addr = format!("127.0.0.1:{}", block.listen_port).parse().unwrap();
    let (_h, monitor_addr) = Harness::serve_with_fake_engine(vec![monitor, block]);
    // The jail leaves a client that a proxy names alone and counts that it was asked.
    let asked = || jail_exemption_count(JAIL_EXEMPT_FORWARDED);

    assert_eq!(one(monitor_addr, ATTACK).await.status, 200);
    assert_eq!(asked(), 0);
    assert_eq!(one(block_addr, ATTACK).await.status, 403);
    assert_eq!(asked(), 1);
}
