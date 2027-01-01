//! The flood limit of an app: its key fields, the second limit on the address alone, and the
//! requests that go without one.

use std::sync::Arc;

use wafio_application::deps::engine::load_rules_json;
use wafio_application::{AnalyzeConfig, analyze, blocklist, cache_base_semantic_config, ratelimit};
use wafio_domain::{Headers, IncomingRequest};

fn config(flood: &str) -> AnalyzeConfig {
    let rules = format!(r#"{{"l7_flood":{{"enabled":true,"window_sec":60,{flood}}}}}"#);
    let res = load_rules_json(rules.as_bytes()).expect("rules");
    let mut cfg = AnalyzeConfig {
        rate_limit_store: Some(Arc::new(ratelimit::MemoryStore::new())),
        block_store: Some(Arc::new(blocklist::MemoryStore::new())),
        project_id: "p1".into(),
        l7_flood: res.l7_flood,
        ..Default::default()
    };
    cache_base_semantic_config(&mut cfg);
    cfg
}

fn request(address: &str, key: &str) -> IncomingRequest {
    IncomingRequest {
        method: "GET".into(),
        uri: "/f".into(),
        remote_address: address.into(),
        headers: Headers::from([(b"X-Api-Key".to_vec(), vec![key.into()])]),
        ..Default::default()
    }
}

fn blocked(cfg: &AnalyzeConfig, req: &IncomingRequest) -> bool {
    analyze(req, cfg).action == "block"
}

#[test]
fn the_limit_per_address_holds_whatever_the_key_fields_say() {
    let cfg = config(
        r#""max_requests":100,"key_fields":["header:X-Api-Key"],"max_requests_per_address":2"#,
    );
    // A new key with each request never reaches the limit on the key.
    let answers: Vec<bool> = (0..3)
        .map(|i| blocked(&cfg, &request("203.0.113.4:40000", &i.to_string())))
        .collect();
    assert_eq!(answers, [false, false, true]);
    assert!(!blocked(&cfg, &request("198.51.100.9:1", "0")));
}

#[test]
fn without_a_limit_per_address_only_the_key_fields_count() {
    let cfg = config(r#""max_requests":1,"key_fields":["header:X-Api-Key"]"#);
    assert!((0..5).all(|i| !blocked(&cfg, &request("203.0.113.4:1", &i.to_string()))));
    assert!(blocked(&cfg, &request("203.0.113.4:1", "0")));
}

#[test]
fn the_allow_list_of_the_limit_exempts_from_both() {
    let cfg =
        config(r#""max_requests":1,"max_requests_per_address":1,"allow_ips":["203.0.113.4"]"#);
    assert!((0..3).all(|_| !blocked(&cfg, &request("203.0.113.4:1", "a"))));
}

#[test]
fn a_request_that_skips_rate_limits_is_not_counted() {
    let cfg = config(r#""max_requests":1,"max_requests_per_address":1"#);
    let mut skipping = request("203.0.113.4:1", "a");
    skipping.skip_rate_limits = true;
    assert!((0..3).all(|_| !blocked(&cfg, &skipping)));
    assert!(!blocked(&cfg, &request("203.0.113.4:1", "a")));
}

#[test]
fn a_request_the_key_limit_refuses_counts_for_the_address_too() {
    let cfg = config(
        r#""max_requests":1,"key_fields":["header:X-Api-Key"],"max_requests_per_address":2"#,
    );
    let answers = ["a", "a", "b"].map(|key| blocked(&cfg, &request("203.0.113.4:1", key)));
    assert_eq!(answers, [false, true, true]);
}

#[test]
fn the_limit_per_address_counts_an_ipv6_client_by_its_network() {
    let cfg = config(r#""max_requests":100,"max_requests_per_address":2"#);
    let answers = [
        "[2001:db8:1:2::1]:1",
        "[2001:db8:1:2:aaaa::2]:1",
        "2001:db8:1:2:ffff:ffff:ffff:ffff",
        "[2001:db8:1:3::1]:1",
        "203.0.113.8:1",
        "203.0.113.9:1",
    ]
    .map(|address| blocked(&cfg, &request(address, "a")));
    assert_eq!(answers, [false, false, true, false, false, false]);
}
