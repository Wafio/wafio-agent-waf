//! `ipv6_network`: a limit counts an IPv6 client by its /64 and not by the full address.

use std::sync::Arc;

use wafio_application::deps::engine::{bot_protection_from_rules, load_rules_json};
use wafio_application::{AnalyzeConfig, analyze, blocklist, ratelimit};
use wafio_domain::IncomingRequest;

const ONE: &str = "2001:db8:1:2::1";
const SAME_NETWORK: &str = "2001:db8:1:2:aaaa::9";
const OTHER_NETWORK: &str = "2001:db8:1:3::1";

fn config(rules: &str) -> AnalyzeConfig {
    let res = load_rules_json(rules.as_bytes()).expect("rules");
    AnalyzeConfig {
        rate_limit_store: Some(Arc::new(ratelimit::MemoryStore::new())),
        block_store: Some(Arc::new(blocklist::MemoryStore::new())),
        project_id: "p1".into(),
        path_exceptions: res.path_exceptions,
        l7_flood: res.l7_flood,
        block_policy: res.block_policy,
        bot_protection: res
            .bot_protection
            .as_ref()
            .map(|b| Arc::new(bot_protection_from_rules(b))),
        ..Default::default()
    }
}

/// The category that refused a request of `client`, or "".
fn get(cfg: &AnalyzeConfig, path: &str, client: &str) -> String {
    send(cfg, path, client, "Mozilla/5.0")
}

fn send(cfg: &AnalyzeConfig, path: &str, client: &str, agent: &str) -> String {
    let r = analyze(
        &IncomingRequest {
            method: "GET".into(),
            uri: path.into(),
            forwarded_path: path.as_bytes().to_vec(),
            remote_address: client.as_bytes().to_vec(),
            user_agent: agent.as_bytes().to_vec(),
            ..Default::default()
        },
        cfg,
    );
    if r.action == "allow" {
        return String::new();
    }
    r.categories.join(",")
}

/// Rules with one limit of one request, or a block window after two blocks, with `key` in the
/// object of that limit, and the path and category that show it.
fn limits(key: &str) -> [(&'static str, String, &'static str, &'static str); 3] {
    [
        (
            "path rate limit",
            format!(
                r#"{{"path_exceptions":[{{"path":"/r","match":"exact",
                "rate_limit":{{"max_requests":1,"window_sec":60{key}}}}}]}}"#
            ),
            "/r",
            "PathRateLimit",
        ),
        (
            "flood limit",
            format!(
                r#"{{"l7_flood":{{"enabled":true,"max_requests":1,"window_sec":60,
                "key_fields":["remote_addr","user_agent"]{key}}}}}"#
            ),
            "/r",
            "L7Flood",
        ),
        (
            "block policy",
            format!(
                r#"{{"bot_protection":{{"enabled":true,"mode":"block","ua_blocklist":["evilbot"]}},
                "block_policy":{{"enabled":true,"block_after_n_blocks":2,"block_duration_sec":60,
                "key_fields":["remote_addr"]{key}}}}}"#
            ),
            "/r",
            "Policy",
        ),
    ]
}

/// Uses up the limit as `client`.
fn spend(cfg: &AnalyzeConfig, client: &str) {
    if cfg.block_policy.is_some() {
        assert_eq!(send(cfg, "/r", client, "evilbot/1.0"), "Bot");
        assert_eq!(send(cfg, "/r", client, "evilbot/1.0"), "Bot");
    } else {
        assert_eq!(get(cfg, "/r", client), "");
    }
}

#[test]
fn with_the_key_the_addresses_of_one_network_share_a_limit() {
    for (name, rules, path, category) in limits(r#","ipv6_network":true"#) {
        let cfg = config(&rules);
        spend(&cfg, ONE);
        assert_eq!(get(&cfg, path, SAME_NETWORK), category, "{name}");
        assert_eq!(get(&cfg, path, OTHER_NETWORK), "", "{name}");
    }
}

#[test]
fn without_the_key_each_address_counts_alone() {
    for key in ["", r#","ipv6_network":false"#] {
        for (name, rules, path, category) in limits(key) {
            let cfg = config(&rules);
            spend(&cfg, ONE);
            assert_eq!(get(&cfg, path, SAME_NETWORK), "", "{name}");
            assert_eq!(get(&cfg, path, ONE), category, "{name}");
        }
    }
}

#[test]
fn an_ipv4_client_counts_by_its_address_with_or_without_the_key() {
    for (name, rules, path, category) in limits(r#","ipv6_network":true"#) {
        let cfg = config(&rules);
        spend(&cfg, "203.0.113.4");
        assert_eq!(get(&cfg, path, "203.0.113.5"), "", "{name}");
        assert_eq!(get(&cfg, path, "203.0.113.4"), category, "{name}");
    }
}
