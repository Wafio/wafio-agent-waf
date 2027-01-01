//! Block and IP rules of a path exception on a path that a more specific exception decides:
//! `access_below` keeps them, `access_open` lifts them.

use std::sync::Arc;

use wafio_application::deps::engine::load_rules_json;
use wafio_application::{AnalyzeConfig, analyze, ratelimit};
use wafio_domain::IncomingRequest;

const INSIDE: &str = "203.0.113.4";
const OUTSIDE: &str = "198.51.100.9";

fn config(exceptions: &[&str]) -> AnalyzeConfig {
    let rules = format!(r#"{{"path_exceptions":[{}]}}"#, exceptions.join(","));
    let res = load_rules_json(rules.as_bytes()).expect("rules");
    AnalyzeConfig {
        rate_limit_store: Some(Arc::new(ratelimit::MemoryStore::new())),
        path_exceptions: res.path_exceptions,
        ..Default::default()
    }
}

fn request(path: &str, client: &str) -> IncomingRequest {
    IncomingRequest {
        method: "GET".into(),
        uri: path.into(),
        forwarded_path: path.as_bytes().to_vec(),
        remote_address: format!("{client}:1234").into_bytes(),
        user_agent: b"Mozilla/5.0".to_vec(),
        ..Default::default()
    }
}

/// The refusal by a path exception, or "" for a request that passes.
fn verdict(cfg: &AnalyzeConfig, path: &str, client: &str) -> String {
    refusal(cfg, &request(path, client))
}

fn refusal(cfg: &AnalyzeConfig, req: &IncomingRequest) -> String {
    let r = analyze(req, cfg);
    if r.action == "allow" {
        return String::new();
    }
    r.categories.join(",")
}

const OFFICE: &str = r#""ip_rules":{"mode":"allowlist","ips":["203.0.113.0/24"]}"#;
const BELOW: &str = r#""access_below":true"#;
const LIMIT: &str = r#""rate_limit":{"max_requests":100,"window_sec":60}"#;

fn entry(path: &str, kind: &str, settings: &[&str]) -> String {
    let mut out = format!(r#"{{"path":"{path}","match":"{kind}""#);
    for s in settings {
        out.push(',');
        out.push_str(s);
    }
    out.push('}');
    out
}

fn of(entries: &[String]) -> AnalyzeConfig {
    config(&entries.iter().map(String::as_str).collect::<Vec<_>>())
}

#[test]
fn without_the_key_only_the_deciding_entry_holds() {
    let cfg = of(&[
        entry("/admin", "prefix", &[OFFICE]),
        entry("/admin/api", "prefix", &[LIMIT]),
        entry("/shut", "prefix", &[r#""block":{}"#]),
        entry("/shut/deep", "prefix", &[LIMIT]),
    ]);
    assert_eq!(verdict(&cfg, "/admin/x", OUTSIDE), "PathIPRule");
    assert_eq!(verdict(&cfg, "/admin/api/x", OUTSIDE), "");
    assert_eq!(verdict(&cfg, "/shut/deep", OUTSIDE), "");
}

#[test]
fn with_the_key_block_and_ip_rules_hold_below() {
    let cfg = of(&[
        entry("/admin", "prefix", &[OFFICE, BELOW]),
        entry("/admin/api", "prefix", &[LIMIT]),
        entry("/admin", "exact", &[LIMIT]),
        entry("/shut", "prefix", &[r#""block":{}"#, BELOW]),
        entry("/shut/deep", "prefix", &[LIMIT]),
    ]);
    for path in ["/admin", "/admin/api/x", "/ADMIN/API"] {
        assert_eq!(verdict(&cfg, path, OUTSIDE), "PathIPRule", "{path}");
        assert_eq!(verdict(&cfg, path, INSIDE), "", "{path}");
    }
    assert_eq!(verdict(&cfg, "/shut/deep", INSIDE), "PathBlock");
    assert_eq!(verdict(&cfg, "/elsewhere", OUTSIDE), "");
}

#[test]
fn an_entry_with_its_own_setting_brings_it_in_place_of_the_one_above() {
    let partner = r#""ip_rules":{"mode":"allowlist","ips":["198.51.100.0/24"]}"#;
    let cfg = of(&[
        entry("/admin", "prefix", &[OFFICE, BELOW]),
        entry("/admin/api", "prefix", &[partner]),
        entry("/admin/api/v1", "prefix", &[LIMIT]),
        entry("/shut", "prefix", &[r#""block":{}"#, BELOW]),
        entry("/shut/office", "prefix", &[OFFICE]),
    ]);
    assert_eq!(verdict(&cfg, "/admin/api/x", OUTSIDE), "");
    // A block above is another setting than the list below.
    assert_eq!(verdict(&cfg, "/shut/office", INSIDE), "PathBlock");
    // The entry in between does not decide this path and does not hold below itself.
    assert_eq!(verdict(&cfg, "/admin/api/v1", OUTSIDE), "PathIPRule");
    assert_eq!(verdict(&cfg, "/admin/api/v1", INSIDE), "");
}

#[test]
fn an_open_entry_lifts_what_holds_from_above() {
    let cfg = of(&[
        entry("/shut", "prefix", &[r#""block":{}"#, BELOW]),
        entry("/shut/health", "exact", &[r#""access_open":true"#]),
        entry("/admin", "prefix", &[OFFICE, BELOW]),
        entry("/admin/hook", "prefix", &[LIMIT, r#""access_open":true"#]),
        entry("/admin/hook/deep", "prefix", &[LIMIT]),
    ]);
    assert_eq!(verdict(&cfg, "/shut/health", OUTSIDE), "");
    assert_eq!(verdict(&cfg, "/shut/other", OUTSIDE), "PathBlock");
    assert_eq!(verdict(&cfg, "/admin/hook", OUTSIDE), "");
    assert_eq!(verdict(&cfg, "/admin/hook/deep", OUTSIDE), "");
    // Opening reads the path as written.
    assert_eq!(verdict(&cfg, "/shut/HEALTH", OUTSIDE), "PathBlock");
    assert_eq!(verdict(&cfg, "/admin/HOOK", OUTSIDE), "PathIPRule");
    assert_eq!(verdict(&cfg, "/ADMIN/HOOK", OUTSIDE), "PathIPRule");
}

#[test]
fn every_reading_of_a_path_with_a_parameter_segment_must_pass() {
    let tricky = "/admin/api/..;/secret";
    let below = of(&[
        entry("/admin", "prefix", &[OFFICE, BELOW]),
        entry("/admin/api", "prefix", &[LIMIT]),
    ]);
    assert_eq!(verdict(&below, tricky, OUTSIDE), "PathIPRule");
    assert_eq!(verdict(&below, tricky, INSIDE), "");

    let wider = r#""ip_rules":{"mode":"allowlist","ips":["0.0.0.0/0"]}"#;
    let own = of(&[
        entry("/admin", "prefix", &[OFFICE, BELOW]),
        entry("/admin/api", "prefix", &[wider]),
    ]);
    assert_eq!(verdict(&own, tricky, OUTSIDE), "PathIPRule");

    let open = of(&[
        entry("/admin", "prefix", &[OFFICE, BELOW]),
        entry("/admin/api", "prefix", &[r#""access_open":true"#]),
    ]);
    assert_eq!(verdict(&open, "/admin/api/x", OUTSIDE), "");
    assert_eq!(verdict(&open, tricky, OUTSIDE), "PathIPRule");
}

#[test]
fn disabled_entries_do_not_count() {
    let off = r#""disabled":true"#;
    let cfg = of(&[
        entry("/admin", "prefix", &[OFFICE, BELOW, off]),
        entry("/admin/api", "prefix", &[LIMIT]),
        entry("/shut", "prefix", &[r#""block":{}"#, BELOW]),
        entry("/shut/health", "exact", &[r#""access_open":true"#, off]),
    ]);
    assert_eq!(verdict(&cfg, "/admin/api", OUTSIDE), "");
    assert_eq!(verdict(&cfg, "/shut/health", OUTSIDE), "PathBlock");
}

#[test]
fn a_regex_entry_holds_below_too() {
    let cfg = of(&[
        entry("^/ad.in", "regex", &[OFFICE, BELOW]),
        entry("/admin/api", "prefix", &[LIMIT]),
    ]);
    assert_eq!(verdict(&cfg, "/admin/api/x", OUTSIDE), "PathIPRule");
    assert_eq!(verdict(&cfg, "/admin/api/x", INSIDE), "");
}

#[test]
fn the_script_of_a_path_is_covered_as_well() {
    let mut req = request("/folder/", OUTSIDE);
    req.script_path = b"/folder/index.php".to_vec();
    let entries = |key: &str| {
        of(&[
            entry("^/folder/ind", "regex", &[r#""block":{}"#, key]),
            entry("/folder/index.php", "exact", &[LIMIT]),
        ])
    };
    assert_eq!(refusal(&entries(r#""access_below":false"#), &req), "");
    assert_eq!(refusal(&entries(BELOW), &req), "PathBlock");
}
