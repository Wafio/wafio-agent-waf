//! What a key means when the stored policy, or the stored proxy settings of an application, lack it,
//! from the tables the control plane keeps (`policy-absent-keys.json`, `proxy-absent-keys.json`);
//! the dashboard shows the same values.

use serde_json::{Map, Value, json};
use wafio_agent_io::ws_config::{WsAppPolicy, parse_ws_app_policy};
use wafio_application::deps::engine::load_rules_json;
use wafio_engine_rules::config::LoadResult;

/// The document that holds `value` at `path`, or only the objects around it.
fn document(path: &str, value: Option<&Value>) -> Vec<u8> {
    let mut keys = path.rsplit('.');
    let last = keys.next().expect("a key");
    let mut doc = Map::new();
    if let Some(v) = value {
        doc.insert(last.into(), v.clone());
    }
    for key in keys {
        doc = Map::from_iter([(key.to_string(), Value::Object(doc))]);
    }
    serde_json::to_vec(&doc).expect("JSON")
}

/// What the agent runs on, with one spelling for each value that has two.
fn read(doc: &[u8]) -> (LoadResult, Result<WsAppPolicy, String>) {
    let mut r = load_rules_json(doc).expect("rules");
    let unset = |text: &mut String, default: &str| {
        if text == default {
            text.clear();
        }
    };
    if let Some(b) = &mut r.block_policy {
        unset(&mut b.target, "waf");
    }
    if let Some(c) = &mut r.challenge {
        c.allow_local_ips.get_or_insert(true);
        for format in [
            &mut c.waf_block_format,
            &mut c.policy_block_format,
            &mut c.geo_block_format,
            &mut c.ip_rep_block_format,
        ] {
            unset(format, "html");
        }
    }
    if let Some(c) = &mut r.content_scan {
        unset(&mut c.on_incomplete, "log");
    }
    if let Some(sp) = &mut r.semantic_policies {
        sp.scan_all_headers.get_or_insert(true);
        sp.record_weak_detections.get_or_insert(true);
        unset(&mut sp.on_uninspected, "log");
        unset(&mut sp.on_decompress_limit, "log");
        for engine in [
            &mut sp.sql,
            &mut sp.xss,
            &mut sp.cmd,
            &mut sp.php,
            &mut sp.python,
            &mut sp.lfi,
            &mut sp.ssrf,
            &mut sp.java,
            &mut sp.nosql,
            &mut sp.ssti,
            &mut sp.xxe,
            &mut sp.deser,
            &mut sp.ldap,
            &mut sp.proto_pollution,
            &mut sp.jwt,
            &mut sp.graphql,
            &mut sp.header_injection,
            &mut sp.open_redirect,
            &mut sp.prompt_injection,
            &mut sp.anomaly,
        ]
        .into_iter()
        .flatten()
        {
            unset(&mut engine.action, "block");
        }
    }
    (r, parse_ws_app_policy(doc))
}

/// Another value the key takes.
fn other(path: &str, value: &Value) -> Value {
    let key = path.rsplit('.').next().expect("a key");
    match value {
        Value::Bool(b) => json!(!b),
        Value::Number(_) if key == "page_status" => json!(403),
        Value::Number(_) if key == "count_window_sec" => json!(86400),
        Value::Number(n) => json!(n.as_i64().expect("a whole number") + 7),
        Value::Array(_) => match key {
            "good_bots" => {
                json!([{"id": "g1", "name": "Mine", "user_agent": "MineBot/", "skip": ["score"]}])
            }
            "allowed_origins" => json!(["https://a.example"]),
            "custom_blocklist_hashes" | "custom_allowlist_hashes" => json!(["a".repeat(64)]),
            "allow_countries" | "block_countries" => json!(["ID"]),
            "key_fields" => json!(["host"]),
            _ => json!(["203.0.113.9"]),
        },
        _ => json!(match key {
            "type" => "turnstile",
            "trigger" => "on_bot_detect",
            "target" => "kernel",
            "on_incomplete" | "on_uninspected" | "on_decompress_limit" => "block",
            "mode" | "action" => "log",
            _ if key.ends_with("_format") => "json",
            _ => "x",
        }),
    }
}

#[test]
fn an_absent_key_reads_as_the_table_says_and_every_key_is_read() {
    let table: Value = serde_json::from_slice(include_bytes!("data/policy-absent-keys.json"))
        .expect("the table is JSON");
    let mut wrong = Vec::new();
    for (path, value) in table["absent_means"].as_object().expect("rows") {
        let absent = read(&document(path, None));
        if read(&document(path, Some(value))) != absent {
            wrong.push(format!("{path}: absent is not {value}"));
        }
        // The mode of bot protection is the one whose default is "log".
        let other = match path.as_str() {
            "bot_protection.mode" => json!("block"),
            _ => other(path, value),
        };
        if read(&document(path, Some(&other))) == absent {
            wrong.push(format!("{path}: {other} changes nothing"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn an_absent_proxy_setting_reads_as_the_table_says_and_every_one_is_read() {
    let table: Value = serde_json::from_slice(include_bytes!("data/proxy-absent-keys.json"))
        .expect("the table is JSON");
    let read = |doc: &[u8]| wafio_domain::proxyconfig::parse_proxy_config(doc).expect("settings");
    let mut wrong = Vec::new();
    for (path, value) in table["absent_means"].as_object().expect("rows") {
        let absent = read(&document(path, None));
        if read(&document(path, Some(value))) != absent {
            wrong.push(format!("{path}: absent is not {value}"));
        }
        let other = match path.as_str() {
            "path_upstreams" => json!([{"path": "/api", "upstream_url": "http://127.0.0.1:9001"}]),
            "bot_exempt" => json!([{"network": "203.0.113.9", "until": "2030-01-01T00:00:00Z"}]),
            "req_headers.add" | "resp_headers.add" => json!({"X-A": "b"}),
            "strip_path_prefix" => json!("/shop"),
            _ => match value {
                Value::Bool(b) => json!(!b),
                Value::Number(n) => json!(n.as_i64().expect("a whole number") + 1024),
                Value::Array(_) => json!(["203.0.113.9"]),
                _ => json!("x"),
            },
        };
        if read(&document(path, Some(&other))) == absent {
            wrong.push(format!("{path}: {other} changes nothing"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
