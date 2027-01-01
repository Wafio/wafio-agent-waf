//! The refusals of the rules validator in the order it makes them, what the loader fills in and
//! drops from a document, and how path exceptions are ordered, compiled and matched.

use wafio_engine_rules::*;

const KEY64: &str = "0123456789012345678901234567890123456789012345678901234567890123";

fn verdict(doc: &str) -> String {
    match check_rules_json(doc.as_bytes()) {
        Ok(_) => "ok".into(),
        Err(e) => e.to_string(),
    }
}

fn exception(body: &str) -> String {
    format!(r#"{{"path_exceptions":[{body}]}}"#)
}

fn expect_all(cases: &[(String, String)]) {
    let bad: Vec<String> = cases
        .iter()
        .filter_map(|(doc, want)| {
            let got = verdict(doc);
            (got != *want).then(|| format!("{doc}\n  want: {want}\n  got:  {got}"))
        })
        .collect();
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

fn case(doc: impl Into<String>, want: impl Into<String>) -> (String, String) {
    (doc.into(), want.into())
}

#[test]
fn the_project_blocks_are_refused_with_their_own_message() {
    let key_hint = "(allowed: remote_addr, user_agent, host, request_id, or header:Header-Name)";
    expect_all(&[
        case(
            r#"{"block_policy":{"target":"x"}}"#,
            "block_policy.target must be waf or kernel",
        ),
        case(
            r#"{"block_policy":{"block_after_n_blocks":1000}}"#,
            "block_policy.block_after_n_blocks must be 1–999",
        ),
        case(
            r#"{"block_policy":{"block_duration_sec":604801}}"#,
            "block_policy.block_duration_sec must be 1–604800 (max 7 days)",
        ),
        case(
            r#"{"block_policy":{"count_window_sec":3599}}"#,
            "block_policy.count_window_sec must be 0 or 3600–2592000 (max 30 days)",
        ),
        case(
            r#"{"block_policy":{"count_window_sec":2592001}}"#,
            "block_policy.count_window_sec must be 0 or 3600–2592000 (max 30 days)",
        ),
        case(r#"{"block_policy":{"count_window_sec":3600}}"#, "ok"),
        case(r#"{"block_policy":{"count_window_sec":0}}"#, "ok"),
        case(
            r#"{"block_policy":{"key_fields":["remote_addr","bogus"]}}"#,
            format!(r#"block_policy.key_fields: field not supported: "bogus" {key_hint}"#),
        ),
        case(
            r#"{"block_policy":{"key_fields":["header:X-Id"," ","host"]}}"#,
            "ok",
        ),
        case(
            r#"{"block_policy":{"key_fields":["header: "]}}"#,
            format!(r#"block_policy.key_fields: field not supported: "header:" {key_hint}"#),
        ),
        case(
            r#"{"request_body_limit":"2G"}"#,
            "request_body_limit max 1G",
        ),
        case(
            r#"{"request_body_limit":"abc"}"#,
            "request_body_limit: invalid format (e.g. 1M, 512K, 128K)",
        ),
        case(r#"{"request_body_limit":"1G"}"#, "ok"),
        case(r#"{"request_body_limit":""}"#, "ok"),
        case(
            r#"{"bot_protection":{"mode":"x"}}"#,
            "bot_protection.mode must be one of: off, log, block, score",
        ),
        case(
            r#"{"bot_protection":{"base_score":1000}}"#,
            "bot_protection.base_score must be 0–999",
        ),
        case(
            r#"{"bot_protection":{"score_threshold":10000}}"#,
            "bot_protection.score_threshold must be 1–9999",
        ),
        case(
            r#"{"geo":{"block_countries":["ID"," us ","USA"]}}"#,
            r#"geo.block_countries: invalid country code (ISO 3166-1 alpha-2): "USA""#,
        ),
        case(
            r#"{"geo":{"allow_countries":["1A"]}}"#,
            r#"geo.allow_countries: invalid country code (ISO 3166-1 alpha-2): "1A""#,
        ),
        case(
            r#"{"geo":{"block_ips":["10.0.0.0/8","1.2.3"]}}"#,
            r#"geo.block_ips: not a valid IP or CIDR: "1.2.3" (e.g. 1.2.3.4, 10.0.0.0/8)"#,
        ),
        case(r#"{"geo":{"allow_ips":["::1","2001:db8::/32",""]}}"#, "ok"),
        case(
            r#"{"l7_flood":{"enabled":true,"max_requests":0,"window_sec":10}}"#,
            "l7_flood.max_requests must be 1–100000",
        ),
        case(
            r#"{"l7_flood":{"enabled":true,"max_requests":5,"window_sec":90000}}"#,
            "l7_flood.window_sec must be 1–86400 (max 24 hours)",
        ),
        case(
            r#"{"l7_flood":{"enabled":true,"max_requests":5,"window_sec":10,"key_fields":["x"]}}"#,
            format!(r#"l7_flood.key_fields: field not supported: "x" {key_hint}"#),
        ),
        case(r#"{"l7_flood":{"enabled":false,"max_requests":0}}"#, "ok"),
        case(
            r#"{"siem":{"webhook_url":"ftp://x"}}"#,
            "siem.webhook_url must be a valid URL (http or https)",
        ),
        case(r#"{"siem":{"webhook_url":"HTTPS://hook.example/x"}}"#, "ok"),
        case(
            r#"{"siem":{"webhook_url":"https:hook"}}"#,
            "siem.webhook_url must be a valid URL (http or https)",
        ),
        case(
            r#"{"siem":{"webhook_url":"https://a b"}}"#,
            "siem.webhook_url must be a valid URL (http or https)",
        ),
        case(
            r#"{"semantic_policies":{"sql":{"block_threshold":101}}}"#,
            "semantic_policies.sql.block_threshold must be 0–100",
        ),
        case(
            r#"{"semantic_policies":{"xss":{"soft_threshold":-1}}}"#,
            "semantic_policies.xss.soft_threshold must be 0–100",
        ),
        case(
            r#"{"semantic_policies":{"cmd":{"block_threshold":2,"soft_threshold":3}}}"#,
            "semantic_policies.cmd.soft_threshold must not exceed block_threshold",
        ),
        case(
            r#"{"semantic_policies":{"cmd":{"block_threshold":3,"soft_threshold":3}}}"#,
            "ok",
        ),
        case(
            r#"{"content_scan":{"enabled":true,"mode":"x"}}"#,
            "rules_json invalid: content_scan.mode must be block, log or disabled",
        ),
        case(
            r#"{"content_scan":{"enabled":true,"mode":"log","max_scan_size_bytes":-1}}"#,
            "rules_json invalid: content_scan.max_scan_size_bytes must be between 0 and 104857600",
        ),
        case(
            r#"{"content_scan":{"enabled":true,"mode":"log","max_scan_size_bytes":1024}}"#,
            "ok",
        ),
    ]);
}

#[test]
fn the_first_failing_block_is_the_one_named() {
    expect_all(&[
        case(
            r#"{"semantic_policies":{"sql":{"block_threshold":200}},"geo":{"block_ips":["x"]},"bot_protection":{"mode":"x"},"block_policy":{"target":"x"}}"#,
            "block_policy.target must be waf or kernel",
        ),
        case(
            r#"{"semantic_policies":{"sql":{"block_threshold":200}},"geo":{"block_ips":["x"]},"bot_protection":{"mode":"x"}}"#,
            "bot_protection.mode must be one of: off, log, block, score",
        ),
        case(
            r#"{"semantic_policies":{"sql":{"block_threshold":200}},"geo":{"block_ips":["x"]}}"#,
            r#"geo.block_ips: not a valid IP or CIDR: "x" (e.g. 1.2.3.4, 10.0.0.0/8)"#,
        ),
        case(
            r#"{"semantic_policies":{"sql":{"block_threshold":200}}}"#,
            "semantic_policies.sql.block_threshold must be 0–100",
        ),
        case(
            r#"{"request_body_limit":"2G","block_policy":{"target":"kernel"},"semantic_policies":{"sql":{"block_threshold":200}}}"#,
            "request_body_limit max 1G",
        ),
    ]);
}

#[test]
fn a_path_exception_is_refused_with_its_index() {
    let long_path = "/".repeat(501);
    let long_message = "m".repeat(201);
    let many: Vec<String> = (0..51).map(|i| format!(r#"{{"path":"/p{i}"}}"#)).collect();
    let mut cases = vec![
        case(
            format!(r#"{{"path_exceptions":[{}]}}"#, many.join(",")),
            "path_exceptions: max 50 exceptions allowed (got 51)",
        ),
        case(
            exception(r#"{"path":""}"#),
            "path_exceptions[0].path must not be empty",
        ),
        case(
            exception(&format!(r#"{{"path":"/ok"}},{{"path":"{long_path}"}}"#)),
            "path_exceptions[0].path too long (max 500 chars)",
        ),
        case(
            exception(r#"{"path":"/a","match":"glob"}"#),
            r#"path_exceptions[0].match must be 'prefix', 'exact', or 'regex' (got "glob")"#,
        ),
        case(
            exception(r#"{"path":"/a","ip_rules":{"mode":"x","ips":["1.1.1.1"]}}"#),
            "path_exceptions[0].ip_rules.mode must be 'allowlist' or 'blocklist'",
        ),
        case(
            exception(r#"{"path":"/a","ip_rules":{"mode":"allowlist","ips":[]}}"#),
            "path_exceptions[0].ip_rules.ips must not be empty when ip_rules is set",
        ),
        case(
            exception(r#"{"path":"/a","block":{"status":200}}"#),
            "path_exceptions[0].block.status must be 400..599 (default 403)",
        ),
        case(
            exception(&format!(
                r#"{{"path":"/a","block":{{"status":451,"message":"{long_message}"}}}}"#
            )),
            "path_exceptions[0].block.message too long (max 200 chars)",
        ),
        case(
            exception(r#"{"path":"/a","rate_limit":{"max_requests":0,"window_sec":1}}"#),
            "path_exceptions[0].rate_limit.max_requests must be 1..1000000",
        ),
        case(
            exception(r#"{"path":"/a","rate_limit":{"max_requests":1,"window_sec":0}}"#),
            "path_exceptions[0].rate_limit.window_sec must be 1..86400",
        ),
        case(
            exception(r#"{"path":"/a","body_size_limit":-1}"#),
            "path_exceptions[0].body_size_limit must be >= 0",
        ),
        case(
            exception(
                r#"{"path":"/a","login_protection":{"enabled":true,"max_attempts":0,"window_sec":5}}"#,
            ),
            "path_exceptions[0].login_protection.max_attempts must be > 0",
        ),
        case(
            exception(
                r#"{"path":"/a","login_protection":{"enabled":true,"max_attempts":3,"window_sec":0}}"#,
            ),
            "path_exceptions[0].login_protection.window_sec must be > 0",
        ),
        case(
            exception(r#"{"path":"/a","login_protection":{"enabled":false,"max_attempts":0}}"#),
            "ok",
        ),
        case(
            exception(
                r#"{"path":"/a","field_rules":[{"field":"a","action":"mask"},{"field":"","action":"mask"}]}"#,
            ),
            "path_exceptions[0].field_rules[1].field must not be empty",
        ),
        case(
            exception(r#"{"path":"/a","field_rules":[{"field":"a","action":"hash"}]}"#),
            "path_exceptions[0].field_rules[0].action must be 'mask', 'encrypt_aes', or 'decrypt_aes'",
        ),
        case(
            exception(
                r#"{"path":"/a","field_rules":[{"field":"a","action":"encrypt_aes","aes_key":"short"}]}"#,
            ),
            "path_exceptions[0].field_rules[0].aes_key must be 64 hex chars (AES-256)",
        ),
        case(
            exception(&format!(
                r#"{{"path":"/a","field_rules":[{{"field":"a","action":"decrypt_aes","aes_key":"{KEY64}"}},{{"field":"b","action":"mask"}}]}}"#
            )),
            "ok",
        ),
        case(
            exception(r#"{"path":"/a","response_decrypt_aes":"short"}"#),
            "path_exceptions[0].response_decrypt_aes must be 64 hex chars (AES-256)",
        ),
        case(
            exception(
                r#"{"path":"/a","response_field_rules":[{"field":"","action":"decrypt_aes"}]}"#,
            ),
            "path_exceptions[0].response_field_rules[0].field must not be empty",
        ),
        case(
            exception(r#"{"path":"/a","response_field_rules":[{"field":"a","action":"mask"}]}"#),
            "path_exceptions[0].response_field_rules[0].action must be 'decrypt_aes'",
        ),
        case(
            exception(
                r#"{"path":"/a","response_field_rules":[{"field":"a","action":"decrypt_aes","aes_key":"x"}]}"#,
            ),
            "path_exceptions[0].response_field_rules[0].aes_key must be 64 hex chars (AES-256)",
        ),
        case(
            exception(r#"{"path":"/a","semantic_override":{"sql":{"block_threshold":200}}}"#),
            "path_exceptions[0]: semantic_policies.sql.block_threshold must be 0–100",
        ),
        case(
            exception(r#"{"path":"/a","semantic_override":{"flux_detector":{"disabled":true}}}"#),
            "ok",
        ),
        case(
            exception(r#"{"path":"/a","semantic_override":{"SQL":{"disabled":true}}}"#),
            "rules_json invalid: path_exceptions: semantic_override.SQL is unsupported",
        ),
        case(
            exception(
                r#"{"path":"/a","tuning":{"target":{"components":["query:a"]},"effect":{"skip_semantic":["sql","flux"]}}}"#,
            ),
            "ok",
        ),
        case(
            exception(
                r#"{"path":"/a","tuning":{"target":{"components":["query:a"]},"effect":{"skip_semantic":[" "]}}}"#,
            ),
            "path_exceptions[0].tuning: effect: skip_semantic: empty entry",
        ),
    ];
    // The refusal that names the pattern keeps its compile error after the fixed part.
    let bad_regex = verdict(&exception(r#"{"path":"(","match":"regex"}"#));
    assert!(
        bad_regex.starts_with("path_exceptions[0].path invalid regex: "),
        "{bad_regex}"
    );
    cases.push(case(exception(r#"{"path":"^/a+$","match":"regex"}"#), "ok"));
    expect_all(&cases);
}

#[test]
fn the_loader_fills_defaults_and_collects_what_it_dropped() {
    let doc = r#"{
        "thresholds":{"block":100,"log":150},
        "request_body_limit":"2M",
        "block_policy":{"enabled":true,"key_field":" user_agent "},
        "bot_protection":{"enabled":true,"ua_blocklist":["x","x",""]},
        "challenge":{"enabled":true,"type":"weird","cookie_ttl_sec":0,"trigger":""},
        "l7_flood":{"enabled":true,"max_requests":9,"window_sec":3,"allow_ips":["10.0.0.0/8","bad","192.0.2.1"]},
        "semantic_policies":{"sql":{"action":"zap","base_score":0},"xss":{"action":"log"},"on_uninspected":"maybe"},
        "categories":{"LFI":{"base_score":0},"Java":{"base_score":0}},
        "ssrf":{"ssrf_blocklist":["10.1.1.1"]},
        "geo":{"block_countries":["id"],"allow_ips":["10.0.0.1"],"block_unknown_country":true},
        "siem":{"enabled":true,"webhook_url":"https://hook.example"},
        "path_exceptions":[
            {"path":"/a","semantic_override":{"sql":{"action":"stop"},"flux":{}},"tuning":{"target":{"components":["query:a"]},"effect":{"skip_semantic":["jwt","flux"]}}}
        ]
    }"#;
    let r = load_rules_json(doc.as_bytes()).unwrap();
    assert_eq!(r.request_body_limit, 2 * 1024 * 1024);
    let bp = r.block_policy.unwrap();
    assert_eq!(
        (
            bp.key_fields.clone(),
            bp.block_after_n_blocks,
            bp.block_duration_sec
        ),
        (vec!["user_agent".to_string()], 5, 3600)
    );
    let bot = r.bot_protection.unwrap();
    assert_eq!(
        (bot.mode.as_str(), bot.base_score, bot.score_threshold),
        ("log", 100, 150)
    );
    assert_eq!(bot.ua_blocklist, ["x"]);
    let ch = r.challenge.unwrap();
    assert_eq!(
        (
            ch.type_.as_str(),
            ch.cookie_ttl_sec,
            ch.trigger.as_str(),
            ch.good_bot_allowlist.len()
        ),
        (
            "js_challenge",
            3600,
            "always",
            DEFAULT_GOOD_BOT_AGENTS.len()
        )
    );
    let fl = r.l7_flood.unwrap();
    assert_eq!(fl.key_fields, ["remote_addr"]);
    assert_eq!(fl.allow_ips, ["10.0.0.0/8", "192.0.2.1"]);
    assert!(
        fl.exempts_ip("10.9.9.9:80") && fl.exempts_ip("192.0.2.1") && !fl.exempts_ip("192.0.2.2")
    );
    let sp = r.semantic_policies.unwrap();
    let sql = sp.sql.unwrap();
    assert!(sql.disabled && sql.action.is_empty(), "{sql:?}");
    assert_eq!(sp.xss.unwrap().action, "log");
    assert!(sp.lfi.unwrap().disabled && sp.java.unwrap().disabled);
    assert_eq!(sp.on_uninspected, "");
    assert_eq!(sp.record_weak_detections, Some(false));
    assert_eq!(r.ssrf_blocklist.unwrap().ssrf_blocklist, ["10.1.1.1"]);
    let geo = r.geo.unwrap();
    assert!(geo.block_unknown_country);
    assert!(
        geo.blocks_country("ID") && geo.allows_ip(&[10, 0, 0, 1]) && !geo.allows_ip(&[10, 0, 0, 2])
    );
    assert!(r.siem.unwrap().enabled);
    assert_eq!(r.path_exceptions.len(), 1);
    assert_eq!(r.path_exceptions[0].match_, "prefix");
    let keys: Vec<&str> = r.ignored.iter().map(|i| i.key.as_str()).collect();
    assert_eq!(
        keys,
        [
            "l7_flood.allow_ips[1]",
            "semantic_policies.sql.action",
            "semantic_policies.on_uninspected",
            "path_exceptions[0].semantic_override.sql.action",
            "path_exceptions[0].semantic_override",
            "path_exceptions[0].tuning.effect.skip_semantic",
        ]
    );
    let flux = &r.ignored[4];
    assert_eq!(
        (
            flux.value.as_str(),
            flux.want.as_str(),
            flux.fallback.as_str()
        ),
        (
            r#""flux""#,
            "the key of a detector",
            "the key switches nothing"
        )
    );
    assert_eq!(r.ignored[0].value, r#""bad""#);
    assert_eq!(r.ignored[2].want, r#""log" or "block""#);
    assert_eq!(r.ignored[2].fallback, "log");
}

#[test]
fn a_document_that_does_not_load_fails_in_the_order_of_its_sections() {
    let err = |doc: &str| load_rules_json(doc.as_bytes()).unwrap_err().to_string();
    assert!(
        err("[1]").contains("cannot unmarshal") || err("[1]").contains("expected"),
        "{}",
        err("[1]")
    );
    assert_eq!(
        err(r#"{"semantic_policies":5,"path_exceptions":5}"#),
        "semantic_policies: expected an object, got a number"
    );
    let e = err(r#"{"content_scan":{"mode":5},"path_exceptions":5}"#);
    assert!(e.starts_with("content_scan: "), "{e}");
    let e = err(r#"{"path_exceptions":5}"#);
    assert!(e.starts_with("path_exceptions: "), "{e}");
    assert!(load_rules_json(b"{}").unwrap().path_exceptions.is_empty());
    assert!(load_rules_json(b"null").is_ok());
}

#[test]
fn path_exceptions_are_ordered_and_their_regexes_compiled() {
    let doc = exception(
        r#"{"path":"/a"},
           {"path":"/abc/def","match":"prefix"},
           {"path":"/x","match":"exact"},
           {"path":"^/r","match":"regex","case_insensitive":true},
           {"path":"/p","match":""},
           {"path":"^/lim","match":"regex","rate_limit":{"max_requests":5,"window_sec":1},"inspection_off":true},
           {"path":"^/blk","match":"regex","block":{"status":403}},
           {"path":"^/plain","match":"regex"},
           {"path":"(","match":"regex"}"#,
    );
    let r = load_rules_json(doc.as_bytes()).unwrap();
    let order: Vec<(&str, &str)> = r
        .path_exceptions
        .iter()
        .map(|e| (e.path.as_str(), e.match_.as_str()))
        .collect();
    assert_eq!(
        order,
        [
            ("/x", "exact"),
            ("/abc/def", "prefix"),
            ("^/plain", "regex"),
            ("^/lim", "regex"),
            ("^/blk", "regex"),
            ("^/r", "regex"),
            ("/a", "prefix"),
            ("/p", "prefix"),
            ("(", "regex"),
        ]
    );
    let by_path = |p: &str| r.path_exceptions.iter().find(|e| e.path == p).unwrap();
    for (path, regex, fold_regex) in [
        ("^/r", true, false),
        ("^/lim", true, true),
        ("^/blk", true, false),
        ("^/plain", true, false),
        ("(", false, false),
        ("/a", false, false),
    ] {
        let e = by_path(path);
        assert_eq!(
            (e.regex_compiled(), e.fold_regex_compiled()),
            (regex, fold_regex),
            "{path}"
        );
    }
    assert!(by_path("^/r").matches_case_insensitively());
    assert!(by_path("^/blk").matches_case_insensitively());
    assert!(!by_path("^/lim").matches_case_insensitively());
    assert!(!by_path("^/plain").matches_case_insensitively());
}

#[test]
fn path_exceptions_are_found_by_the_request_path() {
    let doc = exception(
        r#"{"path":"/exact","match":"exact","inspection_off":true},
           {"path":"/Static/","match":"prefix","inspection_off":true},
           {"path":"^/re[0-9]+$","match":"regex","inspection_off":true},
           {"path":"/api/login","rate_limit":{"max_requests":3,"window_sec":10}},
           {"path":"/off","disabled":true,"inspection_off":true},
           {"path":"/api/fr","field_rules":[{"field":"p","action":"mask"}]}"#,
    );
    let ex = load_rules_json(doc.as_bytes()).unwrap().path_exceptions;
    let find =
        |uri: &str| find_exception_for_raw_target(uri.as_bytes(), &ex).map(|e| e.path.as_str());
    let mut bad = Vec::new();
    for (uri, want) in [
        ("/exact", Some("/exact")),
        ("/exact/", Some("/exact")),
        ("/exact/more", None),
        ("/static/app.js", None),
        ("/Static/app.js", Some("/Static/")),
        ("/Static", Some("/Static/")),
        ("/re42", Some("^/re[0-9]+$")),
        ("/re42x", None),
        // An exemption must hold for every reading of the path, the unresolved one included.
        ("/a/../exact", None),
        ("//exact", Some("/exact")),
        ("/exact;x=1", Some("/exact")),
        ("/exact?q=1", Some("/exact")),
        ("/API/LOGIN", Some("/api/login")),
        ("/api/login/x", Some("/api/login")),
        ("/off", None),
        ("/", None),
    ] {
        if find(uri) != want {
            bad.push(format!("{uri}: want {want:?} got {:?}", find(uri)));
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
    assert_eq!(
        find_exception_for_raw_target_with_field_rules(b"/api/fr/x", &ex).map(|e| e.path.as_str()),
        Some("/api/fr")
    );
    assert!(find_exception_for_raw_target_with_field_rules(b"/exact", &ex).is_none());
    assert_eq!(
        find_exception_for_forwarded_path(b"/static/../exact", &ex).map(|e| e.path.as_str()),
        Some("/exact")
    );
    assert!(find_exception_for_forwarded_path(b"/exact", &[]).is_none());
    assert!(find_exception_for_raw_target(b"/exact", &[]).is_none());
}

#[test]
fn paths_are_cleaned_for_matching() {
    for (p, want) in [
        ("/a/./b//c/", "/a/b/c"),
        ("/a/b/../../..", "/"),
        ("a/../../b", "../b"),
        ("//", "/"),
    ] {
        assert_eq!(
            String::from_utf8(normalize_path(p.as_bytes())).unwrap(),
            want,
            "{p}"
        );
    }
    assert_eq!(strip_path_parameters(b"/a;x=1/b;y"), b"/a/b");
    assert_eq!(strip_path_parameters(b"/a;x=1"), b"/a");
    assert_eq!(strip_path_parameters(b"/plain"), b"/plain");
    let (servlet, literal) = forwarded_path_readings(b"/a;x/../b");
    assert_eq!(
        (servlet.as_slice(), literal.as_slice()),
        (&b"/b"[..], &b"/b"[..])
    );
    let (servlet, literal) = forwarded_path_readings(b"/a/b;x=/../c");
    assert_eq!(
        (servlet.as_slice(), literal.as_slice()),
        (&b"/a/c"[..], &b"/a/c"[..])
    );
}

#[test]
fn sizes_and_ip_checks() {
    for (s, want) in [
        ("1K", 1024),
        ("2m", 2 * 1024 * 1024),
        (" 1G ", 1 << 30),
        ("512", 512),
        ("0", 0),
        ("-1", 0),
        ("x", 0),
        ("", 0),
        ("1T", 0),
    ] {
        assert_eq!(parse_size_with_suffix(s), want, "{s:?}");
    }
    for (s, want) in [
        ("", true),
        (" 10.0.0.1 ", true),
        ("10.0.0.0/8", true),
        ("10.0.0.0/33", false),
        ("::1", true),
        ("2001:db8::/32", true),
        ("host", false),
        ("1.2.3", false),
    ] {
        assert_eq!(is_valid_ip_or_cidr(s), want, "{s:?}");
    }
    assert_eq!(fold_key_case(b"base_Score"), b"BASE_SCORE");
}
