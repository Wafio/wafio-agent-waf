//! Tests of the rules document reader and its validation.

use super::*;

#[test]
fn builtin_rules_json_passes_its_own_validator() {
    let res = load_rules_json(builtin_rules_json()).unwrap();
    assert_eq!(res.request_body_limit, 5 * 1024 * 1024);
    let sp = res.semantic_policies.unwrap();
    assert_eq!(sp.record_weak_detections, None);
    assert!(
        sp.engine_policies()
            .iter()
            .all(|(_, p)| p.is_none_or(|p| !p.disabled))
    );
    assert_eq!(
        check_rules_json(builtin_rules_json()).unwrap(),
        Vec::<String>::new()
    );
}

#[test]
fn normalize_path_matches_reference() {
    for (i, w) in [
        ("/a/b/../c", "/a/c"),
        ("/../x", "/x"),
        ("/a//b/./", "/a/b"),
        ("", "."),
        ("/", "/"),
        ("a/..", "."),
    ] {
        assert_eq!(normalize_path(i.as_bytes()), w.as_bytes(), "{i}");
    }
}

fn block_policy_target(target: &str) -> BlockPolicyConfig {
    let doc = format!(r#"{{"block_policy":{{"enabled":true{target}}}}}"#);
    load_rules_json(doc.as_bytes())
        .unwrap()
        .block_policy
        .unwrap()
}

#[test]
fn block_policy_target_defaults_to_waf() {
    for t in [
        "",
        r#","target":"""#,
        r#","target":null"#,
        r#","target":"waf""#,
    ] {
        let bp = block_policy_target(t);
        assert!(!bp.targets_kernel(), "{t}");
        assert!(
            check_rules_json(format!(r#"{{"block_policy":{{"enabled":true{t}}}}}"#).as_bytes())
                .is_ok()
        );
    }
}

#[test]
fn block_policy_target_kernel_is_read() {
    assert!(block_policy_target(r#","target":"kernel""#).targets_kernel());
}

#[test]
fn block_policy_target_other_values_are_refused() {
    for t in ["Kernel", "host", "kernel ", "xdp"] {
        let doc = format!(r#"{{"block_policy":{{"enabled":true,"target":"{t}"}}}}"#);
        let e = check_rules_json(doc.as_bytes()).unwrap_err();
        assert!(
            e.to_string()
                .contains("block_policy.target must be waf or kernel"),
            "{t}: {e}"
        );
    }
}

#[test]
fn folded_duplicates_rejected() {
    let e = reject_folded_duplicate_keys(
        br#"{"semantic_policies":{"sql":{"base_score":0,"BASE_SCORE":200}}}"#,
    )
    .unwrap_err();
    assert_eq!(
        e.to_string(),
        "duplicate key BASE_SCORE (also base_score) in rules_json at semantic_policies.sql; keys in one object may not differ only in case"
    );
}

#[test]
fn an_exemption_by_ending_needs_the_script_too() {
    let doc = br#"{"path_exceptions":[{"path":"\\.css$","match":"regex","inspection_off":true,"match_script":true}]}"#;
    let cfg = load_rules_json(doc).unwrap();
    let found = |runs: Option<&str>| {
        let mut rp = crate::forwarded_path::readings_for_proxy_request(b"/x.css");
        rp.runs = runs.map(|r| r.as_bytes().to_vec());
        let readings = request_path_readings(&rp);
        first_exception_on_reading(&rp, &readings, &cfg.path_exceptions, false)
    };
    assert_eq!(found(None), Some(0), "no FastCGI script runs");
    assert_eq!(found(Some("/static/x.css")), Some(0));
    assert_eq!(found(Some("/index.php")), None);
    assert_eq!(found(Some("")), None, "the script cannot be told");
}

#[test]
fn which_patterns_are_file_endings() {
    for (path, want) in [
        (r"\.css$", true),
        (r"\.jpe?g$", true),
        (r".*\.(?:css|js)$", true),
        (r"\.(css|js|woff2?)$", true),
        (r"^/api/", false),
        (r"\.css", false),
        (r"\.$", false),
        (r"\.(css|js)/$", false),
    ] {
        let doc = serde_json::json!({"path_exceptions": [{"path": path, "match": "regex", "inspection_off": true}]});
        let cfg = load_rules_json(doc.to_string().as_bytes()).unwrap();
        assert_eq!(
            cfg.path_exceptions[0].matches_a_file_ending(),
            want,
            "{path}"
        );
    }
}
