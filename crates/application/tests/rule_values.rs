//! What custom rules read of a request. For a repeated JSON name, a rule that blocks or logs holds a
//! condition for the joined text or for the text with only the last value; an exemption needs both.

use wafio_application::{AnalyzeConfig, analyze};
use wafio_domain::{AnalysisResult, Headers, IncomingRequest};
use wafio_engine_fake::FakeEngine;
use wafio_engine_rules::{CustomGuiRule, RuleCondition, SemanticPoliciesConfig};

fn condition(field: &str, operator: &str, value: &str) -> RuleCondition {
    RuleCondition {
        field: field.into(),
        operator: operator.into(),
        value: value.into(),
        ..Default::default()
    }
}

fn request(query: &str, headers: &[(&str, &str)], json: &str) -> IncomingRequest {
    let mut map = Headers::new();
    for (name, value) in headers {
        map.entry(name.as_bytes().to_vec())
            .or_default()
            .push(value.as_bytes().to_vec());
    }
    IncomingRequest {
        method: b"POST".to_vec(),
        uri: format!("/p?{query}").into_bytes(),
        headers: map,
        remote_address: b"203.0.113.4:1234".to_vec(),
        content_type: b"application/json".to_vec(),
        body: json.as_bytes().to_vec(),
        ..Default::default()
    }
}

fn rule(id: &str, action: &str, conditions: &[RuleCondition]) -> CustomGuiRule {
    CustomGuiRule {
        id: id.into(),
        enabled: true,
        logic: "and".into(),
        conditions: conditions.to_vec(),
        action: action.into(),
        ..Default::default()
    }
}

/// Rules that run in the order given, under `on_uninspected: block`.
fn decide(mut rules: Vec<CustomGuiRule>, req: &IncomingRequest) -> AnalysisResult {
    for (i, r) in rules.iter_mut().enumerate() {
        r.priority = i as i64;
    }
    let cfg = AnalyzeConfig {
        custom_gui_rules: rules,
        semantic_policies: Some(SemanticPoliciesConfig {
            on_uninspected: "block".into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    analyze(req, &cfg)
}

/// Whether a rule with these conditions, all of which must hold, decides the request.
fn matches(action: &str, conditions: &[RuleCondition], req: &IncomingRequest) -> bool {
    let verdict = decide(vec![rule("r", action, conditions)], req);
    String::from_utf8_lossy(&verdict.message).contains("custom_gui_rule:r")
}

fn blocks(field: &str, operator: &str, value: &str, json: &str) -> bool {
    let c = [condition(field, operator, value)];
    matches("block", &c, &request("", &[], json))
}

#[test]
fn a_repeated_name_is_read_joined_and_by_its_last_value() {
    // Each holds for the last value of the name and not for both values joined.
    let req = request("", &[], r#"{"tenant":"tenant-42","tenant":"x"}"#);
    for (operator, value) in [
        ("not_contains", "tenant-42"),
        ("len_lt", "3"),
        ("len_eq", "1"),
    ] {
        let c = [condition("json:/tenant", operator, value)];
        for action in ["block", "log", "challenge"] {
            assert!(matches(action, &c, &req), "{action} {operator}");
        }
        assert!(!matches("allow", &c, &req), "allow {operator}");
    }
    let mut missing = condition("json:/tenant", "exists", "");
    missing.negate = true;
    let req = request("", &[], r#"{"tenant":"x","tenant":{}}"#);
    assert!(matches("block", &[missing], &req));

    // Each holds for both values joined and not for the last one.
    let req = request("", &[], r#"{"event":"ping","event":"drop"}"#);
    for (operator, value) in [("contains", "ping"), ("not_equals", "drop")] {
        for field in ["json:/event", "param:event", "json"] {
            let c = [condition(field, operator, value)];
            assert!(matches("block", &c, &req), "block {field} {operator}");
            assert!(!matches("allow", &c, &req), "allow {field} {operator}");
        }
    }
    let both = request("", &[], r#"{"event":"x","event":"ping"}"#);
    assert!(matches(
        "allow",
        &[condition("json:/event", "contains", "ping")],
        &both
    ));
}

#[test]
fn text_of_a_json_body_has_a_regex_budget_of_its_own() {
    let body = format!(r#"{{"q":"{}","q":"attack"}}"#, "a".repeat(200_000));
    let req = request("", &[("X-Role", "admin")], &body);
    let conditions = [
        condition("json:/q", "matches", "att.ck"),
        condition("header:x-role", "matches", "adm.n"),
    ];
    assert!(matches("block", &conditions, &req));
}

#[test]
fn a_body_the_rules_cannot_read_only_logs() {
    let lines = "{\"a\":1}\n{\"a\":2}\n";
    let role = condition("json:/role", "equals", "admin");
    let path = |p| condition("path", "starts_with", p);
    let verdict = |conditions: &[RuleCondition]| {
        let v = decide(
            vec![rule("r", "block", conditions)],
            &request("", &[], lines),
        );
        (v.action, v.coverage)
    };
    let read = verdict(std::slice::from_ref(&role));
    assert_eq!(read, ("log".to_string(), "rule_body_unread".to_string()));
    // A rule that its other conditions settle leaves the body alone, whatever the order.
    for conditions in [
        [role.clone(), path("/admin")],
        [path("/admin"), role.clone()],
    ] {
        assert_eq!(verdict(&conditions).1, "");
    }
    // Only a condition that reads JSON asks for the document.
    for field in ["form:user", "multipart:filename", "files_count"] {
        assert_eq!(verdict(&[condition(field, "equals", "x")]).1, "", "{field}");
    }
}

#[test]
fn an_allow_rule_is_dropped_only_for_a_body_it_read() {
    wafio_engine_api::install(&FakeEngine);
    let req = request("", &[], "{\"a\":1}\n{\"q\":\"wafio-test-sql\"}\n");
    let role = condition("json:/role", "equals", "admin");
    let log = rule("l", "log", std::slice::from_ref(&role));
    // The allow rule reads the path alone: the engines do not run.
    let allow = rule("a", "allow", &[condition("path", "equals", "/p")]);
    assert_eq!(decide(vec![log.clone(), allow], &req).action, "log");
    let mut lacking = role;
    lacking.negate = true;
    let allow = rule("a", "allow", &[lacking]);
    assert_eq!(decide(vec![allow], &req).action, "block");
}

#[test]
fn data_after_the_document_keeps_the_empty_reading() {
    let body = r#"{"tenant":"t1"}x"#;
    for (operator, value) in [("not_equals", "t1"), ("equals", "t1"), ("len_lt", "1")] {
        assert!(blocks("json:/tenant", operator, value, body), "{operator}");
    }
}

#[test]
fn a_json_body_has_a_regex_purse_that_takes_from_no_other_condition() {
    let text = format!(
        r#"{{"text":"{}drop table"}}"#,
        "lorem ipsum ".repeat(20_000)
    );
    let req = request("", &[], &text);
    let path = condition("path", "matches", "^/p");
    let found = condition("json", "matches", r"(?i)\b(drop|truncate)\s+table\b");
    assert_eq!(
        decide(vec![rule("r", "block", &[found])], &req).action,
        "block"
    );
    // A pattern too large for the purse on this body only logs, and leaves the rules after it whole.
    let large = condition("json", "matches", "[ab]*a[ab]{100}c");
    let rules = vec![
        rule("r", "log", &[large]),
        rule("p", "block", std::slice::from_ref(&path)),
    ];
    assert_eq!(decide(rules, &req).action, "block");
    let text = format!(r#"{{"text":"{}"}}"#, "lorem ipsum ".repeat(80_000));
    let large = condition("json", "matches", "[ab]*a[ab]{100}c");
    let v = decide(vec![rule("r", "block", &[large])], &request("", &[], &text));
    assert_eq!(
        (v.action.as_str(), v.coverage.as_str()),
        ("log", "regex_budget")
    );
}
