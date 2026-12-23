//! What a long JSON body gets when the memory for long bodies is taken. Alone in its process: the
//! memory is one for all requests.

use wafio_application::{AnalyzeConfig, analyze};
use wafio_domain::{AnalysisResult, Headers, IncomingRequest};
use wafio_engine_fake::FakeEngine;
use wafio_engine_rules::rule_memory::{RULE_MEMORY, RULE_MEMORY_BYTES};
use wafio_engine_rules::{CustomGuiRule, RuleCondition, SemanticPoliciesConfig};

fn decide(operator: &str, value: &str, json: &str, on_uninspected: &str) -> AnalysisResult {
    let req = IncomingRequest {
        method: b"POST".to_vec(),
        uri: b"/p".to_vec(),
        headers: Headers::new(),
        remote_address: b"203.0.113.4:1234".to_vec(),
        content_type: b"application/json".to_vec(),
        body: json.as_bytes().to_vec(),
        ..Default::default()
    };
    let cfg = AnalyzeConfig {
        custom_gui_rules: vec![CustomGuiRule {
            id: "r".into(),
            enabled: true,
            logic: "and".into(),
            conditions: vec![RuleCondition {
                field: "json:/role".into(),
                operator: operator.into(),
                value: value.into(),
                ..Default::default()
            }],
            action: "block".into(),
            ..Default::default()
        }],
        semantic_policies: Some(SemanticPoliciesConfig {
            on_uninspected: on_uninspected.into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    analyze(&req, &cfg)
}

#[test]
fn a_long_body_without_room_is_read_as_one_over_the_limit() {
    wafio_engine_api::install(&FakeEngine);
    let long = format!(r#"{{"role":"admin","p":"{}"}}"#, "x".repeat(100_000));
    let padded = format!(r#"{{"role":"admin"}}{}"#, " ".repeat(100_000));
    let room = RULE_MEMORY.take(RULE_MEMORY_BYTES).expect("alone");
    for (policy, action) in [("log", "log"), ("block", "block")] {
        let v = decide("equals", "admin", &long, policy);
        assert_eq!(
            (v.action.as_str(), v.coverage.as_str()),
            (action, "rule_body_unread"),
            "{policy}"
        );
    }
    // What says a value is missing still holds, and a document that the start holds whole is read.
    for (operator, value, json) in [("not_equals", "user", &long), ("equals", "admin", &padded)] {
        let v = decide(operator, value, json, "log");
        assert_eq!(v.action, "block", "{operator}");
    }
    // Documents one to a line: a short first one is read without that memory, and nothing is
    // refused or marked.
    let lines = format!(
        "{{\"role\":\"admin\"}}\n{{\"p\":\"{}\"}}\n",
        "x".repeat(100_000)
    );
    for (value, action) in [("admin", "block"), ("user", "allow")] {
        let v = decide("equals", value, &lines, "block");
        assert_eq!(
            (v.action.as_str(), v.coverage.as_str()),
            (action, ""),
            "{value}"
        );
    }
    // A long first one is a long document without room, as before.
    let v = decide("equals", "user", &format!("{long}\n{{}}\n"), "block");
    assert_eq!(
        (v.action.as_str(), v.coverage.as_str()),
        ("block", "rule_body_unread")
    );
    drop(room);
    assert_eq!(decide("equals", "admin", &long, "log").action, "block");
}
