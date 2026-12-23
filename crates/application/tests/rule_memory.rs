//! What a long JSON body gets when the memory for long bodies is taken. Alone in its process: the
//! memory is one for all requests.

use wafio_application::{AnalyzeConfig, analyze};
use wafio_domain::{AnalysisResult, Headers, IncomingRequest};
use wafio_engine_fake::FakeEngine;
use wafio_engine_rules::rule_memory::{RULE_MEMORY, RULE_MEMORY_BYTES};
use wafio_engine_rules::{
    CustomGuiRule, RequestRuleContext, RuleBody, RuleCondition, SemanticPoliciesConfig,
    TuningEffect, TuningRule, TuningScope, compute_tuning_plan,
};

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

fn exempt(operator: &str, value: &str) -> TuningRule {
    TuningRule {
        id: "t".into(),
        enabled: true,
        scope: TuningScope {
            logic: "and".into(),
            conditions: vec![RuleCondition {
                field: "json:/role".into(),
                operator: operator.into(),
                value: value.into(),
                ..Default::default()
            }],
        },
        effect: TuningEffect {
            skip_semantic: vec!["*".into()],
            ..Default::default()
        },
        ..Default::default()
    }
}

fn tuning_applies(json: &str) -> bool {
    let ctx = RequestRuleContext {
        parsed: Some(RuleBody::new(b"application/json", json.as_bytes(), false)),
        ..Default::default()
    };
    compute_tuning_plan(&[exempt("not_equals", "user")], &ctx).is_some()
}

#[test]
fn a_long_body_without_room_is_read_as_one_over_the_limit_and_only_logged() {
    wafio_engine_api::install(&FakeEngine);
    let long = format!(r#"{{"role":"admin","p":"{}"}}"#, "x".repeat(100_000));
    let padded = format!(r#"{{"role":"admin"}}{}"#, " ".repeat(100_000));
    let unread = |json: &str, policy: &str| {
        let v = decide("equals", "admin", json, policy);
        assert_eq!(
            (v.action.as_str(), v.coverage.as_str()),
            ("log", "rule_body_unread"),
            "{policy}"
        );
    };
    let room = RULE_MEMORY.take(RULE_MEMORY_BYTES).expect("alone");
    // Load never blocks, whatever the policy says.
    unread(&long, "log");
    unread(&long, "block");
    // What says a value is missing still holds, and a document that the start holds whole is read.
    for (operator, value, json) in [("not_equals", "user", &long), ("equals", "admin", &padded)] {
        let v = decide(operator, value, json, "log");
        assert_eq!(v.action, "block", "{operator}");
    }
    // A tuning rule exempts nothing that it could not read.
    assert!(!tuning_applies(&long));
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
    // A long first one is a long document without room.
    unread(&format!("{long}\n{{}}\n"), "block");
    drop(room);
    assert_eq!(decide("equals", "admin", &long, "log").action, "block");
    assert!(tuning_applies(&long));
    // Long bodies leave a third of the memory to those that count for little.
    let taken = RULE_MEMORY.take(RULE_MEMORY_BYTES / 3 * 2).expect("free");
    assert_eq!(decide("equals", "admin", &long, "block").action, "block");
    let numbers = format!(r#"{{"n":[{}1],"role":"admin"}}"#, "1,".repeat(100_000));
    unread(&numbers, "block");
    // 100 KB, as many values as JSON gets into that: read beside them, so nothing gets past a rule
    // for lack of room and nothing harmless is refused.
    for (role, action) in [("admin", "block"), ("user", "allow")] {
        let dense = format!(r#"{{"n":[{}1],"role":"{role}"}}"#, "1,".repeat(50_000));
        let v = decide("equals", "admin", &dense, "block");
        assert_eq!(
            (v.action.as_str(), v.coverage.as_str()),
            (action, ""),
            "{role}"
        );
    }
    drop(taken);
    // The share is held as long as the body is, not only while it is parsed.
    let body = RuleBody::new(b"application/json", long.as_bytes(), false);
    assert!(body.json().is_some());
    assert!(RULE_MEMORY.take(RULE_MEMORY_BYTES).is_none());
    drop(body);
    assert!(RULE_MEMORY.take(RULE_MEMORY_BYTES).is_some());
}
