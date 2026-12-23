//! What custom rules read of a request. For a target with more than one value, a rule that blocks or
//! logs holds a condition that looks for something for any one of them; everything else reads the
//! joined text only, and for a repeated JSON name the text with only its last value too.

use wafio_application::{AnalyzeConfig, analyze};
use wafio_domain::{AnalysisResult, Headers, IncomingRequest};
use wafio_engine_fake::FakeEngine;
use wafio_engine_rules::{CustomGuiRule, RuleCondition, SemanticPoliciesConfig, TRANSFORMS_HOOK};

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
fn restricting_rules_test_every_value() {
    let admin = |field: &str| [condition(field, "equals", "admin")];
    for (json, query) in [
        (r#"{"role":"admin","ROLE":"x"}"#, "role=admin&role=x"),
        (r#"{"ROLE":"x","role":"admin"}"#, "role=x&role=admin"),
        (r#"{"role":"admin","role":"x"}"#, "role=x&x=1&role=admin"),
    ] {
        let req = request(query, &[], json);
        for field in ["json:/role", "query:role", "param:role"] {
            for action in ["block", "log", "challenge"] {
                assert!(
                    matches(action, &admin(field), &req),
                    "{action} {field} {query}"
                );
            }
            assert!(
                !matches("allow", &admin(field), &req),
                "allow {field} {query}"
            );
        }
    }
}

#[test]
fn restricting_rules_test_every_header_and_cookie_value() {
    let admin = |field: &str| [condition(field, "equals", "admin")];
    let two_headers: [&[(&str, &str)]; 4] = [
        &[("X-Role", "admin"), ("X-Role", "x")],
        &[("X-Role", "x"), ("X-Role", "admin")],
        &[("X-Role", "admin"), ("x-role", "x")],
        &[("X-Role", "x"), ("x-role", "admin")],
    ];
    for headers in two_headers {
        let req = request("", headers, "{}");
        assert!(
            matches("block", &admin("header:x-role"), &req),
            "{headers:?}"
        );
        let regex = [condition("header:x-role", "matches", "^adm")];
        assert!(matches("block", &regex, &req), "{headers:?}");
    }
    let cookies: [&[(&str, &str)]; 5] = [
        &[("Cookie", "role=admin; ROLE=x")],
        &[("Cookie", "ROLE=x; role=admin")],
        &[("Cookie", "role=admin; role=x")],
        &[("Cookie", "role=x; role=admin")],
        &[("Cookie", "id=1"), ("Cookie", "role=admin")],
    ];
    for headers in cookies {
        let req = request("", headers, "{}");
        assert!(matches("block", &admin("cookie:role"), &req), "{headers:?}");
    }
    // An allow rule reads the one value it always has.
    let second = request("", &[("X-Role", "x"), ("X-Role", "admin")], "{}");
    assert!(!matches("allow", &admin("header:x-role"), &second));
    let second = request("", &[("Cookie", "ROLE=x; role=admin")], "{}");
    assert!(!matches("allow", &admin("cookie:role"), &second));
}

#[test]
fn values_are_the_parsed_ones_and_conditions_pick_their_own() {
    let admin = condition("json:/role", "equals", "admin");
    // A newline inside a value does not make two values of it.
    let req = request("", &[], r#"{"role":"admin\nx","ROLE":"y"}"#);
    assert!(!matches("block", std::slice::from_ref(&admin), &req));
    let whole = condition("json:/role", "equals", "admin\nx");
    assert!(matches("block", &[whole], &req));

    let both = [admin.clone(), condition("query:dry", "num_lt", "1")];
    let json = r#"{"role":"admin","ROLE":"x"}"#;
    assert!(matches("block", &both, &request("dry=1&dry=0", &[], json)));
    assert!(!matches("block", &both, &request("dry=1&dry=2", &[], json)));
}

#[test]
fn negated_and_length_conditions_read_the_joined_text() {
    let tenant = request("", &[], r#"{"tenant":"tenant-42","qty":1}"#);
    let lacks = condition("json", "not_contains", "tenant-42");
    assert!(!matches("block", &[lacks], &tenant));
    let mut negated = condition("json", "contains", "tenant-42");
    negated.negate = true;
    assert!(!matches("block", &[negated], &tenant));

    let encodings = [("Accept-Encoding", "gzip"), ("Accept-Encoding", "br")];
    let lacks = condition("header:accept-encoding", "not_contains", "gzip");
    assert!(!matches("block", &[lacks], &request("", &encodings, "{}")));

    let long = request("", &[], r#"{"comment":"long enough on its own","qty":1}"#);
    for operator in ["len_lt", "len_eq"] {
        let short = condition("json", operator, "1");
        assert!(!matches("block", &[short], &long), "{operator}");
    }
    assert!(!matches(
        "block",
        &[condition("json", "len_lt", "10")],
        &long
    ));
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
fn array_positions_and_empty_values_are_not_values() {
    let _ = TRANSFORMS_HOOK.set(wafio_bytetext::transforms::apply_known_transforms);
    for (field, operator, value, json) in [
        ("json:/prices", "num_le", "0", r#"{"prices":[10,20]}"#),
        ("json:/prices", "num_gt", "1", r#"{"prices":[0.5,0.7,0.9]}"#),
        ("json:/ids", "in", "0,1", r#"{"ids":["x","y"]}"#),
        ("json:/ids", "equals", "0", r#"{"ids":["x"]}"#),
        ("json", "equals", "", r#"{"name":"x","note":""}"#),
        ("json", "matches", "^$", r#"{"name":"x","note":""}"#),
    ] {
        assert!(!blocks(field, operator, value, json), "{field} {value}");
    }
    let mut short = condition("json", "num_lt", "5");
    short.transforms = vec!["length".into()];
    let req = request("", &[], r#"{"name":"long enough on its own","n":1}"#);
    assert!(!matches("block", &[short], &req));
    let mut blank = condition("json", "equals", "");
    blank.transforms = vec!["remove_whitespace".into()];
    let req = request("", &[], r#"{"name":"x","note":" "}"#);
    assert!(!matches("block", &[blank], &req));
    // Member names are values of their own when the condition asks for names.
    let mut name = condition("json:/user", "equals", "admin");
    let req = request("", &[], r#"{"user":{"admin":true,"other":1}}"#);
    assert!(!matches("block", std::slice::from_ref(&name), &req));
    name.body_scope = "key".into();
    assert!(matches("block", &[name], &req));
}

#[test]
fn the_only_value_of_a_json_container_is_a_value() {
    // The joined text of a container also has its member names or array positions.
    for (field, json) in [
        ("json:/user", r#"{"user":{"role":"admin"}}"#),
        ("json:/roles", r#"{"roles":["admin"]}"#),
        (
            "json:/items/*/roles",
            r#"{"items":[{"roles":["admin"]},{"roles":[]}]}"#,
        ),
    ] {
        assert!(blocks(field, "equals", "admin", json), "{field}");
        let c = [condition(field, "equals", "admin")];
        assert!(!matches("allow", &c, &request("", &[], json)), "{field}");
    }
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
fn past_the_value_budget_the_decision_is_logged() {
    let numbers = format!("[{}2]", "1,".repeat(100_000));
    let req = request("", &[], &numbers);
    let lacking = |i| rule(&format!("r{i}"), "block", &[condition("json", "in", "7,8")]);
    let v = decide(vec![lacking(0)], &req);
    assert_eq!((v.action.as_str(), v.coverage.as_str()), ("allow", ""));
    let v = decide((0..30).map(lacking).collect(), &req);
    assert_eq!(
        (v.action.as_str(), v.coverage.as_str()),
        ("log", "rule_value_limit")
    );
    // An ordinary list of records of 1 MiB stays under it with 20 rules.
    let record =
        r#"{"id":12345,"name":"Budi","email":"b@example.com","active":true,"tags":["a","b"]},"#;
    let records = format!("[{}{{}}]", record.repeat(1_040_000 / record.len()));
    let v = decide((0..20).map(lacking).collect(), &request("", &[], &records));
    assert_eq!((v.action.as_str(), v.coverage.as_str()), ("allow", ""));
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
