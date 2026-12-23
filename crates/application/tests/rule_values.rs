//! What custom rules read of a request. A target is one text, and a repeated JSON name has its last
//! value in it. With `each_value`, a rule that blocks or logs also holds a condition that looks for
//! something for any one value. What says that a value is missing or short reads every value too.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use wafio_application::{AnalyzeConfig, ScriptRunner, analyze};
use wafio_domain::{AnalysisResult, Headers, IncomingRequest};
use wafio_engine_fake::FakeEngine;
use wafio_engine_rules::{
    CustomGuiRule, CustomScriptRule, RequestRuleContext, RuleCondition, ScriptBudget, ScriptResult,
    SemanticPoliciesConfig, TRANSFORMS_HOOK, TuningEffect, TuningRule, TuningScope,
};

fn condition(field: &str, operator: &str, value: &str) -> RuleCondition {
    RuleCondition {
        field: field.into(),
        operator: operator.into(),
        value: value.into(),
        ..Default::default()
    }
}

fn each(field: &str, operator: &str, value: &str) -> RuleCondition {
    RuleCondition {
        each_value: true,
        ..condition(field, operator, value)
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
    let c = [each(field, operator, value)];
    matches("block", &c, &request("", &[], json))
}

#[test]
fn each_value_tests_every_value_of_a_json_body() {
    let admin = |field: &str| [each(field, "equals", "admin")];
    for (json, query) in [
        (r#"{"role":"admin","ROLE":"x"}"#, ""),
        (r#"{"ROLE":"x","role":"admin"}"#, ""),
        (r#"{"role":"admin","role":"x"}"#, "role=x"),
    ] {
        let req = request(query, &[], json);
        for field in ["json:/role", "param:role"] {
            for action in ["block", "log", "challenge"] {
                assert!(
                    matches(action, &admin(field), &req),
                    "{action} {field} {json}"
                );
            }
            assert!(
                !matches("allow", &admin(field), &req),
                "allow {field} {json}"
            );
        }
    }
}

#[test]
fn fields_outside_a_json_body_keep_one_text() {
    let holds = |field, operator, value, req: &IncomingRequest| {
        matches("block", &[condition(field, operator, value)], req)
    };
    // What a second proxy, a second cookie path and a hidden form field add.
    let forwarded = [
        ("X-Forwarded-For", "198.51.100.7"),
        ("x-forwarded-for", "10.0.0.5"),
    ];
    let req = request("", &forwarded[..1], "{}");
    assert!(!holds("header:x-forwarded-for", "cidr", "10.0.0.0/8", &req));
    let two_lines = [("X-Forwarded-For", "198.51.100.7"), forwarded[0]];
    let req = request("", &two_lines, "{}");
    assert!(!holds("header:x-forwarded-for", "cidr", "10.0.0.0/8", &req));
    let req = request("", &[("Cookie", "consent=0; consent=1")], "{}");
    assert!(!holds("cookie:consent", "equals", "0", &req));
    let req = request("terms=0&terms=1", &[], "{}");
    assert!(!holds("query:terms", "equals", "0", &req));
    assert!(!holds("param:terms", "equals", "0", &req));
    assert!(holds("query:terms", "equals", "0,1", &req));
    let mut form = request("", &[], "terms=0&terms=1");
    form.content_type = b"application/x-www-form-urlencoded".to_vec();
    assert!(!holds("form:terms", "equals", "0", &form));
    assert!(holds("form:terms", "equals", "0,1", &form));
}

#[test]
fn values_are_the_parsed_ones_and_conditions_pick_their_own() {
    let admin = each("json:/role", "equals", "admin");
    // A newline inside a value does not make two values of it.
    let req = request("", &[], r#"{"role":"admin\nx","ROLE":"y"}"#);
    assert!(!matches("block", std::slice::from_ref(&admin), &req));
    let whole = each("json:/role", "equals", "admin\nx");
    assert!(matches("block", &[whole], &req));

    let both = [admin, each("json:/dry", "num_lt", "1")];
    let req = |json| request("", &[], json);
    let one_low = r#"{"role":"admin","ROLE":"x","dry":1,"DRY":0}"#;
    assert!(matches("block", &both, &req(one_low)));
    let none_low = r#"{"role":"admin","ROLE":"x","dry":1,"DRY":2}"#;
    assert!(!matches("block", &both, &req(none_low)));
}

#[test]
fn negated_and_length_conditions_read_the_joined_text() {
    let tenant = request("", &[], r#"{"tenant":"tenant-42","qty":1}"#);
    let lacks = condition("json", "not_contains", "tenant-42");
    assert!(!matches("block", &[lacks], &tenant));
    let mut negated = condition("json", "contains", "tenant-42");
    negated.negate = true;
    assert!(!matches("block", &[negated], &tenant));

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
    for field in ["json:/event", "param:event", "json"] {
        let lacks = [condition(field, "not_equals", "drop")];
        assert!(matches("block", &lacks, &req), "block {field}");
        assert!(!matches("allow", &lacks, &req), "allow {field}");
        let has = [condition(field, "contains", "ping")];
        for action in ["block", "allow"] {
            assert!(!matches(action, &has, &req), "{action} {field}");
        }
        assert!(matches("block", &[each(field, "contains", "ping")], &req));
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
    let mut short = each("json", "num_lt", "5");
    short.transforms = vec!["length".into()];
    let req = request("", &[], r#"{"name":"long enough on its own","n":1}"#);
    assert!(!matches("block", &[short], &req));
    let mut blank = each("json", "equals", "");
    blank.transforms = vec!["remove_whitespace".into()];
    let req = request("", &[], r#"{"name":"x","note":" "}"#);
    assert!(!matches("block", &[blank], &req));
    // Member names are values of their own when the condition asks for names.
    let mut name = each("json:/user", "equals", "admin");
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
        let c = [each(field, "equals", "admin")];
        assert!(!matches("allow", &c, &request("", &[], json)), "{field}");
    }
}

#[test]
fn a_body_the_rules_cannot_read_only_logs() {
    let broken = "{\"a\":1}x";
    let role = condition("json:/role", "equals", "admin");
    let path = |p| condition("path", "starts_with", p);
    let verdict = |conditions: &[RuleCondition]| {
        let v = decide(
            vec![rule("r", "block", conditions)],
            &request("", &[], broken),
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
    let req = request("", &[], "{\"a\":1} {\"q\":\"wafio-test-sql\"}");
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
fn lines_of_documents_are_not_read_and_not_marked() {
    let lines = "{\"a\":1}\n{\"a\":2}\n";
    let req = request("", &[], lines);
    let equals = condition("json:/a", "equals", "1");
    let mut lacking = equals.clone();
    lacking.negate = true;
    let one = |action, c: &RuleCondition| rule(action, action, std::slice::from_ref(c));
    for (rules, want) in [
        (vec![one("block", &equals)], "allow"),
        (vec![one("block", &lacking)], "block"),
        (
            vec![one("allow", &lacking), one("block", &lacking)],
            "allow",
        ),
    ] {
        let v = decide(rules, &req);
        assert_eq!((v.action.as_str(), v.coverage.as_str()), (want, ""));
    }
    assert!(wafio_engine_rules::JSON_LINES_BODIES.load(Ordering::Relaxed) >= 3);
}

#[test]
fn longer_lines_have_the_first_document_tested_and_are_not_marked() {
    let before = wafio_engine_rules::JSON_LINES_BODIES.load(Ordering::Relaxed);
    let verdict = |body: &str, field: &str| {
        let v = decide(
            vec![rule("r", "block", &[condition(field, "equals", "1")])],
            &request("", &[], body),
        );
        (v.action, v.coverage)
    };
    let want = |action: &str, coverage: &str| (action.to_string(), coverage.to_string());
    // Over 64 KiB the first document is tested; over 1 MiB the rules read none.
    for (pad, first) in [(70_000, "block"), (1 << 20, "allow")] {
        let lines = format!("{{\"a\":1}}\n{{\"b\":1,\"pad\":\"{}\"}}\n", "x".repeat(pad));
        assert_eq!(verdict(&lines, "json:/a"), want(first, ""));
        // Not refused under `on_uninspected: block`, and no later document is read.
        assert_eq!(verdict(&lines, "json:/b"), want("allow", ""));
    }
    let after = wafio_engine_rules::JSON_LINES_BODIES.load(Ordering::Relaxed);
    assert!(after - before >= 4, "{before} {after}");
    // Other data after a document is still marked.
    let other = format!("{{\"a\":1}}\n{}", "x".repeat(70_000));
    assert_eq!(
        verdict(&other, "json:/a"),
        want("block", "rule_body_unread")
    );
    assert_eq!(verdict(&other, "json:/b"), want("log", "rule_body_unread"));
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
    let lacking = |i| rule(&format!("r{i}"), "block", &[each("json", "in", "7,8")]);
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

/// `n` letters of `a` and `b` in no order.
fn noise(n: usize) -> String {
    let mut x = 0x2545_f491_4f6c_dd1d_u64;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            if x & 64 == 0 { 'a' } else { 'b' }
        })
        .collect()
}

/// A pattern whose lazy DFA needs more states for [`noise`] than it keeps.
const STOPS: &str = "a[ab]{100}c";

#[test]
fn a_json_body_has_a_regex_budget_that_takes_from_no_other_condition() {
    let text = format!(
        r#"{{"text":"{}drop table"}}"#,
        "lorem ipsum ".repeat(80_000)
    );
    let req = request("", &[], &text);
    let path = condition("path", "matches", "^/p");
    let found = condition("json", "matches", r"(?i)\b(drop|truncate)\s+table\b");
    // Many patterns read a body of nearly 1 MiB.
    let others = (0..20).map(|i| condition("json", "matches", &format!("(?i)absent{i}\\d+x")));
    let mut rules: Vec<_> = others.map(|c| rule("o", "block", &[c])).collect();
    rules.push(rule("r", "block", &[found]));
    let v = decide(rules, &req);
    assert_eq!((v.action.as_str(), v.coverage.as_str()), ("block", ""));

    // A pattern that stops the DFA on a long text only logs, and leaves the rules after it whole.
    let text = format!(r#"{{"text":"{}"}}"#, noise(200_000));
    let req = request("", &[], &text);
    let stops = condition("json", "matches", STOPS);
    let alone = decide(vec![rule("r", "block", std::slice::from_ref(&stops))], &req);
    assert_eq!(
        (alone.action.as_str(), alone.coverage.as_str()),
        ("log", "regex_budget")
    );
    let letters = condition("json", "matches", "^[ab]+$");
    for next in [path, letters] {
        let mut rules: Vec<_> = (0..12)
            .map(|_| rule("s", "log", std::slice::from_ref(&stops)))
            .collect();
        rules.push(rule("p", "block", &[next]));
        assert_eq!(decide(rules, &req).action, "block");
    }
}

#[test]
fn a_long_body_that_cannot_be_paid_for_reads_as_nothing_to_a_rule_that_restricts() {
    let mut unknown = condition("json:/type", "matches", "^(order|refund)$");
    unknown.negate = true;
    let long = format!(r#"{{"type":"{}"}}"#, noise(200_000));
    let mut stops = condition("json:/type", "matches", STOPS);
    stops.negate = true;
    let req = request("", &[], &long);
    for c in [&unknown, &stops] {
        for action in ["block", "challenge"] {
            let v = decide(vec![rule("r", action, std::slice::from_ref(c))], &req);
            assert_eq!(v.action, action, "{}", c.value);
        }
    }
    // An exemption does not rest on text that was not read.
    assert!(matches("allow", std::slice::from_ref(&unknown), &req));
    assert!(!matches("allow", std::slice::from_ref(&stops), &req));
    // On a body up to 64 KiB the condition only logs.
    let short = format!(r#"{{"type":"{}"}}"#, noise(60_000));
    let v = decide(
        vec![rule("r", "block", &[stops])],
        &request("", &[], &short),
    );
    assert_eq!(
        (v.action.as_str(), v.coverage.as_str()),
        ("log", "regex_budget")
    );
}

#[test]
fn a_body_up_to_64_kib_that_cannot_be_paid_for_counts_as_any_unread_regex() {
    wafio_engine_api::install(&FakeEngine);
    let body = format!(r#"{{"q":"{}","z":"wafio-test-sql"}}"#, noise(60_000));
    let req = request("", &[], &body);
    let allow = || rule("a", "allow", &[condition("path", "equals", "/p")]);
    // The allow rule is dropped, so the engines look at the body.
    for stops in [
        condition("json", "matches", STOPS),
        each("json", "matches", STOPS),
    ] {
        let v = decide(vec![rule("s", "block", &[stops]), allow()], &req);
        assert_eq!(v.action, "block", "{}", String::from_utf8_lossy(&v.message));
    }
}

#[test]
fn a_wildcard_that_may_try_every_place_of_a_long_body_is_paid_for() {
    let body = format!(r#"{{"text":"{}"}}"#, "1".repeat(1_000_000));
    let req = request("", &[], &body);
    let rules = |part: String| {
        (0..3)
            .map(|i| {
                let pattern = format!("*{part}x{i}*");
                rule("r", "block", &[condition("json", "wildcard", &pattern)])
            })
            .collect()
    };
    // Plain parts are found in one pass.
    let v = decide(rules("1".repeat(20)), &req);
    assert_eq!((v.action.as_str(), v.coverage.as_str()), ("allow", ""));
    let v = decide(rules("[0-9]".repeat(20)), &req);
    assert_eq!(
        (v.action.as_str(), v.coverage.as_str()),
        ("log", "regex_budget")
    );
}

#[test]
fn an_exemption_does_not_rest_on_a_long_text_that_was_not_read() {
    wafio_engine_api::install(&FakeEngine);
    // Matches the empty text too, so reading nothing would hold.
    let pattern = format!("{STOPS}|^$");
    let matches = condition("json:/q", "matches", &pattern);
    let body = format!(r#"{{"q":"{}","z":"wafio-test-sql"}}"#, noise(200_000));
    let req = request("", &[], &body);
    let allow = rule("a", "allow", std::slice::from_ref(&matches));
    assert_eq!(decide(vec![allow], &req).action, "block");
    let tuning = TuningRule {
        id: "t".into(),
        enabled: true,
        scope: TuningScope {
            logic: "and".into(),
            conditions: vec![matches],
        },
        effect: TuningEffect {
            skip_semantic: vec!["*".into()],
            ..Default::default()
        },
        ..Default::default()
    };
    let cfg = AnalyzeConfig {
        custom_tuning_rules: vec![tuning],
        ..Default::default()
    };
    assert_eq!(analyze(&req, &cfg).action, "block");
}

/// A script that asks for the document and is not given it, for what is in it or for load.
struct Refused {
    load: bool,
}

impl ScriptRunner for Refused {
    fn run_script_rules(&self, ctx: &RequestRuleContext, _: ScriptBudget) -> ScriptResult {
        let body = ctx.parsed.as_ref().expect("a body");
        body.json();
        match self.load {
            true => body.starve(),
            false => body.withhold(),
        }
        ScriptResult::default()
    }
}

#[test]
fn a_document_a_script_is_refused_is_blocked_only_by_policy() {
    wafio_engine_api::install(&FakeEngine);
    let req = request("", &[], r#"{"a":1}"#);
    for (policy, load, action) in [
        ("block", false, "block"),
        ("log", false, "log"),
        ("block", true, "log"),
    ] {
        let cfg = AnalyzeConfig {
            custom_script_rules: vec![CustomScriptRule {
                id: "s".into(),
                enabled: true,
                ..Default::default()
            }],
            script_runner: Some(Arc::new(Refused { load })),
            semantic_policies: Some(SemanticPoliciesConfig {
                on_uninspected: policy.into(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let v = analyze(&req, &cfg);
        assert_eq!(
            (v.action.as_str(), v.coverage.as_str()),
            (action, "rule_body_unread"),
            "{policy}"
        );
    }
}

#[test]
fn the_shadowed_values_of_a_header_and_a_cookie_are_read_with_each_value() {
    let headers = [
        ("X-Role", "admin"),
        ("x-role", "user"),
        ("Cookie", "tier=gold; tier=free"),
        ("Cookie", "beta=1"),
    ];
    let req = request("", &headers, "{}");
    for (field, value) in [
        ("header:x-role", "admin"),
        ("header:x-role", "user"),
        ("cookie:tier", "gold"),
        ("cookie:tier", "free"),
        ("cookie:beta", "1"),
    ] {
        assert!(matches("block", &[each(field, "equals", value)], &req));
    }
    // The text is the value shown before: the last equal name, and no second cookie line.
    for (field, value) in [("cookie:tier", "gold"), ("cookie:beta", "1")] {
        assert!(!matches(
            "block",
            &[condition(field, "equals", value)],
            &req
        ));
    }
}

#[test]
fn blank_values_and_members_sent_twice_are_not_news() {
    let empty = |json| blocks("json", "matches", r"^\s*$", json);
    assert!(!empty(r#"{"text":" ","more":"\n\t","name":"x"}"#));
    assert!(empty(r#"{"text":" "}"#));
    let twice = r#"{"role":"user","id":1,"role":"user"}"#;
    assert!(!blocks("json:/role", "not_in", "user,guest", twice));
    assert!(!blocks("json:/role", "len_gt", "4", twice));
    let other = r#"{"role":"admin","role":"user"}"#;
    assert!(blocks("json:/role", "not_in", "user,guest", other));
}

#[test]
fn transforms_of_a_long_body_have_a_budget() {
    let _ = TRANSFORMS_HOOK.set(wafio_bytetext::transforms::apply_known_transforms);
    let body = format!(r#"{{"text":"{}drop"}}"#, "a ".repeat(500_000));
    let req = request("", &[], &body);
    let rules = |n: usize| {
        let mut slow = condition("json:/text", "contains", "absent");
        slow.transforms = vec!["lowercase".into(); 16];
        let mut rules: Vec<_> = (0..n)
            .map(|_| rule("s", "block", std::slice::from_ref(&slow)))
            .collect();
        let mut found = condition("json:/text", "ends_with", "drop");
        found.transforms = vec!["lowercase".into()];
        rules.push(rule("r", "block", &[found]));
        decide(rules, &req)
    };
    let v = rules(8);
    assert_eq!((v.action.as_str(), v.coverage.as_str()), ("block", ""));
    // Past the budget a rule that restricts reads nothing of the body, and the decision says so.
    let v = rules(20);
    assert_eq!(
        (v.action.as_str(), v.coverage.as_str()),
        ("log", "rule_value_limit")
    );
}

#[test]
fn a_rule_settled_by_its_json_condition_pays_for_no_regex_after_it() {
    let query = format!("a={}", "ab".repeat(4_000));
    let req = request(&query, &[("X-A", "x")], r#"{"q":"1"}"#);
    let absent = condition("json:/z", "exists", "");
    let dear = condition("query:a", "matches", "(?i).{0,30}(or|and)");
    let v = decide(
        vec![
            rule("first", "block", &[absent, dear]),
            rule("r", "block", &[condition("header:x-a", "matches", "^x$")]),
        ],
        &req,
    );
    assert_eq!(v.message, b"custom_gui_rule:r", "{}", v.coverage);
}

#[test]
fn an_allow_rule_does_not_apply_after_a_budget_of_the_body_ran_out() {
    wafio_engine_api::install(&FakeEngine);
    let body = format!(
        r#"{{"q":"{}","src":"partner","z":"wafio-test-sql"}}"#,
        noise(200_000)
    );
    let req = request("", &[], &body);
    let stops = rule("b", "block", &[condition("json", "matches", STOPS)]);
    let partner = rule("a", "allow", &[condition("json:/src", "equals", "partner")]);
    assert_eq!(decide(vec![partner.clone()], &req).action, "allow");
    // The rule before it went without its test, so the engines still look.
    let v = decide(vec![stops.clone(), partner], &req);
    assert_eq!(
        (v.action.as_str(), v.coverage.as_str()),
        ("block", "regex_budget")
    );
    // An allow rule that reads nothing of the body does not depend on that test: the engines, which
    // would block, do not run, and only the mark is logged.
    let by_path = rule("a", "allow", &[condition("path", "matches", "^/p")]);
    let v = decide(vec![stops, by_path], &req);
    assert_eq!(
        (v.action.as_str(), v.message.as_slice()),
        ("log", &b"custom_rule_incomplete:regex_budget"[..])
    );
}

#[test]
fn a_tuning_rule_on_the_body_does_not_apply_after_a_budget_of_the_body_ran_out() {
    wafio_engine_api::install(&FakeEngine);
    let body = format!(
        r#"{{"q":"{}","src":"partner","z":"wafio-test-sql"}}"#,
        noise(200_000)
    );
    let req = request("", &[], &body);
    let action = |before: &[CustomGuiRule], scope: RuleCondition| {
        let cfg = AnalyzeConfig {
            custom_gui_rules: before.to_vec(),
            custom_tuning_rules: vec![TuningRule {
                id: "t".into(),
                enabled: true,
                scope: TuningScope {
                    logic: "and".into(),
                    conditions: vec![scope],
                },
                effect: TuningEffect {
                    skip_semantic: vec!["*".into()],
                    ..Default::default()
                },
                ..Default::default()
            }],
            ..Default::default()
        };
        analyze(&req, &cfg).action
    };
    let stops = [rule("b", "block", &[condition("json", "matches", STOPS)])];
    let partner = condition("json:/src", "equals", "partner");
    assert_ne!(action(&[], partner.clone()), "block");
    assert_eq!(action(&stops, partner), "block");
    let by_path = condition("path", "matches", "^/p");
    assert_ne!(action(&stops, by_path), "block");
}

#[test]
fn a_tuning_rule_reads_a_body_with_data_after_its_document_as_empty() {
    wafio_engine_api::install(&FakeEngine);
    let action = |operator: &str, body: &str| {
        let cfg = AnalyzeConfig {
            custom_tuning_rules: vec![TuningRule {
                id: "t".into(),
                enabled: true,
                scope: TuningScope {
                    logic: "and".into(),
                    conditions: vec![condition("json:/src", operator, "partner")],
                },
                effect: TuningEffect {
                    skip_semantic: vec!["*".into()],
                    ..Default::default()
                },
                ..Default::default()
            }],
            ..Default::default()
        };
        analyze(&request("", &[], body), &cfg).action
    };
    let body = r#"{"src":"partner","z":"wafio-test-sql"}"#;
    let more = format!("{body} x");
    assert_eq!(action("equals", body), "allow");
    assert_eq!(action("equals", &more), "block");
    // Read as empty, the value is not "partner".
    assert_eq!(action("not_equals", body), "block");
    assert_ne!(action("not_equals", &more), "block");
}
