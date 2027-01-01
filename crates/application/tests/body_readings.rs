//! A request body with several readings: each is judged on its own, the strictest verdict wins,
//! and the request counts once.

use std::sync::Arc;

use wafio_application::deps::engine::{LoadResult, load_rules_json};
use wafio_application::{
    AnalyzeConfig, ScriptRunner, analyze, blocklist, cache_base_semantic_config, ratelimit,
};
use wafio_domain::{AnalysisResult, BodyReading, IncomingRequest};
use wafio_engine_fake::{BINARY_MARKER, PANIC_MARKER, SQL_MARKER, WEAK_MARKER};
use wafio_engine_rules::{
    CustomGuiRule, CustomScriptRule, RequestRuleContext, RuleCondition, ScriptBudget, ScriptResult,
};

fn config(rules: &str) -> AnalyzeConfig {
    wafio_engine_fake::install();
    let res: LoadResult = load_rules_json(rules.as_bytes()).expect("rules");
    let mut cfg = AnalyzeConfig {
        rate_limit_store: Some(Arc::new(ratelimit::MemoryStore::new())),
        block_store: Some(Arc::new(blocklist::MemoryStore::new())),
        block_policy: res.block_policy,
        l7_flood: res.l7_flood,
        semantic_policies: res.semantic_policies,
        path_exceptions: res.path_exceptions,
        ..Default::default()
    };
    cache_base_semantic_config(&mut cfg);
    cfg
}

fn post(body: &str, others: Vec<BodyReading>) -> IncomingRequest {
    IncomingRequest {
        method: "POST".into(),
        uri: "/login".into(),
        remote_address: b"203.0.113.4:1234".to_vec(),
        content_type: "application/x-www-form-urlencoded".into(),
        body: body.into(),
        other_readings: others,
        ..Default::default()
    }
}

fn reading(body: &str) -> BodyReading {
    BodyReading {
        body: body.into(),
        ..Default::default()
    }
}

fn as_sent(body: &str) -> BodyReading {
    BodyReading {
        as_sent: true,
        ..reading(body)
    }
}

fn in_file(body: &str) -> BodyReading {
    BodyReading {
        in_file: true,
        ..reading(body)
    }
}

fn run(cfg: &AnalyzeConfig, body: &str, others: Vec<BodyReading>) -> AnalysisResult {
    analyze(&post(body, others), cfg)
}

#[test]
fn the_strictest_reading_wins() {
    let cfg = config("{}");
    for (first, other, want) in [
        ("a=1", SQL_MARKER, "block"),
        (SQL_MARKER, "a=1", "block"),
        (WEAK_MARKER, SQL_MARKER, "block"),
        (WEAK_MARKER, "a=1", "log"),
        ("a=1", WEAK_MARKER, "log"),
        ("a=1", "b=2", "allow"),
    ] {
        let r = run(&cfg, first, vec![reading(other)]);
        assert_eq!(r.action, want, "{first} {other}");
    }
    let r = run(&cfg, "a=1", vec![reading("b=2"), reading(SQL_MARKER)]);
    assert_eq!(r.action, "block");
}

#[test]
fn a_panic_over_a_further_reading_keeps_the_first_verdict() {
    let r = run(&config("{}"), WEAK_MARKER, vec![reading(PANIC_MARKER)]);
    assert_eq!(r.action, "log");
}

const LOGIN: &str = r#"{"path_exceptions":[{"path":"/login","match":"exact","login_protection":
    {"enabled":true,"max_attempts":1,"window_sec":60,"lockout_sec":60,
     "identifier_field":"user","methods":["POST"]}}]}"#;

#[test]
fn a_request_counts_once_whatever_its_readings() {
    let cfg = config(LOGIN);
    let both = || vec![reading("user=alice")];
    assert_eq!(run(&cfg, "user=alice", both()).action, "allow");
    assert_eq!(run(&cfg, "user=alice", both()).action, "block");

    let cfg = config(r#"{"l7_flood":{"enabled":true,"max_requests":1,"window_sec":60}}"#);
    assert_eq!(run(&cfg, "a=1", vec![reading("a=2")]).action, "allow");
    assert_eq!(run(&cfg, "a=1", vec![reading("a=2")]).action, "block");

    let cfg = config(
        r#"{"path_exceptions":[{"path":"/login","match":"exact",
            "rate_limit":{"max_requests":1,"window_sec":60}}]}"#,
    );
    assert_eq!(run(&cfg, "a=1", vec![reading("a=2")]).action, "allow");
    assert_eq!(run(&cfg, "a=1", vec![reading("a=2")]).status_code, 429);
}

#[test]
fn a_further_reading_adds_the_account_it_names() {
    let cfg = config(LOGIN);
    let attempt = |ip: &str| {
        let mut req = post("user=carol", vec![reading("user=bob")]);
        req.remote_address = ip.into();
        analyze(&req, &cfg).action
    };
    assert_eq!(attempt("203.0.113.1:1"), "allow");
    let mut req = post("user=bob", Vec::new());
    req.remote_address = "203.0.113.2:1".into();
    assert_eq!(analyze(&req, &cfg).action, "block");

    // One that names none adds nothing: the client address is not counted for it.
    let cfg = config(LOGIN);
    for user in ["user=dan", "user=erin"] {
        assert_eq!(
            run(&cfg, user, vec![as_sent("a=1")]).action,
            "allow",
            "{user}"
        );
    }
}

#[test]
fn a_hit_in_a_declared_file_is_a_log_line_and_no_block_of_the_client() {
    let policy = r#"{"block_policy":{"enabled":true,"block_after_n_blocks":1,
        "block_duration_sec":60,"key_fields":["ip"]}}"#;
    let cfg = config(policy);
    let r = run(&cfg, "", vec![in_file(SQL_MARKER)]);
    assert_eq!(
        (r.action.as_str(), r.coverage.as_str(), r.coverage_raised),
        ("log", "body_declared_binary", true)
    );
    assert_eq!(run(&cfg, "a=1", Vec::new()).action, "allow");

    let cfg = config(r#"{"semantic_policies":{"on_uninspected":"block"}}"#);
    let r = run(&cfg, "", vec![in_file(SQL_MARKER)]);
    assert_eq!(r.action, "block");
    assert_eq!(r.message, b"inspection_incomplete:body_declared_binary");
    assert_eq!(run(&cfg, "", vec![in_file("a=1")]).action, "allow");
}

#[test]
fn bytes_as_sent_are_not_held_to_what_a_body_lacks() {
    let rule = |operator: &str, negate: bool| {
        let mut cfg = config("{}");
        cfg.custom_gui_rules = vec![CustomGuiRule {
            id: "r".into(),
            enabled: true,
            logic: "and".into(),
            conditions: vec![RuleCondition {
                field: "body".into(),
                operator: operator.into(),
                value: "token".into(),
                negate,
                ..Default::default()
            }],
            action: "block".into(),
            ..Default::default()
        }];
        cfg
    };
    for cfg in [rule("not_contains", false), rule("contains", true)] {
        assert_eq!(run(&cfg, "token", vec![as_sent("junk")]).action, "allow");
        assert_eq!(run(&cfg, "token", vec![reading("junk")]).action, "block");
    }
    let cfg = rule("contains", false);
    assert_eq!(run(&cfg, "a=1", vec![as_sent("token")]).action, "block");
}

#[test]
fn the_verdict_says_which_reading_decided_it() {
    let cfg = config("{}");
    let r = run(&cfg, "a=1", vec![reading("b=2"), reading(SQL_MARKER)]);
    assert_eq!(r.decided_by, Some(1));
    for (first, other) in [(SQL_MARKER, SQL_MARKER), ("a=1", "b=2")] {
        assert_eq!(run(&cfg, first, vec![reading(other)]).decided_by, None);
    }
}

struct BlocksBody(&'static str);

impl ScriptRunner for BlocksBody {
    fn run_script_rules(&self, ctx: &RequestRuleContext, _budget: ScriptBudget) -> ScriptResult {
        ScriptResult {
            action: if ctx.body.ends_with(self.0.as_bytes()) {
                "block".into()
            } else {
                String::new()
            },
            rule_id: "r".into(),
            ..Default::default()
        }
    }
}

#[test]
fn scripts_do_not_judge_the_bytes_as_sent() {
    let mut cfg = config("{}");
    cfg.custom_script_rules = vec![CustomScriptRule {
        id: "r".into(),
        enabled: true,
        ..Default::default()
    }];
    cfg.script_runner = Some(Arc::new(BlocksBody("junk")));
    cache_base_semantic_config(&mut cfg);
    assert_eq!(run(&cfg, "a=1", vec![reading("junk")]).action, "block");
    assert_eq!(run(&cfg, "a=1", vec![as_sent("junk")]).action, "allow");
    // Nor where the scan found something, or where inspection is off.
    let found = format!("{WEAK_MARKER} junk");
    assert_eq!(run(&cfg, "a=1", vec![reading(&found)]).action, "block");
    assert_eq!(run(&cfg, "a=1", vec![as_sent(&found)]).action, "log");
    cfg.inspection_off = true;
    assert_eq!(run(&cfg, "a=1", vec![reading("junk")]).action, "block");
    assert_eq!(run(&cfg, "a=1", vec![as_sent("junk")]).action, "allow");
}

#[test]
fn bytes_as_sent_are_not_marked_as_binary() {
    let cfg = config("{}");
    let r = run(&cfg, "a=1", vec![reading(BINARY_MARKER)]);
    assert_eq!(
        (r.action.as_str(), r.coverage.as_str()),
        ("log", "body_binary_text")
    );
    let r = run(&cfg, "a=1", vec![as_sent(BINARY_MARKER)]);
    assert_eq!((r.action.as_str(), r.coverage.as_str()), ("allow", ""));
}

#[test]
fn a_charset_nobody_knows_leaves_the_body_as_not_inspected() {
    let send = |cfg: &AnalyzeConfig, charset: &str| {
        let mut req = post("a=1", Vec::new());
        req.content_type = format!("application/x-www-form-urlencoded; charset={charset}").into();
        analyze(&req, cfg)
    };
    let cfg = config("{}");
    let r = send(&cfg, "klingon");
    assert_eq!(
        (r.action.as_str(), r.coverage.as_str()),
        ("log", "body_charset:klingon")
    );
    for known in ["UTF-8", "us-ascii", "ISO-8859-1", "utf-7"] {
        assert_eq!(send(&cfg, known).action, "allow", "{known}");
    }
    let cfg = config(r#"{"semantic_policies":{"on_uninspected":"block"}}"#);
    assert_eq!(send(&cfg, "klingon").action, "block");
    assert_eq!(send(&cfg, "utf-8").action, "allow");
}
