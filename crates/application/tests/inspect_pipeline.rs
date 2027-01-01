//! The verdict of every stage of `analyze`, with the fake engine: which stage answers first, what it says,
//! and what the stages after it add. The table is the contract of the pipeline's order and wording.

use std::sync::Arc;

use wafio_application::deps::engine::{LoadResult, bot_protection_from_rules, load_rules_json};
use wafio_application::{
    AnalyzeConfig, GeoLookup, ScriptRunner, analyze, blocklist, cache_base_semantic_config,
    ratelimit,
};
use wafio_domain::{AnalysisResult, IncomingRequest};
use wafio_engine_api::{
    BotSeeds, Engine, EngineCounters, EngineInfo, FrameCoverage, FrameField, ParamBaseline,
    ScanOutcome, ScanRequest, SemanticConfig, SemanticScanResult,
};
use wafio_engine_fake::FakeEngine;
use wafio_engine_rules::{
    CustomGuiRule, CustomScriptRule, RequestRuleContext, RuleCondition, ScriptBudget, ScriptResult,
    TuningEffect, TuningRule,
};

const SQL: &str = "wafio-test-sql";
const XSS: &str = "wafio-test-xss";
const WEAK: &str = "wafio-test-weak";
const BATCH: &str = "wafio-test-batch";
const GAP_HEADERS: &str = "wafio-test-gap-headers";
const GAP_BODY: &str = "wafio-test-gap-body";

fn holds(text: &[u8], marker: &str) -> bool {
    text.windows(marker.len()).any(|w| w == marker.as_bytes())
}

/// The fake engine, plus a GraphQL batch over the limit and two gaps of coverage, each named by a marker in the
/// query or the body.
struct MarkedEngine;

impl Engine for MarkedEngine {
    fn info(&self) -> EngineInfo {
        FakeEngine.info()
    }

    fn scan_request(&self, scan: &ScanRequest<'_>) -> ScanOutcome {
        let mut out = FakeEngine.scan_request(scan);
        let text = [scan.normalized_input, &scan.request.body].concat();
        if holds(&text, GAP_HEADERS) {
            out.coverage.header_count = true;
        }
        if holds(&text, GAP_BODY) {
            out.coverage.truncated = true;
            out.coverage.body_scan_gap = true;
        }
        out
    }

    fn frame_fields(&self, payload: &[u8]) -> (Vec<FrameField>, FrameCoverage) {
        FakeEngine.frame_fields(payload)
    }

    fn scan_value(&self, value: &[u8], config: &SemanticConfig) -> SemanticScanResult {
        FakeEngine.scan_value(value, config)
    }

    fn graphql_batch_over_limit(&self, body: &[u8], _max_batch: i64) -> bool {
        holds(body, BATCH)
    }

    fn guess_match_source(&self, request: &IncomingRequest) -> Vec<u8> {
        FakeEngine.guess_match_source(request)
    }

    fn header_value_looks_suspicious(&self, value: &[u8]) -> bool {
        FakeEngine.header_value_looks_suspicious(value)
    }

    fn prepare_thread(&self, stack_budget_bytes: usize) {
        FakeEngine.prepare_thread(stack_budget_bytes)
    }

    fn counters(&self) -> EngineCounters {
        FakeEngine.counters()
    }

    fn bot_seeds(&self) -> BotSeeds {
        FakeEngine.bot_seeds()
    }

    fn new_param_baseline(&self) -> Arc<dyn ParamBaseline> {
        FakeEngine.new_param_baseline()
    }
}

fn text(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// The scan report without the state of the local malware database, which depends on the machine.
fn without_database(detail: &str) -> String {
    let Some(from) = detail.find(r#""database":{"#) else {
        return detail.to_string();
    };
    let to = detail[from..]
        .find("},")
        .map_or(detail.len(), |i| from + i + 2);
    format!("{}{}", &detail[..from], &detail[to..])
}

/// Every field of a verdict that is not empty, one line.
fn line(name: &str, r: &AnalysisResult) -> String {
    let mut s = format!("{name}: {}/{}", r.action, r.analyze_method);
    let mut put = |k: &str, v: String| {
        if !v.is_empty() && v != "0" && v != "false" && v != "[]" {
            s.push_str(&format!(" {k}={v}"));
        }
    };
    put("score", r.score.to_string());
    put("cats", format!("{:?}", r.categories));
    put("msg", format!("{:?}", text(&r.message)));
    put(
        "detail",
        format!("{:?}", without_database(&text(&r.match_detail))),
    );
    put("source", format!("{:?}", text(&r.match_source)));
    put("exact", r.match_source_exact.to_string());
    put(
        "value",
        r.match_value
            .as_ref()
            .map_or(String::new(), |v| format!("{:?}", text(v))),
    );
    put("status", r.status_code.to_string());
    put("cwe", r.cwe.clone());
    put("coverage", r.coverage.clone());
    put("off", format!("{:?}", r.engines_off));
    put("logonly", format!("{:?}", r.engines_log_only));
    put("absent", r.engine_absent.to_string());
    put("raised", r.coverage_raised.to_string());
    put("fallback", r.challenge_fallback.clone());
    put("until", r.block_until.is_some().to_string());
    s
}

fn req(uri: &str) -> IncomingRequest {
    IncomingRequest {
        method: "GET".into(),
        uri: uri.into(),
        remote_address: b"203.0.113.4:1234".to_vec(),
        user_agent: b"Mozilla/5.0".to_vec(),
        ..Default::default()
    }
}

fn post(uri: &str, body: &str) -> IncomingRequest {
    IncomingRequest {
        method: "POST".into(),
        body: body.as_bytes().to_vec(),
        ..req(uri)
    }
}

/// A config with its stores, from the rules JSON the agent reads.
fn config(rules: &str) -> AnalyzeConfig {
    let res: LoadResult = load_rules_json(rules.as_bytes()).expect("rules");
    let mut cfg = AnalyzeConfig {
        rate_limit_store: Some(Arc::new(ratelimit::MemoryStore::new())),
        block_store: Some(Arc::new(blocklist::MemoryStore::new())),
        project_id: "p1".into(),
        block_policy: res.block_policy,
        geo: res.geo,
        l7_flood: res.l7_flood,
        semantic_policies: res.semantic_policies,
        path_exceptions: res.path_exceptions,
        content_scan: res.content_scan,
        bot_protection: res
            .bot_protection
            .as_ref()
            .map(|b| Arc::new(bot_protection_from_rules(b))),
        ..Default::default()
    };
    cache_base_semantic_config(&mut cfg);
    cfg
}

fn rebuilt(mut cfg: AnalyzeConfig) -> AnalyzeConfig {
    cache_base_semantic_config(&mut cfg);
    cfg
}

fn gui_rule(id: &str, action: &str, path_part: &str) -> CustomGuiRule {
    CustomGuiRule {
        id: id.into(),
        enabled: true,
        logic: "and".into(),
        conditions: vec![RuleCondition {
            field: "path".into(),
            operator: "contains".into(),
            value: path_part.into(),
            ..Default::default()
        }],
        action: action.into(),
        ..Default::default()
    }
}

fn tuning_rule(id: &str, effect: TuningEffect) -> TuningRule {
    TuningRule {
        id: id.into(),
        enabled: true,
        effect,
        ..Default::default()
    }
}

/// Answers every script run with `result`, and with `ctx` in the rule id when `echo_context` is set.
struct Scripted {
    result: ScriptResult,
    echo_context: bool,
}

impl ScriptRunner for Scripted {
    fn run_script_rules(&self, ctx: &RequestRuleContext, _budget: ScriptBudget) -> ScriptResult {
        let mut r = self.result.clone();
        if self.echo_context {
            r.rule_id = format!(
                "score={} action={} detected={:?}",
                ctx.score, ctx.action, ctx.detected
            );
        }
        r
    }
}

fn with_script(mut cfg: AnalyzeConfig, result: ScriptResult, echo_context: bool) -> AnalyzeConfig {
    cfg.custom_script_rules = vec![CustomScriptRule {
        id: "s1".into(),
        enabled: true,
        ..Default::default()
    }];
    cfg.script_runner = Some(Arc::new(Scripted {
        result,
        echo_context,
    }));
    rebuilt(cfg)
}

fn script_says(action: &str) -> ScriptResult {
    ScriptResult {
        action: action.into(),
        rule_id: "r1".into(),
        ..Default::default()
    }
}

fn script_incomplete(action: &str) -> ScriptResult {
    ScriptResult {
        action: action.into(),
        rule_id: "r1".into(),
        incomplete: true,
        incomplete_rule: "r2".into(),
        incomplete_reason: "timeout".into(),
        ..Default::default()
    }
}

struct Country(&'static str);

impl GeoLookup for Country {
    fn country(&self, _ip: &[u8]) -> Result<Vec<u8>, String> {
        Ok(self.0.as_bytes().to_vec())
    }
}

fn run(out: &mut Vec<String>, name: &str, cfg: &AnalyzeConfig, rq: &IncomingRequest) {
    out.push(line(name, &analyze(rq, cfg)));
}

fn semantic_stage(out: &mut Vec<String>) {
    let cfg = config("{}");
    run(out, "clean", &cfg, &req("/item?id=1"));
    run(out, "sql in query", &cfg, &req(&format!("/?q={SQL}")));
    run(out, "xss in body", &cfg, &post("/c", &format!("a={XSS}")));
    run(out, "weak detection", &cfg, &req(&format!("/?q={WEAK}")));
    let mut multipart = req("/m");
    multipart.content_type = b"multipart/form-data; boundary=b".to_vec();
    run(out, "clean multipart", &cfg, &multipart);

    let cfg = config(r#"{"semantic_policies":{"record_weak_detections":false}}"#);
    run(
        out,
        "weak detection not recorded",
        &cfg,
        &req(&format!("/?q={WEAK}")),
    );
    let cfg = config(r#"{"semantic_policies":{"sql":{"action":"log"}}}"#);
    run(out, "sql log only", &cfg, &req(&format!("/?q={SQL}")));
    run(
        out,
        "xss with sql log only",
        &cfg,
        &req(&format!("/?q={XSS}")),
    );
    let cfg = config(r#"{"semantic_policies":{"sql":{"disabled":true}}}"#);
    run(out, "sql disabled", &cfg, &req(&format!("/?q={SQL}")));
}

fn limit_stage(out: &mut Vec<String>) {
    let cfg = AnalyzeConfig {
        request_body_limit: 4,
        ..config("{}")
    };
    let mut smuggled = post("/s", "12345");
    smuggled
        .headers
        .insert(b"Content-Length".to_vec(), vec![b"5".to_vec()]);
    smuggled
        .headers
        .insert(b"Transfer-Encoding".to_vec(), vec![b"chunked".to_vec()]);
    run(out, "body limit before smuggling", &cfg, &smuggled);
    let mut declared = req("/d");
    declared.body_size = 9;
    run(out, "body limit by declared size", &cfg, &declared);
    run(out, "body limit equal", &cfg, &post("/e", "1234"));
    smuggled.body.clear();
    run(out, "smuggling", &config("{}"), &smuggled);

    let cfg =
        config(r#"{"path_exceptions":[{"path":"/up","match":"prefix","body_size_limit":10}]}"#);
    run(out, "path size over", &cfg, &post("/up/x", "12345678901"));
    run(out, "path size equal", &cfg, &post("/up/x", "1234567890"));
    run(
        out,
        "path size elsewhere",
        &cfg,
        &post("/other", "12345678901"),
    );
}

fn path_stage(out: &mut Vec<String>) {
    let cfg = config(
        r#"{"path_exceptions":[
            {"path":"/admin","match":"prefix","block":{}},
            {"path":"/gone","match":"exact","block":{"status":451,"message":"gone for good"}}]}"#,
    );
    run(out, "path block defaults", &cfg, &req("/admin/users"));
    run(out, "path block custom", &cfg, &req("/gone"));
    let mut script = req("/folder/");
    script.forwarded_path = b"/folder/".to_vec();
    script.script_path = b"/folder/index.php".to_vec();
    let cfg = config(
        r#"{"path_exceptions":[{"path":"/folder/index.php","match":"exact","block":{"status":404}}]}"#,
    );
    run(out, "path block on the script", &cfg, &script);

    let cfg = config(
        r#"{"path_exceptions":[
            {"path":"/rl","match":"prefix","rate_limit":{"max_requests":1,"window_sec":60}},
            {"path":"/rl/deep","match":"prefix","rate_limit":{"max_requests":1,"window_sec":60}}]}"#,
    );
    run(out, "path rate first", &cfg, &req("/rl/deep/a"));
    run(out, "path rate second", &cfg, &req("/rl/deep/a"));
    let mut other = req("/rl/deep/a");
    other.remote_address = b"198.51.100.9:1".to_vec();
    run(out, "path rate other client", &cfg, &other);
    run(out, "path rate other path", &cfg, &req("/elsewhere"));

    let rules = |mode: &str| {
        format!(
            r#"{{"path_exceptions":[{{"path":"/ip","match":"prefix","ip_rules":{{"mode":"{mode}","ips":["203.0.113.0/24"]}}}}]}}"#
        )
    };
    run(
        out,
        "path ips blocklist",
        &config(&rules("blocklist")),
        &req("/ip"),
    );
    run(
        out,
        "path ips allowlist hit",
        &config(&rules("allowlist")),
        &req("/ip"),
    );
    let mut outsider = req("/ip");
    outsider.remote_address = b"198.51.100.9:1".to_vec();
    run(
        out,
        "path ips allowlist miss",
        &config(&rules("allowlist")),
        &outsider,
    );

    let cfg = config(
        r#"{"path_exceptions":[{"path":"/login","match":"exact","login_protection":
            {"enabled":true,"max_attempts":1,"window_sec":60,"lockout_sec":60,"by_ip":true,"methods":["POST"]}}]}"#,
    );
    run(out, "login first", &cfg, &post("/login", "u=a"));
    run(out, "login second", &cfg, &post("/login", "u=a"));
    run(out, "login get", &cfg, &req("/login"));
}

fn flood_stage(out: &mut Vec<String>) {
    let cfg = config(r#"{"l7_flood":{"enabled":true,"max_requests":1,"window_sec":60}}"#);
    run(out, "flood first", &cfg, &req("/f"));
    run(out, "flood second", &cfg, &req("/f"));
    let mut other = req("/f");
    other.remote_address = b"198.51.100.9:1".to_vec();
    run(out, "flood other client", &cfg, &other);

    let cfg = config(
        r#"{"l7_flood":{"enabled":true,"max_requests":1,"window_sec":60,"allow_ips":["203.0.113.4"]}}"#,
    );
    run(out, "flood exempt first", &cfg, &req("/f"));
    run(out, "flood exempt second", &cfg, &req("/f"));

    let cfg = config(
        r#"{"block_policy":{"enabled":true,"block_after_n_blocks":1,"block_duration_sec":60}}"#,
    );
    run(out, "policy clean", &cfg, &req("/p"));
    run(
        out,
        "policy opens a window",
        &cfg,
        &req(&format!("/?q={SQL}")),
    );
    run(out, "policy window holds", &cfg, &req("/p"));
    let mut other = req("/p");
    other.remote_address = b"198.51.100.9:1".to_vec();
    run(out, "policy other client", &cfg, &other);

    let cfg = config(
        r#"{"block_policy":{"enabled":true,"block_after_n_blocks":3,"block_duration_sec":60}}"#,
    );
    run(out, "policy counts", &cfg, &req(&format!("/?q={SQL}")));
    run(
        out,
        "policy counts again",
        &cfg,
        &req(&format!("/?q={SQL}")),
    );
    run(
        out,
        "policy opens at three",
        &cfg,
        &req(&format!("/?q={SQL}")),
    );
}

fn geo_stage(out: &mut Vec<String>) {
    let cfg = config(r#"{"geo":{"block_ips":["203.0.113.0/24"]}}"#);
    run(out, "geo blocked range", &cfg, &req("/g"));
    let cfg = config(r#"{"geo":{"block_ips":["203.0.113.0/24"],"allow_ips":["203.0.113.4"]}}"#);
    run(out, "geo allowed address", &cfg, &req("/g"));
    let cfg = AnalyzeConfig {
        geo_lookup: Some(Arc::new(Country("cn"))),
        ..config(r#"{"geo":{"block_countries":["CN"]}}"#)
    };
    run(out, "geo blocked country", &cfg, &req("/g"));
    let cfg = AnalyzeConfig {
        geo_lookup: Some(Arc::new(Country("ID"))),
        ..config(r#"{"geo":{"allow_countries":["ID"]}}"#)
    };
    run(out, "geo allowed country", &cfg, &req("/g"));
    let cfg = AnalyzeConfig {
        geo_lookup: Some(Arc::new(Country("US"))),
        ..config(r#"{"geo":{"allow_countries":["ID"]}}"#)
    };
    run(out, "geo other country", &cfg, &req("/g"));
}

fn bot_stage(out: &mut Vec<String>) {
    let bot_with = |uri: &str, multipart: bool| {
        let mut r = req(uri);
        r.user_agent = b"evilbot/1.0".to_vec();
        if multipart {
            r.content_type = b"multipart/form-data; boundary=b".to_vec();
        }
        r
    };
    let bot = bot_with("/b", false);
    let rules = |mode: &str| {
        format!(
            r#"{{"bot_protection":{{"enabled":true,"mode":"{mode}","ua_blocklist":["evilbot"]}}}}"#
        )
    };
    run(out, "bot block", &config(&rules("block")), &bot);
    run(
        out,
        "bot block of a person",
        &config(&rules("block")),
        &req("/b"),
    );
    run(
        out,
        "bot block with an attack",
        &config(&rules("block")),
        &bot_with(&format!("/?q={SQL}"), false),
    );
    run(
        out,
        "bot score on a clean request",
        &config(&rules("score")),
        &bot,
    );
    run(
        out,
        "bot score",
        &config(&rules("score")),
        &bot_with("/b", true),
    );
    run(
        out,
        "bot score with a weak detection",
        &config(&rules("score")),
        &bot_with(&format!("/?q={WEAK}"), false),
    );
    run(out, "bot score of a person", &config(&rules("score")), &{
        let mut r = req("/b");
        r.content_type = b"multipart/form-data; boundary=b".to_vec();
        r
    });
    let high = r#"{"bot_protection":{"enabled":true,"mode":"score","score_threshold":500,"ua_blocklist":["evilbot"]}}"#;
    run(
        out,
        "bot score under the threshold",
        &config(high),
        &bot_with("/b", true),
    );
    run(
        out,
        "bot log",
        &config(&rules("log")),
        &bot_with("/b", true),
    );
    run(
        out,
        "bot log with a weak detection",
        &config(&rules("log")),
        &bot_with(&format!("/?q={WEAK}"), false),
    );
    run(
        out,
        "bot off",
        &config(&rules("off")),
        &bot_with("/b", true),
    );

    let cfg = config(
        r#"{"bot_protection":{"enabled":true,"mode":"block","ua_blocklist":["evilbot"]},
            "block_policy":{"enabled":true,"block_after_n_blocks":1,"block_duration_sec":60}}"#,
    );
    run(out, "bot block with a policy", &cfg, &bot);
    run(out, "bot window", &cfg, &bot);
    let cfg = config(
        r#"{"bot_protection":{"enabled":true,"mode":"score","ua_blocklist":["evilbot"]},
            "block_policy":{"enabled":true,"block_after_n_blocks":1,"block_duration_sec":60}}"#,
    );
    run(out, "bot score with a policy", &cfg, &bot_with("/b", true));
    run(out, "bot score window", &cfg, &bot_with("/b", true));

    let low = r#""bot_protection":{"enabled":true,"mode":"score","score_threshold":50,"ua_blocklist":["evilbot"]}"#;
    let cfg = config(&format!("{{{low}}}"));
    run(
        out,
        "bot score over the threshold",
        &cfg,
        &bot_with("/b", true),
    );
    run(
        out,
        "bot score over the threshold on a clean request",
        &cfg,
        &bot,
    );
    run(
        out,
        "bot score over the threshold with a weak detection",
        &cfg,
        &bot_with(&format!("/?q={WEAK}"), false),
    );
    run(
        out,
        "bot score over the threshold with an attack",
        &cfg,
        &bot_with(&format!("/?q={SQL}"), false),
    );
    let cfg = config(&format!(
        r#"{{{low},"block_policy":{{"enabled":true,"block_after_n_blocks":1,"block_duration_sec":60}}}}"#
    ));
    run(
        out,
        "bot score block with a policy",
        &cfg,
        &bot_with("/b", true),
    );
    run(out, "bot score block window", &cfg, &bot_with("/b", true));
    let cfg = with_script(config(&format!("{{{low}}}")), script_says("block"), true);
    run(
        out,
        "bot score block with a script",
        &cfg,
        &bot_with("/b", true),
    );
}

fn graphql_stage(out: &mut Vec<String>) {
    let batch = || post("/graphql", BATCH);
    run(out, "graphql batch", &config("{}"), &batch());
    run(
        out,
        "graphql batch disabled",
        &config(r#"{"semantic_policies":{"graphql":{"disabled":true}}}"#),
        &batch(),
    );
    let log = config(r#"{"semantic_policies":{"graphql":{"action":"log"}}}"#);
    run(out, "graphql batch log only", &log, &batch());
    run(
        out,
        "graphql batch log only with an attack",
        &log,
        &post("/graphql", &format!("{BATCH} {SQL}")),
    );
    run(
        out,
        "graphql batch log only with a gui rule",
        &{
            let mut c = log.clone();
            c.custom_gui_rules = vec![gui_rule("g-block", "block", "/graphql")];
            rebuilt(c)
        },
        &batch(),
    );
    run(
        out,
        "graphql batch log only with a script",
        &with_script(log.clone(), script_says("block"), false),
        &batch(),
    );
    let paths = config(
        r#"{"path_exceptions":[
            {"path":"/off","match":"prefix","semantic_override":{"graphql":{"disabled":true}}},
            {"path":"/log","match":"prefix","semantic_override":{"graphql":{"action":"log"}}},
            {"path":"/block","match":"prefix","semantic_override":{"graphql":{"action":"block"}}}]}"#,
    );
    run(
        out,
        "graphql batch path disabled",
        &paths,
        &post("/off/graphql", BATCH),
    );
    run(
        out,
        "graphql batch path log",
        &paths,
        &post("/log/graphql", BATCH),
    );
    run(
        out,
        "graphql batch path block",
        &paths,
        &post("/block/graphql", BATCH),
    );
    let project_log = AnalyzeConfig {
        inspection_off: true,
        ..config(
            r#"{"semantic_policies":{"graphql":{"action":"log"}},"path_exceptions":[{"path":"/block","match":"prefix","semantic_override":{"graphql":{"action":"block"}}}]}"#,
        )
    };
    run(
        out,
        "graphql batch path override under project inspection off",
        &project_log,
        &post("/block/graphql", BATCH),
    );
    let mut tuned = config("{}");
    tuned.custom_tuning_rules = vec![tuning_rule(
        "t1",
        TuningEffect {
            skip_semantic: vec!["graphql".into()],
            ..Default::default()
        },
    )];
    run(
        out,
        "graphql batch tuning skips graphql",
        &rebuilt(tuned),
        &batch(),
    );
    run(
        out,
        "graphql batch path tuning skips graphql",
        &config(
            r#"{"path_exceptions":[{"path":"/t","match":"prefix","tuning":{"target":{},"effect":{"skip_semantic":["graphql"]}}}]}"#,
        ),
        &post("/t/graphql", BATCH),
    );
    run(
        out,
        "graphql batch, a bot first",
        &config(r#"{"bot_protection":{"enabled":true,"mode":"block","ua_blocklist":["evilbot"]}}"#),
        &{
            let mut r = batch();
            r.user_agent = b"evilbot/1.0".to_vec();
            r
        },
    );
}

fn coverage_stage(out: &mut Vec<String>) {
    let cfg = config("{}");
    run(out, "header gap", &cfg, &req(&format!("/?q={GAP_HEADERS}")));
    run(
        out,
        "header gap with an attack",
        &cfg,
        &req(&format!("/?q={GAP_HEADERS}{SQL}")),
    );
    run(
        out,
        "header gap with a weak detection",
        &cfg,
        &req(&format!("/?q={GAP_HEADERS}{WEAK}")),
    );
    run(out, "body gap", &cfg, &post("/c", GAP_BODY));
    run(
        out,
        "body gap with an attack",
        &cfg,
        &post("/c", &format!("{GAP_BODY}{XSS}")),
    );
    let blocking = config(r#"{"semantic_policies":{"on_uninspected":"block"}}"#);
    run(
        out,
        "header gap, block policy",
        &blocking,
        &req(&format!("/?q={GAP_HEADERS}")),
    );
    run(
        out,
        "body gap, block policy",
        &blocking,
        &post("/c", GAP_BODY),
    );
    let mut budget = post("/c", GAP_BODY);
    budget.body_scan_skipped = "decompress_budget".into();
    run(
        out,
        "body gap and a budget skip, block policy",
        &blocking,
        &budget,
    );
    let mut skipped = req("/c");
    skipped.body_scan_skipped = "decompress_limit".into();
    run(out, "body skipped, block policy", &blocking, &skipped);
    run(
        out,
        "header gap with a log rule",
        &{
            let mut c = config("{}");
            c.custom_gui_rules = vec![gui_rule("g-log", "log", "/gui-log")];
            rebuilt(c)
        },
        &req(&format!("/gui-log?q={GAP_HEADERS}")),
    );
    run(
        out,
        "header gap with a script",
        &with_script(config("{}"), script_incomplete(""), false),
        &req(&format!("/?q={GAP_HEADERS}")),
    );
    run(
        out,
        "header gap, scan skipped by tuning",
        &{
            let mut c = config("{}");
            c.custom_tuning_rules = vec![tuning_rule(
                "t1",
                TuningEffect {
                    skip_semantic: vec!["*".into()],
                    ..Default::default()
                },
            )];
            rebuilt(c)
        },
        &req(&format!("/?q={GAP_HEADERS}")),
    );
    run(
        out,
        "header gap with a coverage score",
        &config(r#"{"bot_protection":{"enabled":true,"mode":"log","ua_blocklist":["evilbot"]}}"#),
        &{
            let mut r = req(&format!("/?q={GAP_HEADERS}"));
            r.user_agent = b"evilbot/1.0".to_vec();
            r
        },
    );
}

fn rules_stage(out: &mut Vec<String>) {
    let mut cfg = config("{}");
    cfg.custom_gui_rules = vec![
        gui_rule("g-block", "block", "/gui-block"),
        gui_rule("g-allow", "allow", "/gui-allow"),
        gui_rule("g-log", "log", "/gui-log"),
        gui_rule("g-challenge", "challenge", "/gui-challenge"),
    ];
    let cfg = rebuilt(cfg);
    run(out, "gui block", &cfg, &req("/gui-block"));
    run(
        out,
        "gui allow beats an attack",
        &cfg,
        &req(&format!("/gui-allow?q={SQL}")),
    );
    run(out, "gui log on a clean request", &cfg, &req("/gui-log"));
    run(
        out,
        "gui log on an attack",
        &cfg,
        &req(&format!("/gui-log?q={SQL}")),
    );
    run(
        out,
        "gui challenge on a clean request",
        &cfg,
        &req("/gui-challenge"),
    );
    run(
        out,
        "gui challenge on an attack",
        &cfg,
        &req(&format!("/gui-challenge?q={SQL}")),
    );
    run(out, "gui no match", &cfg, &req("/plain"));

    let skip = |engines: &[&str], mode: &str, action: &str| {
        let mut cfg = config("{}");
        cfg.custom_tuning_rules = vec![tuning_rule(
            "t1",
            TuningEffect {
                skip_semantic: engines.iter().map(|s| s.to_string()).collect(),
                scan_mode: mode.into(),
                action: action.into(),
                ..Default::default()
            },
        )];
        rebuilt(cfg)
    };
    run(
        out,
        "tuning skips sql",
        &skip(&["sql"], "", ""),
        &req(&format!("/?q={SQL}")),
    );
    run(
        out,
        "tuning skips sql not xss",
        &skip(&["sql"], "", ""),
        &req(&format!("/?q={XSS}")),
    );
    run(
        out,
        "tuning skips all",
        &skip(&["*"], "", ""),
        &req(&format!("/?q={SQL}")),
    );
    run(
        out,
        "tuning scan mode disabled",
        &skip(&[], "disabled", ""),
        &req(&format!("/?q={SQL}")),
    );
    run(
        out,
        "tuning log",
        &skip(&[], "", "log"),
        &req(&format!("/?q={SQL}")),
    );

    let cfg = config(
        r#"{"path_exceptions":[
            {"path":"/tuned","match":"prefix","tuning":{"target":{},"effect":{"skip_semantic":["sql"]}}},
            {"path":"/off","match":"prefix","inspection_off":true},
            {"path":"/override","match":"prefix","semantic_override":{"sql":{"action":"log"}}}]}"#,
    );
    run(
        out,
        "path tuning skips sql",
        &cfg,
        &req(&format!("/tuned?q={SQL}")),
    );
    run(
        out,
        "path inspection off",
        &cfg,
        &req(&format!("/off?q={SQL}")),
    );
    run(
        out,
        "path semantic override",
        &cfg,
        &req(&format!("/override?q={SQL}")),
    );
    run(
        out,
        "path semantic override xss",
        &cfg,
        &req(&format!("/override?q={XSS}")),
    );
}

/// A rule that asks for a body it cannot read in full leaves no clean allow behind, and no GUI allow.
fn unread_body_stage(out: &mut Vec<String>) {
    let json = |uri: &str, body: &str| IncomingRequest {
        content_type: b"application/json".to_vec(),
        ..post(uri, body)
    };
    let rules = |rules: &str| {
        let mut block = gui_rule("g-role", "block", "");
        block.conditions = vec![RuleCondition {
            field: "json:/role".into(),
            operator: "equals".into(),
            value: "admin".into(),
            ..Default::default()
        }];
        let mut allow = gui_rule("g-trusted", "allow", "/trusted");
        allow.priority = 1;
        let mut cfg = config(rules);
        cfg.custom_gui_rules = vec![block, allow];
        rebuilt(cfg)
    };
    let (log, block) = (
        rules("{}"),
        rules(r#"{"semantic_policies":{"on_uninspected":"block"}}"#),
    );
    let (whole, more) = (r#"{"role":"user"}"#, r#"{"role":"user"} x"#);
    run(out, "body read", &log, &json("/trusted", whole));
    run(out, "body unread", &log, &json("/trusted", more));
    run(
        out,
        "body unread, block policy",
        &block,
        &json("/trusted", more),
    );
    run(
        out,
        "body unread, a rule matches",
        &log,
        &json("/", r#"{"role":"admin"} x"#),
    );
    let form = IncomingRequest {
        content_type: b"application/x-www-form-urlencoded".to_vec(),
        ..post("/trusted", &format!("p={}", "x".repeat(70 << 10)))
    };
    run(out, "long form, block policy", &block, &form);
    let mut cfg = config("{}");
    cfg.custom_gui_rules = vec![gui_rule("g-trusted", "allow", "/trusted")];
    run(
        out,
        "body no rule reads",
        &rebuilt(cfg),
        &json("/trusted", more),
    );
}

fn upload_stage(out: &mut Vec<String>) {
    let scan = |mode: &str, on_incomplete: &str| {
        config(&format!(
            r#"{{"content_scan":{{"enabled":true,"mode":"{mode}","on_incomplete":"{on_incomplete}","scan_multipart":true}}}}"#
        ))
    };
    let mut gap = req("/body");
    gap.body_scan_skipped = "decompress_limit".into();
    run(out, "gap block", &scan("block", "block"), &gap);
    run(out, "gap default", &scan("block", ""), &gap);
    run(out, "gap in log mode", &scan("log", "block"), &gap);
    let mut budget = req("/body");
    budget.body_scan_skipped = "decompress_budget".into();
    run(out, "gap budget capped", &scan("block", "block"), &budget);
    run(out, "gap with an attack", &scan("block", "log"), &{
        let mut r = req(&format!("/?q={SQL}"));
        r.body_scan_skipped = "decompress_limit".into();
        r
    });
    run(
        out,
        "gap with the scan off",
        &scan("disabled", "block"),
        &gap,
    );
    let off = AnalyzeConfig {
        inspection_off: true,
        ..scan("block", "block")
    };
    run(out, "gap with inspection off", &off, &gap);

    let mut upload = req("/upload");
    upload.method = "POST".into();
    upload.content_type = b"multipart/form-data; boundary=xYz".to_vec();
    upload.body = b"--xYz\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.txt\"\r\nContent-Type: text/plain\r\n\r\nhello\r\n--xYz--\r\n".to_vec();
    run(
        out,
        "upload without a database",
        &scan("block", ""),
        &upload,
    );
    run(
        out,
        "upload without a database, blocking",
        &scan("block", "block"),
        &upload,
    );
    run(out, "upload with an attack", &scan("block", ""), &{
        let mut r = upload.clone();
        r.uri = format!("/upload?q={SQL}").into();
        r
    });
    let eicar = br"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    let mut with_database = scan("block", "");
    with_database.malware_hash_engine = Some(wafio_application::default_malware_engine());
    run(out, "upload clean", &with_database, &upload);
    let mut bad = upload.clone();
    bad.body = [
        &b"--xYz\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.exe\"\r\nContent-Type: application/octet-stream\r\n\r\n"[..],
        eicar,
        b"\r\n--xYz--\r\n",
    ]
    .concat();
    run(out, "upload malware", &with_database, &bad);
    let mut logging = scan("log", "");
    logging.malware_hash_engine = Some(wafio_application::default_malware_engine());
    run(out, "upload malware in log mode", &logging, &bad);
}

fn script_stage(out: &mut Vec<String>) {
    let plain = || config("{}");
    run(
        out,
        "script block on a clean request",
        &with_script(plain(), script_says("block"), false),
        &req("/s"),
    );
    run(
        out,
        "script log on a clean request",
        &with_script(plain(), script_says("log"), false),
        &req("/s"),
    );
    run(
        out,
        "script nothing on a clean request",
        &with_script(plain(), ScriptResult::default(), false),
        &req("/s"),
    );
    run(
        out,
        "script incomplete on a clean request",
        &with_script(plain(), script_incomplete(""), false),
        &req("/s"),
    );
    run(
        out,
        "script incomplete block on a clean request",
        &with_script(plain(), script_incomplete("block"), false),
        &req("/s"),
    );
    run(
        out,
        "script incomplete log on a clean request",
        &with_script(plain(), script_incomplete("log"), false),
        &req("/s"),
    );

    let off = AnalyzeConfig {
        inspection_off: true,
        ..plain()
    };
    run(out, "inspection off", &off, &req("/s"));
    run(
        out,
        "inspection off with a script",
        &with_script(off.clone(), script_says("block"), false),
        &req("/s"),
    );
    run(
        out,
        "inspection off with an unfinished script",
        &with_script(off.clone(), script_incomplete(""), false),
        &req("/s"),
    );
    run(
        out,
        "inspection off with a quiet script",
        &with_script(off, ScriptResult::default(), false),
        &req("/s"),
    );

    let echo = |cfg: AnalyzeConfig| with_script(cfg, script_says("block"), true);
    run(
        out,
        "script after a weak detection",
        &echo(plain()),
        &req(&format!("/?q={WEAK}")),
    );
    run(out, "script after a clean multipart", &echo(plain()), &{
        let mut r = req("/m");
        r.content_type = b"multipart/form-data; boundary=b".to_vec();
        r
    });
    run(
        out,
        "script log after an allow",
        &with_script(plain(), script_says("log"), true),
        &{
            let mut r = req("/m");
            r.content_type = b"multipart/form-data; boundary=b".to_vec();
            r
        },
    );
    run(
        out,
        "script incomplete after a weak detection",
        &with_script(plain(), script_incomplete(""), false),
        &req(&format!("/?q={WEAK}")),
    );

    let mut bot = req("/b");
    bot.user_agent = b"evilbot/1.0".to_vec();
    bot.content_type = b"multipart/form-data; boundary=b".to_vec();
    let bot_cfg =
        config(r#"{"bot_protection":{"enabled":true,"mode":"log","ua_blocklist":["evilbot"]}}"#);
    run(out, "script after a bot log", &echo(bot_cfg), &bot);
    let bot_score =
        config(r#"{"bot_protection":{"enabled":true,"mode":"score","ua_blocklist":["evilbot"]}}"#);
    run(
        out,
        "script after a bot score block",
        &with_script(bot_score, script_says("allow"), true),
        &bot,
    );

    let mut multipart = req("/m");
    multipart.content_type = b"multipart/form-data; boundary=b".to_vec();
    let mut tuned = plain();
    tuned.custom_tuning_rules = vec![tuning_rule("t1", TuningEffect::default())];
    let tuned = with_script(tuned, script_says("block"), false);
    run(
        out,
        "tuning rule named on a script block",
        &tuned,
        &multipart,
    );
    run(
        out,
        "tuning rule named on a script log",
        &with_script(tuned.clone(), script_says("log"), false),
        &multipart,
    );
    run(
        out,
        "tuning rule named on a weak detection",
        &tuned,
        &req(&format!("/?q={WEAK}")),
    );
    let mut tuned_quiet = plain();
    tuned_quiet.custom_tuning_rules = vec![tuning_rule("t1", TuningEffect::default())];
    run(
        out,
        "tuning rule with no verdict",
        &rebuilt(tuned_quiet),
        &multipart,
    );
    let paths = config(
        r#"{"path_exceptions":[{"path":"/m","match":"prefix","tuning":{"target":{},"effect":{"skip_semantic":["xss"]}}}]}"#,
    );
    run(
        out,
        "path tuning named on a script block",
        &with_script(paths, script_says("block"), false),
        &multipart,
    );
}

#[test]
fn the_stages_of_the_pipeline_answer_in_their_order() {
    wafio_engine_api::install(&MarkedEngine);
    let mut out = Vec::new();
    semantic_stage(&mut out);
    limit_stage(&mut out);
    path_stage(&mut out);
    flood_stage(&mut out);
    geo_stage(&mut out);
    bot_stage(&mut out);
    graphql_stage(&mut out);
    coverage_stage(&mut out);
    rules_stage(&mut out);
    unread_body_stage(&mut out);
    upload_stage(&mut out);
    script_stage(&mut out);
    let got = out.join("\n");
    assert_eq!(got, EXPECTED.trim());
}

const EXPECTED: &str = r####"
clean: allow/semantic msg="semantic clean" detail="" source=""
sql in query: block/semantic score=180 cats=["SQLi"] msg="Request blocked: potential SQL injection detected." detail="sql:test_marker" source="query" exact=true value="" cwe=CWE-89
xss in body: block/semantic score=150 cats=["XSS"] msg="Request blocked: potential XSS detected." detail="xss:test_marker" source="body" exact=true value="" cwe=CWE-79
weak detection: log/semantic score=115 cats=["OpenRedirect"] msg="Request allowed; logged (category disabled)." detail="test_marker" source="query" exact=true value="" cwe=CWE-601
clean multipart: allow/semantic msg="Request allowed." detail="" source=""
weak detection not recorded: allow/semantic msg="Request allowed." detail="" source=""
sql log only: log/semantic score=180 cats=["SQLi"] msg="Request allowed; logged (engine is log only)." detail="sql:test_marker" source="query" exact=true value="" cwe=CWE-89 logonly=["sql"]
xss with sql log only: block/semantic score=150 cats=["XSS"] msg="Request blocked: potential XSS detected." detail="xss:test_marker" source="query" exact=true value="" cwe=CWE-79
sql disabled: allow/semantic msg="semantic clean" detail="" source="" off=["sql"]
body limit before smuggling: block/body_limit cats=["BodyLimit"] msg="Request body exceeds configured limit" detail="" source=""
body limit by declared size: block/body_limit cats=["BodyLimit"] msg="Request body exceeds configured limit" detail="" source=""
body limit equal: allow/semantic msg="semantic clean" detail="" source=""
smuggling: block/policy cats=["ProtocolAttack"] msg="Request smuggling indicators" detail="smuggling_cl_te" source="header:fraction" status=400
path size over: block/body_limit cats=["BodyLimit"] msg="Request body exceeds path-specific size limit" detail="" source=""
path size equal: allow/semantic msg="semantic clean" detail="" source=""
path size elsewhere: allow/semantic msg="semantic clean" detail="" source=""
path block defaults: block/policy cats=["PathBlock"] msg="Path not allowed" detail="" source="path:/admin" status=403
path block custom: block/policy cats=["PathBlock"] msg="gone for good" detail="gone for good" source="path:/gone" status=451
path block on the script: block/policy cats=["PathBlock"] msg="Path not allowed" detail="" source="path:/folder/index.php" status=404
path rate first: allow/semantic msg="semantic clean" detail="" source=""
path rate second: block/policy cats=["PathRateLimit"] msg="Rate limit exceeded for this path" detail="" source="path:/rl/deep" status=429
path rate other client: allow/semantic msg="semantic clean" detail="" source=""
path rate other path: allow/semantic msg="semantic clean" detail="" source=""
path ips blocklist: block/policy cats=["PathIPRule"] msg="IP blocked by path rule" detail="" source=""
path ips allowlist hit: allow/semantic msg="semantic clean" detail="" source=""
path ips allowlist miss: block/policy cats=["PathIPRule"] msg="IP not in path allowlist" detail="" source=""
login first: allow/semantic msg="semantic clean" detail="" source=""
login second: block/policy cats=["LoginProtection"] msg="Login attempt limit exceeded" detail="login_protection:ip" source="path:/login"
login get: allow/semantic msg="semantic clean" detail="" source=""
flood first: allow/semantic msg="semantic clean" detail="" source=""
flood second: block/policy cats=["L7Flood"] msg="L7 HTTP flood: request rate exceeded" detail="" source=""
flood other client: allow/semantic msg="semantic clean" detail="" source=""
flood exempt first: allow/semantic msg="semantic clean" detail="" source=""
flood exempt second: allow/semantic msg="semantic clean" detail="" source=""
policy clean: allow/semantic msg="semantic clean" detail="" source=""
policy opens a window: block/semantic score=180 cats=["SQLi"] msg="Request blocked; temporary block applied (exceeded threshold)." detail="sql:test_marker" source="query" exact=true value="" cwe=CWE-89 until=true
policy window holds: block/policy cats=["Policy"] msg="blocked by policy (temporary block window)" detail="" source="" until=true
policy other client: allow/semantic msg="semantic clean" detail="" source=""
policy counts: block/semantic score=180 cats=["SQLi"] msg="Request blocked: potential SQL injection detected." detail="sql:test_marker" source="query" exact=true value="" cwe=CWE-89
policy counts again: block/semantic score=180 cats=["SQLi"] msg="Request blocked: potential SQL injection detected." detail="sql:test_marker" source="query" exact=true value="" cwe=CWE-89
policy opens at three: block/semantic score=180 cats=["SQLi"] msg="Request blocked; temporary block applied (exceeded threshold)." detail="sql:test_marker" source="query" exact=true value="" cwe=CWE-89 until=true
geo blocked range: block/geo cats=["Geo"] msg="Request blocked: geoblocking (IP or range not allowed)." detail="" source=""
geo allowed address: allow/semantic msg="semantic clean" detail="" source=""
geo blocked country: block/geo cats=["Geo"] msg="Request blocked: geoblocking (country not allowed)." detail="" source=""
geo allowed country: allow/semantic msg="semantic clean" detail="" source=""
geo other country: block/geo cats=["Geo"] msg="Request blocked: geoblocking (country not allowed)." detail="" source=""
bot block: block/bot score=100 cats=["Bot"] msg="bot detected: BOT_UA_BLOCK" detail="ua:evilbot/1.0" source="header:User-Agent"
bot block of a person: allow/semantic msg="semantic clean" detail="" source=""
bot block with an attack: block/bot score=100 cats=["Bot"] msg="bot detected: BOT_UA_BLOCK" detail="ua:evilbot/1.0" source="header:User-Agent"
bot score on a clean request: allow/semantic msg="semantic clean" detail="" source=""
bot score: allow/semantic score=100 cats=["Bot"] msg="Request allowed." detail="" source=""
bot score with a weak detection: log/semantic score=115 cats=["OpenRedirect"] msg="Request allowed; logged (category disabled)." detail="test_marker" source="query" exact=true value="" cwe=CWE-601
bot score of a person: allow/semantic msg="Request allowed." detail="" source=""
bot score under the threshold: allow/semantic score=100 cats=["Bot"] msg="Request allowed." detail="" source=""
bot log: allow/semantic cats=["Bot"] msg="Request allowed." detail="bot:ua:evilbot/1.0" source=""
bot log with a weak detection: log/semantic score=115 cats=["OpenRedirect"] msg="Request allowed; logged (category disabled)." detail="test_marker" source="query" exact=true value="" cwe=CWE-601
bot off: allow/semantic msg="Request allowed." detail="" source=""
bot block with a policy: block/bot score=100 cats=["Bot"] msg="bot detected: BOT_UA_BLOCK" detail="ua:evilbot/1.0" source="header:User-Agent" until=true
bot window: block/policy cats=["Policy"] msg="blocked by policy (temporary block window)" detail="" source="" until=true
bot score with a policy: allow/semantic score=100 cats=["Bot"] msg="Request allowed." detail="" source=""
bot score window: allow/semantic score=100 cats=["Bot"] msg="Request allowed." detail="" source=""
bot score over the threshold: block/bot score=100 cats=["Bot"] msg="Request blocked: Bot." detail="bot:ua:evilbot/1.0" source=""
bot score over the threshold on a clean request: allow/semantic msg="semantic clean" detail="" source=""
bot score over the threshold with a weak detection: block/bot score=100 cats=["Bot"] msg="Request blocked: Bot." detail="bot:ua:evilbot/1.0" source=""
bot score over the threshold with an attack: block/semantic score=180 cats=["SQLi"] msg="Request blocked: potential SQL injection detected." detail="sql:test_marker" source="query" exact=true value="" cwe=CWE-89
bot score block with a policy: block/bot score=100 cats=["Bot"] msg="blocked; temporary block applied (exceeded threshold)" detail="bot:ua:evilbot/1.0" source="" until=true
bot score block window: block/policy cats=["Policy"] msg="blocked by policy (temporary block window)" detail="" source="" until=true
bot score block with a script: block/custom_rule score=100 cats=["Bot"] msg="custom_script_rule:score=100 action=block detected=[\"Bot\"]" detail="bot:ua:evilbot/1.0" source=""
graphql batch: block/policy cats=["ProtocolAttack"] msg="GraphQL batch exceeds operation limit" detail="graphql_batch_abuse" source="body" status=400
graphql batch disabled: allow/semantic msg="semantic clean" detail="" source="" off=["graphql"]
graphql batch log only: log/policy cats=["ProtocolAttack"] msg="GraphQL batch exceeds operation limit; logged (engine is log only)." detail="graphql_batch_abuse" source="body" logonly=["graphql"]
graphql batch log only with an attack: block/semantic score=180 cats=["SQLi"] msg="Request blocked: potential SQL injection detected." detail="sql:test_marker" source="body" exact=true value="" cwe=CWE-89
graphql batch log only with a gui rule: block/custom_rule cats=["CustomRule"] msg="custom_gui_rule:g-block" detail="" source=""
graphql batch log only with a script: block/custom_rule msg="custom_script_rule:r1" detail="" source=""
graphql batch path disabled: allow/semantic msg="semantic clean" detail="" source="" off=["graphql"]
graphql batch path log: log/policy cats=["ProtocolAttack"] msg="GraphQL batch exceeds operation limit; logged (engine is log only)." detail="graphql_batch_abuse" source="body" logonly=["graphql"]
graphql batch path block: block/policy cats=["ProtocolAttack"] msg="GraphQL batch exceeds operation limit" detail="graphql_batch_abuse" source="body" status=400
graphql batch path override under project inspection off: log/policy cats=["ProtocolAttack"] msg="GraphQL batch exceeds operation limit; logged (engine is log only)." detail="graphql_batch_abuse" source="body" logonly=["graphql"]
graphql batch tuning skips graphql: allow/semantic msg="semantic clean" detail="" source="" off=["graphql"]
graphql batch path tuning skips graphql: allow/semantic msg="semantic clean" detail="" source="" off=["graphql"]
graphql batch, a bot first: block/policy cats=["ProtocolAttack"] msg="GraphQL batch exceeds operation limit" detail="graphql_batch_abuse" source="body" status=400
header gap: log/semantic msg="inspection_incomplete:partial_coverage" detail="coverage:header_count" source="" coverage=header_count raised=true
header gap with an attack: block/semantic score=180 cats=["SQLi"] msg="Request blocked: potential SQL injection detected." detail="sql:test_marker; coverage:header_count" source="query" exact=true value="" cwe=CWE-89 coverage=header_count
header gap with a weak detection: log/semantic score=115 cats=["OpenRedirect"] msg="Request allowed; logged (category disabled)." detail="test_marker; coverage:header_count" source="query" exact=true value="" cwe=CWE-601 coverage=header_count
body gap: log/semantic msg="inspection_incomplete:partial_coverage" detail="coverage:truncated" source="" coverage=truncated raised=true
body gap with an attack: block/semantic score=150 cats=["XSS"] msg="Request blocked: potential XSS detected." detail="xss:test_marker; coverage:truncated" source="body" exact=true value="" cwe=CWE-79 coverage=truncated
header gap, block policy: block/semantic msg="inspection_incomplete:partial_coverage" detail="coverage:header_count" source="" coverage=header_count raised=true
body gap, block policy: block/semantic msg="inspection_incomplete:partial_coverage" detail="coverage:truncated" source="" coverage=truncated raised=true
body gap and a budget skip, block policy: log/semantic msg="inspection_incomplete:body_decompress_budget" detail="coverage:truncated" source="" coverage=truncated raised=true
body skipped, block policy: block/semantic msg="inspection_incomplete:body_decompress_limit" detail="coverage:body_decompress_limit" source="" coverage=body_decompress_limit raised=true
header gap with a log rule: log/semantic msg="inspection_incomplete:partial_coverage" detail="coverage:header_count; custom_gui_rule:g-log" source="" coverage=header_count raised=true
header gap with a script: log/custom_rule msg="custom_script_rule_incomplete:r2" detail="coverage:header_count,script_timeout" source="" coverage=header_count,script_timeout
header gap, scan skipped by tuning: allow/semantic msg="Request allowed." detail="" source="" off=["sql", "xss", "cmd", "php", "python", "lfi", "ssrf", "java", "nosql", "ssti", "xxe", "deser", "ldap", "proto_pollution", "jwt", "graphql", "header_injection", "open_redirect", "prompt_injection", "anomaly"]
header gap with a coverage score: log/semantic cats=["Bot"] msg="inspection_incomplete:partial_coverage" detail="bot:ua:evilbot/1.0; coverage:header_count" source="" coverage=header_count raised=true
gui block: block/custom_rule cats=["CustomRule"] msg="custom_gui_rule:g-block" detail="" source=""
gui allow beats an attack: allow/custom_rule cats=["CustomRule"] msg="custom_gui_rule:g-allow" detail="" source=""
gui log on a clean request: log/custom_rule cats=["CustomRule"] msg="custom_gui_rule:g-log" detail="" source=""
gui log on an attack: block/semantic score=180 cats=["SQLi"] msg="Request blocked: potential SQL injection detected." detail="sql:test_marker; custom_gui_rule:g-log" source="query" exact=true value="" cwe=CWE-89
gui challenge on a clean request: challenge/custom_rule cats=["CustomRule"] msg="custom_gui_rule:g-challenge" detail="" source="" fallback=allow
gui challenge on an attack: block/semantic score=180 cats=["SQLi"] msg="Request blocked: potential SQL injection detected." detail="sql:test_marker; custom_gui_rule:g-challenge" source="query" exact=true value="" cwe=CWE-89
gui no match: allow/semantic msg="semantic clean" detail="" source=""
tuning skips sql: allow/semantic msg="semantic clean" detail="" source="" off=["sql"]
tuning skips sql not xss: block/semantic score=150 cats=["XSS"] msg="Request blocked: potential XSS detected." detail="xss:test_marker" source="query" exact=true value="" cwe=CWE-79 off=["sql"]
tuning skips all: allow/semantic msg="Request allowed." detail="" source="" off=["sql", "xss", "cmd", "php", "python", "lfi", "ssrf", "java", "nosql", "ssti", "xxe", "deser", "ldap", "proto_pollution", "jwt", "graphql", "header_injection", "open_redirect", "prompt_injection", "anomaly"]
tuning scan mode disabled: allow/semantic msg="Request allowed." detail="" source="" off=["sql", "xss", "cmd", "php", "python", "lfi", "ssrf", "java", "nosql", "ssti", "xxe", "deser", "ldap", "proto_pollution", "jwt", "graphql", "header_injection", "open_redirect", "prompt_injection", "anomaly"]
tuning log: log/semantic score=180 cats=["SQLi"] msg="Request allowed; logged (engine is log only)." detail="sql:test_marker" source="query" exact=true value="" cwe=CWE-89 logonly=["sql"]
path tuning skips sql: allow/semantic msg="semantic clean" detail="" source="" off=["sql"]
path inspection off: allow/policy msg="inspection off: path exception" detail="" source=""
path semantic override: log/semantic score=180 cats=["SQLi"] msg="Request allowed; logged (engine is log only)." detail="sql:test_marker" source="query" exact=true value="" cwe=CWE-89 logonly=["sql"]
path semantic override xss: block/semantic score=150 cats=["XSS"] msg="Request blocked: potential XSS detected." detail="xss:test_marker" source="query" exact=true value="" cwe=CWE-79
body read: allow/custom_rule cats=["CustomRule"] msg="custom_gui_rule:g-trusted" detail="" source=""
body unread: log/custom_rule cats=["CustomRule"] msg="custom_rule_incomplete:rule_body_unread" detail="coverage:rule_body_unread" source="" coverage=rule_body_unread
body unread, block policy: log/custom_rule cats=["CustomRule"] msg="custom_rule_incomplete:rule_body_unread" detail="coverage:rule_body_unread" source="" coverage=rule_body_unread
body unread, a rule matches: block/custom_rule cats=["CustomRule"] msg="custom_gui_rule:g-role" detail="coverage:rule_body_unread" source="" coverage=rule_body_unread
long form, block policy: allow/custom_rule cats=["CustomRule"] msg="custom_gui_rule:g-trusted" detail="" source=""
body no rule reads: allow/custom_rule cats=["CustomRule"] msg="custom_gui_rule:g-trusted" detail="" source=""
gap block: block/content_scan cats=["ContentScanIncomplete"] msg="Request body inspection incomplete" detail="body_scan_incomplete:decompress_limit" source="body" coverage=body_decompress_limit
gap default: log/content_scan cats=["ContentScanIncomplete"] msg="Request body inspection incomplete" detail="body_scan_incomplete:decompress_limit" source="body" coverage=body_decompress_limit
gap in log mode: log/content_scan cats=["ContentScanIncomplete"] msg="Request body inspection incomplete" detail="body_scan_incomplete:decompress_limit" source="body" coverage=body_decompress_limit
gap budget capped: log/content_scan cats=["ContentScanIncomplete"] msg="Request body inspection incomplete" detail="body_scan_incomplete:decompress_budget" source="body" coverage=body_decompress_budget
gap with an attack: block/semantic score=180 cats=["SQLi"] msg="Request blocked: potential SQL injection detected." detail="sql:test_marker" source="query" exact=true value="" cwe=CWE-89
gap with the scan off: log/semantic msg="inspection_incomplete:body_decompress_limit" detail="coverage:body_decompress_limit" source="" coverage=body_decompress_limit raised=true
gap with inspection off: allow/policy msg="inspection off: project setting" detail="" source=""
upload without a database: log/content_scan cats=["ContentScanIncomplete"] msg="Upload hash scan incomplete" detail="content_scan:[{\"status\":\"not_scanned\",\"reason\":\"database_unavailable\",\"bytes_read\":0}]" source=""
upload without a database, blocking: block/content_scan cats=["ContentScanIncomplete"] msg="Upload hash scan incomplete" detail="content_scan:[{\"status\":\"not_scanned\",\"reason\":\"database_unavailable\",\"bytes_read\":0}]" source=""
upload with an attack: block/semantic score=180 cats=["SQLi"] msg="Request blocked: potential SQL injection detected." detail="sql:test_marker; content_scan:[{\"status\":\"not_scanned\",\"reason\":\"database_unavailable\",\"bytes_read\":0}]" source="query" exact=true value="" cwe=CWE-89
upload clean: allow/semantic msg="Request allowed." detail="content_scan:[{\"status\":\"no_match\",\"source\":\"database\",\"field\":\"f\",\"filename\":\"a.txt\",\"bytes_read\":5,\"content_type\":\"text/plain\",\"sha256\":\"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824\"}]" source=""
upload malware: block/content_scan score=150 cats=["Malware"] msg="Known upload hash matched: EICAR.Standard.Antivirus.Test" detail="content_scan:[{\"status\":\"match\",\"source\":\"database\",\"field\":\"f\",\"filename\":\"a.exe\",\"bytes_read\":68,\"content_type\":\"application/octet-stream\",\"sha256\":\"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f\",\"matched\":true,\"signature\":\"EICAR.Standard.Antivirus.Test\"}]" source="body:f" cwe=CWE-434
upload malware in log mode: log/content_scan score=150 cats=["Malware"] msg="Known upload hash matched: EICAR.Standard.Antivirus.Test" detail="content_scan:[{\"status\":\"match\",\"source\":\"database\",\"field\":\"f\",\"filename\":\"a.exe\",\"bytes_read\":68,\"content_type\":\"application/octet-stream\",\"sha256\":\"275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f\",\"matched\":true,\"signature\":\"EICAR.Standard.Antivirus.Test\"}]" source="body:f" cwe=CWE-434
script block on a clean request: block/custom_rule msg="custom_script_rule:r1" detail="" source=""
script log on a clean request: log/custom_rule msg="custom_script_rule:r1" detail="" source=""
script nothing on a clean request: allow/semantic msg="semantic clean" detail="" source=""
script incomplete on a clean request: log/custom_rule msg="custom_script_rule_incomplete:r2" detail="coverage:script_timeout" source="" coverage=script_timeout
script incomplete block on a clean request: block/custom_rule msg="custom_script_rule:r1" detail="coverage:script_timeout" source="" coverage=script_timeout
script incomplete log on a clean request: log/custom_rule msg="custom_script_rule:r1" detail="coverage:script_timeout" source="" coverage=script_timeout
inspection off: allow/policy msg="inspection off: project setting" detail="" source=""
inspection off with a script: block/custom_rule msg="custom_script_rule:r1" detail="" source=""
inspection off with an unfinished script: log/custom_rule msg="custom_script_rule_incomplete:r2" detail="coverage:script_timeout" source="" coverage=script_timeout
inspection off with a quiet script: allow/policy msg="inspection off: project setting" detail="" source=""
script after a weak detection: block/custom_rule score=115 cats=["OpenRedirect"] msg="custom_script_rule:score=0 action=log detected=[\"OpenRedirect\"]" detail="test_marker" source="query" exact=true value="" cwe=CWE-601
script after a clean multipart: block/custom_rule msg="custom_script_rule:score=0 action=allow detected=[]" detail="" source=""
script log after an allow: log/custom_rule msg="custom_script_rule:score=0 action=allow detected=[]" detail="" source=""
script incomplete after a weak detection: log/semantic score=115 cats=["OpenRedirect"] msg="Request allowed; logged (category disabled)." detail="test_marker; coverage:script_timeout" source="query" exact=true value="" cwe=CWE-601 coverage=script_timeout
script after a bot log: block/custom_rule cats=["Bot"] msg="custom_script_rule:score=0 action=allow detected=[\"Bot\"]" detail="bot:ua:evilbot/1.0" source=""
script after a bot score block: allow/custom_rule score=100 cats=["Bot"] msg="custom_script_rule:score=100 action=allow detected=[\"Bot\"]" detail="" source=""
tuning rule named on a script block: block/custom_rule cats=["tuning_rule:t1"] msg="custom_script_rule:r1" detail="" source=""
tuning rule named on a script log: log/custom_rule cats=["tuning_rule:t1"] msg="custom_script_rule:r1" detail="" source=""
tuning rule named on a weak detection: block/custom_rule score=115 cats=["OpenRedirect"] msg="custom_script_rule:r1" detail="test_marker" source="query" exact=true value="" cwe=CWE-601
tuning rule with no verdict: allow/semantic msg="Request allowed." detail="" source=""
path tuning named on a script block: block/custom_rule msg="custom_script_rule:r1" detail="" source="" off=["xss"]
"####;

/// What a script, the file scan and a rule see of a header that came as a trailer line only.
#[test]
fn a_trailer_line_is_read_as_one_only() {
    /// Blocks a request without `x-tenant` or with `x-bad`, and allows one with `x-key`.
    struct Reads;
    impl ScriptRunner for Reads {
        fn run_script_rules(&self, ctx: &RequestRuleContext, _: ScriptBudget) -> ScriptResult {
            let has = |name: &[u8]| ctx.headers.iter().any(|(n, _)| n == name);
            match () {
                _ if !has(b"x-tenant") || has(b"x-bad") => script_says("block"),
                _ if has(b"x-key") => script_says("allow"),
                _ => ScriptResult::default(),
            }
        }
    }
    wafio_engine_api::install(&MarkedEngine);
    let bots = r#"{"bot_protection":{"enabled":true,"mode":"score",
        "score_threshold":1,"ua_blocklist":["evilbot"]}}"#;
    let mut cfg = with_script(config(bots), ScriptResult::default(), false);
    cfg.script_runner = Some(Arc::new(Reads));
    let sent = |agent: &str, head: &[&str], trailers: &[&str]| {
        let mut r = post("/t", "");
        r.user_agent = agent.into();
        r.content_type = b"multipart/form-data; boundary=b".to_vec();
        for name in head.iter().chain(trailers) {
            let values = r.headers.entry(name.as_bytes().to_vec()).or_default();
            values.push(b"v".to_vec());
        }
        r.trailers = trailers
            .iter()
            .map(|n| (n.as_bytes().to_vec(), b"v".to_vec()))
            .collect();
        analyze(&r, &cfg).action
    };
    assert_eq!(sent("tool", &["X-Tenant"], &[]), "allow");
    assert_eq!(sent("tool", &[], &["X-Tenant"]), "block");
    assert_eq!(sent("tool", &["X-Tenant"], &["X-Bad"]), "block");
    // A script allows past the bot score on a header line, not on a trailer line.
    assert_eq!(sent("evilbot", &["X-Tenant"], &[]), "block");
    assert_eq!(sent("evilbot", &["X-Tenant", "X-Key"], &[]), "allow");
    assert_eq!(sent("evilbot", &["X-Tenant"], &["X-Key"]), "block");
}

/// The file scan goes by the `Content-Encoding` the application reads the body with.
#[test]
fn a_trailer_line_does_not_turn_the_file_scan_off() {
    let cfg = config(r#"{"content_scan":{"enabled":true,"mode":"block","scan_raw_body":true}}"#);
    let scanned = |trailer: bool| {
        let mut r = post("/upload", "abc");
        r.body_size = 3;
        let name = b"Content-Encoding".to_vec();
        r.headers.insert(name.clone(), vec![b"gzip".to_vec()]);
        if trailer {
            r.trailers = vec![(name, b"gzip".to_vec())];
        }
        String::from_utf8_lossy(&analyze(&r, &cfg).match_detail).into_owned()
    };
    assert!(scanned(false).contains("unsupported_content_encoding"));
    assert!(!scanned(true).contains("unsupported_content_encoding"));
}
