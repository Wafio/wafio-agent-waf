//! Script rules, run in this process by the uddin interpreter (`uddin-waf`).
//!
//! A bundle's rules are compiled once, when it is applied, into the runner of their app. A request runs them in
//! rule order on its own thread, each under the script deadline and all under the request's script budget. A rule
//! that does not finish (runtime error, limit, deadline, panic, budget spent) is marked unfinished: the verdict is
//! LOG at worst and the coverage says script_error or script_timeout, never a silent allow.

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::slice;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use uddin_waf::{Json, Limits, Profile, RequestContext, Verdict, WafRunner, WafScript};
use wafio_application::ScriptRunner;
use wafio_domain::json_text::Value;
use wafio_engine_rules::{
    CustomScriptRule, Members, RequestRuleContext, RuleBody, ScriptBudget, ScriptResult,
    all_field_values, read_field,
};

/// The `Hello.features` entry of this agent: it runs script rules itself.
pub const FEATURE_SCRIPT_RULES: &str = "script_rules";

/// Heartbeat field 11 / `wafio_waf_script_incomplete`: rules that did not finish, one per rule and request.
static INCOMPLETE: AtomicU64 = AtomicU64::new(0);
/// Heartbeat field 12 / `wafio_waf_script_errors`: the share of them that ended in a runtime error.
static ERRORS: AtomicU64 = AtomicU64::new(0);
/// Heartbeat field 13 / `wafio_waf_script_rules_rejected`: rules dropped because they did not compile.
static REJECTED: AtomicU64 = AtomicU64::new(0);
/// Heartbeat field 14 / `wafio_waf_script_runs_in_flight`: runs executing right now.
static IN_FLIGHT: AtomicI64 = AtomicI64::new(0);
/// `wafio_waf_apps_with_script_rules`: apps of the bundle in force with an enabled script rule.
static APPS_WITH_RULES: AtomicU64 = AtomicU64::new(0);

pub fn incomplete_total() -> u64 {
    INCOMPLETE.load(Ordering::Relaxed)
}

pub fn errors_total() -> u64 {
    ERRORS.load(Ordering::Relaxed)
}

pub fn rejected_total() -> u64 {
    REJECTED.load(Ordering::Relaxed)
}

pub fn runs_in_flight() -> i64 {
    IN_FLIGHT.load(Ordering::Relaxed)
}

pub fn apps_with_script_rules() -> u64 {
    APPS_WITH_RULES.load(Ordering::Relaxed)
}

/// Records the per-bundle count behind `wafio_waf_apps_with_script_rules`.
pub fn set_apps_with_script_rules(apps: u64) {
    APPS_WITH_RULES.store(apps, Ordering::Relaxed);
}

thread_local! {
    /// One interpreter state per request thread; it keeps its memory from run to run.
    static RUNNER: RefCell<WafRunner> = RefCell::new(WafRunner::new());
}

/// The sandbox profile and the limits of one script, read once.
fn sandbox() -> &'static (Profile, Limits) {
    static SANDBOX: OnceLock<(Profile, Limits)> = OnceLock::new();
    SANDBOX.get_or_init(|| {
        let profile = uddin_waf::profile();
        let limits = profile.limits();
        (profile, limits)
    })
}

struct Compiled {
    id: String,
    priority: i64,
    created_at: i64,
    script: WafScript,
}

/// The compiled script rules of one app, in the order they run: priority, creation time, id.
pub struct Scripts {
    rules: Vec<Compiled>,
}

/// Compiles the enabled rules of an app. A rule that does not compile is dropped with a log line and counted as
/// rejected; the rest are returned with the runner that holds the compiled ones.
pub fn compile(
    app_id: &str,
    rules: Vec<CustomScriptRule>,
) -> (Vec<CustomScriptRule>, Arc<Scripts>) {
    let profile = &sandbox().0;
    let (mut kept, mut compiled) = (Vec::with_capacity(rules.len()), Vec::new());
    for r in rules {
        if r.enabled {
            match WafScript::compile(r.script.as_bytes(), profile) {
                Ok(script) => compiled.push(Compiled {
                    id: r.id.clone(),
                    priority: r.priority,
                    created_at: r.created_at,
                    script,
                }),
                Err(e) => {
                    REJECTED.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!(
                        "[waf-bundle] app={app_id}: script rule {} dropped: {e}",
                        r.id
                    );
                    continue;
                }
            }
        }
        kept.push(r);
    }
    compiled
        .sort_by(|a, b| (a.priority, a.created_at, &a.id).cmp(&(b.priority, b.created_at, &b.id)));
    (kept, Arc::new(Scripts { rules: compiled }))
}

/// Marks one rule unfinished and counts it.
fn unfinished(res: &mut ScriptResult, id: &str, reason: &str) {
    INCOMPLETE.fetch_add(1, Ordering::Relaxed);
    if reason == "error" {
        ERRORS.fetch_add(1, Ordering::Relaxed);
    }
    if reason == "panic" {
        tracing::warn!(
            "[script-rules] the interpreter failed inside rule {id}; the rule is unfinished"
        );
    }
    res.record_incomplete(id, reason);
}

impl ScriptRunner for Scripts {
    fn run_script_rules(&self, ctx: &RequestRuleContext, budget: ScriptBudget) -> ScriptResult {
        let mut res = ScriptResult::default();
        if self.rules.is_empty() {
            return res;
        }
        let budget = budget.filled_with_defaults();
        let mut end = Instant::now() + budget.total;
        let mut limits = sandbox().1.clone();
        limits.deadline = Some(budget.per_script);
        let view = View {
            ctx,
            read_large_json: Cell::new(false),
            converting: Cell::new(Duration::ZERO),
        };
        // Time spent making the body ready: once a request, and not the time of any script.
        let prepared = || {
            let parsing = (ctx.parsed.as_ref()).map_or(Duration::ZERO, RuleBody::parse_time);
            parsing + view.converting.get()
        };
        for rule in &self.rules {
            if Instant::now() >= end {
                unfinished(&mut res, &rule.id, "budget");
                continue;
            }
            let attempt = |until| {
                IN_FLIGHT.fetch_add(1, Ordering::Relaxed);
                let run =
                    RUNNER.with_borrow_mut(|r| r.run(&rule.script, &view, &limits, Some(until)));
                IN_FLIGHT.fetch_sub(1, Ordering::Relaxed);
                run
            };
            let (before, started) = (prepared(), Instant::now());
            let mut run = attempt(end);
            // The budget gets back what the script spent making the body ready, and a script that stopped
            // for that, not for its own time, runs again with the body ready.
            let taken = prepared() - before;
            if !taken.is_zero() {
                end += taken;
                if run.incomplete() == Some("timeout")
                    && started.elapsed() < taken + budget.per_script
                {
                    run = attempt(end);
                }
            }
            let read_large_json = view.read_large_json.take();
            if let Some(reason) = run.incomplete() {
                let content = res.content_incomplete;
                unfinished(&mut res, &rule.id, reason);
                // A document this long was not read before: a limit it runs into only logs.
                if read_large_json {
                    res.content_incomplete = content;
                }
                continue;
            }
            let Some(verdict) = run.verdict else { continue };
            // An allow after a rule that did not finish proves nothing: that rule might have blocked.
            if verdict == Verdict::Allow && res.incomplete {
                continue;
            }
            res.action = verdict.as_str().into();
            res.rule_id = rule.id.clone();
            return res;
        }
        res
    }
}

/// The request as the interpreter reads it: slices of the agent's own request, copied only when a script asks.
struct View<'a> {
    ctx: &'a RequestRuleContext,
    /// The running script read the JSON of a body over 64 KiB.
    read_large_json: Cell<bool>,
    /// How long turning the document into the interpreter's form took.
    converting: Cell<Duration>,
}

impl View<'_> {
    fn note_read(&self, field: &str) {
        let base = field.split(':').next().unwrap_or_default().trim();
        if (base.eq_ignore_ascii_case("json") || base.eq_ignore_ascii_case("param"))
            && (self.ctx.parsed.as_ref()).is_some_and(|b| b.is_json() && b.is_large())
        {
            self.read_large_json.set(true);
        }
    }
}

impl RequestContext for View<'_> {
    fn method(&self) -> &[u8] {
        &self.ctx.method
    }

    fn path(&self) -> &[u8] {
        &self.ctx.path
    }

    fn query(&self) -> &[u8] {
        &self.ctx.query
    }

    fn ip(&self) -> &[u8] {
        &self.ctx.ip
    }

    fn country(&self) -> &[u8] {
        &self.ctx.country
    }

    fn ua(&self) -> &[u8] {
        &self.ctx.ua
    }

    fn body(&self) -> &[u8] {
        &self.ctx.body
    }

    fn score(&self) -> f64 {
        self.ctx.score
    }

    fn action(&self) -> &[u8] {
        self.ctx.action.as_bytes()
    }

    fn header_count(&self) -> usize {
        self.ctx.headers.len()
    }

    fn header(&self, i: usize) -> (&[u8], &[u8]) {
        let (name, value) = &self.ctx.headers[i];
        (name, value)
    }

    fn detected_count(&self) -> usize {
        self.ctx.detected.len()
    }

    fn detected(&self, i: usize) -> &[u8] {
        self.ctx.detected[i].as_bytes()
    }

    fn json(&self) -> Option<Cow<'_, Json>> {
        let body = self.ctx.parsed.as_ref()?;
        self.note_read("json");
        // Parsed first, so that its time is not counted as part of the conversion.
        body.json()?;
        let mut converting = Duration::ZERO;
        let doc = body.converted(|root| {
            let started = Instant::now();
            let doc = json_of(root);
            converting = started.elapsed();
            doc
        });
        self.converting.set(self.converting.get() + converting);
        doc.map(Cow::Borrowed)
    }

    fn field(&self, name: &[u8]) -> Cow<'_, [u8]> {
        let name = String::from_utf8_lossy(name);
        self.note_read(&name);
        // As `waf_json` has it: a repeated name is its last value.
        Cow::Owned(read_field(&name, "", Members::Last, self.ctx))
    }

    fn field_values(&self, name: &[u8], each: &mut dyn FnMut(&[u8])) {
        let name = String::from_utf8_lossy(name);
        self.note_read(&name);
        for v in all_field_values(&name, self.ctx) {
            each(&v);
        }
    }
}

/// The document the interpreter hands to `waf_json`, where a repeated key has its last value. Built without
/// recursion: a body may nest ten thousand levels and a request thread's stack is small.
fn json_of(root: &Value) -> Json {
    enum Open<'a> {
        Array(slice::Iter<'a, Value>, Vec<Json>),
        Object(
            slice::Iter<'a, (Vec<u8>, Value)>,
            Vec<(Vec<u8>, Json)>,
            &'a [u8],
        ),
    }
    let mut open: Vec<Open> = Vec::new();
    let mut enter = Some(root);
    let mut done: Option<Json> = None;
    loop {
        if let Some(node) = enter.take() {
            match node {
                Value::Null => done = Some(Json::Null),
                Value::Bool(b) => done = Some(Json::Bool(*b)),
                Value::Number(n) => {
                    done = Some(Json::Number(String::from_utf8_lossy(n).into_owned()))
                }
                Value::String(s) => done = Some(Json::String(s.clone())),
                Value::Array(a) => open.push(Open::Array(a.iter(), Vec::with_capacity(a.len()))),
                Value::Object(m) => {
                    open.push(Open::Object(m.iter(), Vec::with_capacity(m.len()), b""));
                }
            }
        }
        if let Some(value) = done.take() {
            match open.last_mut() {
                None => return value,
                Some(Open::Array(_, out)) => out.push(value),
                Some(Open::Object(_, out, key)) => out.push((key.to_vec(), value)),
            }
        }
        match open.last_mut() {
            Some(Open::Array(rest, _)) => match rest.next() {
                Some(child) => enter = Some(child),
                None => {
                    if let Some(Open::Array(_, out)) = open.pop() {
                        done = Some(Json::Array(out));
                    }
                }
            },
            Some(Open::Object(rest, _, key)) => match rest.next() {
                // Members are sorted, so only the last of a repeated key is kept.
                Some((name, _)) if rest.as_slice().first().is_some_and(|(n, _)| n == name) => {}
                Some((name, child)) => {
                    *key = name;
                    enter = Some(child);
                }
                None => {
                    if let Some(Open::Object(_, out, _)) = open.pop() {
                        done = Some(Json::Object(out));
                    }
                }
            },
            None => unreachable!("the root is entered before the first pass"),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn rule(id: &str, priority: i64, script: &str) -> CustomScriptRule {
        CustomScriptRule {
            id: id.into(),
            enabled: true,
            priority,
            script: script.into(),
            ..Default::default()
        }
    }

    fn budget(per_script_ms: u64) -> ScriptBudget {
        ScriptBudget {
            per_script: Duration::from_millis(per_script_ms),
            total: Duration::from_secs(5),
        }
    }

    fn run(rules: Vec<CustomScriptRule>, b: ScriptBudget) -> ScriptResult {
        let ctx = RequestRuleContext {
            method: b"GET".to_vec(),
            path: b"/".to_vec(),
            ..Default::default()
        };
        compile("a", rules).1.run_script_rules(&ctx, b)
    }

    #[test]
    fn a_rule_that_does_not_compile_is_dropped_and_counted() {
        let mut off = rule("off", 0, "x = (");
        off.enabled = false;
        let rules = vec![
            rule("ok", 0, "waf_log()"),
            rule("syntax", 0, "x = ("),
            rule("stray", 0, "break"),
            off,
        ];
        let before = rejected_total();
        let (kept, scripts) = compile("a", rules);
        let ids: Vec<&str> = kept.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(
            ids,
            ["ok", "off"],
            "a disabled rule is kept, never compiled"
        );
        assert!(rejected_total() >= before + 2);
        assert_eq!(scripts.rules.len(), 1);
    }

    fn decide(script: &str, body: &str) -> String {
        let (rules, runner) = compile("a", vec![rule("r", 0, script)]);
        let config = wafio_application::AnalyzeConfig {
            custom_script_rules: rules,
            script_runner: Some(runner),
            ..Default::default()
        };
        let request = wafio_domain::IncomingRequest {
            method: b"POST".to_vec(),
            uri: b"/".to_vec(),
            content_type: b"application/json".to_vec(),
            body: body.into(),
            body_size: body.len() as i64,
            ..Default::default()
        };
        wafio_application::analyze(&request, &config).action
    }

    #[test]
    fn data_after_the_document_keeps_the_empty_reading() {
        for operator in ["==", "!="] {
            let script = format!(
                "if (waf_field(\"json:/tenant\") {operator} \"t1\") then:\n    waf_block()\nend"
            );
            assert_eq!(
                decide(&script, r#"{"tenant":"t1"}x"#),
                "block",
                "{operator}"
            );
        }
    }

    #[test]
    fn waf_values_has_no_entry_when_the_last_value_has_none() {
        let script = "for (v in waf_values(\"json:/role\")):\n    waf_block()\nend";
        assert_eq!(decide(script, r#"{"role":null,"role":"x"}"#), "block");
        assert_eq!(decide(script, r#"{"role":"x","role":null}"#), "allow");
    }

    #[test]
    fn the_first_verdict_in_rule_order_decides() {
        let r = run(
            vec![
                rule("late", 5, "waf_block()"),
                rule("first", 1, "waf_log()"),
                rule("quiet", 0, "x = 1"),
            ],
            budget(5),
        );
        assert_eq!((r.action.as_str(), r.rule_id.as_str()), ("log", "first"));
        assert!(!r.incomplete);
    }

    #[test]
    fn a_runtime_error_is_unfinished_and_an_allow_after_it_is_dropped() {
        let before = (incomplete_total(), errors_total());
        let r = run(
            vec![rule("bad", 0, "x = 1 / 0"), rule("allow", 1, "waf_allow()")],
            budget(5),
        );
        assert_eq!(r.action, "");
        assert_eq!(
            (r.incomplete_rule.as_str(), r.incomplete_reason.as_str()),
            ("bad", "error")
        );
        assert_eq!(r.coverage, "script_error");
        assert!(r.content_incomplete);
        assert!(incomplete_total() > before.0 && errors_total() > before.1);
        // A block after the failed rule still applies.
        let r = run(
            vec![rule("bad", 0, "x = 1 / 0"), rule("block", 1, "waf_block()")],
            budget(5),
        );
        assert_eq!((r.action.as_str(), r.rule_id.as_str()), ("block", "block"));
        assert!(r.incomplete);
    }

    fn json_context(body: &[u8]) -> RequestRuleContext {
        RequestRuleContext {
            parsed: Some(RuleBody::new(b"application/json", body, false)),
            ..Default::default()
        }
    }

    #[test]
    fn waf_json_and_waf_field_have_the_last_value_of_a_repeated_key_and_waf_values_all() {
        let script = r#"if (waf_json().a == "2" and waf_field("json:/a") == "2" and waf_field("param:a") == "2" and len(waf_values("json:/a")) == 2) then:
    waf_block()
end"#;
        let ctx = json_context(br#"{"a":"1","a":"2"}"#);
        let r = compile("a", vec![rule("r", 0, script)])
            .1
            .run_script_rules(&ctx, budget(1000));
        assert_eq!((r.action.as_str(), r.incomplete), ("block", false));
    }

    #[test]
    fn a_large_document_that_stops_a_script_only_logs() {
        let body = format!("[{}1]", "1,".repeat(500_000));
        for (script, per_script_ms) in [
            ("x = waf_json()\nwaf_block()", 5_000),
            ("x = waf_field(\"json\")\nwhile (true):\n    y = 1\nend", 2),
        ] {
            let scripts = compile("a", vec![rule("r", 0, script)]).1;
            let r = scripts.run_script_rules(&json_context(body.as_bytes()), budget(per_script_ms));
            assert!(r.incomplete, "{script}");
            assert!(!r.content_incomplete, "{script}");
        }
    }

    #[test]
    fn a_decision_before_a_failure_stands() {
        let r = run(vec![rule("r", 0, "waf_block()\nx = 1 / 0")], budget(5));
        assert_eq!((r.action.as_str(), r.incomplete), ("block", false));
    }

    #[test]
    fn a_limit_is_unfinished_with_the_timeout_mark() {
        let r = run(vec![rule("loop", 0, "while (true):\nend")], budget(5000));
        assert_eq!(r.incomplete_reason, "op_limit");
        assert_eq!(r.coverage, "script_timeout");
        assert!(
            r.content_incomplete,
            "a limit the request causes may raise the verdict"
        );
    }

    #[test]
    fn the_deadline_stops_a_script_and_the_spent_budget_skips_the_rest() {
        let tiny = ScriptBudget {
            per_script: Duration::from_nanos(1),
            total: Duration::from_secs(5),
        };
        let r = run(vec![rule("slow", 0, "while (true):\nend")], tiny);
        assert_eq!(r.incomplete_reason, "timeout");
        assert_eq!(r.coverage, "script_timeout");
        assert!(
            !r.content_incomplete,
            "time is load, never a reason to block"
        );
        let spent = ScriptBudget {
            per_script: Duration::from_secs(1),
            total: Duration::from_nanos(1),
        };
        let r = run(vec![rule("a", 0, "waf_block()")], spent);
        assert_eq!(
            (r.action.as_str(), r.incomplete_reason.as_str()),
            ("", "budget")
        );
    }
}
