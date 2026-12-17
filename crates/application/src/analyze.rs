//! The WAF decision pipeline. The semantic engines inspect the request; the SIEM sender is not wired here.

use std::borrow::Cow;
use std::collections::HashMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use wafio_bytetext::strings::{to_lowercase, to_uppercase, trim_whitespace};
use wafio_bytetext::url::decode_query_component;
use wafio_domain::{
    ANALYZE_METHOD_CUSTOM_RULE, ANALYZE_METHOD_ERROR, ANALYZE_METHOD_SEMANTIC, AnalysisResult,
    Headers, IncomingRequest,
};
use wafio_engine_api::ParamBaseline;

use crate::blocklist::BlockStore;
use crate::deps::engine::*;
use crate::geo::{GeoLookup, parse_client_ip};
use crate::gui_rules::{mark_regex_budget_incomplete, run_gui_record_rules};
use crate::ratelimit::RateLimitStore;
use crate::script_rules::{ScriptRunner, merge_coverage_flags};
use crate::uninspected::UnscannedContentFloor;

mod inspect;
use inspect::inspect_request;

/// Query-component unescape of `s` (`%` escapes and `+`); a malformed escape stays as text.
pub fn decode_or_keep_url_escapes(s: &[u8]) -> Vec<u8> {
    decode_or_keep_url_escapes_cow(s).into_owned()
}

/// `decode_or_keep_url_escapes` that borrows `s` back when nothing decodes (no `%` escape, no `+`), for a caller
/// that only reads the result.
pub fn decode_or_keep_url_escapes_cow(s: &[u8]) -> Cow<'_, [u8]> {
    decode_query_component(s)
}

/// Whether the lower-cased `name` equals `lower` (which holds no ASCII upper case): an ASCII
/// name is compared without a copy, any other name is lower-cased.
fn lower_equals(name: &[u8], lower: &[u8]) -> bool {
    if name.is_ascii() {
        name.eq_ignore_ascii_case(lower)
    } else {
        to_lowercase(name) == lower
    }
}

const BLOCK_POLICY_KEY_SEP: &[u8] = b"\x00";

/// The score a matched upload hash carries on the wire.
const MALWARE_HASH_SCORE: i64 = 150;

/// Dependencies and configuration of the analyze use case.
#[derive(Clone, Default)]
pub struct AnalyzeConfig {
    pub block_store: Option<Arc<dyn BlockStore>>,
    /// None = no L7 flood, per-path rate limit or login protection check.
    pub rate_limit_store: Option<Arc<dyn RateLimitStore>>,
    pub block_policy: Option<BlockPolicyConfig>,
    /// Max request body in bytes; 0 = no check; exceeding = block.
    pub request_body_limit: i64,
    /// Max GraphQL operations per batch body; 0 = DEFAULT_GRAPHQL_MAX_BATCH.
    pub graphql_max_batch: i64,
    pub content_scan: Option<ContentScanConfig>,
    pub malware_hash_engine: Option<Arc<HashMatcher>>,
    pub ssrf_config: Option<Arc<SsrfConfig>>,
    pub geo: Option<GeoConfig>,
    /// None = country rules skipped (IP rules still apply).
    pub geo_lookup: Option<Arc<dyn GeoLookup>>,
    pub l7_flood: Option<L7FloodConfig>,
    /// Prepared detector config (`bot_protection_from_rules`).
    pub bot_protection: Option<Arc<BotProtectionConfig>>,
    /// Scope of the L7 flood rate limit and login protection.
    pub project_id: String,
    /// The baseline of query parameter names, None = none is kept.
    pub param_anomaly: Option<Arc<dyn ParamBaseline>>,
    pub semantic_policies: Option<SemanticPoliciesConfig>,
    /// From `semantic_policies.inspection_off` or the older `disable_semantic`.
    pub inspection_off: bool,
    pub path_exceptions: Vec<PathExceptionConfig>,
    pub custom_gui_rules: Vec<CustomGuiRule>,
    pub custom_script_rules: Vec<CustomScriptRule>,
    /// None = the default script budget.
    pub script_budget: Option<ScriptBudget>,
    /// Runs `custom_script_rules`; None = every enabled rule is unfinished.
    pub script_runner: Option<Arc<dyn ScriptRunner>>,
    pub custom_tuning_rules: Vec<TuningRule>,
    /// Set by `cache_base_semantic_config` (public so callers can build the
    /// config with struct-update syntax).
    pub cached_semantic_config: Option<Arc<SemanticConfig>>,
}

impl AnalyzeConfig {
    /// The precomputed base semantic configuration.
    pub fn base_semantic_config(&self) -> Option<&SemanticConfig> {
        self.cached_semantic_config.as_deref()
    }
}

/// Builds the base SemanticConfig once. Call after every field is set.
pub fn cache_base_semantic_config(cfg: &mut AnalyzeConfig) {
    let mut sc = SemanticConfig {
        ssrf_config: cfg.ssrf_config.clone(),
        ..Default::default()
    };
    apply_policy_overrides(&mut sc, cfg.semantic_policies.as_ref());
    cfg.cached_semantic_config = Some(Arc::new(sc));
}

/// Engine keys of `SemanticConfig.disabled_engines` that tuning can skip.
const SEMANTIC_ENGINE_KEYS: &[&str] = &[
    "sql",
    "xss",
    "cmd",
    "php",
    "python",
    "lfi",
    "ssrf",
    "java",
    "nosql",
    "ssti",
    "xxe",
    "deser",
    "ldap",
    "proto_pollution",
    "jwt",
    "graphql",
    "header_injection",
    "open_redirect",
    "prompt_injection",
    "anomaly",
];

/// The detector keys this scope switches off (project, path override or tuning skip), in the order of
/// [`SEMANTIC_ENGINE_KEYS`]. `sc` is the config with the path override and tuning plan applied.
fn keys_switched_off(sc: &SemanticConfig) -> Vec<String> {
    SEMANTIC_ENGINE_KEYS
        .iter()
        .filter(|key| sc.is_disabled(key))
        .map(|key| (*key).to_string())
        .collect()
}

/// The plan's per-engine semantic skips.
fn tune_semantic_config(sc: &mut SemanticConfig, plan: Option<&TuningPlan>) {
    let Some(plan) = plan else { return };
    // A matched request is held like one under the log action of every engine.
    if plan.log_only {
        sc.log_only_engines = Some(SEMANTIC_ENGINE_KEYS.iter().map(|k| k.to_string()).collect());
    }
    if !plan.skips_any_semantic_engine() {
        return;
    }
    let skip_all = plan.skip_semantic_all || plan.skip_semantic_engines.contains("*");
    let skipped: Vec<&str> = SEMANTIC_ENGINE_KEYS
        .iter()
        .copied()
        .filter(|key| skip_all || plan.skips_semantic_engine(key))
        .collect();
    if skipped.is_empty() {
        return;
    }
    let disabled = sc.disabled_engines.get_or_insert_with(HashMap::new);
    for key in skipped {
        disabled.insert(key.to_string(), true);
    }
}

/// The canonical MIME header key (an invalid name comes back unchanged).
fn canonical_header_name(s: &[u8]) -> Cow<'_, [u8]> {
    let valid = |c: u8| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&c);
    let mut upper = true;
    let mut needs = false;
    for &c in s {
        if !valid(c) {
            return Cow::Borrowed(s);
        }
        if (upper && c.is_ascii_lowercase()) || (!upper && c.is_ascii_uppercase()) {
            needs = true;
            break;
        }
        upper = c == b'-';
    }
    if !needs {
        return Cow::Borrowed(s);
    }
    // canonicalMIMEHeaderKey: a space anywhere (or another invalid byte) leaves it as is.
    if s.iter().any(|&c| !valid(c)) {
        return Cow::Borrowed(s);
    }
    let mut out = s.to_vec();
    let mut upper = true;
    for c in out.iter_mut() {
        if upper && c.is_ascii_lowercase() {
            *c -= 32;
        } else if !upper && c.is_ascii_uppercase() {
            *c += 32;
        }
        upper = *c == b'-';
    }
    Cow::Owned(out)
}

/// The first value of a header, matched case-insensitively.
pub fn first_header_value<'a>(headers: &'a Headers, name: &[u8]) -> &'a [u8] {
    if name.is_empty() {
        return b"";
    }
    if let Some(vals) = headers.get(canonical_header_name(name).as_ref())
        && let Some(v) = vals.first()
    {
        return v;
    }
    let lower = to_lowercase(name);
    for (k, vals) in headers {
        if lower_equals(k, &lower)
            && let Some(v) = vals.first()
        {
            return v;
        }
    }
    b""
}

/// The composite key of the request's key fields (AND).
pub fn composite_block_key(req: &IncomingRequest, fields: &[String]) -> Vec<u8> {
    if fields.is_empty() {
        return req.remote_address.clone();
    }
    let mut parts: Vec<&[u8]> = Vec::with_capacity(fields.len());
    for f in fields {
        let f = trim_whitespace(f.as_bytes());
        if f.is_empty() {
            continue;
        }
        let v: &[u8] = match f {
            b"remote_addr" => &req.remote_address,
            b"user_agent" => &req.user_agent,
            b"host" => &req.host,
            b"request_id" => &req.request_id,
            _ if to_lowercase(f).starts_with(b"header:") => {
                let name = trim_whitespace(f.get(7..).unwrap_or_default());
                if name.is_empty() {
                    b""
                } else {
                    first_header_value(&req.headers, name)
                }
            }
            _ => b"",
        };
        parts.push(v);
    }
    parts.join(BLOCK_POLICY_KEY_SEP)
}

/// Panics recovered on the inline path (request allowed unanalysed).
pub static RECOVERED_ANALYZE_PANICS: AtomicU64 = AtomicU64::new(0);

/// Runs the pipeline; a panic fails open (ALLOW).
pub fn analyze(req: &IncomingRequest, cfg: &AnalyzeConfig) -> AnalysisResult {
    match catch_unwind(AssertUnwindSafe(|| {
        let mut d = Defers::default();
        let r = inspect_request(req, cfg, &mut d);
        d.run(r)
    })) {
        Ok(r) => r,
        Err(e) => {
            RECOVERED_ANALYZE_PANICS.fetch_add(1, Ordering::Relaxed);
            let msg = e
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| e.downcast_ref::<String>().cloned())
                .unwrap_or_default();
            tracing::error!("[analyze] PANIC recovered (request allowed unanalysed): {msg}");
            AnalysisResult {
                action: "allow".into(),
                analyze_method: ANALYZE_METHOD_ERROR.into(),
                message: b"analysis error".to_vec(),
                ..Default::default()
            }
        }
    }
}

/// The pipeline's deferred adjustments, run in reverse registration order (gui, regex budget, content scan
/// evidence, body incomplete, coverage marker, uninspected floor are registered in that order). The floor
/// is read when it runs, not when it is registered.
#[derive(Default)]
struct Defers {
    gui: Option<GuiRuleOutcome>,
    /// A GraphQL batch over the limit under a log-only `graphql` key: becomes the verdict of a request that
    /// would otherwise be allowed.
    batch_log: Option<AnalysisResult>,
    engines_off: Vec<String>,
    /// No engine is installed: the decision says so.
    engine_absent: bool,
    regex_budget: bool,
    scan_result: Option<AnalysisResult>,
    incomplete: Option<AnalysisResult>,
    marker: Option<String>,
    floor: Option<UnscannedContentFloor>,
}

impl Defers {
    fn run(self, mut result: AnalysisResult) -> AnalysisResult {
        if let Some(log) = self.batch_log
            && result.analyze_method != ANALYZE_METHOD_ERROR
            && result.action == "allow"
        {
            result = log;
        }
        if let Some(floor) = &self.floor {
            floor.apply(&mut result);
        }
        if let Some(marker) = &self.marker
            && result.analyze_method != ANALYZE_METHOD_ERROR
        {
            result.coverage = merge_coverage_flags(
                marker.strip_prefix("coverage:").unwrap_or(marker),
                &result.coverage,
            );
            if result.action == "block" || result.action == "log" {
                if !result.match_detail.is_empty() {
                    result.match_detail.extend_from_slice(b"; ");
                }
                result.match_detail.extend_from_slice(b"coverage:");
                result
                    .match_detail
                    .extend_from_slice(result.coverage.as_bytes());
            }
        }
        if let Some(mut incomplete) = self.incomplete
            && result.analyze_method != ANALYZE_METHOD_ERROR
            && result.action == "allow"
        {
            if !result.coverage.is_empty() {
                incomplete.coverage = result.coverage.clone();
            }
            result = incomplete;
        }
        if let Some(scan) = self.scan_result
            && result.analyze_method != ANALYZE_METHOD_ERROR
        {
            if result.action == "allow" && scan.action == "log" {
                result = scan;
            } else {
                if !result.match_detail.is_empty() {
                    result.match_detail.extend_from_slice(b"; ");
                }
                result.match_detail.extend_from_slice(&scan.match_detail);
            }
        }
        if self.regex_budget {
            mark_regex_budget_incomplete(&mut result);
        }
        if let Some(gui) = &self.gui {
            run_gui_record_rules(&mut result, gui);
        }
        if result.analyze_method != ANALYZE_METHOD_ERROR {
            result.engines_off = self.engines_off;
            result.engine_absent = self.engine_absent;
        }
        result
    }
}

fn block(message: &[u8], category: &str, method: &str) -> AnalysisResult {
    AnalysisResult {
        action: "block".into(),
        message: message.to_vec(),
        categories: vec![category.into()],
        analyze_method: method.into(),
        ..Default::default()
    }
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn regex_exhausted(ctx: &RequestRuleContext) -> bool {
    ctx.regex_budget
        .as_ref()
        .is_some_and(|b| b.lock().unwrap_or_else(|e| e.into_inner()).exhausted())
}

/// Records a block under the block policy; Some(until) when it opened a
/// temporary block window.
fn record_policy_block(
    cfg: &AnalyzeConfig,
    bp: &BlockPolicyConfig,
    key: &[u8],
) -> Option<SystemTime> {
    // A missing block store panics here (fail open).
    let store = cfg
        .block_store
        .as_ref()
        .expect("block policy without a block store");
    store.record_block(key);
    let count = store.block_count(key);
    if count >= bp.block_after_n_blocks {
        let until = SystemTime::now() + Duration::from_secs(bp.block_duration_sec.max(0) as u64);
        store.set_block_until(key, until);
        return Some(until);
    }
    None
}

fn enabled_block_policy(cfg: &AnalyzeConfig) -> Option<&BlockPolicyConfig> {
    cfg.block_policy.as_ref().filter(|bp| bp.enabled)
}

/// What the `graphql` key says for this request: whether it is off, and whether it only logs. Both are read from
/// the project's rules, the path exception that matches (`semantic_override` names the key either way) and a
/// tuning rule's `skip_semantic`. The batch check runs before the path and the tuning rules are read, so this
/// reads them again; it is called only for a batch body over the limit.
fn graphql_switches(req: &IncomingRequest, cfg: &AnalyzeConfig) -> (bool, bool) {
    let rp = path_readings(req);
    let exc = find_path_rules_for_request(&rp, &cfg.path_exceptions)
        .0
        .map(|i| &cfg.path_exceptions[i]);
    let (mut off, mut log_only) = match cfg.base_semantic_config() {
        Some(c) => (c.is_disabled("graphql"), c.is_log_only("graphql")),
        None => cfg
            .semantic_policies
            .as_ref()
            .and_then(|sp| sp.graphql.as_ref())
            .map_or((false, false), |p| {
                (p.disabled, p.action == ENGINE_ACTION_LOG)
            }),
    };
    if let Some(exc) = exc
        && !cfg.inspection_off
        && !exc.is_inspection_off()
        && let Some(p) = exc
            .semantic_override
            .as_ref()
            .and_then(|o| o.graphql.as_ref())
    {
        off = p.disabled;
        match p.action.as_str() {
            ENGINE_ACTION_LOG => log_only = true,
            ENGINE_ACTION_BLOCK => log_only = false,
            _ => {}
        }
    }
    let mut plan: Option<TuningPlan> = None;
    if !cfg.custom_tuning_rules.is_empty() {
        let ctx = rule_context_for_request(req, &rp.forwarded, cfg);
        let alt = (!rp.unresolved.is_empty()).then(|| ctx.with_alternate_path(&rp.unresolved));
        plan = compute_tuning_plan_on_paths(&cfg.custom_tuning_rules, &ctx, alt.as_ref(), &rp);
    }
    if let Some(t) = exc.and_then(|e| e.tuning.as_ref()) {
        plan = Some(merge_effect_into_plan(plan, &t.effect));
    }
    let off = off
        || plan
            .as_ref()
            .is_some_and(|p| p.skips_semantic_engine("graphql"));
    (off, log_only)
}

/// The semantic BLOCK verdict.
fn semantic_block_result(
    reason: &str,
    detail: &[u8],
    source: &[u8],
    exact: bool,
    value: &[u8],
) -> AnalysisResult {
    let (display_reason, md_norm) = siem_reason_and_detail(reason, detail);
    let (categories, msg) = block_response_for_semantic_reason(reason);
    let tax = classify_semantic_reason(&display_reason, &md_norm);
    AnalysisResult {
        action: "block".into(),
        score: decision_score(reason, Tier::Strong),
        categories,
        message: msg.as_bytes().to_vec(),
        analyze_method: ANALYZE_METHOD_SEMANTIC.into(),
        match_detail: md_norm,
        match_source: source.to_vec(),
        match_source_exact: exact,
        match_value: exact_match_value(exact, value.to_vec()),
        cwe: tax.cwe.to_string(),
        mitre_techniques: tax.mitre_techniques.iter().map(|t| t.to_string()).collect(),
        ..Default::default()
    }
}

fn set_taxonomy(out: &mut AnalysisResult, tax: AttackClassification) {
    out.cwe = tax.cwe.to_string();
    out.mitre_techniques = tax.mitre_techniques.iter().map(|t| t.to_string()).collect();
}

fn script_verdict(sr: &ScriptResult) -> AnalysisResult {
    AnalysisResult {
        action: sr.action.clone(),
        analyze_method: ANALYZE_METHOD_CUSTOM_RULE.into(),
        message: cat(&[b"custom_script_rule:", sr.rule_id.as_bytes()]),
        ..Default::default()
    }
}

/// The block store only (no WAF).
pub fn check_block_store(key: &[u8], store: &dyn BlockStore) -> Option<SystemTime> {
    store.block_until(key)
}

/// The URL-decoded URI for the whole-request pass.
fn decoded_request_uri(req: &IncomingRequest) -> Cow<'_, [u8]> {
    decode_or_keep_url_escapes_cow(&req.uri)
}

fn exact_match_value(exact: bool, v: Vec<u8>) -> Option<Vec<u8>> {
    exact.then_some(v)
}

/// Category and block-page message per semantic reason.
fn category_for_semantic_reason(reason: &str) -> Option<(&'static str, &'static str)> {
    Some(match reason {
        REASON_SEMANTIC_SQL => ("SQLi", "Request blocked: potential SQL injection detected."),
        REASON_SEMANTIC_XSS => ("XSS", "Request blocked: potential XSS detected."),
        REASON_SEMANTIC_CMD => (
            "RCE",
            "Request blocked: potential command injection detected.",
        ),
        REASON_SEMANTIC_PHP => ("PHP", "Request blocked: potential PHP injection detected."),
        REASON_SEMANTIC_PYTHON => (
            "Python",
            "Request blocked: potential Python injection detected.",
        ),
        REASON_SEMANTIC_LFI => (
            "LFI",
            "Request blocked: potential path traversal / local file inclusion detected.",
        ),
        REASON_SEMANTIC_SSRF => (
            "SSRF",
            "Request blocked: potential server-side request forgery (SSRF) detected.",
        ),
        REASON_SEMANTIC_JAVA => (
            "Java",
            "Request blocked: potential Java/EL injection detected.",
        ),
        REASON_SEMANTIC_LDAP => (
            "LDAP",
            "Request blocked: potential LDAP injection detected.",
        ),
        REASON_SEMANTIC_PROTO_POLLUTION => (
            "PrototypePollution",
            "Request blocked: potential prototype pollution detected.",
        ),
        REASON_SEMANTIC_SSTI => (
            "SSTI",
            "Request blocked: potential server-side template injection detected.",
        ),
        REASON_SEMANTIC_XXE => (
            "XXE",
            "Request blocked: potential XML external entity (XXE) injection detected.",
        ),
        REASON_SEMANTIC_DESER => (
            "Deserialization",
            "Request blocked: potential unsafe deserialization detected.",
        ),
        REASON_SEMANTIC_NOSQL => (
            "NoSQLi",
            "Request blocked: potential NoSQL injection detected.",
        ),
        REASON_SEMANTIC_OPEN_REDIRECT => (
            "OpenRedirect",
            "Request blocked: potential open redirect detected.",
        ),
        REASON_SEMANTIC_HEADER_INJECTION => (
            "HeaderInjection",
            "Request blocked: potential header (CRLF) injection detected.",
        ),
        REASON_SEMANTIC_PROMPT_INJECTION => (
            "PromptInjection",
            "Request blocked: potential prompt injection detected.",
        ),
        REASON_SEMANTIC_ANOMALY => ("Anomaly", "Request blocked: anomalous input detected."),
        REASON_SEMANTIC_GRAPHQL => (
            "GraphQL",
            "Request blocked: GraphQL introspection detected.",
        ),
        REASON_SEMANTIC_JWT => (
            "JWT",
            "Request blocked: potential JWT header attack detected.",
        ),
        _ => return None,
    })
}

/// An unknown reason gets a neutral category.
fn block_response_for_semantic_reason(reason: &str) -> (Vec<String>, &'static str) {
    match category_for_semantic_reason(reason) {
        Some((c, m)) => (vec![c.to_string()], m),
        None => (
            vec!["Semantic".into()],
            "Request blocked: suspicious input detected.",
        ),
    }
}

/// RemoteAddr only (the proxy applied the trust policy).
pub(crate) fn geo_client_ip(req: &IncomingRequest) -> Vec<u8> {
    parse_client_ip(&req.remote_address)
}

fn enforce_country_rules(req: &IncomingRequest, cfg: &AnalyzeConfig) -> (bool, &'static str) {
    let Some(g) = &cfg.geo else {
        return (false, "");
    };
    let client_ip = geo_client_ip(req);
    if client_ip.is_empty() {
        return (false, "");
    }
    let parsed = ip_network::parse_ip(&String::from_utf8_lossy(&client_ip));
    if let Some(ip) = &parsed
        && !g.allow_ips.is_empty()
        && g.allows_ip(ip)
    {
        return (false, "");
    }
    if let Some(ip) = &parsed
        && !g.block_ips.is_empty()
        && g.blocks_ip(ip)
    {
        return (
            true,
            "Request blocked: geoblocking (IP or range not allowed).",
        );
    }
    let Some(lookup) = &cfg.geo_lookup else {
        return (false, "");
    };
    let Ok(country) = lookup.country(&client_ip) else {
        return (false, "");
    };
    let country = String::from_utf8_lossy(&to_uppercase(trim_whitespace(&country))).into_owned();
    if country.is_empty() {
        return (false, "");
    }
    if !g.allow_countries.is_empty() {
        if g.allows_country(&country) {
            return (false, "");
        }
        return (true, "Request blocked: geoblocking (country not allowed).");
    }
    if !g.block_countries.is_empty() && g.blocks_country(&country) {
        return (true, "Request blocked: geoblocking (country not allowed).");
    }
    (false, "")
}

fn message_for_categories(categories: &[String]) -> String {
    if categories.is_empty() {
        return "Request blocked by rules.".into();
    }
    format!("Request blocked: {}.", categories.join(", "))
}

const PARSED_BODY_BYTE_LIMIT: usize = 64 << 10;

/// The proxy's forwarded path, or both readings of the raw URI.
fn path_readings(req: &IncomingRequest) -> RequestPathReadings {
    if !req.forwarded_path.is_empty() {
        return RequestPathReadings {
            script: req.script_path.clone(),
            ..readings_for_proxy_request(&req.forwarded_path)
        };
    }
    readings_for_raw_target(&req.uri)
}

/// Script rules on each path reading, merged.
fn run_script_rules_on_paths(
    cfg: &AnalyzeConfig,
    ctx: &RequestRuleContext,
    rp: &RequestPathReadings,
) -> ScriptResult {
    let budget = cfg
        .script_budget
        .unwrap_or_else(wafio_engine_rules::script_budget_default);
    let run = |ctx: &RequestRuleContext| match cfg.script_runner.as_deref() {
        Some(runner) => runner.run_script_rules(ctx, budget),
        None => wafio_engine_rules::run_script_rules(&cfg.custom_script_rules, ctx, budget),
    };
    let sr = run(ctx);
    if rp.alternate().is_none() && !rp.no_exemption {
        return sr;
    }
    let alt = match rp.alternate() {
        Some(path) => run(&ctx.with_alternate_path(path)),
        None => ScriptResult::default(),
    };
    merge_script_results(rp, &sr, &alt)
}

/// After the first '?', up to a '#'; none when '#' comes first.
pub(crate) fn raw_query_of_uri(uri: &[u8]) -> &[u8] {
    let Some(q) = uri.iter().position(|&c| c == b'?') else {
        return b"";
    };
    match uri.iter().position(|&c| c == b'#') {
        Some(h) if h < q => b"",
        Some(h) => &uri[q + 1..h],
        None => &uri[q + 1..],
    }
}

fn path_extension(p: &[u8]) -> &[u8] {
    for i in (0..p.len()).rev() {
        if p[i] == b'/' {
            break;
        }
        if p[i] == b'.' {
            return &p[i..];
        }
    }
    b""
}

/// The custom/tuning/script rule context; path is the forwarded path.
fn rule_context_for_request(
    req: &IncomingRequest,
    fwd_path: &[u8],
    cfg: &AnalyzeConfig,
) -> RequestRuleContext {
    // A later equal-fold name overwrites an earlier one.
    let mut headers: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(req.headers.len());
    for (k, vs) in &req.headers {
        if let Some(v) = vs.first() {
            let k = to_lowercase(k);
            match headers.iter_mut().find(|(n, _)| *n == k) {
                Some(e) => e.1 = v.clone(),
                None => headers.push((k, v.clone())),
            }
        }
    }
    let header = |name: &[u8]| {
        headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    let body_len = req.body.len();
    let body = req.body[..body_len.min(4096)].to_vec();
    let query = raw_query_of_uri(&req.uri);
    let uri = if query.is_empty() {
        fwd_path.to_vec()
    } else {
        cat(&[fwd_path, b"?", query])
    };
    let host = if req.host.is_empty() {
        header(b"host")
    } else {
        req.host.clone()
    };
    let mut country = Vec::new();
    if let Some(lookup) = &cfg.geo_lookup
        && let Ok(c) = lookup.country(&geo_client_ip(req))
    {
        country = c;
    }
    let body_size = (body_len as i64).max(req.body_size);
    let parsed = if body_len > 0 {
        Some(parse_body_for_rules(
            &req.content_type,
            &req.body[..body_len.min(PARSED_BODY_BYTE_LIMIT)],
        ))
    } else {
        None
    };
    let cookies = parse_cookie_pairs(&header(b"cookie")).unwrap_or_default();
    let ext = path_extension(fwd_path);
    RequestRuleContext {
        method: req.method.clone(),
        path: fwd_path.to_vec(),
        query: query.to_vec(),
        ip: geo_client_ip(req),
        country,
        ua: req.user_agent.clone(),
        headers,
        body,
        host,
        cookies,
        uri,
        path_extension: to_lowercase(ext.strip_prefix(b".").unwrap_or(ext)),
        body_size,
        body_truncated: body_len > 4096,
        parsed,
        regex_budget: Some(Arc::new(Mutex::new(RegexBudget::new(REQUEST_REGEX_BUDGET)))),
        ..Default::default()
    }
}

/// Name → value, best effort; later duplicates win.
fn parse_cookie_pairs(raw: &[u8]) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
    if raw.is_empty() {
        return None;
    }
    let mut cookies: Option<Vec<(Vec<u8>, Vec<u8>)>> = None;
    for pair in raw.split(|&c| c == b';') {
        let Some(eq) = pair.iter().position(|&c| c == b'=') else {
            continue;
        };
        if eq == 0 {
            continue;
        }
        let name = trim_whitespace(&pair[..eq]);
        if name.is_empty() {
            continue;
        }
        let mut value = trim_whitespace(&pair[eq + 1..]);
        if value.len() >= 2 && value[0] == b'"' && value[value.len() - 1] == b'"' {
            value = &value[1..value.len() - 1];
        }
        let c = cookies.get_or_insert_with(Vec::new);
        match c.iter_mut().find(|(n, _)| n == name) {
            Some(e) => e.1 = value.to_vec(),
            None => c.push((name.to_vec(), value.to_vec())),
        }
    }
    cookies
}

/// "ip:port" → "ip" for a single colon; IPv6 unchanged.
pub(crate) fn strip_port(ip: &[u8]) -> Vec<u8> {
    if let Some(i) = ip.iter().rposition(|&c| c == b':')
        && ip.iter().position(|&c| c == b':') == Some(i)
    {
        return ip[..i].to_vec();
    }
    ip.to_vec()
}

/// CL+TE together, or disagreeing duplicate CLs.
fn smuggling_indicator(headers: &Headers) -> &'static str {
    let (mut cl, mut te): (&[Vec<u8>], &[Vec<u8>]) = (&[], &[]);
    for (name, vals) in headers {
        if lower_equals(name, b"content-length") {
            cl = vals;
        } else if lower_equals(name, b"transfer-encoding") {
            te = vals;
        }
    }
    if !cl.is_empty() && !te.is_empty() {
        return "smuggling_cl_te";
    }
    if cl.len() > 1 {
        let first = trim_whitespace(&cl[0]);
        if cl[1..].iter().any(|v| trim_whitespace(v) != first) {
            return "smuggling_duplicate_cl";
        }
    }
    ""
}

#[cfg(test)]
mod tests;
