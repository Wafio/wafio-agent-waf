//! The WAF decision pipeline. The semantic engines inspect the request; the SIEM sender is not wired here.

use std::any::Any;
use std::borrow::Cow;
use std::collections::{HashMap, hash_map::Entry};
use std::mem;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Instant;

use wafio_bytetext::strings::{to_lowercase, trim_whitespace};
use wafio_bytetext::url::decode_query_component;
use wafio_domain::charset::{body_declares_iso2022, strip_designations};
use wafio_domain::{ANALYZE_METHOD_ERROR, AnalysisResult, Headers, IncomingRequest};
use wafio_engine_api::ParamBaseline;

use crate::blocklist::BlockStore;
use crate::deps::engine::*;
use crate::geo::{GeoLookup, parse_client_ip};
use crate::gui_rules::{mark_rules_incomplete, run_gui_record_rules};
use crate::ratelimit::RateLimitStore;
use crate::script_rules::{ScriptRunner, merge_coverage_flags};
use crate::uninspected::UnscannedContentFloor;

mod exempt;
mod inspect;
pub use inspect::{count_toward_flood, login_attempt};
mod readings;
pub(crate) use readings::Pass;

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

/// The client address a block key is made of.
pub(crate) fn block_client(req: &IncomingRequest, ipv6_network: bool) -> Cow<'_, [u8]> {
    if ipv6_network {
        Cow::Owned(crate::login_protection::client_network_key(req))
    } else {
        Cow::Borrowed(req.remote_address.as_slice())
    }
}

/// The /64 an IPv6 address is counted as with `ipv6_network`; anything else unchanged.
pub fn client_network(address: &[u8]) -> Vec<u8> {
    crate::login_protection::client_network_key(&IncomingRequest {
        remote_address: address.to_vec(),
        ..Default::default()
    })
}

/// The composite key of the request's key fields (AND); the client address when none of them has a
/// value. With `ipv6_network` an IPv6 client is its /64.
pub fn composite_block_key(
    req: &IncomingRequest,
    fields: &[String],
    ipv6_network: bool,
) -> Vec<u8> {
    let address = block_client(req, ipv6_network);
    if fields.is_empty() {
        return address.into_owned();
    }
    let mut parts: Vec<&[u8]> = Vec::with_capacity(fields.len());
    for f in fields {
        let f = trim_whitespace(f.as_bytes());
        if f.is_empty() {
            continue;
        }
        let v: &[u8] = match f {
            b"remote_addr" => &address,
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
    // A key of its own for each address: the LF keeps it apart from every key made of header values.
    if parts.iter().all(|p| p.is_empty()) {
        return [b"\n", &*address].concat();
    }
    parts.join(BLOCK_POLICY_KEY_SEP)
}

/// Panics recovered on the inline path (request allowed unanalysed).
pub static RECOVERED_ANALYZE_PANICS: AtomicU64 = AtomicU64::new(0);

/// Runs the pipeline over every reading of the body; a panic fails open (ALLOW).
pub fn analyze(req: &IncomingRequest, cfg: &AnalyzeConfig) -> AnalysisResult {
    readings::judge(req, cfg).unwrap_or_else(|| AnalysisResult {
        action: "allow".into(),
        analyze_method: ANALYZE_METHOD_ERROR.into(),
        message: b"analysis error".to_vec(),
        ..Default::default()
    })
}

/// Counts and logs a panic of one walk of the pipeline.
fn log_panic(e: &(dyn Any + Send)) {
    RECOVERED_ANALYZE_PANICS.fetch_add(1, Ordering::Relaxed);
    let msg = e
        .downcast_ref::<&str>()
        .map(|s| s.to_string())
        .or_else(|| e.downcast_ref::<String>().cloned())
        .unwrap_or_default();
    tracing::error!("[analyze] PANIC recovered (request allowed unanalysed): {msg}");
}

/// The pipeline's deferred adjustments, run in reverse registration order (gui, unread body, regex budget,
/// content scan evidence, body incomplete, coverage marker, uninspected floor are registered in that order).
/// The floor is read when it runs, not when it is registered.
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
    /// The body the custom rules read. Script rules run late, so whether one could not read it is asked at the end.
    rule_body: Option<RuleBody>,
    /// The body was withheld and content scanning answers for it.
    rule_body_owned: bool,
    /// What the rules spent on the body's values, asked at the end as well.
    body_budgets: Option<Arc<BodyBudgets>>,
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
        let body_unread =
            !self.rule_body_owned && self.rule_body.as_ref().is_some_and(RuleBody::unread);
        if let Some(mut floor) = self.floor {
            floor.document_refused = floor.action == UNINSPECTED_POLICY_BLOCK
                && !self.rule_body_owned
                && self.rule_body.as_ref().is_some_and(RuleBody::refused);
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
        // These marks only log: what `on_uninspected: block` blocks is the floor's to say.
        let budgets = self.body_budgets.as_deref();
        let regex_spent = budgets.is_some_and(|b| {
            let regex = b.regex();
            regex.exhausted() || regex.exhausted_again()
        });
        if self.regex_budget || regex_spent {
            mark_rules_incomplete(&mut result, COVERAGE_FLAG_REGEX_BUDGET);
        }
        if budgets.is_some_and(|b| b.values_spent() || b.values_spent_again()) {
            mark_rules_incomplete(&mut result, COVERAGE_FLAG_RULE_VALUE_LIMIT);
        }
        if body_unread {
            mark_rules_incomplete(&mut result, COVERAGE_FLAG_RULE_BODY_UNREAD);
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

fn set_taxonomy(out: &mut AnalysisResult, tax: AttackClassification) {
    out.cwe = tax.cwe.to_string();
    out.mitre_techniques = tax.mitre_techniques.iter().map(|t| t.to_string()).collect();
}

/// The block store only (no WAF).
pub fn check_block_store(key: &[u8], store: &dyn BlockStore) -> Option<Instant> {
    store.block_until(key)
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

fn message_for_categories(categories: &[String]) -> String {
    if categories.is_empty() {
        return "Request blocked by rules.".into();
    }
    format!("Request blocked: {}.", categories.join(", "))
}

/// The proxy's forwarded path, or both readings of the raw URI.
fn path_readings(req: &IncomingRequest) -> RequestPathReadings {
    if !req.forwarded_path.is_empty() {
        return RequestPathReadings {
            script: req.script_path.clone(),
            runs: req.runs_script.clone(),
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
    let on_body = |ctx: &RequestRuleContext| {
        let read = run(ctx);
        if !ctx.has_trailing_data() {
            return read;
        }
        // Some frameworks ignore data after a document and some refuse the body: scripts decide on
        // the reading with nothing of such a body too.
        merge_script_readings(run(&ctx.without_body()), read)
    };
    let on_each_reading = |ctx: &RequestRuleContext| {
        let mut read = on_body(ctx);
        // Where the readers of a multipart body differ, a script decides on the strict parts too. A
        // body no script or rule read is not parsed for this.
        if ctx.has_read_body()
            && let Some(strict) = ctx.strict_reading()
        {
            read = merge_script_readings(read, on_body(&strict));
        }
        match ctx.with_trailers() {
            // Only the reading of the header lines can allow.
            Some(trailed) => merge_script_readings(read, on_body(&trailed)),
            None => read,
        }
    };
    let sr = on_each_reading(ctx);
    if rp.alternate().is_none() && !rp.no_exemption {
        return sr;
    }
    let alt = match rp.alternate() {
        Some(path) => on_each_reading(&ctx.with_alternate_path(path)),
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

/// The values of `headers` as rules read them: one for each lower-cased name, and the others.
fn header_values(req_headers: &Headers) -> (HeaderValues, HeaderValues) {
    // A later equal-fold name overwrites an earlier one.
    let mut headers: Vec<(Vec<u8>, Vec<u8>)> = Vec::with_capacity(req_headers.len());
    let mut more_headers = Vec::new();
    // Searching `headers` for each name would take the square of the number of header lines.
    let mut at: HashMap<Vec<u8>, usize> = HashMap::with_capacity(req_headers.len());
    for (k, vs) in req_headers {
        if let Some((v, rest)) = vs.split_first() {
            let name = to_lowercase(k);
            more_headers.extend(rest.iter().map(|v| (name.clone(), v.clone())));
            match at.entry(name) {
                Entry::Occupied(e) => {
                    let earlier = mem::replace(&mut headers[*e.get()].1, v.clone());
                    more_headers.push((e.key().clone(), earlier));
                }
                Entry::Vacant(e) => {
                    headers.push((e.key().clone(), v.clone()));
                    e.insert(headers.len() - 1);
                }
            }
        }
    }
    (headers, more_headers)
}

/// The custom/tuning/script rule context; path is the forwarded path.
fn rule_context_for_request(
    req: &IncomingRequest,
    fwd_path: &[u8],
    cfg: &AnalyzeConfig,
) -> RequestRuleContext {
    let head = req.head_headers();
    let (headers, more_headers) = header_values(&head);
    let trailed = (!req.trailers.is_empty()).then(|| {
        let mut all = head.into_owned();
        for (name, value) in &req.trailers {
            all.entry(name.clone()).or_default().push(value.clone());
        }
        Arc::new(header_values(&all))
    });
    let header = |name: &[u8]| {
        headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.clone())
            .unwrap_or_default()
    };
    let body_len = req.body.len();
    let mut body = req.body[..body_len.min(4096)].to_vec();
    if body_declares_iso2022(&req.content_type, &body) {
        body = strip_designations(&body).into_owned();
    }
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
    // The application decodes the query with the charset of the request too.
    let query_pairs = Arc::new(OnceLock::new());
    if body_declares_iso2022(&req.content_type, b"") {
        let _ = query_pairs.set(wafio_engine_rules::read_form_pairs_without_escapes(query));
    }
    let body_size = (body_len as i64).max(req.body_size);
    let original_len = req.content_scan_body.as_ref().map_or(body_len, Vec::len);
    let cut = !req.body_scan_skipped.is_empty() || (original_len as i64) < req.body_size;
    // Also made for a body that did not arrive at all, so that a rule reading it is told.
    let parsed = (body_size > 0 || cut).then(|| RuleBody::new(&req.content_type, &req.body, cut));
    let mut more_cookies = Vec::new();
    let cookie_header = header(b"cookie");
    let cookies = parse_cookie_pairs(&cookie_header, &mut more_cookies).unwrap_or_default();
    for (_, other) in more_headers.iter().filter(|(name, _)| name == b"cookie") {
        let mut earlier = Vec::new();
        let pairs = parse_cookie_pairs(other, &mut earlier).unwrap_or_default();
        more_cookies.extend(earlier.into_iter().chain(pairs));
    }
    let ext = path_extension(fwd_path);
    RequestRuleContext {
        method: req.method.clone(),
        path: fwd_path.to_vec(),
        query: query.to_vec(),
        query_pairs,
        ip: geo_client_ip(req),
        country,
        ua: req.user_agent.clone(),
        headers,
        more_headers,
        body,
        host,
        cookies,
        more_cookies,
        trailed,
        views: Default::default(),
        uri,
        path_extension: to_lowercase(ext.strip_prefix(b".").unwrap_or(ext)),
        body_size,
        body_truncated: body_len > 4096,
        parsed,
        regex_budget: Some(Arc::new(Mutex::new(RegexBudget::new(REQUEST_REGEX_BUDGET)))),
        body_budgets: Some(Arc::default()),
        ..Default::default()
    }
}

/// Name → value, best effort; later duplicates win.
fn parse_cookie_pairs(
    raw: &[u8],
    replaced: &mut Vec<(Vec<u8>, Vec<u8>)>,
) -> Option<Vec<(Vec<u8>, Vec<u8>)>> {
    if raw.is_empty() {
        return None;
    }
    let mut cookies: Option<Vec<(Vec<u8>, Vec<u8>)>> = None;
    // A header can carry far too many names to search the list for each one.
    let mut at: HashMap<&[u8], usize> = HashMap::new();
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
        match at.entry(name) {
            Entry::Occupied(e) => {
                let earlier = mem::replace(&mut c[*e.get()].1, value.to_vec());
                replaced.push((name.to_vec(), earlier));
            }
            Entry::Vacant(e) => {
                e.insert(c.len());
                c.push((name.to_vec(), value.to_vec()));
            }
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
