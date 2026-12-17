//! The stages of one request's walk through the pipeline. Each stage either ends the walk with a verdict or
//! leaves what it found for the stages after it; `inspect_request` is the order they run in.

use std::sync::atomic::Ordering;
use std::time::SystemTime;

use wafio_bytetext::strings::{eq_ignore_case, to_lowercase_cow, trim_whitespace};
use wafio_domain::{
    ANALYZE_METHOD_BODY_LIMIT, ANALYZE_METHOD_BOT, ANALYZE_METHOD_CONTENT_SCAN,
    ANALYZE_METHOD_CUSTOM_RULE, ANALYZE_METHOD_GEO, ANALYZE_METHOD_POLICY, ANALYZE_METHOD_SEMANTIC,
    AnalysisResult, BODY_SCAN_SKIPPED_DECOMPRESS_BUDGET, IncomingRequest,
};
use wafio_engine_api::{ScanOutcome, ScanRequest, engine};

use super::{
    AnalyzeConfig, Defers, MALWARE_HASH_SCORE, block, block_response_for_semantic_reason, cat,
    composite_block_key, decoded_request_uri, enabled_block_policy, enforce_country_rules,
    exact_match_value, first_header_value, geo_client_ip, graphql_switches, keys_switched_off,
    message_for_categories, path_readings, record_policy_block, regex_exhausted,
    rule_context_for_request, run_script_rules_on_paths, script_verdict, semantic_block_result,
    set_taxonomy, smuggling_indicator, strip_port, tune_semantic_config,
};
use crate::coverage::{PARTIAL_COVERAGE_REQUESTS, coverage_marker};
use crate::deps::engine::*;
use crate::geo::ip_in_list;
use crate::gui_rules::{bypass_message, verdict_for_gui_rule};
use crate::login_protection::evaluate_login_protection;
use crate::script_rules::mark_script_incomplete;
use crate::uninspected::{UnscannedContentFloor, apply_uninspected_action};

/// The path exceptions that govern one request.
struct PathRules<'a> {
    /// The exception whose settings apply to the request: inspection off, tuning, semantic override.
    exc: Option<&'a PathExceptionConfig>,
    /// The exception of the script an upstream runs for this path; only its block and its IP rules hold.
    script_exc: Option<&'a PathExceptionConfig>,
    /// Indices into `cfg.path_exceptions` of the exceptions that limit the request.
    limits: PathLimits,
    /// Inspection is off for the project or for the exception.
    inspection_off: bool,
}

impl<'a> PathRules<'a> {
    fn find(rp: &RequestPathReadings, cfg: &'a AnalyzeConfig) -> Self {
        let mut rules = PathRules {
            exc: None,
            script_exc: None,
            limits: PathLimits::default(),
            inspection_off: cfg.inspection_off,
        };
        if cfg.path_exceptions.is_empty() {
            return rules;
        }
        let (exc, limits) = find_path_rules_for_request(rp, &cfg.path_exceptions);
        rules.script_exc = limits.script.map(|i| &cfg.path_exceptions[i]);
        rules.limits = limits;
        if let Some(exc) = exc.map(|i| &cfg.path_exceptions[i]) {
            rules.exc = Some(exc);
            rules.inspection_off |= exc.is_inspection_off();
        }
        rules
    }

    /// The exceptions whose block and IP rules apply: the one for the path, then the one for its script.
    fn access_rules(&self) -> impl Iterator<Item = &'a PathExceptionConfig> {
        self.exc.into_iter().chain(self.script_exc)
    }
}

/// The rule context of the request, built once when any custom rule is configured and shared by the GUI,
/// tuning and script rules, and the one for the second path reading.
struct RuleContexts {
    waf: Option<RequestRuleContext>,
    alt: Option<RequestRuleContext>,
}

impl RuleContexts {
    fn build(req: &IncomingRequest, cfg: &AnalyzeConfig, rp: &RequestPathReadings) -> Self {
        let mut contexts = RuleContexts {
            waf: None,
            alt: None,
        };
        if !cfg.custom_gui_rules.is_empty()
            || !cfg.custom_script_rules.is_empty()
            || !cfg.custom_tuning_rules.is_empty()
        {
            let ctx = rule_context_for_request(req, &rp.forwarded, cfg);
            if let Some(path) = rp.alternate() {
                contexts.alt = Some(ctx.with_alternate_path(path));
            }
            contexts.waf = Some(ctx);
        }
        contexts
    }
}

pub(super) fn inspect_request(
    req: &IncomingRequest,
    cfg: &AnalyzeConfig,
    d: &mut Defers,
) -> AnalysisResult {
    let size = effective_body_size(req);
    if let Some(res) = check_body_limit(cfg, size) {
        return res;
    }
    if let Some(res) = check_smuggling(req) {
        return res;
    }
    if let Some(res) = check_graphql_batch(req, cfg, d) {
        return res;
    }

    let rp = path_readings(req);
    let paths = PathRules::find(&rp, cfg);
    if let Some(res) = check_path_limits(req, cfg, &paths, size) {
        return res;
    }
    if let Some(res) = check_l7_flood(req, cfg) {
        return res;
    }
    let (key, window) = block_policy_window(req, cfg);
    if let Some(res) = window {
        return res;
    }
    if let Some(res) = check_geo(req, cfg) {
        return res;
    }
    let (bot_result, bot_block) = check_bot(req, cfg, &key);
    if let Some(res) = bot_block {
        return res;
    }

    let mut rules = RuleContexts::build(req, cfg, &rp);
    let (gui, gui_block) = evaluate_gui(cfg, &rules, &rp, d);
    if let Some(res) = gui_block {
        return res;
    }
    let tuning_plan = tuning_plan_for(cfg, &rules, &rp, paths.exc);
    let plan = tuning_plan.as_ref();
    // `skip_semantic: ["*"]` stops the engines; `scan_mode: disabled` does too and counts as inspection off.
    let tuning_skip_semantic = plan.is_some_and(|p| p.skip_semantic_all);
    let tuning_inspection_off = plan.is_some_and(|p| p.scan_mode == "disabled");

    // Regex conditions skipped for lack of budget make the verdict incomplete.
    let regex_incomplete = rules.waf.as_ref().is_some_and(regex_exhausted);
    if regex_incomplete {
        d.regex_budget = true;
    }

    if let Some(res) = check_path_ip_rules(req, &paths) {
        return res;
    }
    if let Some(res) = check_path_login(req, cfg, &paths) {
        return res;
    }
    // A GUI allow rule ends inspection after the path access controls.
    if gui.action == "allow" && !regex_incomplete {
        return verdict_for_gui_rule(&gui);
    }
    if let Some(res) = scan_uploads(req, cfg, d) {
        return res;
    }
    if let Some(res) =
        check_body_scan_gap(req, cfg, paths.inspection_off || tuning_inspection_off, d)
    {
        return res;
    }

    let normalized_input = decoded_request_uri(req);

    if paths.inspection_off {
        return inspection_off_verdict(cfg, rules.waf.as_mut(), &rp);
    }

    let semantic_config = semantic_config_for(cfg, paths.exc, plan, tuning_skip_semantic);
    d.engines_off = keys_switched_off(&semantic_config);

    let mut scan = engine().scan_request(&ScanRequest {
        request: req,
        config: &semantic_config,
        normalized_input: &normalized_input,
        forwarded_path: &rp.forwarded,
        project_id: cfg.project_id.as_bytes(),
        scan_all_headers: cfg.inspects_all_headers(),
        regex_incomplete,
        run_scan: !tuning_skip_semantic,
        track_params: cfg.param_anomaly.as_deref(),
    });
    d.engine_absent = scan.coverage.engine_absent;
    let semantic_ran = !tuning_skip_semantic;
    note_coverage(req, cfg, &scan.coverage, semantic_ran, d);

    if scan.tier == Tier::Strong {
        return strong_verdict(cfg, &scan, &key);
    }
    let log_only_key = take_held_detection(&mut scan);

    if let Some(res) = clean_verdict(req, cfg, rules.waf.as_mut(), &rp, &scan, semantic_ran) {
        return res;
    }

    let (bot_score, mut blocked) = bot_score_outcome(cfg, &bot_result);
    let mut out = base_verdict(req, cfg, &bot_result, bot_score, blocked);
    record_logged_detection(&mut out, cfg, &mut scan, log_only_key, blocked);
    if apply_script_rules(
        &mut out,
        cfg,
        rules.waf.as_mut(),
        &rp,
        bot_score,
        &scan.coverage,
        d,
    ) {
        blocked = true;
    }
    name_tuning_rules(&mut out, plan);
    if blocked {
        finish_block(&mut out, cfg, &key);
    }
    out
}

/// The body size the limits compare: the declared size when there is one, else what arrived.
fn effective_body_size(req: &IncomingRequest) -> i64 {
    if req.body_size > 0 {
        req.body_size
    } else {
        req.body.len() as i64
    }
}

fn check_body_limit(cfg: &AnalyzeConfig, size: i64) -> Option<AnalysisResult> {
    (cfg.request_body_limit > 0 && size > cfg.request_body_limit).then(|| {
        block(
            b"Request body exceeds configured limit",
            "BodyLimit",
            ANALYZE_METHOD_BODY_LIMIT,
        )
    })
}

/// Request-smuggling lock: non-bypassable.
fn check_smuggling(req: &IncomingRequest) -> Option<AnalysisResult> {
    let detail = smuggling_indicator(&req.headers);
    if detail.is_empty() {
        return None;
    }
    Some(AnalysisResult {
        match_detail: detail.as_bytes().to_vec(),
        match_source: b"header:fraction".to_vec(),
        status_code: 400,
        ..block(
            b"Request smuggling indicators",
            "ProtocolAttack",
            ANALYZE_METHOD_POLICY,
        )
    })
}

/// GraphQL batch abuse: infra-tier, off only with the `graphql` key.
fn check_graphql_batch(
    req: &IncomingRequest,
    cfg: &AnalyzeConfig,
    d: &mut Defers,
) -> Option<AnalysisResult> {
    if !engine().graphql_batch_over_limit(&req.body, cfg.graphql_max_batch) {
        return None;
    }
    let (off, log_only) = graphql_switches(req, cfg);
    if off {
        return None;
    }
    let hit = AnalysisResult {
        match_detail: b"graphql_batch_abuse".to_vec(),
        match_source: b"body".to_vec(),
        status_code: 400,
        ..block(
            b"GraphQL batch exceeds operation limit",
            "ProtocolAttack",
            ANALYZE_METHOD_POLICY,
        )
    };
    if !log_only {
        return Some(hit);
    }
    // A log-only key lets the request on; the verdict is this LOG unless something else decides.
    d.batch_log = Some(AnalysisResult {
        action: "log".into(),
        status_code: 0,
        message: b"GraphQL batch exceeds operation limit; logged (engine is log only).".to_vec(),
        engines_log_only: vec!["graphql".into()],
        ..hit
    });
    None
}

/// What the path exceptions hold against the request: a size limit, a hard block, a rate limit. Flood, block
/// policy, geo and bot checks are never bypassed by them.
fn check_path_limits(
    req: &IncomingRequest,
    cfg: &AnalyzeConfig,
    paths: &PathRules,
    size: i64,
) -> Option<AnalysisResult> {
    check_path_body_size(cfg, paths, size)
        .or_else(|| check_path_block(paths))
        .or_else(|| check_path_rate_limit(req, cfg, paths))
}

fn check_path_body_size(
    cfg: &AnalyzeConfig,
    paths: &PathRules,
    size: i64,
) -> Option<AnalysisResult> {
    let limit = paths.limits.body_size.map(|i| &cfg.path_exceptions[i])?;
    (size > limit.body_size_limit).then(|| {
        block(
            b"Request body exceeds path-specific size limit",
            "BodyLimit",
            ANALYZE_METHOD_BODY_LIMIT,
        )
    })
}

fn check_path_block(paths: &PathRules) -> Option<AnalysisResult> {
    let (pe, b) = paths
        .access_rules()
        .find_map(|pe| Some((pe, pe.block.as_ref()?)))?;
    let status = if b.status == 0 { 403 } else { b.status };
    let msg = if b.message.is_empty() {
        "Path not allowed"
    } else {
        b.message.as_str()
    };
    Some(AnalysisResult {
        match_source: cat(&[b"path:", pe.path.as_bytes()]),
        status_code: status,
        ..block(msg.as_bytes(), "PathBlock", ANALYZE_METHOD_POLICY)
    })
}

/// Every governing limit counts the request; the first one over its limit answers.
fn check_path_rate_limit(
    req: &IncomingRequest,
    cfg: &AnalyzeConfig,
    paths: &PathRules,
) -> Option<AnalysisResult> {
    if paths.limits.rate_limit.is_empty() {
        return None;
    }
    let store = cfg.rate_limit_store.as_ref()?;
    let mut over: Option<&PathExceptionConfig> = None;
    for exc in paths
        .limits
        .rate_limit
        .iter()
        .map(|&i| &cfg.path_exceptions[i])
    {
        let rl = exc
            .rate_limit
            .as_ref()
            .expect("rate limit exception without rate_limit");
        let scope = cat(&[b"path_rl:", exc.path.as_bytes()]);
        if !store.allow(
            &scope,
            &strip_port(&req.remote_address),
            rl.max_requests,
            rl.window_sec,
        ) && over.is_none()
        {
            over = Some(exc);
        }
    }
    over.map(|over| AnalysisResult {
        match_source: cat(&[b"path:", over.path.as_bytes()]),
        status_code: 429,
        ..block(
            b"Rate limit exceeded for this path",
            "PathRateLimit",
            ANALYZE_METHOD_POLICY,
        )
    })
}

/// L7 HTTP flood; `l7_flood.allow_ips` exempts trusted clients from this check only.
fn check_l7_flood(req: &IncomingRequest, cfg: &AnalyzeConfig) -> Option<AnalysisResult> {
    let f = cfg.l7_flood.as_ref().filter(|f| f.enabled)?;
    let store = cfg.rate_limit_store.as_ref()?;
    if f.key_fields.is_empty() || f.exempts_ip(&String::from_utf8_lossy(&req.remote_address)) {
        return None;
    }
    let client_key = composite_block_key(req, &f.key_fields);
    let scope = if cfg.project_id.is_empty() {
        "default"
    } else {
        cfg.project_id.as_str()
    };
    if store.allow(scope.as_bytes(), &client_key, f.max_requests, f.window_sec) {
        return None;
    }
    Some(block(
        b"L7 HTTP flood: request rate exceeded",
        "L7Flood",
        ANALYZE_METHOD_POLICY,
    ))
}

/// The block policy key of the client (empty when no policy is on), and the verdict when the client's
/// temporary block window is still open.
fn block_policy_window(
    req: &IncomingRequest,
    cfg: &AnalyzeConfig,
) -> (Vec<u8>, Option<AnalysisResult>) {
    let Some(bp) = cfg
        .block_policy
        .as_ref()
        .filter(|bp| bp.enabled && !bp.key_fields.is_empty())
    else {
        return (Vec::new(), None);
    };
    let key = composite_block_key(req, &bp.key_fields);
    let store = cfg
        .block_store
        .as_ref()
        .expect("block policy without a block store");
    if let Some(until) = store.block_until(&key)
        && SystemTime::now() < until
    {
        let res = AnalysisResult {
            block_until: Some(until),
            ..block(
                b"blocked by policy (temporary block window)",
                "Policy",
                ANALYZE_METHOD_POLICY,
            )
        };
        return (key, Some(res));
    }
    (key, None)
}

/// Geoblocking, before the semantic scan.
fn check_geo(req: &IncomingRequest, cfg: &AnalyzeConfig) -> Option<AnalysisResult> {
    cfg.geo.as_ref()?;
    let (blocked, msg) = enforce_country_rules(req, cfg);
    blocked.then(|| block(msg.as_bytes(), "Geo", ANALYZE_METHOD_GEO))
}

/// Bot protection (UA, headers, JA3/JA4): the classification, and the verdict in block mode.
fn check_bot(
    req: &IncomingRequest,
    cfg: &AnalyzeConfig,
    key: &[u8],
) -> (BotResult, Option<AnalysisResult>) {
    let Some(bp) = cfg
        .bot_protection
        .as_ref()
        .filter(|bp| bp.enabled && bp.mode != "off")
    else {
        return (BotResult::default(), None);
    };
    let breq = BotRequest {
        method: &req.method,
        uri: &req.uri,
        user_agent: &req.user_agent,
        ja3: &req.ja3,
        ja4: &req.ja4,
        headers: &req.headers,
    };
    let bot_result = classify_bot(&breq, Some(bp));
    if bot_result.score > 0 && bp.mode == "block" {
        let mut out = AnalysisResult {
            score: bot_result.score,
            match_detail: bot_result.match_detail.clone(),
            match_source: b"header:User-Agent".to_vec(),
            ..block(
                format!("bot detected: {}", bot_result.reason).as_bytes(),
                "Bot",
                ANALYZE_METHOD_BOT,
            )
        };
        if let Some(pol) = enabled_block_policy(cfg)
            && !key.is_empty()
        {
            out.block_until = record_policy_block(cfg, pol, key);
        }
        return (bot_result, Some(out));
    }
    (bot_result, None)
}

/// The custom GUI rules: the matched log and challenge rules are kept for the end of the walk, a block rule
/// ends it. The outcome is returned for the allow check.
fn evaluate_gui(
    cfg: &AnalyzeConfig,
    rules: &RuleContexts,
    rp: &RequestPathReadings,
    d: &mut Defers,
) -> (GuiRuleOutcome, Option<AnalysisResult>) {
    let mut gui = GuiRuleOutcome::default();
    if cfg.custom_gui_rules.is_empty() {
        return (gui, None);
    }
    let Some(ctx) = &rules.waf else {
        return (gui, None);
    };
    gui = evaluate_gui_rules_on_paths(&cfg.custom_gui_rules, ctx, rules.alt.as_ref(), rp);
    // Only allow and block end inspection.
    if !gui.log_rule_id.is_empty() || !gui.challenge_rule_id.is_empty() {
        d.gui = Some(gui.clone());
    }
    if gui.action == "block" {
        let mut res = verdict_for_gui_rule(&gui);
        if regex_exhausted(ctx) {
            res.coverage = COVERAGE_FLAG_REGEX_BUDGET.into();
            PARTIAL_COVERAGE_REQUESTS.fetch_add(1, Ordering::Relaxed);
        }
        return (gui, Some(res));
    }
    (gui, None)
}

/// Custom Rules v2 tuning: one per-request plan before any engine runs.
fn tuning_plan_for(
    cfg: &AnalyzeConfig,
    rules: &RuleContexts,
    rp: &RequestPathReadings,
    path_exc: Option<&PathExceptionConfig>,
) -> Option<TuningPlan> {
    let mut plan: Option<TuningPlan> = None;
    if !cfg.custom_tuning_rules.is_empty()
        && let Some(ctx) = &rules.waf
    {
        plan = compute_tuning_plan_on_paths(&cfg.custom_tuning_rules, ctx, rules.alt.as_ref(), rp);
    }
    if let Some(pe) = path_exc
        && let Some(t) = &pe.tuning
    {
        plan = Some(merge_effect_into_plan(plan, &t.effect));
    }
    plan
}

fn check_path_ip_rules(req: &IncomingRequest, paths: &PathRules) -> Option<AnalysisResult> {
    for ipr in paths
        .access_rules()
        .filter_map(|pe| pe.ip_rules.as_ref())
        .filter(|ipr| !ipr.ips.is_empty())
    {
        let in_list = ip_in_list(&geo_client_ip(req), &ipr.ips);
        if ipr.mode == "allowlist" && !in_list {
            return Some(block(
                b"IP not in path allowlist",
                "PathIPRule",
                ANALYZE_METHOD_POLICY,
            ));
        } else if ipr.mode == "blocklist" && in_list {
            return Some(block(
                b"IP blocked by path rule",
                "PathIPRule",
                ANALYZE_METHOD_POLICY,
            ));
        }
    }
    None
}

fn check_path_login(
    req: &IncomingRequest,
    cfg: &AnalyzeConfig,
    paths: &PathRules,
) -> Option<AnalysisResult> {
    let login: Vec<&PathExceptionConfig> = paths
        .limits
        .login
        .iter()
        .map(|&i| &cfg.path_exceptions[i])
        .collect();
    evaluate_login_protection(req, &login, cfg)
}

/// What `content_scan.on_incomplete` makes of a scan that could not cover everything: log unless it says
/// block, and never block in log mode.
fn incomplete_action(cs: &ContentScanConfig) -> &str {
    let action = if cs.on_incomplete.is_empty() {
        "log"
    } else {
        cs.on_incomplete.as_str()
    };
    if cs.mode == "log" && action == "block" {
        "log"
    } else {
        action
    }
}

/// Content scanning: separate body input; binary bytes never enter semantic parsing. A block ends the walk, any
/// other result is kept for the end of it.
fn scan_uploads(
    req: &IncomingRequest,
    cfg: &AnalyzeConfig,
    d: &mut Defers,
) -> Option<AnalysisResult> {
    let cs = cfg.content_scan.as_ref().filter(|cs| {
        cs.enabled
            && cs.mode != "disabled"
            && (cs.scan_raw_body
                || (cs.scan_multipart
                    && to_lowercase_cow(&req.content_type).starts_with(b"multipart/")))
    })?;
    let body: &[u8] = req.content_scan_body.as_deref().unwrap_or(&req.body);
    let encoding = trim_whitespace(first_header_value(&req.headers, b"Content-Encoding"));
    let not_scanned = |reason: &str| FileScanResult {
        status: "not_scanned".into(),
        reason: reason.into(),
        ..Default::default()
    };
    let (files, matched) = if !encoding.is_empty() && !eq_ignore_case(encoding, b"identity") {
        (vec![not_scanned("unsupported_content_encoding")], None)
    } else if req.body_size > body.len() as i64 {
        (vec![not_scanned("transport_truncated")], None)
    } else {
        scan_uploaded_files(
            &req.content_type,
            body,
            cs,
            cfg.malware_hash_engine.as_deref(),
        )
    };
    if files.is_empty() {
        return None;
    }
    let mut scan_result = AnalysisResult {
        action: "allow".into(),
        analyze_method: ANALYZE_METHOD_CONTENT_SCAN.into(),
        match_detail: render_scan_results(&files),
        ..Default::default()
    };
    if let Some(m) = &matched {
        // A matched hash is a block, or a log line in log mode.
        scan_result.action = if cs.mode == "log" { "log" } else { "block" }.into();
        scan_result.score = MALWARE_HASH_SCORE;
        scan_result.categories = vec!["Malware".into()];
        scan_result.message = cat(&[b"Known upload hash matched: ", &m.threat_name]);
        // Not exact: the flagged part is a file no stored copy holds.
        scan_result.match_source = cat(&[b"body:", &m.field_name]);
        scan_result.cwe = "CWE-434".into();
    } else if files
        .iter()
        .any(|f| f.status == "error" || f.status == "not_scanned")
    {
        scan_result.action = incomplete_action(cs).into();
        scan_result.categories = vec!["ContentScanIncomplete".into()];
        scan_result.message = b"Upload hash scan incomplete".to_vec();
    }
    if scan_result.action == "block" {
        return Some(scan_result);
    }
    d.scan_result = Some(scan_result);
    None
}

/// Body the transport could not hand over complete: `content_scan.on_incomplete` decides.
fn check_body_scan_gap(
    req: &IncomingRequest,
    cfg: &AnalyzeConfig,
    inspection_off: bool,
    d: &mut Defers,
) -> Option<AnalysisResult> {
    let cs = cfg.content_scan.as_ref()?;
    if req.body_scan_skipped.is_empty() || !cs.enabled || cs.mode == "disabled" || inspection_off {
        return None;
    }
    let mut action = incomplete_action(cs);
    // A decode budget skip is load-induced: capped at log.
    if req.body_scan_skipped == BODY_SCAN_SKIPPED_DECOMPRESS_BUDGET && action == "block" {
        action = "log";
    }
    if action != "block" && action != "log" {
        return None;
    }
    let incomplete = AnalysisResult {
        action: action.into(),
        message: b"Request body inspection incomplete".to_vec(),
        categories: vec!["ContentScanIncomplete".into()],
        analyze_method: ANALYZE_METHOD_CONTENT_SCAN.into(),
        match_detail: format!("body_scan_incomplete:{}", req.body_scan_skipped).into_bytes(),
        match_source: b"body".to_vec(),
        coverage: format!("body_{}", req.body_scan_skipped),
        ..Default::default()
    };
    if action == "block" {
        return Some(incomplete);
    }
    d.incomplete = Some(incomplete);
    None
}

/// Inspection off: allow after the infra checks; script rules still decide.
fn inspection_off_verdict(
    cfg: &AnalyzeConfig,
    ctx: Option<&mut RequestRuleContext>,
    rp: &RequestPathReadings,
) -> AnalysisResult {
    let mut res = AnalysisResult {
        action: "allow".into(),
        message: bypass_message(cfg.inspection_off).as_bytes().to_vec(),
        analyze_method: ANALYZE_METHOD_POLICY.into(),
        ..Default::default()
    };
    if !cfg.custom_script_rules.is_empty()
        && let Some(ctx) = ctx
    {
        ctx.score = 0.0;
        ctx.action = "allow".into();
        let sr = run_script_rules_on_paths(cfg, ctx, rp);
        if !sr.action.is_empty() {
            res = script_verdict(&sr);
        }
        if sr.incomplete {
            mark_script_incomplete(&mut res, &sr, false);
        }
    }
    res
}

/// The configuration the engines run with: the project's, then the path exception's override, then the tuning
/// plan's switches.
fn semantic_config_for(
    cfg: &AnalyzeConfig,
    path_exc: Option<&PathExceptionConfig>,
    plan: Option<&TuningPlan>,
    tuning_skip_semantic: bool,
) -> SemanticConfig {
    let mut semantic_config: SemanticConfig = match &cfg.cached_semantic_config {
        Some(c) => (**c).clone(),
        None => {
            let mut sc = SemanticConfig {
                ssrf_config: cfg.ssrf_config.clone(),
                ..Default::default()
            };
            apply_policy_overrides(&mut sc, cfg.semantic_policies.as_ref());
            sc
        }
    };
    if !tuning_skip_semantic
        && let Some(pe) = path_exc
        && let Some(ov) = &pe.semantic_override
    {
        apply_path_semantic_override(ov, &mut semantic_config);
    }
    tune_semantic_config(&mut semantic_config, plan);
    semantic_config
}

/// Registers what the end of the walk needs to know about the scan's coverage: the marker the BLOCK and LOG
/// verdicts carry, and the floor that stops a clean allow over content no engine inspected.
fn note_coverage(
    req: &IncomingRequest,
    cfg: &AnalyzeConfig,
    coverage: &ScanCoverage,
    semantic_ran: bool,
    d: &mut Defers,
) {
    if !semantic_ran {
        return;
    }
    // Partial coverage: counted, and BLOCK/LOG verdicts say so.
    let marker = coverage_marker(coverage);
    if !marker.is_empty() {
        PARTIAL_COVERAGE_REQUESTS.fetch_add(1, Ordering::Relaxed);
        d.marker = Some(marker);
    }
    d.floor = Some(UnscannedContentFloor {
        action: apply_uninspected_action(cfg.semantic_policies.as_ref()),
        withheld: req.body_scan_skipped.clone(),
        content_scan_owns: cfg
            .content_scan
            .as_ref()
            .is_some_and(|cs| cs.enabled && cs.mode != "disabled"),
        body_gap: coverage.body_uninspected(),
        other_gap: coverage.other_uninspected(),
        semantic_marked: !coverage.complete(),
        ..Default::default()
    });
}

/// The BLOCK verdict of a strong detection; under a block policy it may open the client's block window.
fn strong_verdict(cfg: &AnalyzeConfig, scan: &ScanOutcome, key: &[u8]) -> AnalysisResult {
    let mut out = semantic_block_result(
        &scan.reason,
        &scan.detail,
        &scan.source,
        scan.source_exact,
        &scan.value,
    );
    if let Some(bp) = enabled_block_policy(cfg)
        && let Some(until) = record_policy_block(cfg, bp, key)
    {
        out.block_until = Some(until);
        out.message = b"Request blocked; temporary block applied (exceeded threshold).".to_vec();
    }
    out
}

/// No other engine blocks: the detection of the log-only engine is the verdict, as a LOG. Returns the key of
/// that engine, and puts its detection in place of the scan's own.
fn take_held_detection(scan: &mut ScanOutcome) -> Option<String> {
    let held = scan.held.take()?;
    let key = disabled_key_from_reason(&held.reason);
    scan.tier = Tier::Strong;
    scan.reason = held.reason;
    scan.detail = held.detail;
    scan.source = held.source;
    scan.source_exact = held.source_exact;
    scan.value = held.value;
    Some(key)
}

/// The semantic stage ran, found nothing and covered the whole request: allow it, unless a script rule says
/// more. A script that did not finish cannot vouch for a clean request.
fn clean_verdict(
    req: &IncomingRequest,
    cfg: &AnalyzeConfig,
    ctx: Option<&mut RequestRuleContext>,
    rp: &RequestPathReadings,
    scan: &ScanOutcome,
    semantic_ran: bool,
) -> Option<AnalysisResult> {
    let is_multipart = to_lowercase_cow(&req.content_type).starts_with(b"multipart/");
    let mut semantic_clean = !is_multipart
        && semantic_ran
        && scan.tier == Tier::Clean
        && scan.reason.is_empty()
        && scan.coverage.complete();

    if semantic_clean
        && !cfg.custom_script_rules.is_empty()
        && let Some(ctx) = ctx
    {
        ctx.score = 0.0;
        ctx.action = "allow".into();
        let sr = run_script_rules_on_paths(cfg, ctx, rp);
        if !sr.action.is_empty() && (!sr.incomplete || sr.action == "block") {
            let mut res = script_verdict(&sr);
            if sr.incomplete {
                mark_script_incomplete(&mut res, &sr, false);
            }
            return Some(res);
        }
        if sr.incomplete {
            semantic_clean = false;
        }
    }
    semantic_clean.then(|| AnalysisResult {
        action: "allow".into(),
        message: b"semantic clean".to_vec(),
        analyze_method: ANALYZE_METHOD_SEMANTIC.into(),
        ..Default::default()
    })
}

/// Bot protection score mode: the score it counts, and whether it reaches the threshold.
fn bot_score_outcome(cfg: &AnalyzeConfig, bot_result: &BotResult) -> (i64, bool) {
    let Some(bp) = &cfg.bot_protection else {
        return (0, false);
    };
    if !(bp.enabled && bp.mode == "score" && bot_result.score > 0) {
        return (0, false);
    }
    let threshold = if bp.score_threshold > 0 {
        bp.score_threshold
    } else {
        DEFAULT_BOT_SCORE_THRESHOLD
    };
    (bot_result.score, bot_result.score >= threshold)
}

/// The verdict before the detections and the script rules weigh in: allow, or block by bot score.
fn base_verdict(
    req: &IncomingRequest,
    cfg: &AnalyzeConfig,
    bot_result: &BotResult,
    bot_score: i64,
    blocked: bool,
) -> AnalysisResult {
    let mut categories: Vec<String> = Vec::new();
    if let Some(bp) = &cfg.bot_protection
        && bp.enabled
        && bot_result.score > 0
        && (bp.mode == "score" || bp.mode == "log")
    {
        categories.push("Bot".into());
    }
    let analyze_method = if blocked {
        ANALYZE_METHOD_BOT
    } else {
        ANALYZE_METHOD_SEMANTIC
    };
    let mut out = AnalysisResult {
        action: if blocked { "block" } else { "allow" }.into(),
        score: bot_score,
        categories,
        analyze_method: analyze_method.into(),
        ..Default::default()
    };
    out.match_source = engine().guess_match_source(req);
    if let Some(bp) = &cfg.bot_protection
        && ((bp.mode == "log" && bot_result.score > 0) || blocked)
        && out.match_detail.is_empty()
    {
        out.match_detail = cat(&[b"bot:", &bot_result.match_detail]);
    }
    if !blocked {
        out.message = b"Request allowed.".to_vec();
    }
    out
}

/// A strong detection a log-only engine held back, or a weak one the policy records, is a LOG. The detection's
/// source and value move into the verdict.
fn record_logged_detection(
    out: &mut AnalysisResult,
    cfg: &AnalyzeConfig,
    scan: &mut ScanOutcome,
    log_only_key: Option<String>,
    blocked: bool,
) {
    let logged =
        log_only_key.is_some() || (scan.tier == Tier::Weak && cfg.records_weak_detections());
    if blocked || !logged || scan.reason.is_empty() {
        return;
    }
    let (display_reason, md_norm) = siem_reason_and_detail(&scan.reason, &scan.detail);
    let (categories, _) = block_response_for_semantic_reason(&scan.reason);
    let tax = classify_semantic_reason(&display_reason, &md_norm);
    out.action = "log".into();
    out.score = decision_score(&scan.reason, scan.tier);
    out.analyze_method = ANALYZE_METHOD_SEMANTIC.into();
    out.categories = categories;
    out.message = if log_only_key.is_some() {
        b"Request allowed; logged (engine is log only).".to_vec()
    } else {
        b"Request allowed; logged (category disabled).".to_vec()
    };
    out.engines_log_only = log_only_key.into_iter().collect();
    out.match_detail = md_norm;
    out.match_source = std::mem::take(&mut scan.source);
    out.match_source_exact = scan.source_exact;
    out.match_value = exact_match_value(scan.source_exact, std::mem::take(&mut scan.value));
    set_taxonomy(out, tax);
}

/// Custom script rules: post-decision override with full context. Says whether a script rule blocked.
fn apply_script_rules(
    out: &mut AnalysisResult,
    cfg: &AnalyzeConfig,
    ctx: Option<&mut RequestRuleContext>,
    rp: &RequestPathReadings,
    bot_score: i64,
    coverage: &ScanCoverage,
    d: &mut Defers,
) -> bool {
    let mut blocked = false;
    if cfg.custom_script_rules.is_empty() {
        return blocked;
    }
    let Some(ctx) = ctx else {
        return blocked;
    };
    ctx.score = bot_score as f64;
    ctx.action = out.action.clone();
    ctx.detected = out.categories.clone();
    let sr = run_script_rules_on_paths(cfg, ctx, rp);
    if !sr.action.is_empty() {
        out.action = sr.action.clone();
        out.analyze_method = ANALYZE_METHOD_CUSTOM_RULE.into();
        out.message = cat(&[b"custom_script_rule:", sr.rule_id.as_bytes()]);
        if sr.action == "block" {
            blocked = true;
        }
    }
    if sr.incomplete {
        mark_script_incomplete(out, &sr, !coverage.complete());
        if let Some(f) = d.floor.as_mut() {
            f.script_incomplete = true;
            f.script_content = sr.content_incomplete;
        }
    }
    blocked
}

/// Tuning attribution: the matched tuning rule ids, when no category claimed the verdict.
fn name_tuning_rules(out: &mut AnalysisResult, plan: Option<&TuningPlan>) {
    if let Some(p) = plan
        && !p.matched_rule_ids.is_empty()
        && (out.action == "block" || out.action == "log")
        && out.categories.is_empty()
    {
        out.categories.extend(
            p.matched_rule_ids
                .iter()
                .map(|id| format!("tuning_rule:{id}")),
        );
    }
}

/// A block that is not a strong detection: it counts toward the block policy and gets a message when no
/// stage gave one.
fn finish_block(out: &mut AnalysisResult, cfg: &AnalyzeConfig, key: &[u8]) {
    if let Some(bp) = enabled_block_policy(cfg)
        && let Some(until) = record_policy_block(cfg, bp, key)
    {
        out.block_until = Some(until);
        out.message = b"blocked; temporary block applied (exceeded threshold)".to_vec();
    }
    if out.message.is_empty() {
        out.message = message_for_categories(&out.categories).into_bytes();
    }
}
