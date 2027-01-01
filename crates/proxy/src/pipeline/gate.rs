//! What can answer a request before the application sees it: the challenge verify endpoint, an
//! invalid path escape, the IP reputation lists and the bot challenge. Then the decision the
//! engine's verdict and those gates make together, the block page and the challenge of a custom
//! rule.

use std::ops::ControlFlow;

use wafio_agent_io::client_ip::{
    is_client_address_header, is_direct_local_client, real_ip_disagrees,
};
use wafio_agent_pages::block_response::{
    render_block_response, render_block_response_without_details, status_for_block,
};
use wafio_agent_pages::browser_check::Gate;
use wafio_agent_pages::challenge::VERIFY_ENDPOINT_PATH;
use wafio_agent_pages::challenge_handler::{
    CaptchaVerifier, ChallengeReason, ChallengeRequest, PageResponse, check_gate,
    process_verify_request, respond_ip_reputation_block,
};
use wafio_agent_pages::challenge_verify_limit::{verify_limited_response, verify_post_allowed};
use wafio_agent_pages::good_bots::Skip;
use wafio_agent_pages::iprep::ReputationLevel;
use wafio_bodyinspect::{join_note, should_attach_notes};
use wafio_domain::ip_address::{IpAddress, parse_ip_address};
use wafio_domain::{ANALYZE_METHOD_BOT, AnalysisResult, IncomingRequest};

use super::score::{REQUEST_ID_HEADER, new_cookie, new_request_id};
use super::{Call, Decision, Detection};
use crate::config::Route;
use crate::decision::{
    AnalysisRequest, DecisionEvent, Verdict, decision_event, first_header_value, now_unix,
    recorded_headers,
};
use crate::proxy::Shared;
use crate::request::InboundRequest;
use crate::response::OutboundResponse;

/// Reason and category of the verdict for an invalid path encoding.
const BAD_PATH_ENCODING_REASON: &str = "invalid_path_encoding";
const BAD_PATH_ENCODING_CATEGORY: &str = "ProtocolAttack";
/// The verdict `analyze_method` for policy pages.
const POLICY: &str = wafio_domain::ANALYZE_METHOD_POLICY;

/// What the IP reputation gate leaves for the rest of the request.
#[derive(Default)]
pub(super) struct IpRepNotes {
    /// The bot challenge gate serves its page to this client whatever the bot check says.
    pub force_challenge: bool,
    /// The list blocks the client, but the app only monitors: the detail the decision records.
    pub would_block: Vec<u8>,
    /// The list challenges the client, but no challenge is served: the detail with the reason.
    pub unchallenged: Vec<u8>,
}

pub(crate) fn is_verify_post(method: &[u8], forward_path: &[u8]) -> bool {
    forward_path == VERIFY_ENDPOINT_PATH.as_bytes() && method == b"POST"
}

/// The challenge verify POST, answered before any inspection.
pub(super) async fn verify_post(
    shared: &Shared,
    route: &Route,
    req: &InboundRequest,
    body: Vec<u8>,
    peer: &IpAddress,
    remote: &str,
) -> OutboundResponse {
    let exec = &route.analysis;
    // Counted per client before any verify work; a route without the challenge answers 404.
    if exec.challenge.as_ref().is_some_and(|c| c.enabled)
        && !verify_post_allowed(remote.as_bytes(), now_unix())
    {
        return OutboundResponse::from_page(verify_limited_response());
    }
    let id = new_request_id();
    let page = challenge_verify(shared, route, req, body, peer, remote, &id);
    let page = record_check(shared, route, req, remote, page.await, id);
    OutboundResponse::from_page(page)
}

/// What the check made of an answer: a new cookie counts for the address, and what the check saw
/// goes into an event.
fn record_check(
    shared: &Shared,
    route: &Route,
    req: &InboundRequest,
    remote: &str,
    mut page: PageResponse,
    id: String,
) -> PageResponse {
    let Some(report) = &page.check else {
        return page;
    };
    if report.cookie.as_ref().is_some_and(|c| c.new) {
        new_cookie(shared, &route.app_id, remote);
    }
    let refused = report.refused;
    let would = refused || report.would_refuse;
    if !would && report.signs.is_empty() {
        return page;
    }
    let mut signs = report.signs.clone();
    if would {
        signs.push("check.refused");
    }
    page.headers
        .push((REQUEST_ID_HEADER, id.clone().into_bytes()));
    let text = |is: bool, then: &str| if is { then.into() } else { Vec::new() };
    (shared.decisions)(DecisionEvent {
        app_id: route.app_id.clone().into_bytes(),
        host: req.host.clone(),
        method: req.method.clone(),
        uri: req.request_target.clone(),
        remote_addr: remote.into(),
        user_agent: req.user_agent.clone(),
        action: if refused { "block" } else { "allow" }.into(),
        analyze_method: text(would, ANALYZE_METHOD_BOT),
        categories: if refused {
            vec![b"Bot".to_vec()]
        } else {
            Vec::new()
        },
        mode: route.mode.clone().into_bytes(),
        event_time_unix: now_unix(),
        status: i64::from(page.status),
        bot_signs: signs.join(",").into_bytes(),
        request_id: id.into_bytes(),
        ..Default::default()
    });
    page
}

/// `scope` is the route's app ID, passed to both the challenge gate and the verify endpoint:
/// every challenge token and cookie is bound to it.
pub(super) fn challenge_request<'a>(
    req: &'a InboundRequest,
    scope: &'a str,
    local: bool,
    post_body: &'a [u8],
) -> ChallengeRequest<'a> {
    ChallengeRequest {
        scope: scope.as_bytes(),
        path: &req.forward_path,
        request_target: &req.request_target,
        user_agent: &req.user_agent,
        accept: req.peek("Accept"),
        x_requested_with: req.peek("X-Requested-With"),
        sec_ch_ua: req.peek("Sec-CH-UA"),
        accept_language: req.peek("Accept-Language"),
        sec_fetch_mode: req.peek("Sec-Fetch-Mode"),
        sec_fetch_site: req.peek("Sec-Fetch-Site"),
        x_forwarded_proto: req.peek("X-Forwarded-Proto"),
        challenge_cookie: req.cookie(wafio_agent_pages::challenge::CHALLENGE_COOKIE.as_bytes()),
        over_tls: req.tls.is_some(),
        plain_http: false,
        local_socket_client: local,
        submitted_body: post_body,
        verify_crawler_addresses: false,
        host: &req.host,
        method: &req.method,
        sec_fetch_dest: req.peek("Sec-Fetch-Dest"),
        headers: Some(&req.headers),
        ..Default::default()
    }
}

/// `bot_block` as the check is to take it for a request: for an exempted address, and while the
/// app only monitors, the score only records.
pub(super) fn bot_block_for(route: &Route, exempt: bool) -> Option<bool> {
    route
        .proxy_config
        .bot_block
        .filter(|_| !exempt && route.mode == "block")
}

/// The gate's view of a request of this route.
fn gate_request<'a>(c: &'a Call) -> ChallengeRequest<'a> {
    let trusted = crate::cache::trusts(c.route, c.peer);
    let counts = c.route.proxy_config.bot_block.is_some() && c.mode == "block";
    let proven = c
        .bot
        .good_bot()
        .is_some_and(|m| m.skip_score == Skip::Proven);
    note_unsaid_scheme(c, trusted);
    ChallengeRequest {
        verify_crawler_addresses: c.route.proxy_config.verify_crawler_addresses,
        plain_http: crate::cache::is_plain_http(c.req, trusted),
        websocket: crate::websocket::is_websocket_upgrade_request(c.req),
        bot_block: bot_block_for(c.route, c.bot.exempt()),
        good_bot: c.bot.good_bot(),
        page_counted: Some(c.bot.page_counted()),
        score_lets_through: counts && (c.bot.exempt() || proven),
        ..challenge_request(c.req, &c.route.app_id, c.local(), b"")
    }
}

/// Asks the check about the request: the page to send in place of what would go out, if any.
fn ask_check(c: &Call, reason: ChallengeReason, html_answer: bool) -> Option<PageResponse> {
    let score = c.bot.score();
    let id = c.bot.request_id();
    let request = ChallengeRequest {
        html_answer,
        score: score.as_ref(),
        request_id: id.as_bytes(),
        ..gate_request(c)
    };
    match check_gate(
        &request,
        c.challenge(),
        c.remote.as_bytes(),
        reason,
        c.shared.good_bots.as_deref(),
        now_unix(),
    ) {
        Gate::Pass => {}
        Gate::Page(page) if c.mode != "block" && c.challenge().is_some_and(|s| s.follow_mode) => {
            c.bot.would_check(page.crawler_address_refused);
        }
        Gate::Page(mut page) => {
            page.headers
                .push((REQUEST_ID_HEADER, id.clone().into_bytes()));
            c.bot.show_check(id);
            return Some(page);
        }
        Gate::IfHtml => c.bot.ask_if_html(reason),
        Gate::NotShown => c.bot.note("check.not_shown"),
    }
    None
}

/// The detail and the categories the event of a check carries.
fn check_marks(
    reason: ChallengeReason,
    page: &PageResponse,
) -> (&'static [u8], &'static [&'static str]) {
    if reason == ChallengeReason::IpReputation {
        (b"iprep_challenge", &["BotChallenge", "IPReputation"])
    } else if page.crawler_address_refused {
        (b"bot_challenge", &["BotChallenge", CRAWLER_ADDRESS])
    } else {
        (b"bot_challenge", &["BotChallenge"])
    }
}

/// The check in place of the application's answer, a page. `dec` keeps what the analysis found.
pub(super) fn check_answer(c: &Call, dec: &Decision) -> Option<OutboundResponse> {
    let reason = c.bot.page_check()?;
    let page = ask_check(c, reason, true)?;
    let (detail, categories) = check_marks(reason, &page);
    let mut checked = dec.clone();
    let verdict = &mut checked.verdict;
    verdict.action = "challenge".into();
    for category in categories {
        if !verdict.categories.iter().any(|c| c == category) {
            verdict.categories.push((*category).into());
        }
    }
    if verdict.match_detail.is_empty() {
        verdict.match_detail = detail.to_vec();
        verdict.analyze_method = "challenge_gate".into();
    }
    c.record(&checked, page.status);
    Some(OutboundResponse::from_page(page))
}

/// Without the scheme from a trusted proxy the on_bot_detect trigger takes every visit to be one
/// that may have come over HTTPS. Logged once for an app.
fn note_unsaid_scheme(c: &Call, trusted: bool) {
    let asks = c
        .challenge()
        .is_some_and(|s| s.enabled && s.trigger == "on_bot_detect");
    // A request that names no client is the proxy's own, such as a health check.
    if !asks
        || !trusted
        || !c.req.peek("X-Forwarded-Proto").is_empty()
        || !c.req.headers.keys().any(|k| is_client_address_header(k))
    {
        return;
    }
    let mut said = c
        .shared
        .scheme_unsaid
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if said.insert(c.route.app_id.clone()) {
        tracing::warn!(
            "[challenge] app {:?}: a trusted proxy sends no X-Forwarded-Proto, so a browser without fetch metadata and Client Hints is challenged also when it came over plain HTTP. Set the header to http or https in the proxy.",
            c.route.app_id
        );
    }
}

struct NoCaptcha;

impl CaptchaVerifier for NoCaptcha {
    fn submit_form(&self, _url: &str, _body: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

/// `POST /_wafio/challenge/verify`, on a blocking thread (the CAPTCHA siteverify call
/// blocks).
async fn challenge_verify(
    shared: &Shared,
    route: &Route,
    req: &InboundRequest,
    body: Vec<u8>,
    peer: &IpAddress,
    remote: &str,
    request_id: &str,
) -> PageResponse {
    let local = is_direct_local_client(peer, remote);
    let client = parse_ip_address(remote.as_bytes()).ok();
    let exempt = client.is_some_and(|c| route.proxy_config.bot_exempts(&c, now_unix()));
    let bot_block = bot_block_for(route, exempt);
    let (captcha, exec, req, remote, app_id, request_id) = (
        shared.captcha.clone(),
        route.analysis.clone(),
        req.clone(),
        remote.to_string(),
        route.app_id.clone(),
        request_id.to_string(),
    );
    tokio::task::spawn_blocking(move || {
        let cap: &dyn CaptchaVerifier = match captcha.as_deref() {
            Some(c) => c,
            None => &NoCaptcha,
        };
        let asked = ChallengeRequest {
            request_id: request_id.as_bytes(),
            bot_block,
            ..challenge_request(&req, &app_id, local, &body)
        };
        process_verify_request(
            &asked,
            exec.challenge.as_ref(),
            remote.as_bytes(),
            cap,
            now_unix(),
        )
    })
    .await
    .unwrap_or_else(|_| {
        crate::metrics::count_agent_panic();
        PageResponse {
            status: 500,
            ..Default::default()
        }
    })
}

/// A '%' without two hex digits in the raw path is rejected (block mode).
pub(super) fn has_bad_path_escape(c: &Call) -> bool {
    c.route.proxy_config.reject_invalid_path_encoding
        && wafio_engine_rules::contains_invalid_percent_escape(&c.req.original_path)
}

pub(super) fn reject_bad_path(c: &Call, body_len: usize) -> OutboundResponse {
    let areq = AnalysisRequest {
        method: c.blocked_method().to_vec(),
        uri: c.req.request_target.clone(),
        host: c.req.host.clone(),
        remote_address: c.remote.as_bytes().to_vec(),
        user_agent: c.req.user_agent.clone(),
        headers: recorded_headers(c.route, c.req),
        body_size: body_len as i64,
        ..Default::default()
    };
    // The page of the attack checks, less its details: a path rule or a limit has a page of its own.
    let br = render_block_response_without_details(b"", b"", c.challenge());
    let source = if c.blocked_source().is_empty() {
        &b"path"[..]
    } else {
        c.blocked_source()
    };
    let page = block_page(c, 400, br.content_type, br.body);
    c.emit(decision_event(
        &c.route.app_id,
        c.mode,
        &areq,
        &bad_path_verdict(source),
        c.started.elapsed(),
        400,
    ));
    page
}

/// A block page with a new request ID, in the page and in its header.
fn block_page(c: &Call, status: u16, content_type: &str, mut body: Vec<u8>) -> OutboundResponse {
    let id = c.bot.stamp(&mut body);
    let mut page = OutboundResponse::with(status, content_type, body);
    page.set(b"Cache-Control", b"no-store");
    page.set(b"X-Content-Type-Options", b"nosniff");
    page.set(b"X-Frame-Options", b"SAMEORIGIN");
    if !id.is_empty() {
        page.set(REQUEST_ID_HEADER.as_bytes(), id.as_bytes());
    }
    page
}

fn bad_path_verdict(source: &[u8]) -> Verdict {
    Verdict {
        action: "block".into(),
        categories: vec![BAD_PATH_ENCODING_CATEGORY.into()],
        match_detail: BAD_PATH_ENCODING_REASON.into(),
        analyze_method: POLICY.into(),
        match_source: source.to_vec(),
        ..Default::default()
    }
}

/// IP reputation gate. Hits the gate does not answer are recorded on the request's own decision
/// after analysis.
pub(super) fn ip_reputation(c: &Call) -> ControlFlow<OutboundResponse, IpRepNotes> {
    let mut notes = IpRepNotes::default();
    let (Some(iprep), Some(ch)) = (&c.shared.ip_rep, c.challenge()) else {
        return ControlFlow::Continue(notes);
    };
    if !ch.ip_rep_enabled {
        return ControlFlow::Continue(notes);
    }
    let hit: Option<(&[u8], bool)> = match iprep.check(c.remote.as_bytes()) {
        ReputationLevel::Block => Some((b"iprep_level1", ch.ip_rep_block_level1)),
        ReputationLevel::Challenge => Some((b"iprep_level2", ch.ip_rep_block_level2)),
        ReputationLevel::Clean => None,
    };
    let Some((detail, blocks)) = hit else {
        return ControlFlow::Continue(notes);
    };
    if blocks && c.mode == "block" {
        let mut page = respond_ip_reputation_block(Some(ch), c.remote.as_bytes());
        let id = c.bot.stamp(&mut page.body);
        if !id.is_empty() {
            page.headers.push((REQUEST_ID_HEADER, id.into_bytes()));
        }
        c.emit_gate_event(
            "block",
            &["IPReputation"],
            detail,
            c.blocked_method(),
            c.blocked_source(),
            page.status,
        );
        return ControlFlow::Break(OutboundResponse::from_page(page));
    }
    if blocks {
        notes.would_block = detail.to_vec();
    } else if c.mode == "block" && ch.enabled {
        notes.force_challenge = true;
    } else if c.mode == "block" {
        notes.unchallenged = note(detail, b"challenge_off");
    } else {
        notes.unchallenged = note(detail, b"monitor_mode");
    }
    ControlFlow::Continue(notes)
}

/// The category of a challenge for a client that names a search engine crawler and is outside its
/// published addresses. The control plane counts it.
const CRAWLER_ADDRESS: &str = "CrawlerAddress";

/// Bot challenge gate (skipped only for a handshake this route takes over).
pub(super) fn bot_challenge(c: &Call, force_challenge: bool) -> Option<OutboundResponse> {
    // A request the score refuses gets the block page, not the check.
    if c.ws || (c.mode == "block" && c.bot.refusal().is_some()) {
        return None;
    }
    note_unchallenged_behind_proxy(c);
    let reason = if force_challenge {
        ChallengeReason::IpReputation
    } else {
        ChallengeReason::BotGate
    };
    let page = ask_check(c, reason, false)?;
    let (detail, cats) = check_marks(reason, &page);
    c.emit_gate_event("challenge", cats, detail, &c.req.method, b"", page.status);
    Some(OutboundResponse::from_page(page))
}

/// Logged once for an app.
pub(super) fn note_real_ip_disagrees(c: &Call) {
    if !real_ip_disagrees(c.peer, &c.req.lines, &c.route.proxy_config, c.remote) {
        return;
    }
    let mut said = c
        .shared
        .real_ip_disagreed
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if said.insert(c.route.app_id.clone()) {
        tracing::warn!(
            "[client ip] app {:?}: X-Forwarded-For and X-Real-IP name different clients. X-Forwarded-For is used, here {}. A proxy in front that sets only X-Real-IP must set or remove X-Forwarded-For too.",
            c.route.app_id,
            c.remote
        );
    }
}

/// A proxy on a local address that is not trusted makes every client look local, and
/// `allow_local_ips` then challenges nobody. Logged once for an app.
fn note_unchallenged_behind_proxy(c: &Call) {
    let skips_local = c
        .challenge()
        .is_some_and(|s| s.enabled && s.allow_local_ips != Some(false));
    if !skips_local
        || c.route.proxy_config.trust_forwarded
        || !c.local()
        || !c.req.headers.keys().any(|k| is_client_address_header(k))
    {
        return;
    }
    let mut said = c
        .shared
        .unchallenged
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if said.insert(c.route.app_id.clone()) {
        tracing::warn!(
            "[challenge] app {:?}: nobody is challenged. Requests come from {} with forwarded headers and trust_forwarded is off, so every client counts as local. Turn on trust_forwarded and list the proxy in trusted_proxies.",
            c.route.app_id,
            c.remote
        );
    }
}

/// The engine's verdict, with the notes of the body, the invalid path escape and the IP reputation
/// gate merged into what the decision records.
pub(super) fn decide(c: &Call, det: &Detection, bad_path: bool, notes: &IpRepNotes) -> Decision {
    let verdict = &det.verdict;
    let areq = AnalysisRequest {
        method: c.req.method.clone(),
        uri: c.req.request_target.clone(),
        host: c.req.host.clone(),
        remote_address: c.remote.as_bytes().to_vec(),
        user_agent: c.req.user_agent.clone(),
        headers: recorded_headers(c.route, c.req),
        body_size: det.size as i64,
        body_preview_source: det.preview.clone(),
        coverage: crate::decision::event_coverage(verdict),
    };
    let latency = c.started.elapsed();
    let mut v = Verdict {
        action: verdict.action.clone(),
        score: verdict.score,
        categories: verdict.categories.clone(),
        cwe: verdict.cwe.clone(),
        match_detail: verdict.match_detail.clone(),
        analyze_method: verdict.analyze_method.clone(),
        match_source: verdict.match_source.clone(),
        match_exact: verdict.match_source_exact,
        match_value: verdict.match_value.clone(),
        tuning_components: verdict.tuning_components.clone(),
        tuning_engines: verdict.tuning_engines.clone(),
    };
    let mut block_status = verdict.status_code;
    if v.match_detail.is_empty()
        && (verdict.message.starts_with(b"custom_gui_rule:")
            || verdict.message.starts_with(b"custom_script_rule:"))
    {
        v.match_detail = verdict.message.clone();
    }
    if !det.notes.is_empty() && should_attach_notes(&v.action, &v.analyze_method) {
        v.match_detail = note(&v.match_detail, det.notes.join("; ").as_bytes());
    }
    // Monitor mode with an invalid path escape: the would-be rejection, unless the WAF blocks.
    if bad_path && v.action != "block" {
        v = bad_path_verdict(b"path");
        block_status = 400;
    }
    if !notes.would_block.is_empty() {
        merge_would_block(
            &mut v,
            &mut block_status,
            &notes.would_block,
            c.blocked_source(),
        );
    }
    if !notes.unchallenged.is_empty() {
        merge_unchallenged(&mut v, &notes.unchallenged, c.blocked_source());
    }
    Decision {
        request: areq,
        verdict: v,
        latency,
        block_status,
    }
}

/// Appends note `n` to the match `detail`.
fn note(detail: &[u8], n: &[u8]) -> Vec<u8> {
    join_note(detail, n)
}

fn add_ip_reputation_category(v: &mut Verdict) {
    if !v.categories.iter().any(|c| c == "IPReputation") {
        v.categories.push("IPReputation".into());
    }
}

/// A listed client the app only monitors: the list's block is the decision, unless the engine
/// blocks too.
fn merge_would_block(v: &mut Verdict, block_status: &mut i64, would_block: &[u8], source: &[u8]) {
    if v.action == "block" {
        add_ip_reputation_category(v);
        v.match_detail = note(&v.match_detail, would_block);
    } else {
        *v = Verdict {
            action: "block".into(),
            categories: vec!["IPReputation".into()],
            match_detail: would_block.to_vec(),
            analyze_method: "challenge_gate".into(),
            match_source: source.to_vec(),
            ..Default::default()
        };
        *block_status = 403;
    }
}

/// A listed client that gets no challenge: an allow is logged, any other action carries the note.
fn merge_unchallenged(v: &mut Verdict, unchallenged: &[u8], source: &[u8]) {
    if v.action == "allow" {
        *v = Verdict {
            action: "log".into(),
            categories: vec!["IPReputation".into()],
            match_detail: unchallenged.to_vec(),
            analyze_method: "challenge_gate".into(),
            match_source: source.to_vec(),
            ..Default::default()
        };
    } else {
        add_ip_reputation_category(v);
        v.match_detail = note(&v.match_detail, unchallenged);
    }
}

/// The check a monitoring app would have shown: an allow is logged, any other action carries the
/// note.
pub(super) fn note_would_check(v: &mut Verdict, crawler_refused: bool, source: &[u8]) {
    let detail = b"bot_challenge";
    if v.action == "allow" {
        *v = Verdict {
            action: "log".into(),
            match_detail: note(detail, b"monitor_mode"),
            analyze_method: "challenge_gate".into(),
            match_source: source.to_vec(),
            ..Default::default()
        };
    } else {
        v.match_detail = note(&v.match_detail, &note(detail, b"monitor_mode"));
    }
    let extra = crawler_refused.then_some(CRAWLER_ADDRESS);
    for category in ["BotChallenge"].into_iter().chain(extra) {
        if !v.categories.iter().any(|c| c == category) {
            v.categories.push(category.into());
        }
    }
}

/// The block page of a block in block mode.
pub(super) fn block_response(
    c: &Call,
    dec: &mut Decision,
    verdict: &AnalysisResult,
) -> OutboundResponse {
    let cats: Vec<&[u8]> = verdict.categories.iter().map(|c| c.as_bytes()).collect();
    let method = verdict.analyze_method.as_bytes();
    let br = if c.route.proxy_config.block_details_off {
        render_block_response_without_details(method, &verdict.message, c.challenge())
    } else {
        render_block_response(
            verdict.score,
            &cats,
            method,
            &verdict.match_detail,
            verdict.cwe.as_bytes(),
            &verdict.message,
            c.challenge(),
        )
    };
    if !c.blocked_source().is_empty() {
        // A WebSocket upgrade denied before the relay: identify it as the handshake.
        dec.request.method = c.blocked_method().to_vec();
        dec.verdict.match_source = c.blocked_source().to_vec();
        dec.verdict.match_exact = false;
        dec.verdict.match_value = None;
    }
    let status = status_for_block(dec.block_status);
    let page = block_page(c, status, br.content_type, br.body);
    c.record(dec, status);
    page
}

/// A request whose field a `refuse_on_failure` rule could not encrypt: refused in block mode,
/// else only noted in what is recorded. The record holds nothing of the body.
pub(super) fn field_not_encrypted(
    c: &Call,
    dec: &mut Decision,
    field: &str,
) -> Option<OutboundResponse> {
    const CATEGORY: &str = "FieldEncryption";
    let detail = format!("field {field:?} could not be encrypted");
    dec.request.body_preview_source = None;
    dec.verdict.categories.push(CATEGORY.into());
    dec.verdict.match_detail = note(&dec.verdict.match_detail, detail.as_bytes());
    dec.verdict.match_value = None;
    if c.mode != "block" {
        dec.verdict.action = "monitor".into();
        return None;
    }
    dec.verdict.action = "block".into();
    dec.verdict.analyze_method = POLICY.into();
    let verdict = AnalysisResult {
        action: "block".into(),
        categories: vec![CATEGORY.into()],
        analyze_method: POLICY.into(),
        message: b"The request body could not be encrypted".to_vec(),
        ..Default::default()
    };
    Some(block_response(c, dec, &verdict))
}

/// The block page of a request the score refuses only once the application has answered it with
/// a page. `dec` is what the request would have been recorded with.
pub(super) fn refuse_answer(c: &Call, dec: &Decision) -> Option<OutboundResponse> {
    if c.mode != "block" || dec.verdict.action == "block" {
        return None;
    }
    let mut verdict = AnalysisResult::default();
    c.bot.apply_refusal(&mut verdict);
    if verdict.action != "block" {
        return None;
    }
    report_refusal(c, &verdict);
    let mut refused = Decision {
        request: dec.request.clone(),
        verdict: Verdict {
            action: verdict.action.clone(),
            score: verdict.score,
            categories: verdict.categories.clone(),
            match_detail: verdict.match_detail.clone(),
            analyze_method: verdict.analyze_method.clone(),
            ..Default::default()
        },
        latency: dec.latency,
        block_status: 0,
    };
    Some(block_response(c, &mut refused, &verdict))
}

/// Sends the webhook what it hears of a request the score refuses before it is sent on: such a
/// verdict carries nothing of the body or the headers.
fn report_refusal(c: &Call, verdict: &AnalysisResult) {
    let Some(siem) = &c.route.analysis.siem else {
        return;
    };
    let user_agent = if c.req.user_agent.is_empty() {
        first_header_value(&c.req.headers, b"User-Agent")
    } else {
        &c.req.user_agent
    };
    let request = IncomingRequest {
        method: c.req.method.clone(),
        uri: c.req.request_target.clone(),
        host: c.req.host.clone(),
        remote_address: c.remote.as_bytes().to_vec(),
        user_agent: user_agent.to_vec(),
        ..Default::default()
    };
    crate::siem::send_verdict(siem.as_ref(), &request, verdict);
}

/// A custom rule's "challenge": served in block mode through the interactive gate, which skips
/// the on_bot_detect trigger for it.
pub(super) fn rule_challenge(c: &Call, dec: &mut Decision) -> Option<OutboundResponse> {
    if c.mode != "block" {
        return None;
    }
    let page = ask_check(c, ChallengeReason::CustomRule, false)?;
    if page.crawler_address_refused {
        dec.verdict.categories.push(CRAWLER_ADDRESS.into());
    }
    c.record(dec, page.status);
    Some(OutboundResponse::from_page(page))
}

/// A custom rule's challenge that is not served: the pipeline's own fallback verdict applies.
pub(super) fn challenge_fallback(
    dec: &mut Decision,
    verdict: &AnalysisResult,
    unchallenged: &[u8],
) {
    dec.verdict.action = if verdict.challenge_fallback == "log" {
        "log".into()
    } else {
        "allow".into()
    };
    if !unchallenged.is_empty() && dec.verdict.action == "allow" {
        dec.verdict.action = "log".into();
    }
}
