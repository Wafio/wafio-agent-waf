//! What can answer a request before the application sees it: the challenge verify endpoint, an
//! invalid path escape, the IP reputation lists and the bot challenge. Then the decision the
//! engine's verdict and those gates make together, the block page and the challenge of a custom
//! rule.

use std::ops::ControlFlow;
use std::sync::Arc;

use wafio_agent_io::client_ip::is_direct_local_client;
use wafio_agent_pages::block_response::{render_block_response, status_for_block};
use wafio_agent_pages::challenge::VERIFY_ENDPOINT_PATH;
use wafio_agent_pages::challenge_handler::{
    CaptchaVerifier, ChallengeReason, ChallengeRequest, PageResponse, challenge_if_required,
    process_verify_request, respond_ip_reputation_block,
};
use wafio_agent_pages::challenge_verify_limit::{verify_limited_response, verify_post_allowed};
use wafio_agent_pages::iprep::ReputationLevel;
use wafio_bodyinspect::{join_note, should_attach_notes};
use wafio_domain::AnalysisResult;
use wafio_domain::ip_address::IpAddress;

use super::{Call, Decision, Detection};
use crate::config::{AppAnalysisSetup, Route};
use crate::decision::{AnalysisRequest, Verdict, emit_decision_event, now_unix};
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
    let page = challenge_verify(shared, exec.clone(), &route.app_id, req, body, peer, remote).await;
    OutboundResponse::from_page(page)
}

/// `scope` is the route's app ID, passed to both the challenge gate and the verify endpoint:
/// every challenge token and cookie is bound to it.
fn challenge_request<'a>(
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
        local_socket_client: local,
        submitted_body: post_body,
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
    exec: Arc<AppAnalysisSetup>,
    app_id: &str,
    req: &InboundRequest,
    body: Vec<u8>,
    peer: &IpAddress,
    remote: &str,
) -> PageResponse {
    let local = is_direct_local_client(peer, remote);
    let (captcha, req, remote, app_id) = (
        shared.captcha.clone(),
        req.clone(),
        remote.to_string(),
        app_id.to_string(),
    );
    tokio::task::spawn_blocking(move || {
        let cap: &dyn CaptchaVerifier = match captcha.as_deref() {
            Some(c) => c,
            None => &NoCaptcha,
        };
        process_verify_request(
            &challenge_request(&req, &app_id, local, &body),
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
        headers: c.req.headers.clone(),
        body_size: body_len as i64,
        ..Default::default()
    };
    let br = render_block_response(
        0,
        &[BAD_PATH_ENCODING_CATEGORY.as_bytes()],
        POLICY.as_bytes(),
        BAD_PATH_ENCODING_REASON.as_bytes(),
        b"",
        b"Invalid percent-encoding in request path",
        c.challenge(),
    );
    let source = if c.blocked_source().is_empty() {
        &b"path"[..]
    } else {
        c.blocked_source()
    };
    emit_decision_event(
        &c.shared.decisions,
        &c.route.app_id,
        c.mode,
        &areq,
        &bad_path_verdict(source),
        c.started.elapsed(),
        400,
    );
    OutboundResponse::with(400, br.content_type, br.body)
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
        let page = respond_ip_reputation_block(Some(ch), c.peer.to_string().as_bytes());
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

/// Bot challenge gate (skipped only for a handshake this route takes over).
pub(super) fn bot_challenge(c: &Call, force_challenge: bool) -> Option<OutboundResponse> {
    if c.ws {
        return None;
    }
    let page = challenge_if_required(
        &challenge_request(c.req, &c.route.app_id, c.local(), b""),
        c.challenge(),
        c.remote.as_bytes(),
        if force_challenge {
            ChallengeReason::IpReputation
        } else {
            ChallengeReason::BotGate
        },
        c.shared.good_bots.as_deref(),
        now_unix(),
    )?;
    let (detail, cats): (&[u8], &[&str]) = if force_challenge {
        (b"iprep_challenge", &["BotChallenge", "IPReputation"])
    } else {
        (b"bot_challenge", &["BotChallenge"])
    };
    c.emit_gate_event("challenge", cats, detail, &c.req.method, b"", page.status);
    Some(OutboundResponse::from_page(page))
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
        headers: c.req.headers.clone(),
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

/// The block page of a block in block mode.
pub(super) fn block_response(
    c: &Call,
    dec: &mut Decision,
    verdict: &AnalysisResult,
) -> OutboundResponse {
    let cats: Vec<&[u8]> = verdict.categories.iter().map(|c| c.as_bytes()).collect();
    let br = render_block_response(
        verdict.score,
        &cats,
        verdict.analyze_method.as_bytes(),
        &verdict.match_detail,
        verdict.cwe.as_bytes(),
        &verdict.message,
        c.challenge(),
    );
    if !c.blocked_source().is_empty() {
        // A WebSocket upgrade denied before the relay: identify it as the handshake.
        dec.request.method = c.blocked_method().to_vec();
        dec.verdict.match_source = c.blocked_source().to_vec();
        dec.verdict.match_exact = false;
        dec.verdict.match_value = None;
    }
    let status = status_for_block(dec.block_status);
    c.record(dec, status);
    OutboundResponse::with(status, br.content_type, br.body)
}

/// A custom rule's "challenge": served in block mode through the interactive gate, which skips
/// the on_bot_detect trigger for it.
pub(super) fn rule_challenge(c: &Call, dec: &Decision) -> Option<OutboundResponse> {
    if c.mode != "block" {
        return None;
    }
    let page = challenge_if_required(
        &challenge_request(c.req, &c.route.app_id, c.local(), b""),
        c.challenge(),
        c.remote.as_bytes(),
        ChallengeReason::CustomRule,
        c.shared.good_bots.as_deref(),
        now_unix(),
    )?;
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
