//! A request the verdict lets through: the redirect to the main host, the response cache, the
//! app's folder of static files and the application itself.

use std::ops::ControlFlow;

use wafio_agent_io::client_ip::outgoing_forwarded_for;
use wafio_agent_io::fastcgi_client::cgi_header_param;
use wafio_agent_pages::field_paths::{self as fp, RequestFieldRule};
use wafio_domain::AnalysisResult;
use wafio_domain::ip_address::IpAddress;

use super::{Call, Decision, Done, answer};
use crate::cache::{self, Label, Plan};
use crate::compress;
use crate::config::{Route, Target};
use crate::decision::emit_upstream_error_event;
use crate::fastcgi::{FcgiScript, forward_fcgi};
use crate::proxy::Shared;
use crate::redirect::{upstream_target, without_prefix};
use crate::request::InboundRequest;
use crate::response::OutboundResponse;
use crate::spool::Payload;
use crate::upstream::{Forwarded, Streamed};
use crate::websocket::Hook;

const UPSTREAM_UNAVAILABLE: &str = r#"{"error":"upstream unavailable"}"#;

/// A WebSocket handshake the route takes over: the hook decides, with the merged verdict.
pub(super) fn websocket(c: &Call, dec: &Decision, verdict: &AnalysisResult) -> Done {
    let mut wsv = verdict.clone();
    (wsv.score, wsv.categories, wsv.cwe, wsv.match_detail) = (
        dec.verdict.score,
        dec.verdict.categories.clone(),
        dec.verdict.cwe.clone(),
        dec.verdict.match_detail.clone(),
    );
    match crate::websocket::hook(
        c.shared,
        c.route,
        c.req,
        c.peer,
        c.remote,
        &dec.verdict.action,
        &wsv,
    ) {
        Hook::Respond(r) => Done::Respond(r),
        Hook::Takeover(plan) => Done::Upgrade(plan),
    }
}

/// Another host name of the app is sent to its main host, after the verdict and the WebSocket
/// takeover: a block is never redirected, and an upgrade request goes upstream untouched.
pub(super) fn main_host_redirect(c: &Call, dec: &Decision) -> Option<OutboundResponse> {
    if dec.verdict.action == "block" || c.req.has_upgrade() {
        return None;
    }
    let r = c.route.main_host.as_ref().and_then(|m| m.answer(c.req))?;
    c.record(dec, r.status);
    Some(r)
}

/// The response cache, after the verdict: only an `allow` reads or fills it. A fresh copy is the
/// answer, with the response header rules of the app applied as they are to every answer.
pub(super) async fn enter_cache(
    c: &Call<'_>,
    dec: &Decision,
    plan: &Plan,
) -> ControlFlow<OutboundResponse, cache::Pending> {
    let Plan::Lookup(ask) = plan else {
        return ControlFlow::Continue(cache::Pending::default());
    };
    match cache::enter(&c.cache_context(), ask).await {
        cache::Entered::Answer(copy, label) => {
            let hit = from_copy(c.route, *copy, label);
            c.record(dec, hit.status);
            ControlFlow::Break(hit)
        }
        cache::Entered::Go(pending) => ControlFlow::Continue(pending),
    }
}

/// The app's folder of files answers `GET` and `HEAD` for a file it holds, after the verdict. A
/// request that asks for an upgrade is the application's, and so is a path with a backend of its
/// own. What the folder sends is not from the cache, and no cache counter has it (`tag_static`).
/// The response header rules apply as they do to every answer, the folder's stored copies
/// included: they are made without them.
pub(super) async fn static_files(c: &Call<'_>, dec: &Decision, plan: &Plan) -> Option<Done> {
    let folder = c.route.static_files.as_ref()?;
    if c.req.has_upgrade() || c.route.path_backend(&c.req.forward_path).is_some() {
        return None;
    }
    let mut done = crate::static_files::serve(c.shared, c.route, folder, c.req).await?;
    let status = match &mut done {
        Done::Respond(r) => {
            crate::upstream::apply_response_header_rules(c.route, r);
            if plan.label().is_some() {
                cache::tag_static(r);
            }
            r.status
        }
        Done::File(f) => {
            crate::upstream::apply_response_header_rules(c.route, &mut f.head);
            if plan.label().is_some() {
                cache::tag_static(&mut f.head);
            }
            f.head.status
        }
        Done::Stream(s) => s.head.status,
        Done::Upgrade(_) => 101,
    };
    c.record(dec, status);
    Some(done)
}

/// The request is the application's. The one that may fill takes its turn for the key, and the
/// others wait for it; a copy that comes in meanwhile is the answer.
pub(super) async fn take_turn(
    c: &Call<'_>,
    dec: &Decision,
    plan: &Plan,
    pending: &mut cache::Pending,
) -> Option<OutboundResponse> {
    let Plan::Lookup(ask) = plan else {
        return None;
    };
    let (copy, label) = cache::take_turn(&c.cache_context(), ask, pending).await?;
    let hit = from_copy(c.route, *copy, label);
    c.record(dec, hit.status);
    Some(hit)
}

/// The body the application receives, with the encrypt rules applied, and the content type they
/// changed it to (`None` when it stays the visitor's).
pub(super) fn upstream_body(
    body: Vec<u8>,
    raw_ct: &[u8],
    ct_cat: &str,
    field_rules: &[RequestFieldRule],
) -> (Vec<u8>, Option<Vec<u8>>) {
    let encrypt = fp::filter_encrypt_rules(field_rules);
    if encrypt.is_empty() || body.is_empty() {
        return (body, None);
    }
    let (enc, enc_ct) = fp::transform_request_body(&body, raw_ct, ct_cat, &encrypt);
    let changed = enc_ct != raw_ct && !enc_ct.is_empty();
    (enc, changed.then_some(enc_ct))
}

/// Allow (or monitor-mode block): the request goes to the application, and what it answers is the
/// response.
pub(super) async fn forward(
    c: &Call<'_>,
    dec: &Decision,
    plan: &Plan,
    mut pending: cache::Pending,
    body: &Payload,
    ct_override: Option<&[u8]>,
) -> pingora::Result<Done> {
    let result = send_upstream(
        c.shared,
        c.route,
        c.req,
        c.peer,
        c.remote,
        body,
        ct_override,
        pending.validator(),
        // An answer that may be kept gets the header rules after its copy is made, so a change to
        // the rules reaches the copy at once. A path that rewrites the body is never kept.
        plan.fills(),
    )
    .await;
    // The application cannot answer and a copy may stand in for it, whether its error comes whole
    // or in pieces: a stream is dropped unread.
    if let Ok(forwarded) = &result
        && let Some(stale) = stale_for_failure(c, dec, &pending, forwarded)
    {
        return answer(stale);
    }
    match result {
        Ok(Forwarded::Whole(resp)) => answer(whole_answer(c, dec, plan, &mut pending, resp).await),
        Ok(Forwarded::Stream(s)) => Ok(streamed_answer(c, dec, plan, s).await),
        Err((kind, e)) => answer(failed_answer(c, dec, plan, &pending, kind, &e)),
    }
}

fn stale_for_failure(
    c: &Call<'_>,
    dec: &Decision,
    pending: &cache::Pending,
    forwarded: &Forwarded,
) -> Option<OutboundResponse> {
    let status = match forwarded {
        Forwarded::Whole(r) => r.status,
        Forwarded::Stream(s) => s.head.status,
    };
    if !cache::is_failure(status) {
        return None;
    }
    let copy = cache::on_error(&c.cache_context(), pending)?;
    tracing::warn!(
        "[inline-proxy] app={} {} answered {status}: a stored copy is sent",
        c.route.app_id,
        c.route.backend(&c.req.forward_path).upstream
    );
    let stale = from_copy(c.route, copy, Label::Stale);
    c.record(dec, stale.status);
    Some(stale)
}

async fn whole_answer(
    c: &Call<'_>,
    dec: &Decision,
    plan: &Plan,
    pending: &mut cache::Pending,
    mut resp: OutboundResponse,
) -> OutboundResponse {
    // The application confirmed the copy it was asked about.
    if resp.status == 304
        && let Plan::Lookup(ask) = plan
        && let Some(copy) = cache::revalidated(&c.cache_context(), ask, pending, &resp)
    {
        let kept = from_copy(
            c.route,
            cache::answer_of(&c.cache_context(), copy),
            Label::Miss,
        );
        c.record(dec, kept.status);
        return kept;
    }
    if let Some(spec) = &c.route.compression {
        let stats = c.shared.edge.app(&c.route.app_id);
        compress::apply(&stats, spec, c.req, &c.route.session, &mut resp).await;
    }
    if let Plan::Lookup(ask) = plan
        && plan.fills()
    {
        cache::fill(c.shared, c.route, ask, c.req, &resp, pending.take_guard());
        crate::upstream::apply_response_header_rules(c.route, &mut resp);
        // The visitor's own condition did not go to the application.
        if let Some(held) = cache::if_held(c.req, &resp) {
            resp = held;
        }
    }
    cache::drop_copies(c.shared, c.route, c.req, c.peer, resp.status).await;
    if let Some(label) = plan.label() {
        cache::tag(c.route, &mut resp, label);
    }
    c.record(dec, resp.status);
    resp
}

async fn streamed_answer(c: &Call<'_>, dec: &Decision, plan: &Plan, mut s: Box<Streamed>) -> Done {
    if c.route.compression.is_some() {
        compress::note_streamed(
            &c.shared.edge.app(&c.route.app_id),
            c.req,
            &c.route.session,
            &s.head,
        );
    }
    if let Plan::Lookup(ask) = plan {
        cache::note_streamed(c.route, ask);
    }
    cache::drop_copies(c.shared, c.route, c.req, c.peer, s.head.status).await;
    if let Some(label) = plan.label() {
        cache::tag(c.route, &mut s.head, label);
    }
    c.record(dec, s.head.status);
    Done::Stream(s)
}

fn failed_answer(
    c: &Call<'_>,
    dec: &Decision,
    plan: &Plan,
    pending: &cache::Pending,
    kind: &str,
    error: &str,
) -> OutboundResponse {
    tracing::warn!(
        "[inline-proxy] app={} {kind}{} error: {error}",
        c.route.app_id,
        c.route.backend(&c.req.forward_path).upstream
    );
    if let Some(copy) = cache::on_error(&c.cache_context(), pending) {
        let stale = from_copy(c.route, copy, Label::Stale);
        c.record(dec, stale.status);
        return stale;
    }
    emit_upstream_error_event(
        &c.shared.decisions,
        &c.route.app_id,
        c.mode,
        &dec.request,
        dec.latency,
    );
    let mut resp = OutboundResponse::with(502, "application/json", UPSTREAM_UNAVAILABLE);
    if let Some(label) = plan.label() {
        cache::tag(c.route, &mut resp, label);
    }
    resp
}

/// An answer made from a stored copy: the response header rules of the app apply as they do to
/// every answer, then `X-Cache` says what the cache did.
fn from_copy(route: &Route, mut resp: OutboundResponse, label: Label) -> OutboundResponse {
    crate::upstream::apply_response_header_rules(route, &mut resp);
    cache::tag(route, &mut resp, label);
    resp
}

/// Sends the request to the application of the route and returns what it answered. `validator`
/// makes it the question of the response cache (the stored copy's validators in place of the
/// visitor's conditions). `keep_copy` says the answer may be kept: it is asked with no condition
/// of the visitor's, whose `304` or `412` would be no answer to keep, and with the one coding the
/// copy is made in (`Accept-Encoding`), so that an application that compresses by itself answers
/// in it. It is left without the response header rules, which run after the copy is made. The
/// error is what the log says: how the request failed, and why.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn send_upstream(
    shared: &Shared,
    route: &Route,
    req: &InboundRequest,
    peer: &IpAddress,
    remote: &str,
    fbody: &Payload,
    ct_override: Option<&[u8]>,
    validator: Option<&cache::Validator>,
    keep_copy: bool,
) -> Result<Forwarded, (&'static str, String)> {
    let validator = validator.or_else(|| keep_copy.then_some(&cache::NO_CONDITIONS));
    let target = upstream_target(route, req);
    let backend = route.backend(&req.forward_path);
    match &backend.target {
        Target::Fcgi(pool) => {
            let mut hm = req.headers.clone();
            if let Some(ct) = ct_override {
                hm.insert(b"Content-Type".to_vec(), vec![ct.to_vec()]);
            }
            // PHP sees the client headers an HTTP upstream does. Every spelling of a CGI param the
            // agent writes (`X_Forwarded_For`, `X-Real_IP`) goes too: PHP-FPM keeps the last of a
            // repeated param. With the cache on, an untrusted peer's headers outside the key are
            // not sent on. `X-Forwarded-Proto` is a trusted proxy's own word, or from any other
            // peer the scheme the key reads: no third kind of answer.
            let drop_unkeyed = cache::drops_unkeyed_inputs(route, peer);
            // The host is the agent's word too, from every peer: a trusted proxy that passes the
            // client's `X-Forwarded-Host` on would make the application write it into its links,
            // and the key does not hold it.
            let cache_on = route.cache_active().is_some();
            hm.retain(|k, _| {
                if crate::cache::forwarded_proto(k)
                    || (drop_unkeyed && crate::cache::unkeyed_input(k))
                {
                    return false;
                }
                if cache_on && crate::cache::forwarded_host(k) {
                    return false;
                }
                !matches!(
                    cgi_header_param(k).as_slice(),
                    b"HTTP_X_REAL_IP" | b"HTTP_X_FORWARDED_FOR" | b"HTTP_X_FORWARDED_PROTO"
                )
            });
            if let Some(scheme) = cache::forwarded_scheme(req, cache::trusts(route, peer)) {
                hm.insert(b"X-Forwarded-Proto".to_vec(), vec![scheme.to_vec()]);
            }
            if cache_on {
                hm.insert(b"X-Forwarded-Host".to_vec(), vec![req.host.clone()]);
            }
            hm.insert(b"X-Real-IP".to_vec(), vec![remote.as_bytes().to_vec()]);
            hm.insert(
                b"X-Forwarded-For".to_vec(),
                vec![outgoing_forwarded_for(
                    peer,
                    &req.lines,
                    &route.proxy_config,
                )],
            );
            if keep_copy {
                hm.retain(|k, _| cgi_header_param(k) != b"HTTP_ACCEPT_ENCODING");
                hm.insert(
                    b"Accept-Encoding".to_vec(),
                    vec![cache::upstream_encoding(route, req).to_vec()],
                );
            }
            if let Some(v) = validator {
                v.apply_map(&mut hm);
            }
            let script = match &req.fcgi_script {
                Some(FcgiScript::Index(script)) => Some(without_prefix(&backend.strip, script)),
                _ => None,
            };
            let answered = if req.fcgi_script == Some(FcgiScript::AddSlash) {
                Ok(crate::static_files::add_slash(req))
            } else {
                forward_fcgi(
                    pool,
                    &req.method,
                    &target,
                    script,
                    &req.host,
                    remote,
                    &hm,
                    fbody,
                )
                .await
            };
            answered
                .map(|mut r| {
                    if !keep_copy {
                        crate::upstream::apply_response_rules(
                            route,
                            &req.forward_path,
                            &req.request_target,
                            &mut r,
                        );
                    }
                    Forwarded::Whole(r)
                })
                .map_err(|e| ("fastcgi ", e))
        }
        Target::Http(t) => {
            let mut head = crate::upstream::upstream_request(
                route,
                t,
                req,
                &target,
                peer,
                remote,
                fbody.len(),
                ct_override,
            )
            .map_err(|e| ("", e.to_string()))?;
            if keep_copy {
                // The value is one of three fixed tokens, which http never refuses.
                let _ = head.insert_header("Accept-Encoding", cache::upstream_encoding(route, req));
            }
            if let Some(v) = validator {
                v.apply_http(&mut head);
            }
            let rewrites = crate::upstream::rewrites_response_body(route, &req.forward_path);
            crate::upstream::forward_http(shared, route, t, head, fbody, !rewrites)
                .await
                .map(|f| match f {
                    Forwarded::Whole(r) if keep_copy => Forwarded::Whole(r),
                    Forwarded::Whole(mut r) => {
                        crate::upstream::apply_response_rules(
                            route,
                            &req.forward_path,
                            &req.request_target,
                            &mut r,
                        );
                        Forwarded::Whole(r)
                    }
                    Forwarded::Stream(mut s) => {
                        crate::upstream::apply_response_header_rules(route, &mut s.head);
                        Forwarded::Stream(s)
                    }
                })
                .map_err(|e| ("", e))
        }
    }
}
