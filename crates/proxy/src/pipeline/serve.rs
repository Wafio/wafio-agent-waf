//! A request the verdict lets through: the redirect to the main host, the response cache, the
//! app's folder of static files and the application itself.

use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use wafio_agent_io::client_ip::{is_client_address_header, outgoing_forwarded_for};
use wafio_agent_io::fastcgi_client::cgi_header_param;
use wafio_agent_pages::field_paths::{self as fp, RequestFieldRule};
use wafio_domain::AnalysisResult;
use wafio_domain::ip_address::IpAddress;

use super::score::{LateLogin, login_result};
use super::{Call, Decision, Done, answer, gate};
use crate::cache::{self, Label, Plan};
use crate::compress;
use crate::config::{Route, Target};
use crate::decision::upstream_error_event;
use crate::fastcgi::{FcgiScript, forward_fcgi};
use crate::proxy::Shared;
use crate::redirect::{upstream_target, without_prefix};
use crate::reply_spool::Reply;
use crate::request::{InboundRequest, title_case_header_key};
use crate::response::OutboundResponse;
use crate::spool::{Payload, Spool};
use crate::upstream::{Forwarded, Streamed};
use crate::websocket::Hook;

/// How long the rest of a login page is still read once its visitor is gone.
const LOGIN_READ_ON: Duration = Duration::from_secs(5);

const UPSTREAM_UNAVAILABLE: &str = r#"{"error":"upstream unavailable"}"#;

/// What the application answered.
pub(crate) enum Answered {
    Whole(OutboundResponse),
    Stream(Arriving),
}

/// A response whose head is read and whose body is still on its way from the application.
pub(crate) enum Arriving {
    Http(Box<Streamed>),
    /// Read as the application writes it, whether or not the client takes it.
    Reply(Box<OutboundResponse>, Reply),
    /// One of the two, whose body also says what came of a login.
    Login(Box<LateLogin>, Box<Arriving>),
}

impl Arriving {
    pub fn head(&self) -> &OutboundResponse {
        match self {
            Arriving::Http(s) => &s.head,
            Arriving::Reply(head, _) => head,
            Arriving::Login(_, rest) => rest.head(),
        }
    }

    pub fn head_mut(&mut self) -> &mut OutboundResponse {
        match self {
            Arriving::Http(s) => &mut s.head,
            Arriving::Reply(head, _) => head,
            Arriving::Login(_, rest) => rest.head_mut(),
        }
    }

    pub fn is_reply(&self) -> bool {
        match self {
            Arriving::Http(_) => false,
            Arriving::Reply(..) => true,
            Arriving::Login(_, rest) => rest.is_reply(),
        }
    }

    /// Whether the body ends where the length in the head says, so that the client's connection
    /// can be used again. A long HTTP answer with a length closes it.
    pub fn exact_length(&self) -> bool {
        match self {
            Arriving::Http(s) => s.no_room,
            Arriving::Reply(_, body) => body.length().is_some(),
            Arriving::Login(_, rest) => rest.exact_length(),
        }
    }

    /// Whether the rest can be read before the client takes it: an HTTP answer with a length that is
    /// no more than the longest one held whole.
    pub fn can_read_ahead(&self) -> bool {
        match self {
            Arriving::Http(s) => {
                (1..=crate::upstream::WHOLE_BODY_MAX as u64).contains(&s.length)
                    && !crate::maintenance::is_event_stream(s.head.content_type())
            }
            Arriving::Reply(..) => false,
            Arriving::Login(_, rest) => rest.can_read_ahead(),
        }
    }

    /// Whether this is an answer that is held whole when there is room.
    pub fn had_no_room(&self) -> bool {
        match self {
            Arriving::Http(s) => s.no_room,
            Arriving::Reply(..) => false,
            Arriving::Login(_, rest) => rest.had_no_room(),
        }
    }

    /// Reads the rest of an HTTP answer as the application writes it, so that its connection does
    /// not wait for the client.
    pub fn read_ahead(self, spool: &Arc<Spool>, shared: &Arc<Shared>) -> Arriving {
        match self {
            Arriving::Http(mut s) => {
                let head = Box::new(std::mem::take(&mut s.head));
                Arriving::Reply(head, Reply::of_http(spool, s, shared))
            }
            Arriving::Login(login, rest) => {
                Arriving::Login(login, Box::new(rest.read_ahead(spool, shared)))
            }
            reply @ Arriving::Reply(..) => reply,
        }
    }

    /// Whether the answer holds a connection to the application and no other is free.
    pub fn holds_the_last(&self) -> bool {
        match self {
            Arriving::Http(s) => s.no_other_slot(),
            Arriving::Reply(_, body) => body.holds_the_last(),
            Arriving::Login(_, rest) => rest.holds_the_last(),
        }
    }

    /// Whether a client that does not take the answer keeps room that others need.
    pub fn holds_room(&self) -> bool {
        match self {
            Arriving::Http(_) => false,
            Arriving::Reply(_, body) => body.holds_room(),
            Arriving::Login(_, rest) => rest.holds_room(),
        }
    }

    /// The next piece of the body; `None` at its end.
    pub async fn next(&mut self) -> Result<Option<Bytes>, String> {
        match self {
            Arriving::Http(s) => s.next().await.map_err(|e| e.to_string()),
            Arriving::Reply(_, body) => Ok(body.next().await?.map(Bytes::from)),
            Arriving::Login(login, rest) => {
                let next = Box::pin(rest.next()).await;
                match &next {
                    Ok(Some(piece)) => login.take(piece),
                    Ok(None) | Err(_) => login.tell(),
                }
                next
            }
        }
    }

    /// The visitor is gone. The rest of a login page is still read for the score: no more than
    /// the score looks at, and for [`LOGIN_READ_ON`] at the most. Any other answer is dropped.
    ///
    /// The connection's own task reads it, so it keeps the connection's slot of the listener and,
    /// from an HTTP upstream, the backend's `max_conns` slot the answer already held: no more
    /// answers are read at once than could be on their way to visitors.
    pub async fn visitor_left(mut self) {
        let Arriving::Login(login, rest) = &mut self else {
            return;
        };
        let read = async {
            while !login.is_full()
                && let Ok(Some(piece)) = rest.next().await
            {
                login.take(&piece);
            }
        };
        // Dropping the answer then tells the score what was read.
        let _ = tokio::time::timeout(LOGIN_READ_ON, read).await;
    }

    /// Gives back the upstream connection of a body that ended. A FastCGI one went back to its
    /// pool with the end of the reply.
    pub async fn finish(mut self, shared: &Shared) {
        while let Arriving::Login(_, rest) = self {
            self = *rest;
        }
        if let Arriving::Http(s) = self {
            s.finish(shared).await;
        }
    }
}

/// The longest FastCGI reply body that is held whole: what the HTTP path reads whole, and any on a
/// path whose rules rewrite the body (`None`).
fn fcgi_whole_limit(route: &Route, fwd_path: &[u8]) -> Option<usize> {
    (!crate::upstream::rewrites_response_body(route, fwd_path))
        .then(|| crate::upstream::whole_limit(route))
}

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
        Hook::Takeover(plan) => {
            c.bot.sent();
            c.bot.upgraded();
            Done::Upgrade(plan)
        }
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
            if let Some(page) = seen_answer(c, dec, &hit) {
                return ControlFlow::Break(page);
            }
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
        Done::Stream(s) => s.head().status,
        Done::Upgrade(_) => 101,
    };
    let head = match &done {
        Done::Respond(r) => Some(r),
        Done::File(f) => Some(&f.head),
        Done::Stream(s) => Some(s.head()),
        Done::Upgrade(_) => None,
    };
    if let Some(page) = head.and_then(|head| seen_answer(c, dec, head)) {
        return Some(Done::Respond(page));
    }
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
    if let Some(page) = seen_answer(c, dec, &hit) {
        return Some(page);
    }
    c.record(dec, hit.status);
    Some(hit)
}

/// Tells the score what answers the request. A `GET` that got a page may only now count as a bot,
/// or be asked to pass the check: then this returns what goes out in the answer's place.
fn seen_answer(c: &Call<'_>, dec: &Decision, head: &OutboundResponse) -> Option<OutboundResponse> {
    if !c.bot.answered(head) {
        return None;
    }
    gate::refuse_answer(c, dec).or_else(|| gate::check_answer(c, dec))
}

/// The answer to a login post, with what came of the login told to the score. A streamed page
/// goes to the visitor as it comes, and the score hears of the login when the page has ended.
fn login_answer(c: &Call<'_>, answered: Answered) -> Answered {
    match answered {
        Answered::Whole(r) => {
            c.bot
                .login_result(login_result(c.route, c.req, &r, &r.body));
            Answered::Whole(r)
        }
        Answered::Stream(s) => {
            if let Some(late) = c.bot.login_in_body(s.head()) {
                return Answered::Stream(Arriving::Login(Box::new(late), Box::new(s)));
            }
            c.bot
                .login_result(login_result(c.route, c.req, s.head(), &[]));
            Answered::Stream(s)
        }
    }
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
    if let Ok(answered) = &result {
        let head = match answered {
            Answered::Whole(r) => r,
            Answered::Stream(s) => s.head(),
        };
        if let Some(page) = seen_answer(c, dec, head) {
            return answer(page);
        }
    }
    let result = match result {
        Ok(answered) if c.bot.is_login_post() => Ok(login_answer(c, answered)),
        other => other,
    };
    // The application cannot answer and a copy may stand in for it, whether its error comes whole
    // or in pieces: a stream is dropped unread.
    if let Ok(answered) = &result
        && let Some(stale) = stale_for_failure(c, dec, &pending, answered)
    {
        return answer(stale);
    }
    match result {
        Ok(Answered::Whole(resp)) => answer(whole_answer(c, dec, plan, &mut pending, resp).await),
        Ok(Answered::Stream(s)) => Ok(streamed_answer(c, dec, plan, s).await),
        Err((kind, e)) => answer(failed_answer(c, dec, plan, &pending, kind, &e)),
    }
}

fn stale_for_failure(
    c: &Call<'_>,
    dec: &Decision,
    pending: &cache::Pending,
    answered: &Answered,
) -> Option<OutboundResponse> {
    let status = match answered {
        Answered::Whole(r) => r.status,
        Answered::Stream(s) => s.head().status,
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
    Some(sent_copy(c, dec, from_copy(c.route, copy, Label::Stale)))
}

/// A stored copy that answers in the application's place, or what goes out instead of it.
fn sent_copy(c: &Call<'_>, dec: &Decision, copy: OutboundResponse) -> OutboundResponse {
    seen_answer(c, dec, &copy).unwrap_or_else(|| {
        c.record(dec, copy.status);
        copy
    })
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
        return sent_copy(c, dec, kept);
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

async fn streamed_answer(c: &Call<'_>, dec: &Decision, plan: &Plan, mut s: Arriving) -> Done {
    if c.route.compression.is_some() {
        compress::note_streamed(
            &c.shared.edge.app(&c.route.app_id),
            c.req,
            &c.route.session,
            s.head(),
        );
    }
    if let Plan::Lookup(ask) = plan {
        cache::note_streamed(c.route, ask);
    }
    let status = s.head().status;
    cache::drop_copies(c.shared, c.route, c.req, c.peer, status).await;
    if let Some(label) = plan.label() {
        cache::tag(c.route, s.head_mut(), label);
    }
    c.record(dec, status);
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
        return sent_copy(c, dec, from_copy(c.route, copy, Label::Stale));
    }
    c.emit(upstream_error_event(
        &c.route.app_id,
        c.mode,
        &dec.request,
        dec.latency,
    ));
    let mut resp = OutboundResponse::with(502, "application/json", UPSTREAM_UNAVAILABLE);
    if let Some(label) = plan.label() {
        cache::tag(c.route, &mut resp, label);
    }
    // The request is over: without a status the score would go on counting it as open.
    c.bot.answered(&resp);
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
    shared: &Arc<Shared>,
    route: &Route,
    req: &InboundRequest,
    peer: &IpAddress,
    remote: &str,
    fbody: &Payload,
    ct_override: Option<&[u8]>,
    validator: Option<&cache::Validator>,
    keep_copy: bool,
) -> Result<Answered, (&'static str, String)> {
    let validator = validator.or_else(|| keep_copy.then_some(&cache::NO_CONDITIONS));
    let target = upstream_target(route, req);
    let backend = route.backend(&req.forward_path);
    match &backend.target {
        Target::Fcgi(pool) => {
            let mut hm = req.headers.clone();
            if let Some(ct) = ct_override {
                hm.insert(b"Content-Type".to_vec(), vec![ct.to_vec()]);
            }
            // PHP sees the client headers an HTTP upstream does. The client's lines of the
            // forwarding headers the agent writes go in every spelling (`X_Forwarded_For`,
            // `X.Real.IP`): PHP reads them all as one. With the cache on, an untrusted peer's
            // headers outside the key are not sent on.
            let drop_unkeyed = cache::drops_unkeyed_inputs(route, peer);
            // With the cache off, a trusted proxy's `X-Forwarded-Host` stays: the public name it
            // was asked for. With it on, the key does not hold that name.
            let proxys_host = route.cache_active().is_none() && cache::trusts(route, peer);
            hm.retain(|name, _| {
                let k = crate::upstream::dashed(name);
                // `Trailer` is in the headers for the rules; an HTTP upstream is not sent it.
                !(k.eq_ignore_ascii_case(b"Trailer")
                    || is_client_address_header(&k)
                    || (crate::cache::forwarded_host(&k)
                        && !(proxys_host && name.eq_ignore_ascii_case(b"X-Forwarded-Host")))
                    || crate::cache::forwarded_proto(&k)
                    || (drop_unkeyed && crate::cache::unkeyed_input(&k)))
            });
            // `X-Forwarded-Proto` is a trusted proxy's own word, or from any other peer the scheme
            // the key reads: no third kind of answer.
            if let Some(scheme) = cache::forwarded_scheme(req, cache::trusts(route, peer)) {
                hm.insert(b"X-Forwarded-Proto".to_vec(), vec![scheme.to_vec()]);
            }
            // Else the host is the agent's word.
            hm.entry(b"X-Forwarded-Host".to_vec())
                .or_insert_with(|| vec![req.host.clone()]);
            hm.insert(b"X-Real-IP".to_vec(), vec![remote.as_bytes().to_vec()]);
            hm.insert(
                b"X-Forwarded-For".to_vec(),
                vec![outgoing_forwarded_for(
                    peer,
                    &req.lines,
                    &route.proxy_config,
                )],
            );
            // The request header rules of the app, as on the HTTP path. They act on headers, so a
            // parameter no header makes (`SCRIPT_FILENAME`) is out of their reach.
            let rules = &route.proxy_config.request_headers;
            let set = rules.add.iter().flatten();
            // A `Cookie` that is set is added to the visitor's cookies, so those stay.
            let replaced = set
                .clone()
                .map(|(name, _)| name)
                .filter(|name| !name.eq_ignore_ascii_case("cookie"));
            for name in rules.remove.iter().chain(replaced) {
                let name = crate::upstream::dashed(name.as_bytes());
                hm.retain(|k, _| !crate::upstream::dashed(k).eq_ignore_ascii_case(&name));
            }
            for (name, value) in set {
                let name = title_case_header_key(name.as_bytes());
                let mut value = value.as_bytes().to_vec();
                if name == b"Cookie"
                    && let Some(sent) = hm.get(&name)
                {
                    value = [sent.join(&b"; "[..]), value].join(&b"; "[..]);
                }
                hm.insert(name, vec![value]);
            }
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
            let most = fcgi_whole_limit(route, &req.forward_path);
            let script = match &req.fcgi_script {
                Some(FcgiScript::Index(script)) => Some(without_prefix(&backend.strip, script)),
                _ => None,
            };
            let answered = match req.fcgi_script {
                Some(FcgiScript::AddSlash) => Ok((crate::static_files::add_slash(req), None)),
                Some(FcgiScript::NoScript) => Ok((OutboundResponse::error(404, "Not Found"), None)),
                _ => {
                    forward_fcgi(
                        pool,
                        &req.method,
                        &target,
                        script,
                        &req.host,
                        remote,
                        &hm,
                        fbody,
                        if most.is_some() {
                            &shared.answers
                        } else {
                            &shared.rewritten
                        },
                        most,
                    )
                    .await
                }
            };
            answered
                .map(|(mut r, rest)| {
                    if let Some(body) = rest {
                        // Not for an event stream, or a reply that asks not to be buffered: those
                        // go at their client's pace. Read before the header rules can remove it.
                        let live = crate::maintenance::is_event_stream(r.content_type())
                            || r.peek(b"X-Accel-Buffering")
                                .is_some_and(|v| v.eq_ignore_ascii_case(b"no"));
                        let spool = shared.spool.as_ref();
                        let spool = spool.filter(|_| !live && !route.proxy_config.body_spool_off);
                        crate::upstream::apply_response_header_rules(route, &mut r);
                        let body = Reply::new(spool, body, std::mem::take(&mut r.room));
                        return Answered::Stream(Arriving::Reply(Box::new(r), body));
                    }
                    if !keep_copy {
                        crate::upstream::apply_response_rules(
                            route,
                            &req.forward_path,
                            &req.request_target,
                            &mut r,
                        );
                    }
                    Answered::Whole(r)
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
            crate::upstream::forward_http(shared, route, t, remote, head, fbody, !rewrites)
                .await
                .map(|f| match f {
                    Forwarded::Whole(r) if keep_copy => Answered::Whole(r),
                    Forwarded::Whole(mut r) => {
                        crate::upstream::apply_response_rules(
                            route,
                            &req.forward_path,
                            &req.request_target,
                            &mut r,
                        );
                        Answered::Whole(r)
                    }
                    Forwarded::Stream(mut s) => {
                        crate::upstream::apply_response_header_rules(route, &mut s.head);
                        Answered::Stream(Arriving::Http(s))
                    }
                })
                .map_err(|e| ("", e))
        }
    }
}
