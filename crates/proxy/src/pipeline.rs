//! One request of one app, after the route read its head and body (route.rs; an app in maintenance
//! mode answered at the head and never gets here, and a body over a limit comes with its first
//! bytes only, to be refused). Order:
//! challenge verify endpoint, path-encoding reject, IP reputation gate,
//! challenge gate (skipped only for a WebSocket handshake this route takes over), decrypt field
//! rules, body inspection, Analyze, verdict merge, block page / rule challenge / monitor, then
//! WebSocket takeover, main host redirect, the app's folder of static files, FastCGI or HTTP
//! upstream. Detection runs via `run_detection` (16 MiB stack).

use std::borrow::Cow;
use std::future::Future;
use std::net::IpAddr;
use std::ops::ControlFlow;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::time::{Duration, Instant};

use wafio_agent_io::client_ip::{effective_client_ip, is_direct_local_client, tcp_peer_address};
use wafio_agent_io::queue::queued;
use wafio_agent_pages::browser_check::worker_response;
use wafio_agent_pages::challenge::ChallengeSettings;
use wafio_agent_pages::field_paths::{self as fp, RequestFieldRule, ResponseFieldTransformRule};
use wafio_bodyinspect::{
    BODY_KIND_BINARY, BODY_KIND_MULTIPART, BODY_KIND_TEXT, EXPANSION_RATIO_LIMIT, Options,
    decoded_size_cap, inspect,
};
use wafio_bytetext::strings::trim_whitespace;
use wafio_domain::ip_address::IpAddress;
use wafio_domain::{AnalysisResult, BodyReading, IncomingRequest};
use wafio_engine_rules::RegexReads;

use crate::cache;
use crate::config::{AppAnalysisSetup, Route, Target};
use crate::decision::{
    AnalysisRequest, DecisionEvent, REQUEST_BODY_CAPTURE_LIMIT, Verdict, canonical_content_type,
    decision_event, first_header_value, now_unix, recorded_headers,
};
use crate::fastcgi::{fcgi_script, runs_script};
use crate::proxy::Shared;
use crate::redirect::outside_prefix;
use crate::request::InboundRequest;
use crate::response::OutboundResponse;
use crate::spool::{self, Payload, Refused};
use crate::websocket::{WsPlan, route_accepts_websocket};

mod gate;
mod score;
mod serve;

pub(crate) use gate::is_verify_post;
pub(crate) use serve::{Answered, Arriving, send_upstream};

/// How a request ended.
pub(crate) enum Done {
    /// The response for the client; the route writes it (keep-alive or close).
    Respond(OutboundResponse),
    /// The head of a response whose body the route relays from the application as it arrives.
    Stream(Arriving),
    /// A file of the app's static folder that is sent from its open descriptor after the head.
    File(Box<crate::static_files::FileAnswer>),
    /// WebSocket takeover: the session becomes the relay's client stream.
    Upgrade(Box<WsPlan>),
}

fn request_field_rule_from_engine(r: &wafio_engine_rules::PathFieldRule) -> RequestFieldRule {
    RequestFieldRule {
        field: r.field.clone(),
        source: r.source.clone(),
        action: r.action.clone(),
        cipher_key_hex: r.aes_key.clone(),
        methods: r.methods.clone(),
        refuse_on_failure: r.on_failure == "refuse",
    }
}

pub(crate) fn response_field_rule_from_engine(
    r: &wafio_engine_rules::ResponseFieldRule,
) -> ResponseFieldTransformRule {
    ResponseFieldTransformRule {
        field: r.field.clone(),
        action: r.action.clone(),
        cipher_key_hex: r.aes_key.clone(),
    }
}

/// The field rules of the first path exception with field rules that matches the forwarded
/// path, for this method.
fn rules_for_request_path(exec: &AppAnalysisSetup, req: &InboundRequest) -> Vec<RequestFieldRule> {
    let excs = &exec.analyze.path_exceptions;
    if excs.is_empty() {
        return Vec::new();
    }
    let rules = |path: &[u8]| {
        wafio_engine_rules::find_exception_for_forwarded_path_with_field_rules(path, excs)
            .map_or(&[][..], |exc| &exc.field_rules)
    };
    let asked = rules(&req.forward_path);
    let script = req.script_path().map_or(&[][..], rules);
    asked
        .iter()
        // A field is not decrypted or encrypted twice.
        .chain(
            script
                .iter()
                .filter(|r| asked.is_empty() || r.action == "mask"),
        )
        .filter(|r| fp::allows_method(&r.methods, &req.method))
        .map(request_field_rule_from_engine)
        .collect()
}

/// Whether a `decrypt_aes` rule can apply to this request. The policy limit then counts the
/// plaintext, which is shorter than what the client sends.
pub(crate) fn may_decrypt(route: &Route, method: &[u8], forward_path: &[u8]) -> bool {
    let excs = &route.analysis.analyze.path_exceptions;
    let decrypts = |r: &wafio_engine_rules::PathFieldRule| {
        r.action == "decrypt_aes" && fp::allows_method(&r.methods, method)
    };
    if !excs.iter().flat_map(|e| &e.field_rules).any(decrypts) {
        return false;
    }
    // A FastCGI request also takes the rules of the script it runs, which the head does not name.
    matches!(route.backend(forward_path).target, Target::Fcgi(_))
        || wafio_engine_rules::find_exception_for_forwarded_path_with_field_rules(
            forward_path,
            excs,
        )
        .is_some_and(|e| e.field_rules.iter().any(decrypts))
}

/// JA4 and JA3 of the client. The JA4 of a handshake the agent terminated wins; otherwise they
/// come from the headers of a proxy in front, which count from a peer the route trusts as a proxy
/// and, unless the app says no, from any client of an app the agent is not the edge of (a CDN that
/// sends them). Every header that is there counts: the values come one a line.
fn read_client_fingerprints(
    req: &InboundRequest,
    route: &Route,
    peer: &IpAddress,
) -> (Vec<u8>, Vec<u8>) {
    if let Some(ja4) = req.tls.as_ref().and_then(|t| t.ja4.as_ref()) {
        return (ja4.clone().into_bytes(), Vec::new());
    }
    let pxy = &route.proxy_config;
    let any_peer = !route.edge && !pxy.fingerprint_any_peer_off;
    if !any_peer && !pxy.may_supply_forwarded_headers(peer) {
        return (Vec::new(), Vec::new());
    }
    let all = |names: &[&str]| {
        req.headers
            .iter()
            .filter(|(k, _)| names.iter().any(|n| k.eq_ignore_ascii_case(n.as_bytes())))
            .flat_map(|(_, values)| values)
            .map(|v| trim_whitespace(v))
            .filter(|v| !v.is_empty())
            .collect::<Vec<_>>()
            .join(&b'\n')
    };
    (
        all(&["CF-JA4-Hash", "CF-JA4", "X-JA4", "X-JA4-Fingerprint", "JA4"]),
        all(&["CF-JA3-Hash", "X-JA3", "X-JA3-Fingerprint", "JA3"]),
    )
}

/// A byte a regex condition reads can cost this many bytes of a body: text that leads a pattern to a
/// new state at every byte is about that much slower than inspection.
const RULE_TEXT_WEIGHT: usize = 4;

/// The bytes the regex conditions of the app's rules may read of this request.
fn rule_text(route: &Route, req: &InboundRequest, body: usize) -> usize {
    let exec = &route.analysis;
    let reads = exec.regex_reads.get_or_init(|| {
        let rules = &exec.analyze;
        RegexReads::of(&rules.custom_gui_rules, &rules.custom_tuning_rules)
    });
    if *reads == RegexReads::default() {
        return 0;
    }
    let head = req
        .headers
        .iter()
        .flat_map(|(name, values)| values.iter().map(move |v| (name.as_slice(), v.len())));
    let trailer = req.trailer_lines.iter();
    let trailer = trailer.map(|(name, v)| (name.as_slice(), v.len()));
    reads.bytes(req.request_target.len(), body, head.chain(trailer))
}

/// What inspecting the request weighs when the body it is read with has this length.
fn request_weight(route: &Route, req: &InboundRequest, body: usize) -> usize {
    body.max(rule_text(route, req, body).saturating_mul(RULE_TEXT_WEIGHT))
}

/// What detection produced: the body variables and the verdict.
struct Detection {
    body: Vec<u8>,
    size: usize,
    raw_ct: Vec<u8>,
    ct_cat: String,
    notes: Vec<String>,
    preview: Option<Vec<u8>>,
    verdict: AnalysisResult,
}

/// Takes the headers that carry a good bot's secret out of what events and logs are made from.
fn hide_secrets(
    route: &Route,
    req: &InboundRequest,
    analyzed: &mut IncomingRequest,
    verdict: &mut AnalysisResult,
) {
    let secrets = route.analysis.good_bots.secret_headers();
    if secrets.is_empty() {
        return;
    }
    analyzed.headers = recorded_headers(route, req);
    if verdict
        .match_source
        .strip_prefix(b"header:")
        .is_some_and(|name| {
            secrets
                .iter()
                .any(|s| name.eq_ignore_ascii_case(s.as_bytes()))
        })
    {
        verdict.match_detail = b"a secret header".to_vec();
        verdict.match_value = None;
    }
}

/// A request body as the engines read it.
struct OpenedBody {
    /// The bytes that go to the application.
    body: Vec<u8>,
    raw_ct: Vec<u8>,
    ct_cat: String,
    /// What the engines read where it is not the body itself: a decoded copy, or nothing of a
    /// binary upload. The body is in memory once.
    view: Option<Vec<u8>>,
    unpacked_upload: Option<Vec<u8>>,
    several_members: bool,
    other_readings: Vec<BodyReading>,
    skipped: String,
    past_unpack_limit: bool,
    notes: Vec<String>,
    preview: Option<Vec<u8>>,
    category: String,
}

impl OpenedBody {
    /// The bytes that the engines read.
    fn weight(&self) -> usize {
        let readings = self.other_readings.iter().map(|r| r.body.len());
        self.view.as_ref().map_or(self.body.len(), Vec::len) + readings.sum::<usize>()
    }
}

/// Body preparation: decrypt rules, body inspection, audit preview.
fn open_body(
    route: &Route,
    req: &InboundRequest,
    mut body: Vec<u8>,
    size: usize,
    field_rules: &[RequestFieldRule],
    decode_room: &wafio_bodyinspect::Room,
) -> OpenedBody {
    let (mut raw_ct, mut ct_cat) = (Vec::new(), String::new());
    let mut view = None;
    let (mut unpacked_upload, mut several_members) = (None, false);
    let mut other_readings = Vec::new();
    let (mut skipped, mut notes, mut preview) = (String::new(), Vec::new(), None);
    let mut past_unpack_limit = false;
    let mut category = String::new();
    if size > 0 {
        raw_ct = req.content_type.clone();
        ct_cat = String::from_utf8_lossy(&canonical_content_type(&raw_ct)).into_owned();
    }
    if !body.is_empty() {
        // decrypt_aes rules before inspection: the WAF sees plaintext.
        let decrypt = fp::filter_decrypt_rules(field_rules);
        if !decrypt.is_empty() {
            let (dec, dec_ct) = fp::transform_request_body(&body, &raw_ct, &ct_cat, &decrypt);
            if dec_ct != raw_ct {
                raw_ct = dec_ct;
                ct_cat = String::from_utf8_lossy(&canonical_content_type(&raw_ct)).into_owned();
            }
            body = dec;
        }
        let transform =
            |decoded: Vec<u8>| fp::transform_request_body(&decoded, &raw_ct, &ct_cat, &decrypt).0;
        let opt = Options {
            output_limit: decoded_size_cap(route.proxy_config.max_body_bytes),
            transform: (!decrypt.is_empty()).then_some(&transform as &dyn Fn(Vec<u8>) -> Vec<u8>),
            room: Some(decode_room),
        };
        let bi = inspect(&body, &raw_ct, &req.headers, &opt);
        category = if bi.kind == BODY_KIND_TEXT && !bi.sniffed.is_empty() {
            bi.sniffed.to_string()
        } else {
            ct_cat.clone()
        };
        if bi.kind != BODY_KIND_BINARY {
            let bytes = bi.scan.as_deref().unwrap_or_default();
            preview = Some(body_preview(
                bi.kind,
                &category,
                &raw_ct,
                bytes,
                field_rules,
            ));
        }
        skipped = bi.skipped;
        past_unpack_limit = bi.past_limit;
        notes = bi.notes;
        other_readings = bi.others;
        (unpacked_upload, several_members) = (bi.unpacked, bi.several_members);
        if bi.decoded || bi.scan.is_none() {
            view = Some(bi.scan.map(Cow::into_owned).unwrap_or_default());
        }
    }
    OpenedBody {
        body,
        raw_ct,
        ct_cat,
        view,
        unpacked_upload,
        several_members,
        other_readings,
        skipped,
        past_unpack_limit,
        notes,
        preview,
        category,
    }
}

fn user_agent(req: &InboundRequest) -> Vec<u8> {
    if req.user_agent.is_empty() {
        first_header_value(&req.headers, b"User-Agent").to_vec()
    } else {
        req.user_agent.clone()
    }
}

/// Counts a request that gets no [`detect`] toward the flood limits, by what `detect` reads of it.
fn count_unanalyzed(route: &Route, req: &InboundRequest, remote: &str, bot: &score::Bot<'_>) {
    let analyze = &route.analysis.analyze;
    if !analyze.l7_flood.as_ref().is_some_and(|f| f.enabled) {
        return;
    }
    let counted = IncomingRequest {
        headers: req.inspected_headers(),
        remote_address: remote.as_bytes().to_vec(),
        host: req.host.clone(),
        user_agent: user_agent(req),
        skip_rate_limits: bot.skips_rate_limits(),
        ..Default::default()
    };
    wafio_application::count_toward_flood(&counted, analyze);
}

/// The analysis of a request with an opened body (Analyze, latency/coverage metrics, IP jail hook).
#[allow(clippy::too_many_arguments)]
fn detect(
    route: &Route,
    req: &InboundRequest,
    opened: OpenedBody,
    whole: bool,
    mut size: usize,
    field_rules: &[RequestFieldRule],
    remote: &str,
    peer: &IpAddress,
    bot: &score::Bot<'_>,
) -> Detection {
    let exec = &route.analysis;
    let OpenedBody {
        body,
        raw_ct,
        ct_cat,
        view,
        unpacked_upload,
        several_members,
        other_readings,
        skipped,
        past_unpack_limit,
        mut notes,
        mut preview,
        category,
    } = opened;
    // Decryption changes the length of a body that is here whole.
    if whole {
        size = body.len();
    }
    let (ja4, ja3) = read_client_fingerprints(req, route, peer);
    let mut dreq = IncomingRequest {
        method: req.method.clone(),
        uri: req.request_target.clone(),
        forwarded_path: req.forward_path.clone(),
        script_path: req.script_path().unwrap_or_default().to_vec(),
        runs_script: runs_script(route, req),
        headers: req.inspected_headers(),
        trailers: req.trailer_lines.clone(),
        app_host: req.absolute.then(|| req.host.clone()),
        remote_address: remote.as_bytes().to_vec(),
        client_forwarded: remote != peer.to_string(),
        host: req.host.clone(),
        body_size: size as i64,
        content_type: raw_ct.clone(),
        body_scan_skipped: skipped,
        past_unpack_limit,
        other_readings,
        unpacked_upload,
        several_members,
        user_agent: user_agent(req),
        ja4,
        ja3,
        plain_http: cache::is_plain_http(req, cache::trusts(route, peer)),
        skip_rate_limits: bot.skips_rate_limits(),
        skip_bot_block: bot.proven_and_unscored(),
        ..Default::default()
    };
    match view {
        Some(view) => (dreq.body, dreq.content_scan_body) = (view, Some(body)),
        None => dreq.body = body,
    }
    let t = Instant::now();
    let mut verdict = wafio_application::analyze(&dreq, &exec.analyze);
    hide_secrets(route, req, &mut dreq, &mut verdict);
    // The event shows the bytes the verdict was made on.
    if let Some(reading) = verdict.decided_by.and_then(|i| dreq.other_readings.get(i)) {
        let kind = if raw_ct.to_ascii_lowercase().starts_with(b"multipart/") {
            BODY_KIND_MULTIPART
        } else {
            BODY_KIND_TEXT
        };
        preview = Some(body_preview(
            kind,
            &category,
            &raw_ct,
            &reading.body,
            field_rules,
        ));
        if reading.as_sent || reading.note.starts_with("body_unpacked_start") {
            notes.retain(|n| !n.starts_with("body_decoded:"));
        }
        if !reading.note.is_empty() {
            notes.push(reading.note.clone());
        }
    }
    crate::metrics::ANALYZE_LATENCY_HISTOGRAM.observe(t.elapsed());
    crate::metrics::count_coverage_flags(&verdict.coverage);
    // An app in monitor mode blocks nobody, so its verdicts reach neither the jail of the agent nor the
    // host firewall.
    let blocks = route.mode == "block";
    if blocks {
        wafio_agent_io::ip_jail::report_block_to_jail(
            exec.jail.as_deref(),
            &verdict.action,
            verdict.coverage_raised,
            dreq.client_forwarded,
            remote,
        );
    }
    if verdict.action == "block"
        && blocks
        && let Some(until) = verdict.block_until
        && exec
            .analyze
            .block_policy
            .as_ref()
            .is_some_and(|bp| bp.enabled && bp.targets_kernel())
    {
        wafio_agent_io::ip_jail::report_kernel_block_to_jail(
            exec.jail.as_deref(),
            until,
            dreq.client_forwarded,
            peer.is_loopback(),
            remote,
        );
    }
    // The score is applied after the jail and the kernel block: a refusal by it feeds neither.
    if bot.scored()
        && let Some(account) = wafio_application::login_attempt(&dreq, &exec.analyze)
    {
        bot.login_post(account);
    }
    bot.apply_refusal(&mut verdict);
    // The final verdict is reported once, after every deferred adjustment.
    if let Some(siem) = &exec.siem {
        crate::siem::send_verdict(siem.as_ref(), &dreq, &verdict);
    }
    Detection {
        body: dreq.content_scan_body.take().unwrap_or(dreq.body),
        size,
        raw_ct,
        ct_cat,
        notes,
        preview,
        verdict,
    }
}

/// The copy of a body that the event of a decision shows, with the masked fields masked.
fn body_preview(
    kind: &str,
    category: &str,
    content_type: &[u8],
    bytes: &[u8],
    field_rules: &[RequestFieldRule],
) -> Vec<u8> {
    if kind == BODY_KIND_MULTIPART {
        let mut p = fp::compose_multipart_preview(content_type, bytes, field_rules);
        p.truncate(REQUEST_BODY_CAPTURE_LIMIT);
        return p;
    }
    let p = &bytes[..bytes.len().min(REQUEST_BODY_CAPTURE_LIMIT)];
    if field_rules.is_empty() {
        p.to_vec()
    } else {
        fp::redact_body_preview(p, category, field_rules)
    }
}

/// The response, after recording (the route writes it after the handler returns).
fn answer(r: OutboundResponse) -> pingora::Result<Done> {
    Ok(Done::Respond(r))
}

/// What every phase of one request shares.
struct Call<'a> {
    shared: &'a Arc<Shared>,
    route: &'a Arc<Route>,
    req: &'a InboundRequest,
    peer: &'a IpAddress,
    remote: &'a str,
    mode: &'a str,
    started: Instant,
    /// A WebSocket handshake this route takes over.
    ws: bool,
    bot: &'a score::Bot<'a>,
}

impl<'a> Call<'a> {
    #[allow(clippy::too_many_arguments)]
    fn new(
        shared: &'a Arc<Shared>,
        route: &'a Arc<Route>,
        req: &'a InboundRequest,
        peer: &'a IpAddress,
        remote: &'a str,
        started: Instant,
        ws: bool,
        bot: &'a score::Bot<'a>,
    ) -> Self {
        Call {
            shared,
            route,
            req,
            peer,
            remote,
            mode: route.mode.as_str(),
            started,
            ws,
            bot,
        }
    }

    /// Sends the request's event, with what it says of bots.
    fn emit(&self, mut event: DecisionEvent) {
        self.bot.mark(&mut event);
        (self.shared.decisions)(event);
    }

    fn challenge(&self) -> Option<&'a ChallengeSettings> {
        self.route.analysis.challenge.as_ref()
    }

    /// The client is the TCP peer itself, on a local address.
    fn local(&self) -> bool {
        is_direct_local_client(self.peer, self.remote)
    }

    /// The method a block of this request records: a handshake is named as one.
    fn blocked_method(&self) -> &[u8] {
        if self.ws {
            b"WEBSOCKET"
        } else {
            &self.req.method
        }
    }

    fn blocked_source(&self) -> &'static [u8] {
        if self.ws { b"ws:handshake" } else { b"" }
    }

    fn cache_context(&self) -> cache::Ctx<'a> {
        cache::Ctx {
            shared: self.shared,
            route: self.route,
            req: self.req,
            peer: self.peer,
            remote: self.remote,
        }
    }

    /// The event of a request one of the gates answered.
    fn emit_gate_event(
        &self,
        action: &str,
        categories: &[&str],
        detail: &[u8],
        method: &[u8],
        source: &[u8],
        status: u16,
    ) {
        self.emit(DecisionEvent {
            app_id: self.route.app_id.as_bytes().to_vec(),
            host: self.req.host.clone(),
            method: method.to_vec(),
            uri: self.req.request_target.clone(),
            remote_addr: self.remote.as_bytes().to_vec(),
            user_agent: self.req.user_agent.clone(),
            action: action.as_bytes().to_vec(),
            categories: categories.iter().map(|c| c.as_bytes().to_vec()).collect(),
            match_detail: detail.to_vec(),
            analyze_method: b"challenge_gate".to_vec(),
            match_source: source.to_vec(),
            event_time_unix: now_unix(),
            mode: self.mode.as_bytes().to_vec(),
            status: i64::from(status),
            ..Default::default()
        });
    }

    fn record(&self, dec: &Decision, status: u16) {
        let mut verdict = Cow::Borrowed(&dec.verdict);
        if let Some(crawler_refused) = self.bot.would_have_checked() {
            gate::note_would_check(verdict.to_mut(), crawler_refused, self.blocked_source());
        }
        self.emit(decision_event(
            &self.route.app_id,
            self.mode,
            &dec.request,
            &verdict,
            dec.latency,
            status,
        ));
    }
}

/// What the decision event of a request holds, and the status a block page carries.
#[derive(Clone)]
struct Decision {
    request: AnalysisRequest,
    verdict: Verdict,
    latency: Duration,
    block_status: i64,
}

/// One request. `size` is the length of its body; `body` is shorter where the route refused it
/// for that length without reading it all. A body in a file is read back for what looks at it and
/// goes to the application from the file. `client_left` ends when the client has closed its side: a
/// request that waits for its inspection then ends as an error, with nothing sent anywhere.
pub(crate) async fn handle(
    shared: &Arc<Shared>,
    route: &Arc<Route>,
    mut req: InboundRequest,
    body: Payload,
    size: usize,
    peer_ip: Option<IpAddr>,
    client_left: impl Future<Output = ()>,
) -> pingora::Result<Done> {
    let mut client_left = pin!(client_left);
    let started = Instant::now();
    let peer = tcp_peer_address(peer_ip);
    let remote = effective_client_ip(&peer, &req.lines, &route.proxy_config);

    if is_verify_post(&req.method, &req.forward_path) {
        let room = queued(body.inspect_room());
        let room = wait_with_client(&route.app_id, room, client_left).await?;
        // The room is held until the answer is made.
        let (body, _file, _room) = match body.into_memory(room).await {
            Ok(loaded) => loaded,
            Err(why) => return answer(no_room(route, &why)),
        };
        return answer(gate::verify_post(shared, route, &req, body, &peer, &remote).await);
    }
    // Before anything that could refuse the page whose script loads it.
    if let Some(page) = worker_response(
        &req.method,
        &req.forward_path,
        &req.query,
        route.analysis.challenge.as_ref(),
    ) {
        return answer(OutboundResponse::from_page(page));
    }

    let ws = route_accepts_websocket(route, &req);
    // Counted when it is dropped, however the request ends.
    let seen = score::see(shared, route, &req, &peer, &remote, ws);
    let bot = score::Bot::new(
        shared,
        route,
        seen,
        &req.method,
        &req.forward_path,
        &req.headers,
    );
    let c = Call::new(shared, route, &req, &peer, &remote, started, ws, &bot);
    gate::note_real_ip_disagrees(&c);
    let bad_path = gate::has_bad_path_escape(&c);
    if bad_path && c.mode == "block" {
        return answer(gate::reject_bad_path(&c, size));
    }
    let notes = match gate::ip_reputation(&c) {
        ControlFlow::Break(r) => return answer(r),
        ControlFlow::Continue(notes) => notes,
    };
    if let Some(r) = gate::bot_challenge(&c, notes.force_challenge) {
        return answer(r);
    }

    req.fcgi_script = fcgi_script(shared, route, &req).await;
    // The call borrowed the request; it is built again around the request that now has its script.
    let c = Call::new(shared, route, &req, &peer, &remote, started, ws, &bot);
    let field_rules = rules_for_request_path(&route.analysis, &req);
    let app_id = &route.app_id;
    // One that leaves before its analysis, or is ended while it queues for it, counts toward the
    // flood limits all the same.
    let mut unanalyzed = OnDrop(Some(|| count_unanalyzed(route, &req, &remote, &bot)));
    let room = queued(body.inspect_room());
    let room = wait_with_client(app_id, room, client_left.as_mut()).await?;
    let (body, file, room) = match body.into_memory(room).await {
        Ok(loaded) => loaded,
        Err(why) => {
            unanalyzed.0 = None;
            return answer(no_room(route, &why));
        }
    };
    let whole = body.len() >= size;
    let body_read = size > 0;
    // Waited for here, so that the wait holds no detection slot.
    let cap = decoded_size_cap(route.proxy_config.max_body_bytes);
    let decode_room = queued(wafio_bodyinspect::room_for(&req.headers, &body, cap));
    let decode_room = wait_with_client(app_id, decode_room, client_left.as_mut()).await?;
    let mut weight = request_weight(route, &req, body.len());
    let complete = body.len() == size;
    let packed = !wafio_bodyinspect::declared_codings(&req.headers).is_empty();
    let open = |body| open_body(route, &req, body, size, &field_rules, &decode_room);
    // A packed body is unpacked first, and weighs what it unpacks to.
    let (opened, body) = if packed && !body.is_empty() {
        let most = body.len().saturating_mul(EXPANSION_RATIO_LIMIT as usize);
        let unpack = crate::run_detection_async(most.min(crate::HEAVY_WEIGHT - 1), || open(body));
        let opened = wait_with_client(app_id, unpack, client_left.as_mut()).await?;
        weight = weight.max(request_weight(route, &req, opened.weight()));
        (Some(opened), Vec::new())
    } else {
        (None, body)
    };
    let inspection = crate::run_detection_async(weight, || {
        detect(
            route,
            &req,
            opened.unwrap_or_else(|| open(body)),
            complete,
            size,
            &field_rules,
            &remote,
            &peer,
            &bot,
        )
    });
    let mut det = wait_with_client(app_id, inspection, client_left).await?;
    unanalyzed.0 = None;
    drop(decode_room);
    // A body in a file goes to the application from there and leaves memory now, unless a rule
    // of the path rewrites it.
    // shortcut: a rewritten body is sent from memory and no longer counted; write it back to a
    // file when apps with such rules get large uploads.
    let file = file.filter(|_| !rewrites_body(&field_rules));
    match (&file, room) {
        (Some(file), Some(room)) => file.recycle(std::mem::take(&mut det.body), room),
        (_, room) => drop(room),
    }
    let verdict = &det.verdict;
    let mut dec = gate::decide(&c, &det, bad_path, &notes);
    if dec.verdict.action == "block" && c.mode == "block" {
        return answer(gate::block_response(&c, &mut dec, verdict));
    }
    if dec.verdict.action == "challenge" {
        if let Some(r) = gate::rule_challenge(&c, &mut dec) {
            return answer(r);
        }
        gate::challenge_fallback(&mut dec, verdict, &notes.unchallenged);
    }
    if dec.verdict.action == "block" && c.mode == "monitor" {
        dec.verdict.action = "monitor".into();
    }

    // The login in the body made the score ask again, and so does the check.
    if c.bot.is_login_post()
        && dec.verdict.action != "block"
        && let Some(r) = gate::bot_challenge(&c, notes.force_challenge)
    {
        return answer(r);
    }

    // Only the length of a partial body is known to the verdict, so it must not travel on.
    if !whole {
        return answer(OutboundResponse::error(403, "Forbidden"));
    }

    // A path outside the app's path prefix that no other backend has is nobody's: `404`, for a
    // WebSocket handshake too. Forwarded as it came it would reach the app as `/admin`, which no
    // rule written for the public `/shop/admin` covers.
    if outside_prefix(route, &req) {
        c.record(&dec, 404);
        return answer(OutboundResponse::error(404, "Not Found"));
    }
    if c.ws {
        return Ok(serve::websocket(&c, &dec, verdict));
    }
    if let Some(r) = serve::main_host_redirect(&c, &dec) {
        return answer(r);
    }

    let packed = !wafio_bodyinspect::declared_codings(&req.headers).is_empty();
    let plain = fp::unencryptable_field(&det.body, &det.raw_ct, &det.ct_cat, packed, &field_rules);
    if let Some(field) = plain
        && let Some(r) = gate::field_not_encrypted(&c, &mut dec, field)
    {
        return answer(r);
    }

    // From here the request goes to the cache, the app's folder or the application.
    c.bot.sent();
    let plan = cache::plan(route, &req, &dec.verdict.action, body_read, &peer);
    let mut pending = match serve::enter_cache(&c, &dec, &plan).await {
        ControlFlow::Break(hit) => return answer(hit),
        ControlFlow::Continue(pending) => pending,
    };
    if let Some(done) = serve::static_files(&c, &dec, &plan).await {
        return Ok(done);
    }
    if let Some(hit) = serve::take_turn(&c, &dec, &plan, &mut pending).await {
        return answer(hit);
    }
    let (body, ct_override) = match file {
        Some(file) => (Payload::File(file), None),
        None => {
            let (body, ct) = serve::upstream_body(det.body, &det.raw_ct, &det.ct_cat, &field_rules);
            (Payload::Memory(body), ct)
        }
    };
    serve::forward(&c, &dec, &plan, pending, &body, ct_override.as_deref()).await
}

/// Runs what it holds when it is dropped.
struct OnDrop<F: FnOnce()>(Option<F>);

impl<F: FnOnce()> Drop for OnDrop<F> {
    fn drop(&mut self) {
        if let Some(run) = self.0.take() {
            run();
        }
    }
}

/// What `wait` gives, or an error when the client leaves while it waits, which is counted and
/// logged. What is ready at once goes on without a look at the client: some send a request and
/// close without reading the answer.
async fn wait_with_client<T>(
    app_id: &str,
    wait: impl Future<Output = T>,
    client_left: Pin<&mut impl Future<Output = ()>>,
) -> pingora::Result<T> {
    let mut wait = pin!(wait);
    tokio::select! {
        biased;
        done = &mut wait => return Ok(done),
        () = std::future::ready(()) => {}
    }
    tokio::select! {
        biased;
        () = client_left => {
            if let Some(n) = crate::metrics::count_left_waiting(app_id, Instant::now()) {
                tracing::warn!(
                    "[inline-proxy] app={app_id} {n} request(s) not inspected and not forwarded: \
                     the client closed the connection while the request waited for its inspection"
                );
            }
            Err(pingora::Error::new(pingora::ErrorType::ConnectionClosed))
        }
        done = wait => Ok(done),
    }
}

/// Whether a field rule changes the body: the application then gets other bytes than arrived.
fn rewrites_body(field_rules: &[RequestFieldRule]) -> bool {
    !fp::filter_decrypt_rules(field_rules).is_empty()
        || !fp::filter_encrypt_rules(field_rules).is_empty()
}

/// The answer when a body in a file cannot be read back.
fn no_room(route: &Route, why: &Refused) -> OutboundResponse {
    spool::warn_refused(&route.app_id, why);
    OutboundResponse::error(503, "No room for the request body")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cert_store::BookChange;
    use crate::config::{AppSpec, TlsSite, build_route};
    use crate::fastcgi::FcgiScript;
    use crate::request::TlsClient;
    use wafio_domain::ip_address::parse_ip_address;

    const LISTED: &[u8] = b"t13d0000h2_000000000000_000000000000";

    fn route(edge: bool, proxy_config: &str) -> Route {
        build_route(&AppSpec {
            app_id: "a".into(),
            listen_host: String::new(),
            listen_port: 0,
            upstream: "http://127.0.0.1:1".into(),
            mode: "block".into(),
            proxy_config: proxy_config.as_bytes().to_vec(),
            rules_json: Vec::new(),
            fcgi_doc_root: String::new(),
            fcgi_index: String::new(),
            fcgi_keep_conn: false,
            maintenance: Vec::new(),
            analysis: Arc::new(crate::testing::analysis_setup(b"{}")),
            tls: edge.then(|| TlsSite {
                listen: "0.0.0.0:443".into(),
                hosts: vec!["shop.test".into()],
                certificate: BookChange::Keep,
                redirect_listen: None,
                canonical_host: None,
            }),
            compression: None,
            static_files: None,
            cache: None,
            session_cookies: Vec::new(),
        })
        .unwrap()
    }

    /// A request that carries `X-JA4` and `X-JA3` headers and the outcome of a TLS handshake whose
    /// hello gave `ja4`.
    fn request(ja4: Option<&str>) -> InboundRequest {
        let mut req = InboundRequest {
            tls: Some(Arc::new(TlsClient {
                server_name: "shop.test".into(),
                ja4: ja4.map(str::to_owned),
            })),
            ..InboundRequest::default()
        };
        req.headers.insert(b"X-JA4".to_vec(), vec![LISTED.to_vec()]);
        req.headers
            .insert(b"X-JA3".to_vec(), vec![b"ja3-from-header".to_vec()]);
        req
    }

    fn peer(ip: &str) -> IpAddress {
        parse_ip_address(ip.as_bytes()).unwrap()
    }

    /// The field rules of the script that runs count when the path has none. Next to rules of the
    /// path only its `mask` rules do: nothing is encrypted twice.
    #[test]
    fn field_rules_of_the_script_count_for_the_folder() {
        let (index, named) = (b"/login/index.php".to_vec(), b"/pay/a.php".to_vec());
        let setup = crate::testing::analysis_setup(
            br#"{"path_exceptions":[
                {"path":"/login/index.php","match":"exact","field_rules":[
                    {"field":"pin","action":"mask"},{"field":"pan","action":"decrypt_aes","aes_key":"0000000000000000000000000000000000000000000000000000000000000000"}]},
                {"path":"/pay/a.php","match":"exact","field_rules":[
                    {"field":"pin","action":"mask"},{"field":"pan","action":"decrypt_aes","aes_key":"0000000000000000000000000000000000000000000000000000000000000000"}]},
                {"path":"/pay","match":"prefix","field_rules":[{"field":"cvv","action":"mask"}]}]}"#,
        );
        for (path, script, want) in [
            ("/login/", None, vec![]),
            (
                "/login/",
                Some(FcgiScript::Index(index)),
                vec!["pin", "pan"],
            ),
            (
                "/pay/a.php/x",
                Some(FcgiScript::Named(named)),
                vec!["cvv", "pin"],
            ),
        ] {
            let req = InboundRequest {
                method: b"POST".to_vec(),
                forward_path: path.into(),
                fcgi_script: script,
                ..InboundRequest::default()
            };
            let rules = rules_for_request_path(&setup, &req);
            let fields: Vec<&str> = rules.iter().map(|r| r.field.as_str()).collect();
            assert_eq!(fields, want, "{path}");
        }
    }

    /// A client of an app the agent serves over HTTPS writes the fingerprint headers itself, so
    /// they count only from a peer that `proxy_config` trusts as a proxy. This is reached when the
    /// handshake gave no JA4 (a hello that spans two TLS records).
    #[test]
    fn an_app_served_by_the_agent_reads_fingerprint_headers_only_from_a_trusted_proxy() {
        let req = request(None);
        let from_header = (LISTED.to_vec(), b"ja3-from-header".to_vec());
        let nothing = (Vec::new(), Vec::new());
        let (client, proxy) = (peer("203.0.113.9"), peer("10.1.2.3"));

        // The agent is the edge and trusts no proxy: nobody may name a fingerprint.
        let alone = route(true, "");
        assert_eq!(read_client_fingerprints(&req, &alone, &client), nothing);
        assert_eq!(read_client_fingerprints(&req, &alone, &proxy), nothing);

        // It trusts proxies on private addresses: a public client still may not, a proxy may.
        let trusting = route(true, r#"{"trust_forwarded":true}"#);
        assert_eq!(read_client_fingerprints(&req, &trusting, &client), nothing);
        assert_eq!(
            read_client_fingerprints(&req, &trusting, &proxy),
            from_header
        );
    }

    #[test]
    fn an_app_behind_a_proxy_reads_fingerprint_headers_by_its_proxy_settings() {
        let req = request(None);
        let from_header = (LISTED.to_vec(), b"ja3-from-header".to_vec());
        let nothing = (Vec::new(), Vec::new());
        // Inside and outside `trusted_proxies`.
        let (inside, outside) = (peer("10.1.2.3"), peer("203.0.113.9"));
        let trust = r#""trust_forwarded":true,"trusted_proxies":["10.1.2.3"]"#;
        for (config, from_inside, from_outside) in [
            // The choice decides, with trust on too, and a stored config without it keeps reading them.
            (format!("{{{trust}}}"), &from_header, &from_header),
            (
                format!(r#"{{{trust},"fingerprint_headers_any_peer":true}}"#),
                &from_header,
                &from_header,
            ),
            // Off: the listed proxy only.
            (
                format!(r#"{{{trust},"fingerprint_headers_any_peer":false}}"#),
                &from_header,
                &nothing,
            ),
            (String::new(), &from_header, &from_header),
            (
                r#"{"fingerprint_headers_any_peer":true}"#.to_string(),
                &from_header,
                &from_header,
            ),
            (
                r#"{"fingerprint_headers_any_peer":false}"#.to_string(),
                &nothing,
                &nothing,
            ),
        ] {
            let route = route(false, &config);
            assert_eq!(
                &read_client_fingerprints(&req, &route, &inside),
                from_inside,
                "{config} from a listed peer"
            );
            assert_eq!(
                &read_client_fingerprints(&req, &route, &outside),
                from_outside,
                "{config} from another peer"
            );
        }
    }

    #[test]
    fn every_fingerprint_header_of_a_request_is_read() {
        let trusting = route(false, r#"{"trust_forwarded":true}"#);
        let mut req = request(None);
        req.headers.insert(
            b"X-JA4".to_vec(),
            vec![b" one ".to_vec(), Vec::new(), b"two".to_vec()],
        );
        req.headers
            .insert(b"cf-ja4".to_vec(), vec![b"three".to_vec()]);
        let (ja4, _) = read_client_fingerprints(&req, &trusting, &peer("10.1.2.3"));
        let mut values: Vec<&[u8]> = ja4.split(|&b| b == b'\n').collect();
        values.sort();
        assert_eq!(values, [&b"one"[..], b"three", b"two"]);
    }

    #[test]
    fn the_ja4_of_the_handshake_wins_over_a_header_even_from_a_trusted_proxy() {
        let trusting = route(true, r#"{"trust_forwarded":true}"#);
        let req = request(Some("t13d1516h2_8daaf6152771_02713d6af862"));
        assert_eq!(
            read_client_fingerprints(&req, &trusting, &peer("10.1.2.3")),
            (b"t13d1516h2_8daaf6152771_02713d6af862".to_vec(), Vec::new())
        );
    }

    #[test]
    fn a_request_weighs_what_its_rules_read_of_the_body() {
        let mut route = route(false, "");
        assert_eq!(request_weight(&route, &request(None), 1_000), 1_000);
        let mut setup = crate::testing::analysis_setup(b"{}");
        setup.analyze.custom_gui_rules = vec![wafio_engine_rules::CustomGuiRule {
            id: "r".into(),
            enabled: true,
            action: "block".into(),
            conditions: vec![wafio_engine_rules::RuleCondition {
                field: "body".into(),
                operator: "regex".into(),
                value: "union.{0,100}exec".into(),
                ..Default::default()
            }],
            ..Default::default()
        }];
        route.analysis = Arc::new(setup);
        for body in [1_000, 100_000] {
            assert_eq!(
                request_weight(&route, &request(None), body),
                body * RULE_TEXT_WEIGHT
            );
        }
    }
}
