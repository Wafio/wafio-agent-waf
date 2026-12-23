//! One request of one app, after the route read its head and body (route.rs; an app in maintenance
//! mode answered at the head and never gets here, and a body over a limit comes with its first
//! bytes only, to be refused). Order:
//! challenge verify endpoint, path-encoding reject, IP reputation gate,
//! challenge gate (skipped only for a WebSocket handshake this route takes over), decrypt field
//! rules, body inspection, Analyze, verdict merge, block page / rule challenge / monitor, then
//! WebSocket takeover, main host redirect, the app's folder of static files, FastCGI or HTTP
//! upstream. Detection runs via `run_detection` (16 MiB stack).

use std::borrow::Cow;
use std::net::IpAddr;
use std::ops::ControlFlow;
use std::sync::Arc;
use std::time::{Duration, Instant};

use wafio_agent_io::client_ip::{effective_client_ip, is_direct_local_client, tcp_peer_address};
use wafio_agent_pages::challenge::ChallengeSettings;
use wafio_agent_pages::field_paths::{self as fp, RequestFieldRule, ResponseFieldTransformRule};
use wafio_bodyinspect::{BODY_KIND_MULTIPART, BODY_KIND_TEXT, Options, decoded_size_cap, inspect};
use wafio_bytetext::strings::trim_whitespace;
use wafio_domain::ip_address::IpAddress;
use wafio_domain::{AnalysisResult, IncomingRequest};

use crate::cache;
use crate::config::{AppAnalysisSetup, Route, Target};
use crate::decision::{
    AnalysisRequest, DecisionEvent, REQUEST_BODY_CAPTURE_LIMIT, Verdict, canonical_content_type,
    emit_decision_event, first_header_value, now_unix,
};
use crate::fastcgi::fcgi_script;
use crate::proxy::Shared;
use crate::redirect::outside_prefix;
use crate::request::InboundRequest;
use crate::response::OutboundResponse;
use crate::spool::{self, Payload, Refused};
use crate::websocket::{WsPlan, route_accepts_websocket};

mod gate;
mod serve;

pub(crate) use gate::is_verify_post;
pub(crate) use serve::send_upstream;

/// How a request ended.
pub(crate) enum Done {
    /// The response for the client; the route writes it (keep-alive or close).
    Respond(OutboundResponse),
    /// The head of a response whose body the route relays from the upstream as it arrives.
    Stream(Box<crate::upstream::Streamed>),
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
/// come from the headers of a proxy in front. When the agent is the edge of the app, a client
/// could write them itself, so they count only from a peer the route trusts as a proxy.
fn read_client_fingerprints(
    req: &InboundRequest,
    route: &Route,
    peer: &IpAddress,
) -> (Vec<u8>, Vec<u8>) {
    if let Some(ja4) = req.tls.as_ref().and_then(|t| t.ja4.as_ref()) {
        return (ja4.clone().into_bytes(), Vec::new());
    }
    if route.edge && !route.proxy_config.may_supply_forwarded_headers(peer) {
        return (Vec::new(), Vec::new());
    }
    let first = |names: &[&str]| {
        names
            .iter()
            .map(|n| first_header_value(&req.headers, n.as_bytes()))
            .find(|v| !v.is_empty())
            .map_or(Vec::new(), |v| trim_whitespace(v).to_vec())
    };
    (
        first(&["CF-JA4-Hash", "CF-JA4", "X-JA4", "X-JA4-Fingerprint", "JA4"]),
        first(&["CF-JA3-Hash", "X-JA3", "X-JA3-Fingerprint", "JA3"]),
    )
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

/// Body preparation (decrypt rules, body inspection, audit preview) and the analysis (Analyze,
/// latency/coverage metrics, IP jail hook).
fn detect(
    route: &Route,
    req: &InboundRequest,
    mut body: Vec<u8>,
    mut size: usize,
    field_rules: &[RequestFieldRule],
    remote: &str,
    peer: &IpAddress,
) -> Detection {
    let exec = &route.analysis;
    let (mut raw_ct, mut ct_cat) = (Vec::new(), String::new());
    // What the engines read where it is not the body itself: a decoded copy, or nothing of a
    // binary upload. The body is in memory once.
    let mut view = None;
    let (mut skipped, mut notes, mut preview) = (String::new(), Vec::new(), None);
    let whole = body.len() == size;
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
        };
        let bi = inspect(&body, &raw_ct, &req.headers, &opt);
        let preview_category = if bi.kind == BODY_KIND_TEXT && !bi.sniffed.is_empty() {
            bi.sniffed.to_string()
        } else {
            ct_cat.clone()
        };
        let bi_scan = bi.scan.as_deref().unwrap_or_default();
        if bi.kind == BODY_KIND_MULTIPART {
            let mut p = fp::compose_multipart_preview(&raw_ct, bi_scan, field_rules);
            p.truncate(REQUEST_BODY_CAPTURE_LIMIT);
            preview = Some(p);
        } else if bi.kind == BODY_KIND_TEXT {
            let p = &bi_scan[..bi_scan.len().min(REQUEST_BODY_CAPTURE_LIMIT)];
            preview = Some(if field_rules.is_empty() {
                p.to_vec()
            } else {
                fp::redact_body_preview(p, &preview_category, field_rules)
            });
        }
        skipped = bi.skipped;
        notes = bi.notes;
        if bi.decoded || bi.scan.is_none() {
            view = Some(bi.scan.map(Cow::into_owned).unwrap_or_default());
        }
    }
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
        headers: req.headers.clone(),
        remote_address: remote.as_bytes().to_vec(),
        client_forwarded: remote != peer.to_string(),
        host: req.host.clone(),
        body_size: size as i64,
        content_type: raw_ct.clone(),
        body_scan_skipped: skipped,
        user_agent: if req.user_agent.is_empty() {
            first_header_value(&req.headers, b"User-Agent").to_vec()
        } else {
            req.user_agent.clone()
        },
        ja4,
        ja3,
        ..Default::default()
    };
    match view {
        Some(view) => (dreq.body, dreq.content_scan_body) = (view, Some(body)),
        None => dreq.body = body,
    }
    let t = Instant::now();
    let verdict = wafio_application::analyze(&dreq, &exec.analyze);
    // The final verdict is reported once, after every deferred adjustment.
    if let Some(siem) = &exec.siem {
        crate::siem::send_verdict(siem.as_ref(), &dreq, &verdict);
    }
    crate::metrics::ANALYZE_LATENCY_HISTOGRAM.observe(t.elapsed());
    crate::metrics::count_coverage_flags(&verdict.coverage);
    wafio_agent_io::ip_jail::report_block_to_jail(
        exec.jail.as_deref(),
        &verdict.action,
        verdict.coverage_raised,
        dreq.client_forwarded,
        remote,
    );
    // A block window of a kernel-target policy also reaches the host firewall, in block mode only.
    if verdict.action == "block"
        && route.mode == "block"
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
}

impl<'a> Call<'a> {
    fn new(
        shared: &'a Arc<Shared>,
        route: &'a Arc<Route>,
        req: &'a InboundRequest,
        peer: &'a IpAddress,
        remote: &'a str,
        started: Instant,
        ws: bool,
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
        }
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
        (self.shared.decisions)(DecisionEvent {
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
        emit_decision_event(
            &self.shared.decisions,
            &self.route.app_id,
            self.mode,
            &dec.request,
            &dec.verdict,
            dec.latency,
            status,
        );
    }
}

/// What the decision event of a request holds, and the status a block page carries.
struct Decision {
    request: AnalysisRequest,
    verdict: Verdict,
    latency: Duration,
    block_status: i64,
}

/// One request. `size` is the length of its body; `body` is shorter where the route refused it
/// for that length without reading it all. A body in a file is read back for what looks at it and
/// goes to the application from the file.
pub(crate) async fn handle(
    shared: &Arc<Shared>,
    route: &Arc<Route>,
    mut req: InboundRequest,
    body: Payload,
    size: usize,
    peer_ip: Option<IpAddr>,
) -> pingora::Result<Done> {
    let started = Instant::now();
    let peer = tcp_peer_address(peer_ip);
    let remote = effective_client_ip(&peer, &req.lines, &route.proxy_config);

    if is_verify_post(&req.method, &req.forward_path) {
        // The room is held until the answer is made.
        let (body, _file, _room) = match body.into_memory().await {
            Ok(loaded) => loaded,
            Err(why) => return answer(no_room(route, &why)),
        };
        return answer(gate::verify_post(shared, route, &req, body, &peer, &remote).await);
    }

    let ws = route_accepts_websocket(route, &req);
    let c = Call::new(shared, route, &req, &peer, &remote, started, ws);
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
    let c = Call::new(shared, route, &req, &peer, &remote, started, ws);
    let field_rules = rules_for_request_path(&route.analysis, &req);
    let (body, file, room) = match body.into_memory().await {
        Ok(loaded) => loaded,
        Err(why) => return answer(no_room(route, &why)),
    };
    let weight = body.len();
    let whole = weight >= size;
    let body_read = size > 0;
    let mut det = crate::run_detection_async(weight, || {
        detect(route, &req, body, size, &field_rules, &remote, &peer)
    })
    .await;
    // A body in a file goes to the application from there and leaves memory now, unless a rule
    // of the path rewrites it.
    // shortcut: a rewritten body is sent from memory and no longer counted; write it back to a
    // file when apps with such rules get large uploads.
    let file = file.filter(|_| !rewrites_body(&field_rules));
    let loaded = file.as_ref().map(|_| std::mem::take(&mut det.body));
    drop(room);
    if let (Some(file), Some(buffer)) = (&file, loaded) {
        file.recycle(buffer);
    }
    let verdict = &det.verdict;
    let mut dec = gate::decide(&c, &det, bad_path, &notes);
    if dec.verdict.action == "block" && c.mode == "block" {
        return answer(gate::block_response(&c, &mut dec, verdict));
    }
    if dec.verdict.action == "challenge" {
        if let Some(r) = gate::rule_challenge(&c, &dec) {
            return answer(r);
        }
        gate::challenge_fallback(&mut dec, verdict, &notes.unchallenged);
    }
    if dec.verdict.action == "block" && c.mode == "monitor" {
        dec.verdict.action = "monitor".into();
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

        // An app the agent is not the edge of reads the headers from any peer, as before.
        let behind = route(false, "");
        assert_eq!(
            read_client_fingerprints(&req, &behind, &client),
            from_header
        );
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
}
