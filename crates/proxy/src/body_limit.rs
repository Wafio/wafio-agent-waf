//! The two size limits of a request body: `max_body_bytes` of the app (`413`) and
//! `request_body_limit` of the policy (its block page, block mode). A declared length decides both
//! before the body is read; a chunked body is read up to the limit.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use wafio_agent_io::client_ip::{effective_client_ip, tcp_peer_address};
use wafio_domain::ANALYZE_METHOD_BODY_LIMIT;
use wafio_engine_rules::decode_forwarded_path;

use crate::config::Route;
use crate::decision::{AnalysisRequest, Verdict, emit_decision_event};
use crate::head_parser::Head;
use crate::pipeline::{self, Done};
use crate::proxy::Shared;
use crate::request::InboundRequest;
use crate::response::OutboundResponse;
use crate::spool::Payload;

/// How much of a body the policy refuses is still read: what content sniffing looks at, which
/// holds the preview of the decision event.
const KEEP: usize = 64 << 10;

/// Where the read of one request's body stops.
pub(crate) struct Limits {
    /// `max_body_bytes`.
    pub max: usize,
    /// `max`, or less where the policy refuses a shorter body.
    pub stop: usize,
    /// The bytes of a refused body the decision still looks at.
    pub keep: usize,
}

impl Limits {
    pub(crate) fn of(route: &Route, head: &Head) -> Limits {
        let max = usize::try_from(route.proxy_config.max_body_bytes)
            .ok()
            .filter(|&n| n > 0)
            .unwrap_or(4 << 20);
        let mut limits = Limits {
            max,
            stop: max,
            keep: 0,
        };
        let policy = usize::try_from(route.analysis.analyze.request_body_limit).unwrap_or(0);
        let stop = max.min(policy.max(KEEP));
        let may_pass = head.content_length == -1
            || usize::try_from(head.content_length).is_ok_and(|n| n > stop);
        // Monitor mode only logs, so the body goes on whole.
        if !may_pass || policy == 0 || route.mode != "block" {
            return limits;
        }
        let path = decode_forwarded_path(&head.request_target).0;
        // A challenge answer is not inspected, and a decrypted body is counted by its plaintext.
        if pipeline::is_verify_post(&head.method, &path)
            || pipeline::may_decrypt(route, &head.method, &path)
        {
            return limits;
        }
        limits.stop = stop;
        // The start of a coded body cannot be decoded on its own.
        let coded = head.lines.iter().any(|(name, value)| {
            name.eq_ignore_ascii_case(b"content-encoding")
                && !value.eq_ignore_ascii_case(b"identity")
        });
        if !coded {
            limits.keep = KEEP;
        }
        limits
    }
}

/// The answer to a body over a limit: `data` is its start, `size` its length as far as it is
/// known. `None`: the connection drops.
pub(crate) async fn refuse(
    shared: &Arc<Shared>,
    route: &Arc<Route>,
    req: InboundRequest,
    data: Vec<u8>,
    size: usize,
    max: usize,
    peer: Option<IpAddr>,
) -> Option<OutboundResponse> {
    if size > max {
        record_too_large(shared, route, &req, size, peer);
        return Some(OutboundResponse::error(413, "Request body too large"));
    }
    // The rest of the body is still on its way, and only behind it would the client's end show.
    let client_left = std::future::pending();
    let body = Payload::Memory(data);
    match pipeline::handle(shared, route, req, body, size, peer, client_left).await {
        Ok(Done::Respond(r)) => Some(r),
        _ => None,
    }
}

fn record_too_large(
    shared: &Shared,
    route: &Route,
    req: &InboundRequest,
    size: usize,
    peer: Option<IpAddr>,
) {
    let remote = effective_client_ip(&tcp_peer_address(peer), &req.lines, &route.proxy_config);
    let request = AnalysisRequest {
        method: req.method.clone(),
        uri: req.request_target.clone(),
        host: req.host.clone(),
        remote_address: remote.into_bytes(),
        user_agent: req.user_agent.clone(),
        headers: crate::decision::recorded_headers(route, req),
        body_size: size as i64,
        ..Default::default()
    };
    let verdict = Verdict {
        action: "block".into(),
        categories: vec!["BodyLimit".into()],
        match_detail: b"max_body_bytes".to_vec(),
        analyze_method: ANALYZE_METHOD_BODY_LIMIT.into(),
        ..Default::default()
    };
    emit_decision_event(
        &shared.decisions,
        &route.app_id,
        &route.mode,
        &request,
        &verdict,
        Duration::ZERO,
        413,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{AppSpec, build_route};
    use crate::head_parser::parse_head;

    fn route(rules: &str) -> Route {
        build_route(&AppSpec {
            app_id: "a".into(),
            listen_host: String::new(),
            listen_port: 0,
            upstream: "http://127.0.0.1:1".into(),
            mode: "block".into(),
            proxy_config: br#"{"max_body_bytes":1048576}"#.to_vec(),
            rules_json: Vec::new(),
            fcgi_doc_root: String::new(),
            fcgi_index: String::new(),
            fcgi_keep_conn: false,
            maintenance: Vec::new(),
            analysis: Arc::new(crate::testing::analysis_setup(rules.as_bytes())),
            tls: None,
            compression: None,
            static_files: None,
            cache: None,
            session_cookies: Vec::new(),
        })
        .unwrap()
    }

    #[test]
    fn where_the_read_of_a_body_stops() {
        let route = route(
            r#"{"request_body_limit":"1K","path_exceptions":[{"path":"/pay","match":"prefix","field_rules":[
                {"field":"card","action":"decrypt_aes","methods":["POST"],
                 "aes_key":"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"}]}]}"#,
        );
        let stop = |request: &str| {
            let raw = format!("{request} HTTP/1.1\r\nHost: a\r\nContent-Length: 200000\r\n\r\n");
            Limits::of(&route, &parse_head(raw.as_bytes()).unwrap()).stop
        };
        // A policy limit under what content sniffing reads does not cut the read short of that.
        assert_eq!(stop("POST /a"), KEEP);
        // The answer to a challenge is not inspected.
        assert_eq!(stop("POST /_wafio/challenge/verify"), 1 << 20);
        // A decrypt rule: the limit counts the plaintext.
        assert_eq!(stop("POST /pay/now"), 1 << 20);
        // The rule names another method.
        assert_eq!(stop("PUT /pay/now"), KEEP);
    }
}
