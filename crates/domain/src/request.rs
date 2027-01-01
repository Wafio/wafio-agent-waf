//! Request and decision types of the analyze path.

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::time::Instant;

/// Request headers: name → values in arrival order. The map is sorted by name,
/// so its iteration order is stable.
pub type Headers = BTreeMap<Vec<u8>, Vec<Vec<u8>>>;

/// `IncomingRequest.body_scan_skipped` for a body left undecoded because the
/// process-wide decode memory budget had no room (load-induced, never blocks).
pub const BODY_SCAN_SKIPPED_DECOMPRESS_BUDGET: &str = "decompress_budget";

/// The canonical request representation for analysis. Strings are raw bytes
/// (they may hold arbitrary bytes).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct IncomingRequest {
    pub method: Vec<u8>,
    /// Raw request-target as received (path + query), scanned as-is.
    pub uri: Vec<u8>,
    /// Decoded, normalized path the proxy forwards upstream; empty when the
    /// caller has no live proxy request (the analyzer derives it from `uri`).
    pub forwarded_path: Vec<u8>,
    /// The public path of the script a FastCGI upstream runs when `forwarded_path` does not say
    /// it (a folder, or a script with more path after it); empty otherwise. Rules that limit
    /// access apply to it too.
    pub script_path: Vec<u8>,
    /// The public path of the script a FastCGI backend runs for this request, empty when that
    /// cannot be told; `None` for any other backend. Exemptions with `match_script` read it.
    pub runs_script: Option<Vec<u8>>,
    pub headers: Headers,
    /// The trailer lines of a chunked body, in order. `headers` holds them too, each after the
    /// lines of the head with its name. The application gets none of them.
    pub trailers: Vec<(Vec<u8>, Vec<u8>)>,
    /// The `Host` the application gets when it is not the one in `headers`: the host of an
    /// absolute URL, which takes the header's place upstream. Engines read the header as written.
    pub app_host: Option<Vec<u8>>,
    pub remote_address: Vec<u8>,
    /// `remote_address` came from X-Forwarded-For / X-Real-IP of a trusted proxy;
    /// the L7 → XDP jail skips such clients.
    pub client_forwarded: bool,
    pub host: Vec<u8>,
    /// Body sent to the WAF (may be truncated for multipart).
    pub body: Vec<u8>,
    /// Complete upload body, separate from semantic input; None falls back to `body`.
    pub content_scan_body: Option<Vec<u8>>,
    /// The unpacked copy of a compressed upload of a binary type, for the file scan; the engines do not get it.
    pub unpacked_upload: Option<Vec<u8>>,
    /// A gzip body of several members, of which some readers take only the first.
    pub several_members: bool,
    /// Original body size in bytes, for the limit check.
    pub body_size: i64,
    /// Raw request Content-Type header value.
    pub content_type: Vec<u8>,
    /// Non-empty when the transport could not hand the analyzer the complete
    /// scannable body: `content_encoding:<enc>`, `decompress_limit`,
    /// `decompress_error`, `decompress_budget`.
    pub body_scan_skipped: String,
    /// The `decompress_limit` of `body_scan_skipped` depends on the request alone (ratio, size,
    /// number of codings), not on the memory that bodies share.
    pub past_unpack_limit: bool,
    pub user_agent: Vec<u8>,
    pub request_id: Vec<u8>,
    /// Modern TLS client fingerprint. From headers that disagree, one value a line.
    pub ja4: Vec<u8>,
    /// Legacy TLS client fingerprint (MD5 hash), in the same form.
    pub ja3: Vec<u8>,
    /// The visit is known to have come over plain HTTP, where a browser sends no Client Hints and
    /// no fetch metadata.
    pub plain_http: bool,
    /// A good bot entry takes the flood limit and the path rate limits off this request.
    pub skip_rate_limits: bool,
    /// A good bot that proved itself and is not scored: Bot protection does not refuse it.
    pub skip_bot_block: bool,
    /// Further ways an application may read the body, `body` being the first.
    pub other_readings: Vec<BodyReading>,
}

/// One more way an application may read a request body. Each reading is judged on its own, and
/// a request passes only when every reading passes.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct BodyReading {
    pub body: Vec<u8>,
    /// The text in the bytes of a compressed request as they were sent, which may be nothing
    /// but noise from the stream: a rule that asks what a body lacks, a script and the marks for
    /// binary bytes do not count.
    pub as_sent: bool,
    /// Text in a body declared to be a file: a hit is logged, and refuses the request only
    /// under `on_uninspected: block`.
    pub in_file: bool,
    /// What the decision event says of the body when this reading decides it.
    pub note: String,
}

impl IncomingRequest {
    /// This request with `body` as the inspected one, read in full.
    pub fn reading(&self, body: &[u8]) -> IncomingRequest {
        let sent = self.content_scan_body.as_ref().unwrap_or(&self.body);
        IncomingRequest {
            method: self.method.clone(),
            uri: self.uri.clone(),
            forwarded_path: self.forwarded_path.clone(),
            script_path: self.script_path.clone(),
            runs_script: self.runs_script.clone(),
            headers: self.headers.clone(),
            trailers: self.trailers.clone(),
            app_host: self.app_host.clone(),
            remote_address: self.remote_address.clone(),
            client_forwarded: self.client_forwarded,
            host: self.host.clone(),
            body: body.to_vec(),
            content_scan_body: (sent != body).then(|| sent.clone()),
            // The file scan runs on the request itself, not on a reading of it.
            unpacked_upload: None,
            several_members: false,
            body_size: self.body_size,
            content_type: self.content_type.clone(),
            body_scan_skipped: String::new(),
            past_unpack_limit: false,
            user_agent: self.user_agent.clone(),
            request_id: self.request_id.clone(),
            ja4: self.ja4.clone(),
            ja3: self.ja3.clone(),
            plain_http: self.plain_http,
            skip_rate_limits: self.skip_rate_limits,
            skip_bot_block: self.skip_bot_block,
            other_readings: Vec::new(),
        }
    }

    /// The headers the application gets: `headers` without the trailer lines, and with its `Host`.
    /// For rules, and for whatever reads that a header is not there.
    pub fn head_headers(&self) -> Cow<'_, Headers> {
        if self.trailers.is_empty() && self.app_host.is_none() {
            return Cow::Borrowed(&self.headers);
        }
        let mut headers = self.headers.clone();
        for (name, _) in &self.trailers {
            if let Some(values) = headers.get_mut(name) {
                values.pop();
                if values.is_empty() {
                    headers.remove(name);
                }
            }
        }
        if let Some(host) = &self.app_host {
            headers.insert(b"Host".to_vec(), vec![host.clone()]);
        }
        Cow::Owned(headers)
    }
}

/// How the decision was produced.
pub const ANALYZE_METHOD_SEMANTIC: &str = "semantic";
pub const ANALYZE_METHOD_POLICY: &str = "policy";
pub const ANALYZE_METHOD_GEO: &str = "geo";
pub const ANALYZE_METHOD_BOT: &str = "bot";
pub const ANALYZE_METHOD_BODY_LIMIT: &str = "body_limit";
pub const ANALYZE_METHOD_ERROR: &str = "error";
pub const ANALYZE_METHOD_CUSTOM_RULE: &str = "custom_rule";
pub const ANALYZE_METHOD_CONTENT_SCAN: &str = "content_scan";

/// The response of the analyze use case (allow / log / block).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AnalysisResult {
    /// "allow", "log", "block", "challenge".
    pub action: String,
    /// What the decision event carries as its score: the fixed number of the detection's category and tier
    /// (`decision_score` of the engine boundary), or the bot score of a bot decision. No verdict reads it.
    pub score: i64,
    /// Rule IDs that contributed. The semantic engines set none; the field stays for the
    /// decisions of earlier agents.
    pub rule_ids: Vec<i64>,
    pub categories: Vec<String>,
    /// If set and in the future: the client should block this key until then.
    pub block_until: Option<Instant>,
    pub message: Vec<u8>,
    pub analyze_method: String,
    pub match_detail: Vec<u8>,
    /// E.g. "body", "query:q", "header:Referer", "path".
    pub match_source: Vec<u8>,
    /// An engine named the match source input itself.
    pub match_source_exact: bool,
    /// Decoded value of the flagged part (None: unknown). In process only.
    pub match_value: Option<Vec<u8>>,
    /// The fields of the body that a refusal is about (`json:/content`), and every engine that refuses them. Both are
    /// empty when that is not known.
    pub tuning_components: Vec<String>,
    pub tuning_engines: Vec<String>,
    /// HTTP status override for block responses (0 = default 403).
    pub status_code: i64,
    pub cwe: String,
    pub mitre_techniques: Vec<String>,
    /// Comma-separated coverage flags ("" = complete).
    pub coverage: String,
    /// Detector keys the operator switched off for this request (project, path or tuning rule). Not a coverage gap and
    /// not in `coverage`: the decision event lists them as `engine_disabled:<key>` next to the gap flags.
    pub engines_off: Vec<String>,
    /// Detector keys whose blocking detection was held back as LOG on this request (`action: "log"`). The decision
    /// event lists them as `engine_log_only:<key>` after the `engine_disabled` marks.
    pub engines_log_only: Vec<String>,
    /// No semantic engine is installed in this agent, so nothing inspected the request for attacks. The decision
    /// event lists it as `engine_absent` next to the other marks.
    pub engine_absent: bool,
    /// The action was raised only because part of the request was not
    /// inspected; never feeds per-client penalties (IP jail).
    pub coverage_raised: bool,
    /// The place in `other_readings` of the body reading that decided. `None`: the body itself.
    pub decided_by: Option<usize>,
    /// With action "challenge": the pipeline verdict once the client holds a
    /// valid challenge cookie or cannot be challenged ("" reads as "allow").
    pub challenge_fallback: String,
}
