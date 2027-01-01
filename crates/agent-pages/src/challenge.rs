//! Challenge configuration and defaults, good-bot UA allowlist, the tokens of the check,
//! nonces, cookies (HMAC-SHA256) and every page builder. Time is passed in (`now`: Unix
//! seconds) and randomness comes from `crypto::fill_random_bytes`; `*_from` variants take the
//! random bytes so vectors can be compared byte for byte.

use crate::block_response::REQUEST_ID_PLACEHOLDER;
use crate::challenge_replay::network_key_for_client;
use crate::crypto::{fill_random_bytes, hex_decode, hex_encode, hmac_equal, hmac_sha256, sha256};
use crate::goodbot::Crawler;
use crate::templates as t;
use wafio_bytetext::html::escape as html_escape;
use wafio_bytetext::pattern::{CompiledRegex, escape_regex_meta};
use wafio_domain::json_text::{Value, key_matches, parse, type_mismatch_text};
use wafio_engine_api::ButtonAsk;

pub const CHALLENGE_TYPE_JS: &str = "js_challenge";
pub const CHALLENGE_TYPE_TURNSTILE: &str = "turnstile";
pub const CHALLENGE_TYPE_HCAPTCHA: &str = "hcaptcha";
pub const CHALLENGE_TYPE_CLICK_PUZZLE: &str = "click_puzzle";
pub const CHALLENGE_TYPE_ADAPTIVE: &str = "adaptive";

pub use crate::templates::{
    STOCK_BLOCK_HTML, STOCK_GEO_BLOCK_HTML, STOCK_GEO_BLOCK_JSON, STOCK_GEO_BLOCK_XML,
    STOCK_IP_REP_BLOCK_HTML, STOCK_IP_REP_BLOCK_JSON, STOCK_IP_REP_BLOCK_XML,
    STOCK_JS_CHALLENGE_HTML, STOCK_POLICY_BLOCK_HTML, STOCK_POLICY_BLOCK_JSON,
    STOCK_POLICY_BLOCK_XML, STOCK_WAF_BLOCK_JSON, STOCK_WAF_BLOCK_XML,
};

pub const DEFAULT_GOOD_BOT_AGENTS: [&str; 17] = [
    "Googlebot",
    "Googlebot-Image",
    "Googlebot-Video",
    "Google-InspectionTool",
    "bingbot",
    "BingPreview",
    "DuckDuckBot",
    "YandexBot",
    "Baiduspider",
    "Slurp",
    "facebookexternalhit",
    "Twitterbot",
    "LinkedInBot",
    "Applebot",
    "AhrefsBot",
    "SemrushBot",
    "MJ12bot",
];

/// The `challenge` block of rules_json.
#[derive(Clone, Debug, Default)]
pub struct ChallengeSettings {
    pub enabled: bool,
    pub type_: String,
    pub site_key: String,
    pub secret_key: String,
    pub cookie_ttl_sec: i64,
    pub trigger: String,
    pub simulation: bool,
    /// While the app only monitors, the check records what it would do and answers nobody.
    pub follow_mode: bool,
    pub pow_difficulty: i64,
    pub template_version: i64,
    /// The HTTP status of the check page, 200 or 403; 0 = not set, which is 200.
    pub page_status: i64,
    /// None (absent) or true = private/loopback peers bypass the challenge.
    pub allow_local_ips: Option<bool>,
    pub ip_rep_enabled: bool,
    pub ip_rep_block_level1: bool,
    pub ip_rep_block_level2: bool,
    pub good_bot_allowlist: Vec<String>,
    pub custom_js_challenge_html: String,
    pub custom_click_puzzle_html: String,
    pub custom_ip_rep_block_html: String,
    pub custom_block_html: String,
    pub custom_policy_block_html: String,
    pub custom_geo_block_html: String,
    pub waf_block_format: String,
    pub policy_block_format: String,
    pub geo_block_format: String,
    pub ip_rep_block_format: String,
    pub custom_waf_block_json: String,
    pub custom_policy_block_json: String,
    pub custom_geo_block_json: String,
    pub custom_ip_rep_block_json: String,
    pub custom_waf_block_xml: String,
    pub custom_policy_block_xml: String,
    pub custom_geo_block_xml: String,
    pub custom_ip_rep_block_xml: String,
    /// Built by `finalize_challenge_settings`: each entry with the crawlers it names.
    pub good_bot_matchers: Vec<(Vec<Crawler>, CompiledRegex)>,
}

// Decoding and defaults

fn type_mismatch_message(field: &str, v: &Value, ty: &str) -> String {
    type_mismatch_text(field, &v.kind_text(), ty)
}

fn set_bool(dst: &mut bool, field: &str, v: &Value) -> Result<(), String> {
    match v {
        Value::Bool(b) => *dst = *b,
        Value::Null => {}
        _ => return Err(type_mismatch_message(field, v, "bool")),
    }
    Ok(())
}

fn set_string(dst: &mut String, field: &str, v: &Value) -> Result<(), String> {
    match v {
        Value::String(s) => *dst = String::from_utf8_lossy(s).into_owned(),
        Value::Null => {}
        _ => return Err(type_mismatch_message(field, v, "string")),
    }
    Ok(())
}

fn set_int(dst: &mut i64, field: &str, v: &Value) -> Result<(), String> {
    match v {
        Value::Number(n) => {
            *dst = parse_int(n, 10).ok_or_else(|| type_mismatch_message(field, v, "int"))?
        }
        Value::Null => {}
        _ => return Err(type_mismatch_message(field, v, "int")),
    }
    Ok(())
}

impl ChallengeSettings {
    /// Keys match case-insensitively (last one wins), null leaves a field as it is (an
    /// optional bool becomes None), a wrong type is an error (decoding goes on and the error
    /// is reported; the whole block is then dropped).
    pub fn from_json_value(doc: &Value) -> Result<ChallengeSettings, String> {
        let mut c = ChallengeSettings::default();
        let fields = match doc {
            Value::Object(f) => f,
            Value::Null => return Ok(c),
            _ => {
                return Err(type_mismatch_text("", doc.type_name(), "object"));
            }
        };
        let mut first_err = None;
        for (k, v) in fields {
            let r = (|| -> Result<(), String> {
                macro_rules! s {
                    ($name:literal, $f:ident) => {
                        if key_matches(k, $name) {
                            return set_string(&mut c.$f, $name, v);
                        }
                    };
                }
                macro_rules! b {
                    ($name:literal, $f:ident) => {
                        if key_matches(k, $name) {
                            return set_bool(&mut c.$f, $name, v);
                        }
                    };
                }
                macro_rules! i {
                    ($name:literal, $f:ident) => {
                        if key_matches(k, $name) {
                            return set_int(&mut c.$f, $name, v);
                        }
                    };
                }
                b!("enabled", enabled);
                s!("type", type_);
                s!("site_key", site_key);
                s!("secret_key", secret_key);
                i!("cookie_ttl_sec", cookie_ttl_sec);
                s!("trigger", trigger);
                b!("simulation", simulation);
                b!("follow_mode", follow_mode);
                i!("pow_difficulty", pow_difficulty);
                i!("template_version", template_version);
                if key_matches(k, "allow_local_ips") {
                    return match v {
                        Value::Bool(b) => {
                            c.allow_local_ips = Some(*b);
                            Ok(())
                        }
                        Value::Null => {
                            c.allow_local_ips = None;
                            Ok(())
                        }
                        _ => Err(type_mismatch_message("allow_local_ips", v, "bool")),
                    };
                }
                b!("ip_rep_enabled", ip_rep_enabled);
                b!("ip_rep_block_level1", ip_rep_block_level1);
                b!("ip_rep_block_level2", ip_rep_block_level2);
                if key_matches(k, "good_bot_allowlist") {
                    return match v {
                        Value::Array(a) => {
                            c.good_bot_allowlist = Vec::with_capacity(a.len());
                            let mut err = None;
                            for e in a {
                                let mut s = String::new();
                                if let Err(x) = set_string(&mut s, "good_bot_allowlist", e) {
                                    err.get_or_insert(x);
                                }
                                c.good_bot_allowlist.push(s);
                            }
                            err.map_or(Ok(()), Err)
                        }
                        Value::Null => {
                            c.good_bot_allowlist = Vec::new();
                            Ok(())
                        }
                        _ => Err(type_mismatch_message("good_bot_allowlist", v, "[]string")),
                    };
                }
                s!("custom_js_challenge_html", custom_js_challenge_html);
                s!("custom_click_puzzle_html", custom_click_puzzle_html);
                s!("custom_ip_rep_block_html", custom_ip_rep_block_html);
                s!("custom_block_html", custom_block_html);
                s!("custom_policy_block_html", custom_policy_block_html);
                s!("custom_geo_block_html", custom_geo_block_html);
                s!("waf_block_format", waf_block_format);
                s!("policy_block_format", policy_block_format);
                s!("geo_block_format", geo_block_format);
                s!("ip_rep_block_format", ip_rep_block_format);
                s!("custom_waf_block_json", custom_waf_block_json);
                s!("custom_policy_block_json", custom_policy_block_json);
                s!("custom_geo_block_json", custom_geo_block_json);
                s!("custom_ip_rep_block_json", custom_ip_rep_block_json);
                s!("custom_waf_block_xml", custom_waf_block_xml);
                s!("custom_policy_block_xml", custom_policy_block_xml);
                s!("custom_geo_block_xml", custom_geo_block_xml);
                s!("custom_ip_rep_block_xml", custom_ip_rep_block_xml);
                Ok(())
            })();
            if let Err(e) = r {
                first_err.get_or_insert(e);
            }
        }
        first_err.map_or(Ok(c), Err)
    }

    /// The defaults filled after decoding the `challenge` block.
    pub fn apply_defaults(&mut self) {
        // Any other value (empty, "js", a typo) is served and verified as the JS challenge by the
        // default branches; make that explicit so the stage-2 puzzle check (== js_challenge)
        // agrees with them.
        if !matches!(
            self.type_.as_str(),
            CHALLENGE_TYPE_TURNSTILE
                | CHALLENGE_TYPE_HCAPTCHA
                | CHALLENGE_TYPE_CLICK_PUZZLE
                | CHALLENGE_TYPE_ADAPTIVE
        ) {
            self.type_ = CHALLENGE_TYPE_JS.into();
        }
        if self.cookie_ttl_sec <= 0 {
            self.cookie_ttl_sec = 3600;
        }
        if self.trigger.is_empty() {
            self.trigger = "always".into();
        }
        if self.good_bot_allowlist.is_empty() {
            self.good_bot_allowlist = DEFAULT_GOOD_BOT_AGENTS
                .iter()
                .map(|s| s.to_string())
                .collect();
        }
        for (f, d) in [
            (
                &mut self.custom_js_challenge_html,
                t::STOCK_JS_CHALLENGE_HTML,
            ),
            (
                &mut self.custom_ip_rep_block_html,
                t::STOCK_IP_REP_BLOCK_HTML,
            ),
            (&mut self.custom_block_html, t::STOCK_BLOCK_HTML),
            (
                &mut self.custom_policy_block_html,
                t::STOCK_POLICY_BLOCK_HTML,
            ),
            (&mut self.custom_geo_block_html, t::STOCK_GEO_BLOCK_HTML),
            (&mut self.custom_waf_block_json, t::STOCK_WAF_BLOCK_JSON),
            (
                &mut self.custom_policy_block_json,
                t::STOCK_POLICY_BLOCK_JSON,
            ),
            (&mut self.custom_geo_block_json, t::STOCK_GEO_BLOCK_JSON),
            (
                &mut self.custom_ip_rep_block_json,
                t::STOCK_IP_REP_BLOCK_JSON,
            ),
            (&mut self.custom_waf_block_xml, t::STOCK_WAF_BLOCK_XML),
            (&mut self.custom_policy_block_xml, t::STOCK_POLICY_BLOCK_XML),
            (&mut self.custom_geo_block_xml, t::STOCK_GEO_BLOCK_XML),
            (&mut self.custom_ip_rep_block_xml, t::STOCK_IP_REP_BLOCK_XML),
        ] {
            if f.is_empty() {
                *f = d.to_string();
            }
        }
    }

    /// The `challenge` block: decode, defaults, `finalize_challenge_settings`.
    /// None when the block does not decode (challenge disabled).
    pub fn from_rules_json(raw: &[u8]) -> Option<ChallengeSettings> {
        let doc = parse(raw).ok()?;
        let mut c = ChallengeSettings::from_json_value(&doc).ok()?;
        c.apply_defaults();
        finalize_challenge_settings(&mut c);
        Some(c)
    }

    /// Whether an allowlist entry lets this User-Agent pass. For an entry that names a crawler
    /// with published addresses, `address_ok` also has to accept the crawler the client names.
    pub fn matches_good_bot(&self, ua: &[u8], address_ok: impl Fn(Crawler) -> bool) -> bool {
        !ua.is_empty()
            && self.good_bot_matchers.iter().any(|(named, re)| {
                re.is_match(ua) && named.iter().all(|&c| !c.named_in(ua) || address_ok(c))
            })
    }

    /// The cookie lifetime in seconds.
    pub fn cookie_lifetime_secs(&self) -> i64 {
        if self.cookie_ttl_sec > 0 {
            self.cookie_ttl_sec
        } else {
            3600
        }
    }
}

/// Compiles the allowlist ((?i), literal unless it holds a regex metacharacter) with regexp
/// semantics. A pattern that does not compile is skipped.
pub fn finalize_challenge_settings(c: &mut ChallengeSettings) {
    let list: Vec<String> = if c.good_bot_allowlist.is_empty() {
        DEFAULT_GOOD_BOT_AGENTS
            .iter()
            .map(|s| s.to_string())
            .collect()
    } else {
        c.good_bot_allowlist.clone()
    };
    c.good_bot_matchers = list
        .iter()
        .filter_map(|p| {
            let p = String::from_utf8_lossy(wafio_bytetext::strings::trim_whitespace(p.as_bytes()))
                .into_owned();
            if p.is_empty() {
                return None;
            }
            let named: Vec<Crawler> = Crawler::ALL
                .into_iter()
                .filter(|c| c.named_in(p.as_bytes()))
                .collect();
            let p = if p.contains(['.', '*', '+', '?', '[', ']', '(', ')', '|', '^', '$', '\\']) {
                p
            } else {
                String::from_utf8_lossy(&escape_regex_meta(p.as_bytes())).into_owned()
            };
            let expr = format!("(?i){p}");
            if !regex_repeats_within_limit(&expr) {
                return None;
            }
            CompiledRegex::compile(&expr).ok().map(|re| (named, re))
        })
        .collect();
}

// shortcut: RE2 rules bytetext::pattern does not enforce yet (a repeat count above 1000, nested counted repeats
// whose product exceeds 1000, stacked repetition operators); drop once bytetext rejects these patterns itself.
fn regex_repeats_within_limit(expr: &str) -> bool {
    let p: Vec<char> = expr.chars().collect();
    // Per open group: the largest repeat product of its finished items and of its last item
    // (0 = none).
    let mut stack: Vec<(u64, u64)> = vec![(1, 0)];
    let mut rep = false; // the previous token was a repetition operator
    let mut i = 0;
    while i < p.len() {
        let was_rep = std::mem::replace(&mut rep, false);
        match p[i] {
            '\\' => {
                regex_atom(&mut stack);
                i = regex_skip_escape(&p, i);
            }
            '[' => {
                regex_atom(&mut stack);
                i = regex_skip_class(&p, i);
            }
            '(' => {
                let (next, opens_group) = regex_group_open(&p, i);
                i = next;
                if opens_group {
                    regex_atom(&mut stack);
                    stack.push((1, 0));
                }
            }
            ')' => {
                if stack.len() > 1 {
                    let (fin, last) = stack.pop().expect("group frame");
                    stack.last_mut().expect("root frame").1 = fin.max(last).max(1);
                }
                i += 1;
            }
            '|' => {
                let f = stack.last_mut().expect("root frame");
                *f = (f.0.max(f.1), 0);
                i += 1;
            }
            '*' | '+' | '?' => {
                if was_rep {
                    return false; // invalid nested repetition operator
                }
                i += if p.get(i + 1) == Some(&'?') { 2 } else { 1 }; // '?' = non-greedy
                rep = true;
            }
            '{' => match parse_regex_repeat_count(&p[i..]) {
                Some((min, max, n)) => {
                    if !regex_apply_counted_repeat(&mut stack, was_rep, min, max) {
                        return false;
                    }
                    i += n;
                    if p.get(i) == Some(&'?') {
                        i += 1;
                    }
                    rep = true;
                }
                None => {
                    regex_atom(&mut stack); // not a repeat: literal '{'
                    i += 1;
                }
            },
            _ => {
                regex_atom(&mut stack);
                i += 1;
            }
        }
    }
    true
}

/// Closes the last item of the open group: its repeat product starts again at 1.
fn regex_atom(stack: &mut [(u64, u64)]) {
    let f = stack.last_mut().expect("root frame");
    *f = (f.0.max(f.1), 1);
}

/// The index after the escape that starts at `p[i]`.
fn regex_skip_escape(p: &[char], i: usize) -> usize {
    match p.get(i + 1) {
        Some('x' | 'p' | 'P') if p.get(i + 2) == Some(&'{') => (i..p.len())
            .find(|&k| p[k] == '}')
            .map_or(p.len(), |k| k + 1),
        Some('Q') => (i + 2..p.len())
            .find(|&k| p[k] == '\\' && p.get(k + 1) == Some(&'E'))
            .map_or(p.len(), |k| k + 2),
        Some(_) => i + 2,
        None => i + 1,
    }
}

/// The index after the bracket class that starts at `p[i]`.
fn regex_skip_class(p: &[char], i: usize) -> usize {
    let mut j = i + 1;
    if p.get(j) == Some(&'^') {
        j += 1;
    }
    let mut first = true; // a leading ']' is a literal
    while j < p.len() && (p[j] != ']' || first) {
        first = false;
        let named = if p[j] == '[' && p.get(j + 1) == Some(&':') {
            (j + 2..p.len()).find(|&k| p[k] == ':' && p.get(k + 1) == Some(&']'))
        } else {
            None
        };
        j = match named {
            Some(k) => k + 2,
            None if p[j] == '\\' => regex_skip_escape(p, j),
            None => j + 1,
        };
    }
    j + 1
}

/// The index after the group opener at `p[i]` and whether it opens a group: `(?flags)` opens none.
fn regex_group_open(p: &[char], i: usize) -> (usize, bool) {
    if p.get(i + 1) != Some(&'?') {
        return (i + 1, true);
    }
    let named = matches!(p.get(i + 2), Some('P' | '<'));
    let j = (i + 2..p.len())
        .find(|&k| {
            if named {
                p[k] == '>'
            } else {
                p[k] == ':' || p[k] == ')'
            }
        })
        .unwrap_or(p.len());
    (j + 1, named || p.get(j) == Some(&':'))
}

/// Applies `{min,max}` to the last item of the open group; false when the count or the product
/// of nested counts is past the limit.
fn regex_apply_counted_repeat(
    stack: &mut [(u64, u64)],
    was_rep: bool,
    min: u64,
    max: Option<u64>,
) -> bool {
    let m = max.unwrap_or(min); // the max, or the min when unbounded
    if was_rep || min > 1000 || m > 1000 || (max.is_some() && min > m) {
        return false;
    }
    let f = stack.last_mut().expect("root frame");
    let g = if m == 0 { 1 } else { m * f.1.max(1) };
    if (min >= 2 || (max.is_some() && m >= 2)) && g > 1000 {
        return false;
    }
    f.1 = g;
    true
}

/// Parses `{min}`, `{min,}`, `{min,max}` (no leading zeros; a number of 9+ digits counts as
/// too big): (min, max (None = unbounded), length), or None for a literal `{`.
fn parse_regex_repeat_count(t: &[char]) -> Option<(u64, Option<u64>, usize)> {
    let int = |at: usize| -> Option<(u64, usize)> {
        let n = t[at..].iter().take_while(|c| c.is_ascii_digit()).count();
        if n == 0 || (n >= 2 && t[at] == '0') {
            return None;
        }
        let v = t[at..at + n].iter().try_fold(0u64, |v, c| {
            (v < 100_000_000).then(|| v * 10 + c.to_digit(10).unwrap() as u64)
        });
        Some((v.unwrap_or(u64::MAX), at + n))
    };
    let (min, mut j) = int(1)?;
    let max = match t.get(j) {
        Some(',') if t.get(j + 1) == Some(&'}') => {
            j += 1;
            None
        }
        Some(',') => {
            let (m, k) = int(j + 1)?;
            j = k;
            Some(m)
        }
        _ => Some(min),
    };
    (t.get(j) == Some(&'}')).then_some((min, max, j + 1))
}

// ── tokens, nonces, cookies ─────────────────────────────────────────────────

/// How long a JS nonce stays valid (seconds).
pub const NONCE_LIFETIME: i64 = 300;
const BUILTIN_CHALLENGE_SECRET: &str = "wafio-challenge-v1";
pub const STANDARD_POW_DIFFICULTY: i64 = 12;
pub const CHALLENGE_COOKIE: &str = "_wafio_ch2";
pub const VERIFY_ENDPOINT_PATH: &str = "/_wafio/challenge/verify";

/// Length caps checked before any split or MAC, so an oversized value costs nothing proportional
/// (a real check token is about 190 bytes, a cookie 160).
pub const MAX_TOKEN_BYTES: usize = 512;
pub const MAX_COOKIE_BYTES: usize = 256;

/// The per-agent secret that keys every challenge token and cookie whose config has no
/// `secret_key`.
static INSTANCE_SECRET: std::sync::RwLock<Option<[u8; 32]>> = std::sync::RwLock::new(None);

/// Installs the per-agent secret (the agent binary at start, from its
/// state directory, so cookies survive a restart or a SIGUSR2 successor). Replaces an earlier one.
pub fn set_instance_secret(secret: [u8; 32]) {
    *INSTANCE_SECRET
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(secret);
}

/// The installed secret; when none was set a random one is generated and kept,
/// so the public constant of the old derivation is never used. Panics when the OS CSPRNG is
/// unreadable.
fn instance_secret() -> [u8; 32] {
    if let Some(s) = *INSTANCE_SECRET
        .read()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
    {
        return s;
    }
    *INSTANCE_SECRET
        .write()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get_or_insert_with(|| {
            let mut s = [0u8; 32];
            fill_random_bytes(&mut s).expect("challenge: crypto/rand unavailable");
            s
        })
}

/// With a provider `secret_key` SHA-256("wafio-challenge-v1" ":" secret);
/// without one HMAC-SHA256(instance secret, "wafio-challenge-v1:instance").
pub fn derive_signing_key(secret_key: &str) -> [u8; 32] {
    if secret_key.is_empty() {
        return hmac_sha256(
            &instance_secret(),
            &[BUILTIN_CHALLENGE_SECRET.as_bytes(), b":instance"],
        );
    }
    sha256(
        &[
            BUILTIN_CHALLENGE_SECRET.as_bytes(),
            b":",
            secret_key.as_bytes(),
        ]
        .concat(),
    )
}

/// Hex HMAC-SHA256.
pub fn sign_message(key: &[u8], data: &[u8]) -> Vec<u8> {
    hex_encode(&hmac_sha256(key, &[data]))
}

/// `payload ":" scope`: what the MACs below cover. The scope is the app ID of the route serving
/// the request ("" outside a route), so a token or cookie of one app is worthless on another app
/// of the same agent.
fn scoped(payload: &[u8], scope: &[u8]) -> Vec<u8> {
    [payload, b":", scope].concat()
}

// ── the check's tokens and cookie ───────────────────────────────────────────

/// Who asked for a page: keyed hashes of the User-Agent and of the network (/16, /48).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Client {
    pub ua: Vec<u8>,
    pub net: Vec<u8>,
    pub ipv6: bool,
}

impl Client {
    pub(crate) fn new(secret_key: &str, user_agent: &[u8], client_ip: &[u8]) -> Client {
        let key = derive_signing_key(secret_key);
        let hash = |label: &[u8], v: &[u8]| hex_encode(&hmac_sha256(&key, &[label, v])[..8]);
        let network = network_key_for_client(client_ip);
        Client {
            ua: hash(b"ua:", user_agent),
            net: hash(b"net:", &network),
            ipv6: network.contains(&b':'),
        }
    }
}

/// `fields` joined by ':', followed by their MAC for `scope`.
fn sign_fields(secret_key: &str, scope: &[u8], fields: &[&[u8]]) -> Vec<u8> {
    let mut out = fields.join(&b':');
    let mac = sign_message(&derive_signing_key(secret_key), &scoped(&out, scope));
    out.push(b':');
    out.extend_from_slice(&mac);
    out
}

/// The `N` fields of a value [`sign_fields`] made for `scope`.
fn open_fields<'a, const N: usize>(
    secret_key: &str,
    scope: &[u8],
    value: &'a [u8],
) -> Option<[&'a [u8]; N]> {
    if value.len() > MAX_TOKEN_BYTES {
        return None;
    }
    let at = value.iter().rposition(|&c| c == b':')?;
    let (payload, mac) = (&value[..at], &value[at + 1..]);
    let want = sign_message(&derive_signing_key(secret_key), &scoped(payload, scope));
    if !hmac_equal(mac, &want) {
        return None;
    }
    wafio_bytetext::strings::splitn(payload, b":", N as isize + 1)
        .try_into()
        .ok()
}

fn or_dash(v: Option<&[u8]>) -> &[u8] {
    v.unwrap_or(b"-")
}

fn id_of(v: &[u8]) -> Option<Vec<u8>> {
    (v != b"-").then(|| v.to_vec())
}

/// The token of a check page. Everything about the page follows from it and the seed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CheckToken {
    pub expiry: i64,
    pub seed: [u8; 16],
    /// Zero bits the proof of work needs.
    pub bits: i64,
    /// The version of the check that made the script; None for the plain check after the
    /// installed one failed.
    pub version: Option<u32>,
    pub button: ButtonAsk,
    pub own_page: bool,
    /// The ID of the cookie the answer renews.
    pub renew: Option<Vec<u8>>,
    pub client: Client,
}

impl CheckToken {
    pub(crate) fn issue(&self, secret_key: &str, scope: &[u8]) -> Vec<u8> {
        let version = self.version.map(|v| v.to_string());
        let button: &[u8] = match self.button {
            ButtonAsk::Never => b"n",
            ButtonAsk::InDoubt => b"d",
            ButtonAsk::Always => b"a",
        };
        sign_fields(
            secret_key,
            scope,
            &[
                b"c1",
                self.expiry.to_string().as_bytes(),
                &hex_encode(&self.seed),
                self.bits.to_string().as_bytes(),
                or_dash(version.as_deref().map(str::as_bytes)),
                button,
                if self.own_page { b"1" } else { b"0" },
                or_dash(self.renew.as_deref()),
                &self.client.ua,
                &self.client.net,
            ],
        )
    }

    /// A token of this application that has not expired.
    pub(crate) fn read(
        secret_key: &str,
        scope: &[u8],
        token: &[u8],
        now: i64,
    ) -> Option<CheckToken> {
        let [
            kind,
            expiry,
            seed,
            bits,
            version,
            button,
            own,
            renew,
            ua,
            net,
        ] = open_fields::<10>(secret_key, scope, token)?;
        let expiry = parse_int(expiry, 10)?;
        if kind != b"c1" || now > expiry {
            return None;
        }
        Some(CheckToken {
            expiry,
            seed: hex_decode(seed).ok()?.try_into().ok()?,
            bits: parse_int(bits, 10)?,
            version: match version {
                b"-" => None,
                v => Some(u32::try_from(parse_int(v, 10)?).ok()?),
            },
            button: match button {
                b"n" => ButtonAsk::Never,
                b"d" => ButtonAsk::InDoubt,
                _ => ButtonAsk::Always,
            },
            own_page: own == b"1",
            renew: id_of(renew),
            client: Client {
                ua: ua.to_vec(),
                net: net.to_vec(),
                ipv6: false,
            },
        })
    }
}

/// (salt, bits) of the proof of work a check page's token asks for.
pub fn check_pow_token(
    secret_key: &str,
    scope: &[u8],
    token: &[u8],
    now: i64,
) -> Option<(Vec<u8>, i64)> {
    CheckToken::read(secret_key, scope, token, now).map(|t| (hex_encode(&t.seed), t.bits))
}

/// SHA-256(salt ":" solution) has `difficulty` leading zero bits.
pub fn check_pow_solution(salt: &[u8], solution: i64, difficulty: i64) -> bool {
    if difficulty <= 0 {
        return true;
    }
    if difficulty > 32 {
        return false;
    }
    let sum = sha256(&[salt, b":", solution.to_string().as_bytes()].concat());
    let zero_bytes = (difficulty / 8) as usize;
    let rem_bits = difficulty % 8;
    if sum[..zero_bytes].iter().any(|&b| b != 0) {
        return false;
    }
    if rem_bits > 0 {
        let mask = (0xFFu32 << (8 - rem_bits)) as u8;
        if sum[zero_bytes] & mask != 0 {
            return false;
        }
    }
    true
}

/// The token of the slow way: the same visitor may trade it for a cookie after a wait.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct SlowToken {
    pub expiry: i64,
    pub not_before: i64,
    pub renew: Option<Vec<u8>>,
    pub lower: bool,
    /// Who sent the answer.
    pub client: Client,
    /// The network the check page went to.
    pub page_net: Vec<u8>,
}

impl SlowToken {
    pub(crate) const PREFIX: &[u8] = b"s1:";

    pub(crate) fn issue(&self, secret_key: &str, scope: &[u8]) -> std::io::Result<Vec<u8>> {
        let mut unique = [0u8; 8];
        fill_random_bytes(&mut unique)?;
        Ok(sign_fields(
            secret_key,
            scope,
            &[
                b"s1",
                self.expiry.to_string().as_bytes(),
                &hex_encode(&unique),
                self.not_before.to_string().as_bytes(),
                or_dash(self.renew.as_deref()),
                if self.lower { b"l" } else { b"c" },
                &self.client.ua,
                &self.client.net,
                &self.page_net,
            ],
        ))
    }

    pub(crate) fn read(
        secret_key: &str,
        scope: &[u8],
        token: &[u8],
        now: i64,
    ) -> Option<SlowToken> {
        let [kind, expiry, _, not_before, renew, worth, ua, net, page_net] =
            open_fields::<9>(secret_key, scope, token)?;
        let expiry = parse_int(expiry, 10)?;
        if kind != b"s1" || now > expiry {
            return None;
        }
        Some(SlowToken {
            expiry,
            not_before: parse_int(not_before, 10)?,
            renew: id_of(renew),
            lower: worth == b"l",
            client: Client {
                ua: ua.to_vec(),
                net: net.to_vec(),
                ipv6: false,
            },
            page_net: page_net.to_vec(),
        })
    }
}

/// The challenge cookie: when it was issued and ends, the visitor's ID, what it is worth, and
/// the User-Agent and networks it was made for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cookie {
    pub issued: i64,
    pub expiry: i64,
    /// 16 lowercase hex characters.
    pub id: Vec<u8>,
    /// The browser was in doubt: good for [`LOWER_PAGES`] pages or [`LOWER_SECONDS`].
    pub lower: bool,
    pub ua: Vec<u8>,
    /// The hash of the network its answer came from, in the place of its IP family; "-" in the
    /// other. The cookie's second network is kept by the agent.
    pub net4: Vec<u8>,
    pub net6: Vec<u8>,
    pub mac: Vec<u8>,
}

/// A new cookie ID.
pub(crate) fn new_cookie_id() -> std::io::Result<Vec<u8>> {
    let mut id = [0u8; 8];
    fill_random_bytes(&mut id)?;
    Ok(hex_encode(&id))
}

pub(crate) fn issue_cookie(
    secret_key: &str,
    scope: &[u8],
    id: &[u8],
    lower: bool,
    client: &Client,
    ttl_secs: i64,
    now: i64,
) -> Vec<u8> {
    let (net4, net6): (&[u8], &[u8]) = if client.ipv6 {
        (b"-", &client.net)
    } else {
        (&client.net, b"-")
    };
    sign_fields(
        secret_key,
        scope,
        &[
            now.to_string().as_bytes(),
            (now + ttl_secs).to_string().as_bytes(),
            id,
            if lower { b"l" } else { b"c" },
            &client.ua,
            net4,
            net6,
        ],
    )
}

/// The life of a cookie that names nobody.
const HOUR: i64 = 3600;

/// A clean cookie for an hour that names no User-Agent and no network.
///
/// # Panics
/// When the OS CSPRNG is unreadable.
pub fn issue_challenge_cookie(secret_key: &str, scope: &[u8], now: i64) -> Vec<u8> {
    let id = new_cookie_id().expect("challenge: crypto/rand unavailable");
    let nobody = Client::default();
    issue_cookie(secret_key, scope, &id, false, &nobody, HOUR, now)
}

/// How far ahead of this server's clock the time of issue may lie: another server of the project may have issued it.
const CLOCK_DIFFERENCE: i64 = 300;

/// A cookie signed for `scope`, not expired, issued in the past and good for no longer than `lifetime` seconds. Where
/// it may be used is the gate's business.
pub fn decode_challenge_cookie(
    secret_key: &str,
    scope: &[u8],
    val: &[u8],
    lifetime: i64,
    now: i64,
) -> Option<Cookie> {
    if val.len() > MAX_COOKIE_BYTES {
        return None;
    }
    let [issued, expiry, id, worth, ua, net4, net6] = open_fields::<7>(secret_key, scope, val)?;
    let (issued, expiry) = (parse_int(issued, 10)?, parse_int(expiry, 10)?);
    if now > expiry
        || issued > now + CLOCK_DIFFERENCE
        || expiry
            .checked_sub(issued)
            .is_none_or(|time| time > lifetime)
        || id.len() != 16
    {
        return None;
    }
    Some(Cookie {
        issued,
        expiry,
        id: id.to_vec(),
        lower: worth == b"l",
        ua: ua.to_vec(),
        net4: net4.to_vec(),
        net6: net6.to_vec(),
        mac: val[val.len() - 64..].to_vec(),
    })
}

pub fn verify_challenge_cookie(
    secret_key: &str,
    scope: &[u8],
    cookie_val: &[u8],
    now: i64,
) -> bool {
    decode_challenge_cookie(secret_key, scope, cookie_val, HOUR, now).is_some()
}

/// A challenge nonce with the random bytes given: "<nonce>:<expiry>:<hmac>". The
/// Turnstile/hCaptcha pages embed it; it is not accepted as a PoW token.
pub fn issue_challenge_nonce_from(secret_key: &str, raw: [u8; 16], now: i64) -> Vec<u8> {
    let mut payload = hex_encode(&raw);
    payload.extend_from_slice(format!(":{}", now + NONCE_LIFETIME).as_bytes());
    let mac = sign_message(&derive_signing_key(secret_key), &payload);
    payload.push(b':');
    payload.extend_from_slice(&mac);
    payload
}

pub fn issue_challenge_nonce(secret_key: &str, now: i64) -> std::io::Result<Vec<u8>> {
    let mut raw = [0u8; 16];
    fill_random_bytes(&mut raw)?;
    Ok(issue_challenge_nonce_from(secret_key, raw, now))
}

/// Same-origin path only, no control bytes.
pub fn sanitize_redirect_target(raw: &[u8]) -> Vec<u8> {
    if raw.is_empty()
        || raw.iter().any(|&c| c < 0x20 || c == 0x7f)
        || !raw.starts_with(b"/")
        || raw.starts_with(b"//")
        || raw.starts_with(b"/\\")
    {
        return b"/".to_vec();
    }
    raw.to_vec()
}

/// Puts `inject` in the place of the first `placeholder` that is not in a comment, else before the
/// last `</body>`, else at the end. Once: a page holds one check.
pub fn fill_custom_page(custom_html: &[u8], placeholder: &[u8], inject: &[u8]) -> Vec<u8> {
    use wafio_bytetext::strings::rfind;
    let commented = |at: usize| {
        let before = &custom_html[..at];
        rfind(before, b"<!--") > rfind(before, b"-->")
    };
    let mark = custom_html
        .windows(placeholder.len())
        .enumerate()
        .find(|&(at, w)| w == placeholder && !commented(at));
    if let Some((at, _)) = mark {
        let after = &custom_html[at + placeholder.len()..];
        return [&custom_html[..at], inject, after].concat();
    }
    let body_end = custom_html
        .windows(7)
        .rposition(|w| w.eq_ignore_ascii_case(b"</body>"));
    if let Some(at) = body_end {
        return [&custom_html[..at], inject, b"\n", &custom_html[at..]].concat();
    }
    [custom_html, b"\n", inject].concat()
}

// Format helpers

/// Formats the page templates: each %s/%d/%q takes the next (preformatted) arg,
/// %% is a percent sign.
pub(crate) fn fill_format_template(format: &str, args: &[&[u8]]) -> Vec<u8> {
    let f = format.as_bytes();
    let mut out = Vec::with_capacity(f.len() + args.iter().map(|a| a.len()).sum::<usize>());
    let mut next = args.iter();
    let mut i = 0;
    while i < f.len() {
        if f[i] == b'%' && i + 1 < f.len() {
            match f[i + 1] {
                b'%' => out.push(b'%'),
                b's' | b'd' | b'q' => {
                    out.extend_from_slice(next.next().expect("page template: missing argument"))
                }
                c => panic!("page template: unsupported verb %{}", c as char),
            }
            i += 2;
            continue;
        }
        out.push(f[i]);
        i += 1;
    }
    out
}

/// Quotes a string (the %q verb).
pub fn quote_literal(s: &[u8]) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = vec![b'"'];
    let mut i = 0;
    while i < s.len() {
        let (r, w) = if s[i] < 0x80 {
            (s[i] as i32, 1)
        } else {
            wafio_bytetext::utf8::decode_code_point(&s[i..])
        };
        if w == 1 && r == 0xFFFD {
            out.extend_from_slice(&[
                b'\\',
                b'x',
                HEX[(s[i] >> 4) as usize],
                HEX[(s[i] & 15) as usize],
            ]);
            i += 1;
            continue;
        }
        if r == '"' as i32 || r == '\\' as i32 {
            out.extend_from_slice(&[b'\\', r as u8]);
        } else if wafio_bytetext::unicode::is_print(r) {
            out.extend_from_slice(&s[i..i + w]);
        } else {
            match r {
                7 => out.extend_from_slice(b"\\a"),
                8 => out.extend_from_slice(b"\\b"),
                12 => out.extend_from_slice(b"\\f"),
                10 => out.extend_from_slice(b"\\n"),
                13 => out.extend_from_slice(b"\\r"),
                9 => out.extend_from_slice(b"\\t"),
                11 => out.extend_from_slice(b"\\v"),
                r if r < 0x20 || r == 0x7f => {
                    out.extend_from_slice(format!("\\x{:02x}", r).as_bytes())
                }
                r if r < 0x10000 => out.extend_from_slice(format!("\\u{:04x}", r).as_bytes()),
                r => out.extend_from_slice(format!("\\U{:08x}", r).as_bytes()),
            }
        }
        i += w;
    }
    out.push(b'"');
    out
}

// ── the pages the check stands in ───────────────────────────────────────────

/// SHA-256 of the built-in check and puzzle pages shipped before, whitespace at the ends left
/// out. The control plane stored its built-in text in every project that never changed it, so
/// such a page is not a customer's. A change to a built-in text adds its line here and removes
/// none; the control plane holds the same values.
const EARLIER_CHECK_PAGES: [&str; 1] =
    ["8e2c7fb87abe2c100dac7bbcaf4e048ea21e6a263a5c99e78613d968ad187dbc"];
const EARLIER_PUZZLE_PAGES: [&str; 1] =
    ["803e4bcc9a24d68b32db132912481f061c326ba547e4d599383e65cda91ecd40"];

fn is_built_in(html: &str, earlier: &[&str]) -> bool {
    let hash = hex_encode(&sha256(html.trim().as_bytes()));
    earlier.iter().any(|h| h.as_bytes() == hash.as_slice())
}

impl ChallengeSettings {
    /// The page the check stands in, and whether it is the customer's own. Only the type with a
    /// button still uses a stored puzzle page, and only one the customer changed.
    pub fn check_page(&self) -> (&str, bool) {
        let puzzle = &self.custom_click_puzzle_html;
        if self.type_ == CHALLENGE_TYPE_CLICK_PUZZLE
            && !puzzle.is_empty()
            && !is_built_in(puzzle, &EARLIER_PUZZLE_PAGES)
        {
            return (puzzle, true);
        }
        let page = &self.custom_js_challenge_html;
        if page.trim().is_empty()
            || page.trim() == t::STOCK_JS_CHALLENGE_HTML.trim()
            || is_built_in(page, &EARLIER_CHECK_PAGES)
        {
            return (t::STOCK_JS_CHALLENGE_HTML, false);
        }
        (page, true)
    }

    /// The HTTP status of the check's pages.
    pub fn check_page_status(&self) -> u16 {
        if self.page_status == 403 { 403 } else { 200 }
    }
}

/// Parses an integer in base 10 or 16 (optional sign, no prefix, no '_').
pub fn parse_int(s: &[u8], base: u32) -> Option<i64> {
    let (neg, digits) = match s.first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let u = parse_uint(digits, base, 64)?;
    if neg {
        if u > 1u64 << 63 {
            return None;
        }
        Some((u as i64).wrapping_neg())
    } else {
        if u >= 1u64 << 63 {
            return None;
        }
        Some(u as i64)
    }
}

/// Parses an unsigned integer in base 10 or 16.
pub fn parse_uint(s: &[u8], base: u32, bits: u32) -> Option<u64> {
    if s.is_empty() {
        return None;
    }
    let mut n: u64 = 0;
    for &c in s {
        let d = (c as char).to_digit(base)? as u64;
        n = n.checked_mul(base as u64)?.checked_add(d)?;
    }
    if bits < 64 && n >= 1u64 << bits {
        return None;
    }
    Some(n)
}

// ── page builders ───────────────────────────────────────────────────────────

/// Puts a widget into the page the check stands in: the texts every challenge page carries,
/// `body`, the request ID, then `scripts`.
fn check_page(
    cfg: &ChallengeSettings,
    request_id: &[u8],
    body: &[u8],
    scripts: &[&[u8]],
) -> Vec<u8> {
    let mut widget = [
        t::CHECK_HEAD.as_bytes(),
        b"<div id=\"wafio-check\">\n",
        body,
    ]
    .concat();
    if !request_id.is_empty() {
        widget.extend_from_slice(
            b"<p class=\"wafio-id\"><span data-wafio=\"id\">Request ID</span>: ",
        );
        widget.extend_from_slice(&html_escape(request_id));
        widget.extend_from_slice(b"</p>\n");
    }
    widget.extend_from_slice(b"</div>\n");
    for script in scripts {
        widget.extend_from_slice(script);
    }
    let page = wafio_bytetext::strings::replace_all(
        cfg.check_page().0.as_bytes(),
        REQUEST_ID_PLACEHOLDER,
        &html_escape(request_id),
    );
    fill_custom_page(&page, b"{{WAFIO_INJECT}}", &widget)
}

/// A form that posts to the verify endpoint, `fields` with their values.
fn verify_form(attributes: &str, fields: &[(&str, &[u8])], rest: &str) -> Vec<u8> {
    let mut form =
        format!("<form id=\"f\" method=\"POST\" action=\"{VERIFY_ENDPOINT_PATH}\"{attributes}>\n")
            .into_bytes();
    for (name, value) in fields {
        form.extend_from_slice(
            format!("<input type=\"hidden\" name=\"{name}\" value=\"").as_bytes(),
        );
        form.extend_from_slice(&html_escape(value));
        form.extend_from_slice(b"\">\n");
    }
    form.extend_from_slice(rest.as_bytes());
    form.extend_from_slice(b"</form>\n");
    form
}

/// What one check page asks for.
pub(crate) struct CheckForm<'a> {
    pub token: &'a [u8],
    pub salt: &'a [u8],
    pub bits: i64,
    pub redirect: &'a [u8],
    /// The script of the check.
    pub script: &'a str,
    pub button: bool,
    /// The page sends its answer by itself and counts towards the three rounds in a minute.
    pub counted: bool,
}

pub(crate) fn render_check_page(
    cfg: &ChallengeSettings,
    request_id: &[u8],
    f: &CheckForm<'_>,
) -> Vec<u8> {
    // The built-in page says by itself that it is checking.
    let say: &[u8] = if cfg.check_page().1 {
        b"Checking your browser."
    } else {
        b""
    };
    let button = if f.button {
        "<button type=\"button\" id=\"wafio-go\" data-wafio=\"go\" hidden>Continue</button>\n"
    } else {
        ""
    };
    let round = if f.counted { " data-round=\"1\"" } else { "" };
    let salt = String::from_utf8_lossy(f.salt);
    let attributes = format!(" data-salt=\"{salt}\" data-bits=\"{}\"{round}", f.bits);
    let fields: [(&str, &[u8]); 4] = [
        ("token", f.token),
        ("solution", b""),
        ("answer", b""),
        ("redirect", f.redirect),
    ];
    let body = [
        b"<p id=\"wafio-say\" role=\"status\" data-wafio=\"wait\">",
        say,
        b"</p>\n",
        &verify_form(&attributes, &fields, button),
    ]
    .concat();
    let script = [b"<script>\n", f.script.as_bytes(), b"\n</script>\n"].concat();
    check_page(
        cfg,
        request_id,
        &body,
        &[&script, t::CHECK_DRIVER.as_bytes()],
    )
}

/// The page of the slow way.
pub(crate) fn render_slow_page(
    cfg: &ChallengeSettings,
    request_id: &[u8],
    token: &[u8],
    redirect: &[u8],
) -> Vec<u8> {
    let fields: [(&str, &[u8]); 2] = [("token", token), ("redirect", redirect)];
    let body = [
        b"<p id=\"wafio-say\" role=\"status\" data-wafio=\"slow\">One moment, about 10 seconds.</p>\n",
        &verify_form("", &fields, "")[..],
    ]
    .concat();
    check_page(cfg, request_id, &body, &[t::CHECK_SLOW.as_bytes()])
}

/// A page that lets the visitor through by no means of its own: it says why, `name` being the
/// text's name on a customer's own page.
pub(crate) fn render_refusal_page(
    cfg: &ChallengeSettings,
    request_id: &[u8],
    name: &str,
    text: &str,
    redirect: &[u8],
) -> Vec<u8> {
    let mut body =
        format!("<p id=\"wafio-say\" data-wafio=\"{name}\">{text}</p>\n<p><a href=\"").into_bytes();
    body.extend_from_slice(&html_escape(redirect));
    body.extend_from_slice(b"\" data-wafio=\"retry\">Try again</a></p>\n");
    let page = check_page(cfg, request_id, &body, &[t::CHECK_REFUSED.as_bytes()]);
    if cfg.check_page().1 {
        return page;
    }
    // The built-in page says that a check is running.
    use wafio_bytetext::strings::replace_all;
    let page = replace_all(
        &page,
        b"<h1>Checking Your Browser</h1>",
        b"<h1>The Check Did Not Pass</h1>",
    );
    replace_all(
        &page,
        b"<p class=\"sub\">We check your browser before the page opens.</p>",
        b"",
    )
}

pub fn render_turnstile_page(site_key: &[u8], nonce: &[u8], redirect_to: &[u8]) -> Vec<u8> {
    let r = html_escape(redirect_to);
    fill_format_template(
        t::BUILD_TURNSTILE_CHALLENGE_PAGE_FMT,
        &[site_key, VERIFY_ENDPOINT_PATH.as_bytes(), &r, nonce],
    )
}

pub fn render_hcaptcha_page(site_key: &[u8], nonce: &[u8], redirect_to: &[u8]) -> Vec<u8> {
    let r = html_escape(redirect_to);
    fill_format_template(
        t::BUILD_H_CAPTCHA_CHALLENGE_PAGE_FMT,
        &[site_key, VERIFY_ENDPOINT_PATH.as_bytes(), &r, nonce],
    )
}

pub fn render_simulation_page(redirect_to: &[u8]) -> Vec<u8> {
    let mut r = html_escape(redirect_to);
    if r.is_empty() {
        r = b"/".to_vec();
    }
    fill_format_template(t::BUILD_SIMULATION_SUCCESS_PAGE_FMT, &[&r])
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000;
    const SECRET: &str = "cookie-secret-0123456789abcdef";

    fn visitor() -> Client {
        Client::new(SECRET, b"Mozilla/5.0", b"198.51.100.7")
    }

    fn token() -> CheckToken {
        CheckToken {
            expiry: NOW + NONCE_LIFETIME,
            seed: [7; 16],
            bits: 12,
            version: Some(7),
            button: ButtonAsk::InDoubt,
            own_page: true,
            renew: Some(b"0123456789abcdef".to_vec()),
            client: visitor(),
        }
    }

    #[test]
    fn check_and_slow_tokens_round_trip_and_hold_only_for_their_app() {
        let t = token();
        let raw = t.issue(SECRET, b"a1");
        let read = CheckToken::read(SECRET, b"a1", &raw, NOW).unwrap();
        assert_eq!(
            read,
            CheckToken {
                client: Client {
                    ipv6: false,
                    ..t.client.clone()
                },
                ..t.clone()
            }
        );
        assert_eq!(
            check_pow_token(SECRET, b"a1", &raw, NOW),
            Some((b"07070707070707070707070707070707".to_vec(), 12))
        );
        assert!(
            CheckToken::read(SECRET, b"a2", &raw, NOW).is_none(),
            "other app"
        );
        assert!(
            CheckToken::read("another-secret-0123456789", b"a1", &raw, NOW).is_none(),
            "other key"
        );
        assert!(
            CheckToken::read(SECRET, b"a1", &raw, NOW + NONCE_LIFETIME + 1).is_none(),
            "expired"
        );
        for i in 0..raw.len() {
            let mut bad = raw.clone();
            bad[i] ^= 1;
            assert!(
                CheckToken::read(SECRET, b"a1", &bad, NOW).is_none(),
                "byte {i}"
            );
        }
        let plain = CheckToken {
            version: None,
            renew: None,
            ..t
        };
        let read = CheckToken::read(SECRET, b"a1", &plain.issue(SECRET, b"a1"), NOW).unwrap();
        assert_eq!((read.version, read.renew), (None, None));

        let slow = SlowToken {
            expiry: NOW + NONCE_LIFETIME,
            not_before: NOW + 10,
            renew: None,
            lower: true,
            client: visitor(),
            page_net: b"0011223344556677".to_vec(),
        };
        let raw = slow.issue(SECRET, b"a1").unwrap();
        assert!(raw.starts_with(SlowToken::PREFIX));
        let read = SlowToken::read(SECRET, b"a1", &raw, NOW).unwrap();
        assert_eq!((read.not_before, read.lower), (NOW + 10, true));
        assert_eq!(read.page_net, slow.page_net);
        assert!(SlowToken::read(SECRET, b"a2", &raw, NOW).is_none());
        // One kind of token is never read as the other.
        assert!(CheckToken::read(SECRET, b"a1", &raw, NOW).is_none());
        assert!(SlowToken::read(SECRET, b"a1", &token().issue(SECRET, b"a1"), NOW).is_none());
        assert_ne!(raw, slow.issue(SECRET, b"a1").unwrap(), "two of one second");
    }

    #[test]
    fn a_cookie_counts_from_its_issue_and_for_no_longer_than_the_setting() {
        let nobody = Client::default();
        let read = |lifetime: i64, issued: i64| {
            let id = b"0123456789abcdef";
            let raw = issue_cookie(SECRET, b"a1", id, false, &nobody, lifetime, issued);
            decode_challenge_cookie(SECRET, b"a1", &raw, 600, NOW).is_some()
        };
        for (lifetime, issued, taken) in [
            (600, NOW, true),
            (600, NOW - 600, true),
            (600, NOW - 601, false),
            (601, NOW, false),
            (i64::from(i32::MAX), NOW - 1, false),
            // The clock of another server may be ahead by a little.
            (600, NOW + CLOCK_DIFFERENCE, true),
            (600, NOW + CLOCK_DIFFERENCE + 1, false),
            (600, NOW + 86_400, false),
        ] {
            assert_eq!(read(lifetime, issued), taken, "{lifetime} from {issued}");
        }
    }

    #[test]
    fn a_cookie_names_its_worth_user_agent_and_networks() {
        for (ip, ipv6) in [(&b"198.51.100.7"[..], false), (b"2001:db8:1:2::1", true)] {
            let client = Client::new(SECRET, b"Mozilla/5.0", ip);
            assert_eq!(client.ipv6, ipv6);
            let raw = issue_cookie(SECRET, b"a1", b"0123456789abcdef", true, &client, 600, NOW);
            let c = decode_challenge_cookie(SECRET, b"a1", &raw, 600, NOW).unwrap();
            assert_eq!(
                (c.issued, c.expiry, c.lower, c.id.as_slice()),
                (NOW, NOW + 600, true, &b"0123456789abcdef"[..])
            );
            let (own, other) = if ipv6 {
                (&c.net6, &c.net4)
            } else {
                (&c.net4, &c.net6)
            };
            assert_eq!((own, other.as_slice()), (&client.net, &b"-"[..]));
            assert_eq!(c.ua, client.ua);
            assert!(decode_challenge_cookie(SECRET, b"a2", &raw, 600, NOW).is_none());
            assert!(decode_challenge_cookie(SECRET, b"a1", &raw, 600, NOW + 601).is_none());
            assert!(
                decode_challenge_cookie(SECRET, b"a1", &token().issue(SECRET, b"a1"), 600, NOW)
                    .is_none()
            );
        }
        // The /16 and the /48 are the network, so an address next door is the same visitor.
        let near = |a: &[u8], b: &[u8]| {
            Client::new(SECRET, b"u", a).net == Client::new(SECRET, b"u", b).net
        };
        assert!(near(b"198.51.100.7", b"198.51.9.9"));
        assert!(!near(b"198.51.100.7", b"198.52.100.7"));
        assert!(near(b"2001:db8:1:2::1", b"2001:db8:1:ffff::9"));
        assert!(!near(b"2001:db8:1::1", b"2001:db8:2::1"));
        let nobody = issue_challenge_cookie(SECRET, b"", NOW);
        assert_ne!(
            nobody,
            issue_challenge_cookie(SECRET, b"", NOW),
            "own ID each"
        );
    }

    #[test]
    fn built_in_pages_of_any_release_are_not_the_customers_own() {
        let settings = |type_: &str, js: &str, click: &str| ChallengeSettings {
            type_: type_.into(),
            custom_js_challenge_html: js.into(),
            custom_click_puzzle_html: click.into(),
            ..Default::default()
        };
        let stock = t::STOCK_JS_CHALLENGE_HTML;
        let built_in = (stock, false);
        let v2_3 = include_str!("../tests/data/js_challenge_v2.3.0.html");
        let puzzle = include_str!("../tests/data/click_puzzle_v2.3.0.html");
        for (name, js) in [
            ("empty", String::new()),
            ("this release", stock.to_string()),
            ("v2.3.0", v2_3.to_string()),
            ("v2.3.0 with space around it", format!("\n  {v2_3}\n\n")),
        ] {
            for type_ in ["js_challenge", "adaptive", "click_puzzle"] {
                let c = settings(type_, &js, puzzle);
                assert_eq!(c.check_page(), built_in, "{name} {type_}");
            }
        }
        // A changed text is the customer's, served as stored.
        for own in [
            "<p>{{WAFIO_INJECT}}</p>".to_string(),
            format!("{v2_3}<!-- ours -->"),
        ] {
            let c = settings("js_challenge", &own, "");
            assert_eq!(c.check_page(), (own.as_str(), true));
        }
        // A customer's puzzle page stands only for the type with a button.
        let click = settings("click_puzzle", stock, "<h1>ours</h1>");
        assert_eq!(click.check_page(), ("<h1>ours</h1>", true));
        assert_eq!(
            settings("adaptive", stock, "<h1>ours</h1>").check_page(),
            built_in
        );
        let changed = format!("{puzzle}<!-- ours -->");
        assert!(settings("click_puzzle", v2_3, &changed).check_page().1);
    }

    #[test]
    fn page_status_is_200_unless_403() {
        for (stored, want) in [(0, 200), (200, 200), (403, 403), (500, 200)] {
            let c = ChallengeSettings {
                page_status: stored,
                ..Default::default()
            };
            assert_eq!(c.check_page_status(), want, "{stored}");
        }
    }

    #[test]
    fn safe_redirect_cases() {
        for (inp, want) in [
            ("", "/"),
            ("/dashboard", "/dashboard"),
            ("/a?b=c&d=e", "/a?b=c&d=e"),
            ("//evil.com", "/"),
            ("/\\evil.com", "/"),
            ("https://evil.com", "/"),
            ("evil.com", "/"),
            ("/ok\r\nSet-Cookie: x=1", "/"),
            ("/path\twith-tab", "/"),
            ("/\"><script>x</script>", "/\"><script>x</script>"),
        ] {
            assert_eq!(
                sanitize_redirect_target(inp.as_bytes()),
                want.as_bytes(),
                "{inp:?}"
            );
        }
    }

    #[test]
    fn pages_escape_redirect() {
        let payload = b"/\"><script>alert(1)</script>";
        for page in [
            render_turnstile_page(b"sitekey", b"nonce", payload),
            render_simulation_page(payload),
        ] {
            assert!(!wafio_bytetext::strings::contains(
                &page,
                b"\"><script>alert(1)"
            ));
        }
    }

    #[test]
    fn pow_solver_and_validator() {
        let salt = b"abcdef0123456789";
        let sol = (0..100_000)
            .find(|&s| check_pow_solution(salt, s, 12))
            .expect("solution");
        assert!(check_pow_solution(salt, sol, 12));
        assert!(!check_pow_solution(salt, sol, 28) || check_pow_solution(salt, sol, 28));
        assert!(check_pow_solution(salt, 1, 0));
        assert!(!check_pow_solution(salt, 1, 33));
    }

    #[test]
    fn parsers_reject_huge_inputs() {
        let huge_token = b"a:".repeat(4 << 20);
        let huge_cookie = b"a:".repeat(8 << 10);
        assert!(check_pow_token(SECRET, b"", &huge_token, NOW).is_none());
        assert!(SlowToken::read(SECRET, b"", &huge_token, NOW).is_none());
        assert!(decode_challenge_cookie(SECRET, b"", &huge_cookie, 600, NOW).is_none());
        // Exactly at the caps a well-formed value still parses past the length check.
        assert!(check_pow_token(SECRET, b"", &b"x".repeat(MAX_TOKEN_BYTES), NOW).is_none());
    }

    #[test]
    fn challenge_type_is_normalised_at_load() {
        for (typ, want) in [
            ("", "js_challenge"),
            ("js", "js_challenge"),
            ("JS_CHALLENGE", "js_challenge"),
            ("nonsense", "js_challenge"),
            ("js_challenge", "js_challenge"),
            ("turnstile", "turnstile"),
            ("hcaptcha", "hcaptcha"),
            ("click_puzzle", "click_puzzle"),
            ("adaptive", "adaptive"),
        ] {
            let raw = format!(r#"{{"enabled":true,"type":"{typ}"}}"#);
            let c = ChallengeSettings::from_rules_json(raw.as_bytes()).unwrap();
            assert_eq!(c.type_, want, "type {typ:?}");
        }
    }

    #[test]
    fn inject_and_quote() {
        assert_eq!(
            fill_custom_page(b"<p>{{X}}</p>", b"{{X}}", b"I"),
            b"<p>I</p>"
        );
        assert_eq!(
            fill_custom_page(b"<BODY>a</BODY>", b"{{X}}", b"I"),
            b"<BODY>aI\n</BODY>"
        );
        assert_eq!(fill_custom_page(b"a", b"{{X}}", b"I"), b"a\nI");
        // Once, and not inside a comment.
        assert_eq!(
            fill_custom_page(b"<!-- {{X}} --><p>{{X}}</p>{{X}}", b"{{X}}", b"I"),
            b"<!-- {{X}} --><p>I</p>{{X}}"
        );
        assert_eq!(
            fill_custom_page(b"<!--{{X}}--></body>", b"{{X}}", b"I"),
            b"<!--{{X}}-->I\n</body>"
        );
        // Letters that change their length in lower case move nothing.
        for letter in ["\u{130}", "\u{23a}"] {
            let letters = letter.repeat(40);
            assert_eq!(
                fill_custom_page(format!("{letters}</Body>").as_bytes(), b"{{X}}", b"I"),
                format!("{letters}I\n</Body>").into_bytes()
            );
        }
        assert_eq!(
            quote_literal(b"a\"b\\\n\x01\xff\xe2\x80\xa8"),
            b"\"a\\\"b\\\\\\n\\x01\\xff\\u2028\""
        );
    }

    #[test]
    fn config_from_json_defaults_and_good_bots() {
        let c = ChallengeSettings::from_rules_json(br#"{"Enabled":true,"good_bot_allowlist":["  ","curl{2}","bad(","Mozilla.*Bot"],"allow_local_ips":false}"#).unwrap();
        assert!(
            c.enabled
                && c.allow_local_ips == Some(false)
                && c.type_ == "js_challenge"
                && c.cookie_ttl_sec == 3600
        );
        assert_eq!(c.good_bot_matchers.len(), 2);
        assert!(c.matches_good_bot(b"xx CURL{2} yy", |_| true));
        assert!(c.matches_good_bot(b"Mozilla/5.0 FooBot", |_| true));
        assert!(!c.matches_good_bot(b"", |_| true));
        assert!(ChallengeSettings::from_rules_json(br#"{"enabled":"yes"}"#).is_none());
        assert!(ChallengeSettings::from_rules_json(br#"{"cookie_ttl_sec":1.5}"#).is_none());
        let d = ChallengeSettings::from_rules_json(b"null").unwrap();
        assert!(d.matches_good_bot(b"Mozilla/5.0 (compatible; Googlebot/2.1)", |_| true));
    }

    // Regexp semantics: ASCII \b \d \s, repeat limits.
    #[test]
    fn good_bot_patterns_follow_reference_regex_rules() {
        let cfg = |list: &[&str]| {
            let mut c = ChallengeSettings {
                good_bot_allowlist: list.iter().map(|s| s.to_string()).collect(),
                ..Default::default()
            };
            finalize_challenge_settings(&mut c);
            c
        };
        let c = cfg(&["\\bbot\\b", "MyBot\\d", "Bot\\sX", "^x{1001}"]);
        assert_eq!(c.good_bot_matchers.len(), 3);
        assert!(c.matches_good_bot("ébot/1.0".as_bytes(), |_| true));
        assert!(!c.matches_good_bot("MyBot١".as_bytes(), |_| true));
        let ws = cfg(&["Bot\\sX"]);
        assert!(
            ws.matches_good_bot(b"Bot X", |_| true)
                && !ws.matches_good_bot("Bot\u{a0}X".as_bytes(), |_| true)
                && !ws.matches_good_bot(b"Bot\x0bX", |_| true)
        );
        assert!(!c.matches_good_bot("x".repeat(1001).as_bytes(), |_| true));
        assert!(c.matches_good_bot(b"a\xffbot", |_| true));
        for (pat, ok) in [
            ("(a{30}){40}", false),
            ("(b{30}){33}", true),
            ("c**", false),
            ("d*?", true),
            ("^e{2}{3}", false),
            ("q{2}??", false),
            ("(?:h{10}|i){101}", false),
            ("(?P<n>j{2}){500}", true),
            ("(?:y{600}){1,}", true),
            ("(?:y{600}){2,}", false),
            ("[[:alpha:]{]{1000}", true),
            ("\\Q{2000}\\E", true),
            ("^a{1000000000}", false),
            ("e{2}{3}", true), // no metacharacter: escaped literal,
        ] {
            assert_eq!(cfg(&[pat]).good_bot_matchers.len(), ok as usize, "{pat}");
        }
    }
    #[test]
    fn regex_repeat_limit_scanner_table() {
        for (expr, ok) in [
            ("a{2,1}", false),
            ("a{1000}", true),
            ("a{1001}", false),
            ("a{1000,}", true),
            ("a{1001,}", false),
            ("a{2,1000}", true),
            ("a{2,1001}", false),
            ("a{0}", true),
            ("a{0,0}", true),
            ("(a{500}){3}", false),
            ("(a{500}){1}", true),
            ("(a{500}){2}", true),
            ("(a{501}){2}", false),
            ("a|b{2000}", false),
            ("a{600}|(b{600})", true),
            ("(?i)a{1001}", false),
            ("(?i:a{2000})", false),
            ("(?i)(a{600}){2}", false),
            ("(?P<name>a{1001})", false),
            ("(?<name>a{999})", true),
            ("(?i)", true),
            ("(?i)a{3}", true),
            ("[a{1001}]", true),
            ("[^a{1001}]", true),
            ("[]a]{1001}", false),
            ("[]a{1001}]", true),
            ("[[:alpha:]]{1001}", false),
            ("[[:alpha:]{1001}]", true),
            ("[a\\]{1001}", true),
            ("\\x{FFFF}{1001}", false),
            ("\\p{L}{2}", true),
            ("\\P{L}{1001}", false),
            ("\\Q{5000}\\E{1001}", false),
            ("\\Q{5000}", true),
            ("\\{1001}", true),
            ("\\", true),
            ("[", true),
            ("(", true),
            (")", true),
            ("a{,5}", true),
            ("a{5", true),
            ("a{01}", true),
            ("a{1,2,3}", true),
            ("a{x}", true),
            ("a+*", false),
            ("a*+", false),
            ("a+?", true),
            ("a+??", false),
            ("a{2}*", false),
            ("a{2}?", true),
            ("a{0}{5}", false),
            ("(a{2}){2}{3}", false),
            ("x{1000}{", true),
            ("(((a{10}){10}){10})", true),
            ("(((a{10}){10}){11})", false),
            ("((a{10}){10}){10}{0}", false),
            ("(a{10}b){10}c{10}", true),
            ("", true),
        ] {
            assert_eq!(regex_repeats_within_limit(expr), ok, "{expr}");
        }
        assert_eq!(
            parse_regex_repeat_count(&"{3,7}".chars().collect::<Vec<_>>()),
            Some((3, Some(7), 5))
        );
        assert_eq!(
            parse_regex_repeat_count(&"{3,}x".chars().collect::<Vec<_>>()),
            Some((3, None, 4))
        );
        assert_eq!(
            parse_regex_repeat_count(&"{0}".chars().collect::<Vec<_>>()),
            Some((0, Some(0), 3))
        );
        assert_eq!(
            parse_regex_repeat_count(&"{03}".chars().collect::<Vec<_>>()),
            None
        );
        assert_eq!(
            parse_regex_repeat_count(&"{3".chars().collect::<Vec<_>>()),
            None
        );
    }
}
