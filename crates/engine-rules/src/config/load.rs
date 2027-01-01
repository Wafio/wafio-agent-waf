//! Loading a rules document into a `LoadResult`.

use std::collections::BTreeMap;

use wafio_domain::text_helpers::{eq_ignore_case, quote, trim_whitespace_str};

use super::bot_protection::{
    BotProtectionConfig, DEFAULT_BOT_SCORE_THRESHOLD, decode_bot, read_good_bots,
};
use super::challenge::{
    CHALLENGE_TYPE_JS, ChallengeConfig, DEFAULT_GOOD_BOT_AGENTS, decode_challenge,
};
use super::check::is_valid_ip_or_cidr;
use super::legacy::{
    categories_scored_zero, read_base_scores_of_zero, switch_off_engines_of, weak_detections_off,
};
use super::path_exception::{
    PATH_SEMANTIC_OVERRIDE_KEYS, PathExceptionConfig, decode_path_exception,
};
use super::policies::{
    BlockPolicyConfig, ENGINE_ACTION_BLOCK, ENGINE_ACTION_LOG, GeoConfig, L7FloodConfig,
    SemanticPoliciesConfig, SemanticPolicyJson, SiemConfig, SsrfBlocklistConfig,
    UNINSPECTED_POLICY_BLOCK, UNINSPECTED_POLICY_LOG, compile_geo_config, decode_semantic_policies,
    parse_ip_networks,
};
use super::{ContentScanConfig, standard_content_scan_config};
use crate::custom_rules_validate::is_unknown_semantic_engine;
use crate::json_decode::{self, DecodeTrace, JsonDecodeError, Value};

/// A stored value the parser dropped instead of failing the whole config.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IgnoredValue {
    pub key: String,
    pub value: String,
    pub want: String,
    pub fallback: String,
}

/// A stored value as a log line shows it.
pub(super) fn shown(v: &Value) -> String {
    match v {
        Value::String(s) => quote(s),
        Value::Number(n) => String::from_utf8_lossy(n).into_owned(),
        other => other.type_name().into(),
    }
}

/// The member `name` of an object, matched as the decoder matches a field.
fn member<'a>(v: &'a Value, name: &str) -> Option<&'a Value> {
    let Value::Object(members) = v else {
        return None;
    };
    let found = members
        .iter()
        .rev()
        .find(|(k, _)| eq_ignore_case(name.as_bytes(), k));
    found.map(|(_, v)| v)
}

/// LoadResult holds the WAF options of a rules JSON.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LoadResult {
    pub request_body_limit: i64,
    pub siem: Option<SiemConfig>,
    pub block_policy: Option<BlockPolicyConfig>,
    /// The `ssrf` and `fast_scan` blocks fill the same field.
    pub ssrf_blocklist: Option<SsrfBlocklistConfig>,
    pub geo: Option<GeoConfig>,
    pub l7_flood: Option<L7FloodConfig>,
    pub bot_protection: Option<BotProtectionConfig>,
    pub semantic_policies: Option<SemanticPoliciesConfig>,
    pub path_exceptions: Vec<PathExceptionConfig>,
    pub challenge: Option<ChallengeConfig>,
    pub content_scan: Option<ContentScanConfig>,
    pub ignored: Vec<IgnoredValue>,
}

/// Parses rules from JSON bytes (same format as rules.json).
pub fn load_rules_json(data: &[u8]) -> Result<LoadResult, JsonDecodeError> {
    read_rule_map_json(data)
}

fn decode_struct<T: Default>(
    v: &Value,
    f: impl FnOnce(&mut DecodeTrace, &Value, &mut T) -> Result<(), JsonDecodeError>,
) -> Option<T> {
    let mut t = T::default();
    json_decode::decode_value_into(v, &mut t, f).ok().map(|_| t)
}

fn read_rule_map_json(data: &[u8]) -> Result<LoadResult, JsonDecodeError> {
    let doc = json_decode::parse(data)?;
    let mut raw = json_decode::raw_map(&doc)?.unwrap_or_default();

    let mut ignored: Vec<IgnoredValue> = Vec::new();
    // A document of version 1 with a log threshold that is not below its block threshold never recorded a
    // weak detection.
    let weak_off = raw.remove("thresholds").is_some_and(weak_detections_off);
    let request_body_limit = raw
        .remove("request_body_limit")
        .map_or(0, parse_size_text_from_json);
    let siem = raw.remove("siem").and_then(read_siem);
    let block_policy = raw.remove("block_policy").and_then(read_block_policy);
    let ssrf_blocklist = read_ssrf_blocklist(&mut raw);
    let geo = raw.remove("geo").and_then(read_geo);
    let l7_flood = raw
        .remove("l7_flood")
        .and_then(|v| read_l7_flood(v, &mut ignored));
    let bot_protection = raw
        .remove("bot_protection")
        .and_then(|v| read_bot_protection(v, &mut ignored));

    let mut semantic_policies = None;
    if let Some(v) = raw.remove("semantic_policies") {
        semantic_policies = Some(read_semantic_policies(v, &mut ignored)?);
    }
    if weak_off {
        let sp = semantic_policies.get_or_insert_with(SemanticPoliciesConfig::default);
        sp.record_weak_detections.get_or_insert(false);
    }
    if let Some(v) = raw.remove("categories") {
        let zero = categories_scored_zero(v);
        if !zero.is_empty() {
            let sp = semantic_policies.get_or_insert_with(SemanticPoliciesConfig::default);
            switch_off_engines_of(sp, &zero);
        }
    }
    let challenge = raw
        .remove("challenge")
        .and_then(|v| read_challenge(v, &mut ignored));

    let mut content_scan = None;
    if let Some(v) = raw.remove("content_scan") {
        content_scan = Some(read_content_scan(v)?);
    }

    let mut path_exceptions = Vec::new();
    if let Some(v) = raw.remove("path_exceptions") {
        path_exceptions = read_path_exceptions(v)?;
    }
    note_path_exception_ignores(&mut path_exceptions, &mut ignored);
    Ok(LoadResult {
        request_body_limit,
        siem,
        block_policy,
        ssrf_blocklist,
        geo,
        l7_flood,
        bot_protection,
        semantic_policies,
        path_exceptions,
        challenge,
        content_scan,
        ignored,
    })
}

fn read_siem(v: &Value) -> Option<SiemConfig> {
    decode_struct::<SiemConfig>(v, |d, v, s| {
        json_decode::object(
            d,
            v,
            "engine.SIEMConfig",
            "SIEMConfig",
            &["enabled", "webhook_url"],
            |d, i, v| {
                match i {
                    0 => json_decode::boolean(d, v, &mut s.enabled),
                    _ => json_decode::string(d, v, &mut s.webhook_url),
                }
                Ok(())
            },
        )
    })
}

fn read_block_policy(v: &Value) -> Option<BlockPolicyConfig> {
    let mut b = decode_struct::<BlockPolicyConfig>(v, |d, v, b| {
        json_decode::object(
            d,
            v,
            "engine.BlockPolicyConfig",
            "BlockPolicyConfig",
            &[
                "enabled",
                "block_after_n_blocks",
                "block_duration_sec",
                "key_field",
                "key_fields",
                "target",
                "ipv6_network",
                "count_window_sec",
            ],
            |d, i, v| {
                match i {
                    0 => json_decode::boolean(d, v, &mut b.enabled),
                    1 => json_decode::int(d, v, &mut b.block_after_n_blocks),
                    2 => json_decode::int(d, v, &mut b.block_duration_sec),
                    3 => json_decode::string(d, v, &mut b.key_field),
                    4 => json_decode::strings(d, v, &mut b.key_fields)?,
                    5 => json_decode::string(d, v, &mut b.target),
                    6 => json_decode::boolean(d, v, &mut b.ipv6_network),
                    _ => json_decode::int(d, v, &mut b.count_window_sec),
                }
                Ok(())
            },
        )
    })?;
    if b.key_fields.is_empty() {
        b.key_fields = if !b.key_field.is_empty() {
            vec![trim_whitespace_str(&b.key_field).to_string()]
        } else {
            vec!["remote_addr".into()]
        };
    }
    if b.block_after_n_blocks <= 0 {
        b.block_after_n_blocks = 5;
    }
    if b.block_duration_sec <= 0 {
        b.block_duration_sec = 3600;
    }
    Some(b)
}

/// The blocklist sits under `ssrf`, or under `fast_scan` of an older document; the first key present
/// is the one read.
fn read_ssrf_blocklist(raw: &mut BTreeMap<String, &Value>) -> Option<SsrfBlocklistConfig> {
    for key in ["ssrf", "fast_scan"] {
        if let Some(v) = raw.remove(key) {
            return decode_struct::<SsrfBlocklistConfig>(v, |d, v, f| {
                json_decode::object(
                    d,
                    v,
                    "engine.SSRFBlocklistConfig",
                    "SSRFBlocklistConfig",
                    &["ssrf_blocklist_path", "ssrf_blocklist"],
                    |d, i, v| match i {
                        0 => {
                            json_decode::string(d, v, &mut f.ssrf_blocklist_path);
                            Ok(())
                        }
                        _ => json_decode::strings(d, v, &mut f.ssrf_blocklist),
                    },
                )
            });
        }
    }
    None
}

fn read_geo(v: &Value) -> Option<GeoConfig> {
    let mut g = decode_struct::<GeoConfig>(v, |d, v, g| {
        json_decode::object(
            d,
            v,
            "engine.GeoConfig",
            "GeoConfig",
            &[
                "block_countries",
                "allow_countries",
                "block_ips",
                "allow_ips",
                "block_unknown_country",
            ],
            |d, i, v| match i {
                0 => json_decode::strings(d, v, &mut g.block_countries),
                1 => json_decode::strings(d, v, &mut g.allow_countries),
                2 => json_decode::strings(d, v, &mut g.block_ips),
                3 => json_decode::strings(d, v, &mut g.allow_ips),
                _ => {
                    json_decode::boolean(d, v, &mut g.block_unknown_country);
                    Ok(())
                }
            },
        )
    })?;
    compile_geo_config(&mut g);
    Some(g)
}

/// An `allow_ips` entry that is not an IP or CIDR is dropped and noted in `ignored`.
fn read_l7_flood(v: &Value, ignored: &mut Vec<IgnoredValue>) -> Option<L7FloodConfig> {
    let mut f = decode_struct::<L7FloodConfig>(v, |d, v, f| {
        json_decode::object(
            d,
            v,
            "engine.L7FloodConfig",
            "L7FloodConfig",
            &[
                "enabled",
                "max_requests",
                "window_sec",
                "key_field",
                "key_fields",
                "allow_ips",
            ],
            |d, i, v| {
                match i {
                    0 => json_decode::boolean(d, v, &mut f.enabled),
                    1 => json_decode::int(d, v, &mut f.max_requests),
                    2 => json_decode::int(d, v, &mut f.window_sec),
                    3 => json_decode::string(d, v, &mut f.key_field),
                    4 => json_decode::strings(d, v, &mut f.key_fields)?,
                    _ => json_decode::strings(d, v, &mut f.allow_ips)?,
                }
                Ok(())
            },
        )
    })?;
    if f.key_fields.is_empty() && !f.key_field.is_empty() {
        f.key_fields = vec![trim_whitespace_str(&f.key_field).to_string()];
    }
    if f.key_fields.is_empty() {
        f.key_fields = vec!["remote_addr".into()];
    }
    let mut valid = Vec::new();
    for (i, entry) in f.allow_ips.iter().enumerate() {
        if is_valid_ip_or_cidr(entry) {
            valid.push(entry.clone());
            continue;
        }
        ignored.push(IgnoredValue {
            key: format!("l7_flood.allow_ips[{i}]"),
            value: wafio_domain::text_helpers::quote(entry.as_bytes()),
            want: "an IP or CIDR (e.g. 1.2.3.4, 10.0.0.0/8)".into(),
            fallback: "the entry exempts no client".into(),
        });
    }
    f.compiled_allow_nets = Some(parse_ip_networks(&valid));
    f.allow_ips = valid;
    // Read by itself: a value of the wrong kind must not switch the whole block off.
    f.ipv6_network = member(v, "ipv6_network") == Some(&Value::Bool(true));
    match member(v, "max_requests_per_address") {
        None | Some(Value::Null) => {}
        Some(other) => {
            let count = match other {
                Value::Number(n) => json_decode::parse_int(n).filter(|n| *n >= 0),
                _ => None,
            };
            match count {
                Some(n) => f.max_requests_per_address = n,
                None => ignored.push(IgnoredValue {
                    key: "l7_flood.max_requests_per_address".into(),
                    value: shown(other),
                    want: "0 or a number of requests".into(),
                    fallback: "no limit by address alone".into(),
                }),
            }
        }
    }
    Some(f)
}

fn read_bot_protection(v: &Value, ignored: &mut Vec<IgnoredValue>) -> Option<BotProtectionConfig> {
    let mut b = match v {
        // Key by key: a value of the wrong kind must not drop the others, the good bots among them.
        Value::Object(members) => {
            let mut b = BotProtectionConfig::default();
            for (key, value) in members {
                let one = Value::Object(vec![(key.clone(), value.clone())]);
                let mut next = b.clone();
                match json_decode::decode_value_into(&one, &mut next, decode_bot) {
                    Ok(()) => b = next,
                    Err(_) => ignored.push(IgnoredValue {
                        key: format!(
                            "bot_protection.{}",
                            String::from_utf8_lossy(key).escape_default()
                        ),
                        value: shown(value),
                        want: "a value of the kind the key takes".into(),
                        fallback: "the key is not set".into(),
                    }),
                }
            }
            b
        }
        _ => decode_struct(v, decode_bot)?,
    };
    if let Some(list) = member(v, "good_bots") {
        b.good_bots = read_good_bots(list, ignored);
    }
    if b.mode.is_empty() {
        b.mode = "log".into();
    }
    if b.base_score <= 0 {
        b.base_score = 100;
    }
    if b.score_threshold <= 0 {
        b.score_threshold = DEFAULT_BOT_SCORE_THRESHOLD;
    }
    // Default lists: merged by the owner of the default bot lists.
    b.merge_default_lists(&[], &[], &[]);
    Some(b)
}

fn read_semantic_policies(
    v: &Value,
    ignored: &mut Vec<IgnoredValue>,
) -> Result<SemanticPoliciesConfig, JsonDecodeError> {
    json_decode::raw_map(v).map_err(|e| e.wrap("semantic_policies"))?;
    let mut sp = SemanticPoliciesConfig::default();
    json_decode::decode_value_into(v, &mut sp, decode_semantic_policies)
        .map_err(|e| e.wrap("semantic_policies"))?;
    read_base_scores_of_zero(sp.slots());
    ignored.extend(discard_unknown_actions("semantic_policies", sp.slots()));
    for (key, value) in [
        ("on_uninspected", &mut sp.on_uninspected),
        ("on_decompress_limit", &mut sp.on_decompress_limit),
    ] {
        if !matches!(
            value.as_str(),
            "" | UNINSPECTED_POLICY_LOG | UNINSPECTED_POLICY_BLOCK
        ) {
            ignored.push(IgnoredValue {
                key: format!("semantic_policies.{key}"),
                value: wafio_domain::text_helpers::quote(value.as_bytes()),
                want: r#""log" or "block""#.into(),
                fallback: "log".into(),
            });
            value.clear();
        }
    }
    Ok(sp)
}

fn read_challenge(v: &Value, ignored: &mut Vec<IgnoredValue>) -> Option<ChallengeConfig> {
    let mut c = decode_struct::<ChallengeConfig>(v, decode_challenge)?;
    c.page_status = match member(v, "page_status") {
        None | Some(Value::Null) => 200,
        Some(Value::Number(n)) if n == b"200" => 200,
        Some(Value::Number(n)) if n == b"403" => 403,
        Some(other) => {
            ignored.push(IgnoredValue {
                key: "challenge.page_status".into(),
                value: shown(other),
                want: "200 or 403".into(),
                fallback: "200".into(),
            });
            200
        }
    };
    // Any other value (empty, "js", a typo) is the browser check: say so.
    if !matches!(
        c.type_.as_str(),
        "turnstile" | "hcaptcha" | "click_puzzle" | "adaptive"
    ) {
        c.type_ = CHALLENGE_TYPE_JS.into();
    }
    if c.cookie_ttl_sec <= 0 {
        c.cookie_ttl_sec = 3600;
    }
    if c.trigger.is_empty() {
        c.trigger = "always".into();
    }
    if c.good_bot_allowlist.is_empty() {
        c.good_bot_allowlist = DEFAULT_GOOD_BOT_AGENTS
            .iter()
            .map(|s| s.to_string())
            .collect();
    }
    Some(c)
}

fn read_content_scan(v: &Value) -> Result<ContentScanConfig, JsonDecodeError> {
    let mut cs = standard_content_scan_config();
    cs.enabled = false;
    json_decode::decode_value_into(v, &mut cs, crate::content_scan::decode_content_scan_config)
        .map_err(|e| e.wrap("content_scan"))?;
    cs.prepare().map_err(JsonDecodeError::Message)?;
    Ok(cs)
}

/// Decodes the exceptions, compiles their regexes and puts them in match order.
fn read_path_exceptions(v: &Value) -> Result<Vec<PathExceptionConfig>, JsonDecodeError> {
    let mut arr: Vec<PathExceptionConfig> = Vec::new();
    json_decode::decode_value_into(v, &mut arr, |d, v, arr| {
        json_decode::slice(
            d,
            v,
            arr,
            "[]engine.PathExceptionConfig",
            decode_path_exception,
        )
    })
    .map_err(|e| e.wrap("path_exceptions"))?;
    for e in arr.iter_mut() {
        if e.match_.is_empty() {
            e.match_ = "prefix".into();
        }
        e.compile_regexes();
    }
    // exact > prefix (longer first) > regex; stable.
    arr.sort_by(|a, b| {
        use std::cmp::Ordering;
        let (ea, eb) = (a.match_ == "exact", b.match_ == "exact");
        if ea && !eb {
            return Ordering::Less;
        }
        if eb && !ea {
            return Ordering::Greater;
        }
        b.path.len().cmp(&a.path.len())
    });
    Ok(arr)
}

/// Notes what the exceptions hold that the agent drops: policy actions it does not know, detector keys
/// it does not have and `skip_semantic` entries that name no detector.
fn note_path_exception_ignores(
    path_exceptions: &mut [PathExceptionConfig],
    ignored: &mut Vec<IgnoredValue>,
) {
    for (i, exc) in path_exceptions.iter_mut().enumerate() {
        let at = format!("path_exceptions[{i}]");
        if let Some(ov) = exc.semantic_override.as_mut() {
            read_base_scores_of_zero(ov.slots());
            ignored.extend(discard_unknown_actions(
                &format!("{at}.semantic_override"),
                ov.slots(),
            ));
            ignored.extend(ov.unknown_keys.iter().map(|key| IgnoredValue {
                key: format!("{at}.semantic_override"),
                value: wafio_domain::text_helpers::quote(key.as_bytes()),
                want: "the key of a detector".into(),
                fallback: "the key switches nothing".into(),
            }));
        }
        if let Some(t) = &exc.tuning {
            ignored.extend(
                t.effect
                    .skip_semantic
                    .iter()
                    .filter(|s| is_unknown_semantic_engine(s))
                    .map(|name| IgnoredValue {
                        key: format!("{at}.tuning.effect.skip_semantic"),
                        value: wafio_domain::text_helpers::quote(name.as_bytes()),
                        want: "the key of a detector or \"*\"".into(),
                        fallback: "the entry skips nothing".into(),
                    }),
            );
        }
    }
}

fn discard_unknown_actions(
    at: &str,
    policies: [&mut Option<SemanticPolicyJson>; 20],
) -> Vec<IgnoredValue> {
    let mut dropped = Vec::new();
    for (p, key) in policies.into_iter().zip(PATH_SEMANTIC_OVERRIDE_KEYS) {
        let Some(p) = p.as_mut() else { continue };
        if matches!(
            p.action.as_str(),
            "" | ENGINE_ACTION_BLOCK | ENGINE_ACTION_LOG
        ) {
            continue;
        }
        dropped.push(IgnoredValue {
            key: format!("{at}.{key}.action"),
            value: wafio_domain::text_helpers::quote(p.action.as_bytes()),
            want: r#""block" or "log""#.into(),
            fallback: "the engine keeps the action it inherits, block when none is set".into(),
        });
        p.action.clear();
    }
    dropped
}

/// A JSON number (bytes) or a string "1M", "512K", "1G".
fn parse_size_text_from_json(v: &Value) -> i64 {
    match v {
        Value::String(s) => parse_size_with_suffix(&String::from_utf8_lossy(s)),
        Value::Null => parse_size_with_suffix(""),
        Value::Number(lit) => match json_decode::parse_int(lit) {
            Some(n) if n > 0 => n,
            _ => 0,
        },
        _ => 0,
    }
}

pub fn parse_size_with_suffix(s: &str) -> i64 {
    let up =
        String::from_utf8_lossy(&wafio_bytetext::strings::to_uppercase(s.as_bytes())).into_owned();
    let mut s = trim_whitespace_str(&up);
    if s.is_empty() {
        return 0;
    }
    let mut mult: i64 = 1;
    if let Some(r) = s.strip_suffix('K') {
        mult = 1024;
        s = r;
    } else if let Some(r) = s.strip_suffix('M') {
        mult = 1024 * 1024;
        s = r;
    } else if let Some(r) = s.strip_suffix('G') {
        mult = 1024 * 1024 * 1024;
        s = r;
    }
    match wafio_bytetext::literal::parse_decimal(trim_whitespace_str(s).as_bytes()) {
        Ok(n) if n > 0 => n.wrapping_mul(mult),
        _ => 0,
    }
}
