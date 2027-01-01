//! The agent's validation of a rules document.

use wafio_domain::text_helpers::trim_whitespace_str;

use super::duplicate_keys::reject_folded_duplicate_keys;
use super::load::{LoadResult, load_rules_json, parse_size_with_suffix};
use super::path_exception::PathExceptionConfig;
use super::policies::SemanticPoliciesConfig;
use crate::custom_rules_validate::{check_tuning_effect, is_unknown_semantic_engine};
use crate::ip_network;
use crate::json_decode::{self, JsonDecodeError, Value};

/// The agent's validation; dropped values are logged, not rejected.
/// Returns the log lines to print (`rules_json: … ignored …`) on success.
pub fn check_rules_json(data: &[u8]) -> Result<Vec<String>, JsonDecodeError> {
    let Some(res) = check_rules(data)? else {
        return Ok(Vec::new());
    };
    Ok(res
        .ignored
        .iter()
        .map(|iv| {
            format!(
                "rules_json: {} = {} ignored (must be {}); {}",
                iv.key, iv.value, iv.want, iv.fallback
            )
        })
        .collect())
}

/// Parse, reject keys that differ only in case, check ranges and formats.
pub fn check_rules(data: &[u8]) -> Result<Option<LoadResult>, JsonDecodeError> {
    if data.is_empty() {
        return Ok(None);
    }
    let res = load_rules_json(data).map_err(|e| e.wrap("rules_json invalid"))?;
    reject_folded_duplicate_keys(data)?;
    check_load_result(&res, data)?;
    Ok(Some(res))
}

fn validation_error(s: impl Into<String>) -> JsonDecodeError {
    JsonDecodeError::Message(s.into())
}

fn check_load_result(r: &LoadResult, raw: &[u8]) -> Result<(), JsonDecodeError> {
    const MAX_BODY_BYTES: i64 = 1024 * 1024 * 1024;
    check_block_policy(r)?;
    if r.request_body_limit > MAX_BODY_BYTES {
        return Err(validation_error("request_body_limit max 1G"));
    }
    check_bot_protection(r)?;
    check_geo(r)?;
    check_l7_flood(r)?;
    if let Some(s) = &r.siem
        && !s.webhook_url.is_empty()
        && !valid_webhook_url(&s.webhook_url)
    {
        return Err(validation_error(
            "siem.webhook_url must be a valid URL (http or https)",
        ));
    }
    check_semantic_policies(r.semantic_policies.as_ref())?;
    check_path_exceptions(r)?;
    if let Some(cs) = r.content_scan.as_ref().filter(|c| c.enabled) {
        if !cs.mode.is_empty() && cs.mode != "block" && cs.mode != "log" && cs.mode != "disabled" {
            return Err(validation_error(
                "content_scan.mode must be 'block', 'log', or 'disabled'",
            ));
        }
        if cs.max_scan_size_bytes < 0 {
            return Err(validation_error(
                "content_scan.max_scan_size_bytes must be >= 0",
            ));
        }
    }
    check_body_limits_in_raw(raw)
}

fn check_block_policy(r: &LoadResult) -> Result<(), JsonDecodeError> {
    if let Some(bp) = &r.block_policy {
        if !["", "waf", "kernel"].contains(&bp.target.as_str()) {
            return Err(validation_error(
                "block_policy.target must be waf or kernel",
            ));
        }
        if !(1..=999).contains(&bp.block_after_n_blocks) {
            return Err(validation_error(
                "block_policy.block_after_n_blocks must be 1–999",
            ));
        }
        if !(1..=604800).contains(&bp.block_duration_sec) {
            return Err(validation_error(
                "block_policy.block_duration_sec must be 1–604800 (max 7 days)",
            ));
        }
        if bp.count_window_sec != 0 && !(3600..=2_592_000).contains(&bp.count_window_sec) {
            return Err(validation_error(
                "block_policy.count_window_sec must be 0 or 3600–2592000 (max 30 days)",
            ));
        }
        for k in &bp.key_fields {
            let k = trim_whitespace_str(k);
            if !k.is_empty() && !is_allowed_block_key_name(k) {
                return Err(validation_error(format!(
                    "block_policy.key_fields: field not supported: {} (allowed: remote_addr, user_agent, host, request_id, or header:Header-Name)",
                    wafio_domain::text_helpers::quote(k.as_bytes())
                )));
            }
        }
    }
    Ok(())
}

fn check_bot_protection(r: &LoadResult) -> Result<(), JsonDecodeError> {
    if let Some(b) = &r.bot_protection {
        if !["off", "log", "block", "score"].contains(&b.mode.as_str()) {
            return Err(validation_error(
                "bot_protection.mode must be one of: off, log, block, score",
            ));
        }
        if !(0..=999).contains(&b.base_score) {
            return Err(validation_error("bot_protection.base_score must be 0–999"));
        }
        if !(1..=9999).contains(&b.score_threshold) {
            return Err(validation_error(
                "bot_protection.score_threshold must be 1–9999",
            ));
        }
    }
    Ok(())
}

fn check_geo(r: &LoadResult) -> Result<(), JsonDecodeError> {
    if let Some(g) = &r.geo {
        for (name, list) in [
            ("block_countries", &g.block_countries),
            ("allow_countries", &g.allow_countries),
        ] {
            for c in list {
                let c = trim_whitespace_str(c);
                if !c.is_empty() && !ip_network::is_valid_country_code(c) {
                    return Err(validation_error(format!(
                        "geo.{name}: invalid country code (ISO 3166-1 alpha-2): {}",
                        wafio_domain::text_helpers::quote(c.as_bytes())
                    )));
                }
            }
        }
        for (name, list) in [("block_ips", &g.block_ips), ("allow_ips", &g.allow_ips)] {
            for entry in list {
                if !is_valid_ip_or_cidr(entry) {
                    return Err(validation_error(format!(
                        "geo.{name}: not a valid IP or CIDR: {} (e.g. 1.2.3.4, 10.0.0.0/8)",
                        wafio_domain::text_helpers::quote(entry.as_bytes())
                    )));
                }
            }
        }
    }
    Ok(())
}

fn check_l7_flood(r: &LoadResult) -> Result<(), JsonDecodeError> {
    if let Some(f) = r.l7_flood.as_ref().filter(|f| f.enabled) {
        if !(1..=100000).contains(&f.max_requests) {
            return Err(validation_error("l7_flood.max_requests must be 1–100000"));
        }
        if !(1..=86400).contains(&f.window_sec) {
            return Err(validation_error(
                "l7_flood.window_sec must be 1–86400 (max 24 hours)",
            ));
        }
        for k in &f.key_fields {
            let k = trim_whitespace_str(k);
            if !k.is_empty() && !is_allowed_block_key_name(k) {
                return Err(validation_error(format!(
                    "l7_flood.key_fields: field not supported: {} (allowed: remote_addr, user_agent, host, request_id, or header:Header-Name)",
                    wafio_domain::text_helpers::quote(k.as_bytes())
                )));
            }
        }
    }
    Ok(())
}

/// At most 50 exceptions, each checked in turn: its policies, its path and match, its limits, its
/// field rules. `i` is the index in the stored (sorted) order.
fn check_path_exceptions(r: &LoadResult) -> Result<(), JsonDecodeError> {
    if r.path_exceptions.len() > 50 {
        return Err(validation_error(format!(
            "path_exceptions: max 50 exceptions allowed (got {})",
            r.path_exceptions.len()
        )));
    }
    for (i, exc) in r.path_exceptions.iter().enumerate() {
        check_exception_policies(i, exc)?;
        check_exception_path(i, exc)?;
        check_exception_limits(i, exc)?;
        check_exception_fields(i, exc)?;
    }
    Ok(())
}

fn check_exception_policies(i: usize, exc: &PathExceptionConfig) -> Result<(), JsonDecodeError> {
    if let Some(ov) = &exc.semantic_override {
        let mut sp = SemanticPoliciesConfig::default();
        let mut slots = [
            &mut sp.sql,
            &mut sp.xss,
            &mut sp.cmd,
            &mut sp.php,
            &mut sp.python,
            &mut sp.lfi,
            &mut sp.ssrf,
            &mut sp.java,
            &mut sp.nosql,
            &mut sp.ssti,
            &mut sp.xxe,
            &mut sp.deser,
            &mut sp.ldap,
            &mut sp.proto_pollution,
            &mut sp.jwt,
            &mut sp.graphql,
        ];
        for (slot, (_, p)) in slots.iter_mut().zip(ov.policies()) {
            **slot = p.cloned();
        }
        check_semantic_policies(Some(&sp)).map_err(|e| e.wrap(&format!("path_exceptions[{i}]")))?;
    }
    if let Some(t) = &exc.tuning {
        // An entry that names no detector is dropped at load (see `unknown_keys`), not refused.
        let mut effect = t.effect.clone();
        effect
            .skip_semantic
            .retain(|s| !is_unknown_semantic_engine(s));
        check_tuning_effect(&effect, &t.target, false)
            .map_err(|e| validation_error(format!("path_exceptions[{i}].tuning: {e}")))?;
    }
    Ok(())
}

fn check_exception_path(i: usize, exc: &PathExceptionConfig) -> Result<(), JsonDecodeError> {
    if exc.path.is_empty() {
        return Err(validation_error(format!(
            "path_exceptions[{i}].path must not be empty"
        )));
    }
    if exc.path.len() > 500 {
        return Err(validation_error(format!(
            "path_exceptions[{i}].path too long (max 500 chars)"
        )));
    }
    match exc.match_.as_str() {
        "" | "prefix" | "exact" => {}
        "regex" => {
            if let Err(e) = crate::pattern_compile::compile(&exc.path) {
                return Err(validation_error(format!(
                    "path_exceptions[{i}].path invalid regex: {e}"
                )));
            }
        }
        m => {
            return Err(validation_error(format!(
                "path_exceptions[{i}].match must be 'prefix', 'exact', or 'regex' (got {})",
                wafio_domain::text_helpers::quote(m.as_bytes())
            )));
        }
    }
    Ok(())
}

fn check_exception_limits(i: usize, exc: &PathExceptionConfig) -> Result<(), JsonDecodeError> {
    if let Some(ipr) = &exc.ip_rules {
        if ipr.mode != "allowlist" && ipr.mode != "blocklist" {
            return Err(validation_error(format!(
                "path_exceptions[{i}].ip_rules.mode must be 'allowlist' or 'blocklist'"
            )));
        }
        if ipr.ips.is_empty() {
            return Err(validation_error(format!(
                "path_exceptions[{i}].ip_rules.ips must not be empty when ip_rules is set"
            )));
        }
    }
    if let Some(b) = &exc.block {
        if b.status != 0 && !(400..=599).contains(&b.status) {
            return Err(validation_error(format!(
                "path_exceptions[{i}].block.status must be 400..599 (default 403)"
            )));
        }
        if b.message.len() > 200 {
            return Err(validation_error(format!(
                "path_exceptions[{i}].block.message too long (max 200 chars)"
            )));
        }
    }
    if let Some(rl) = &exc.rate_limit {
        if !(1..=1_000_000).contains(&rl.max_requests) {
            return Err(validation_error(format!(
                "path_exceptions[{i}].rate_limit.max_requests must be 1..1000000"
            )));
        }
        if !(1..=86400).contains(&rl.window_sec) {
            return Err(validation_error(format!(
                "path_exceptions[{i}].rate_limit.window_sec must be 1..86400"
            )));
        }
    }
    if exc.body_size_limit < 0 {
        return Err(validation_error(format!(
            "path_exceptions[{i}].body_size_limit must be >= 0"
        )));
    }
    if let Some(lp) = exc.login_protection.as_ref().filter(|l| l.enabled) {
        if lp.max_attempts <= 0 {
            return Err(validation_error(format!(
                "path_exceptions[{i}].login_protection.max_attempts must be > 0"
            )));
        }
        if lp.window_sec <= 0 {
            return Err(validation_error(format!(
                "path_exceptions[{i}].login_protection.window_sec must be > 0"
            )));
        }
    }
    Ok(())
}

fn check_exception_fields(i: usize, exc: &PathExceptionConfig) -> Result<(), JsonDecodeError> {
    for (j, fr) in exc.field_rules.iter().enumerate() {
        if fr.field.is_empty() {
            return Err(validation_error(format!(
                "path_exceptions[{i}].field_rules[{j}].field must not be empty"
            )));
        }
        if fr.action != "mask" && fr.action != "encrypt_aes" && fr.action != "decrypt_aes" {
            return Err(validation_error(format!(
                "path_exceptions[{i}].field_rules[{j}].action must be 'mask', 'encrypt_aes', or 'decrypt_aes'"
            )));
        }
        if (fr.action == "encrypt_aes" || fr.action == "decrypt_aes") && fr.aes_key.len() != 64 {
            return Err(validation_error(format!(
                "path_exceptions[{i}].field_rules[{j}].aes_key must be 64 hex chars (AES-256)"
            )));
        }
    }
    if !exc.response_decrypt_aes.is_empty() && exc.response_decrypt_aes.len() != 64 {
        return Err(validation_error(format!(
            "path_exceptions[{i}].response_decrypt_aes must be 64 hex chars (AES-256)"
        )));
    }
    for (j, rfr) in exc.response_field_rules.iter().enumerate() {
        if rfr.field.is_empty() {
            return Err(validation_error(format!(
                "path_exceptions[{i}].response_field_rules[{j}].field must not be empty"
            )));
        }
        if rfr.action != "decrypt_aes" {
            return Err(validation_error(format!(
                "path_exceptions[{i}].response_field_rules[{j}].action must be 'decrypt_aes'"
            )));
        }
        if rfr.aes_key.len() != 64 {
            return Err(validation_error(format!(
                "path_exceptions[{i}].response_field_rules[{j}].aes_key must be 64 hex chars (AES-256)"
            )));
        }
    }

    Ok(())
}

/// An absolute URL whose scheme is http or https in any case (the forms a webhook URL takes).
fn valid_webhook_url(u: &str) -> bool {
    // shortcut: the full URL grammar is not implemented; an absolute http/https URI (any case)
    // with no space or control byte passes, which holds for every practical webhook URL. Upgrade
    // when the regression replay shows a difference.
    let Some((scheme, rest)) = u.split_once(':') else {
        return false;
    };
    if !rest.starts_with('/') {
        return false; // an opaque URI is rejected
    }
    if scheme.is_empty()
        || !scheme.as_bytes()[0].is_ascii_alphabetic()
        || !scheme
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'-' || c == b'.')
    {
        return false;
    }
    if u.bytes().any(|c| c < 0x20 || c == 0x7f || c == b' ') {
        return false;
    }
    let s = scheme.to_ascii_lowercase();
    s == "http" || s == "https"
}

fn check_semantic_policies(p: Option<&SemanticPoliciesConfig>) -> Result<(), JsonDecodeError> {
    let Some(p) = p else { return Ok(()) };
    for (name, pol) in p.threshold_policy_map() {
        let Some(pol) = pol else { continue };
        if pol.block_threshold < 0.0 || pol.block_threshold > 100.0 {
            return Err(validation_error(format!(
                "semantic_policies.{name}.block_threshold must be 0–100"
            )));
        }
        if pol.soft_threshold < 0.0 || pol.soft_threshold > 100.0 {
            return Err(validation_error(format!(
                "semantic_policies.{name}.soft_threshold must be 0–100"
            )));
        }
        if pol.soft_threshold > 0.0
            && pol.block_threshold > 0.0
            && pol.soft_threshold > pol.block_threshold
        {
            return Err(validation_error(format!(
                "semantic_policies.{name}.soft_threshold must not exceed block_threshold"
            )));
        }
    }
    Ok(())
}

/// Whether `s` is an IP or a CIDR ("" is valid).
pub fn is_valid_ip_or_cidr(s: &str) -> bool {
    let s = trim_whitespace_str(s);
    if s.is_empty() {
        return true;
    }
    if s.contains('/') {
        return ip_network::parse_network_prefix(s).is_some();
    }
    ip_network::parse_ip(s).is_some()
}

fn is_allowed_block_key_name(s: &str) -> bool {
    if ["remote_addr", "user_agent", "host", "request_id"].contains(&s) {
        return true;
    }
    s.starts_with("header:") && !trim_whitespace_str(&s[7..]).is_empty()
}

fn check_body_limits_in_raw(data: &[u8]) -> Result<(), JsonDecodeError> {
    let Ok(doc) = json_decode::parse(data) else {
        return Ok(());
    };
    let Ok(Some(raw)) = json_decode::raw_map(&doc) else {
        return Ok(());
    };
    for key in ["request_body_limit"] {
        let Some(Value::String(s)) = raw.get(key).copied() else {
            continue;
        };
        if s.is_empty() {
            continue;
        }
        let n = parse_size_with_suffix(&String::from_utf8_lossy(s));
        if n == 0 {
            return Err(validation_error(format!(
                "{key}: invalid format (e.g. 1M, 512K, 128K)"
            )));
        }
        if n > 1024 * 1024 * 1024 {
            return Err(validation_error(format!("{key}: max 1G")));
        }
    }
    Ok(())
}
