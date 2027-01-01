//! Per-path exceptions: the config types, their decoding and the match of a request path.

use wafio_bytetext::pattern::CompiledRegex;

use super::policies::{SemanticPolicyJson, decode_optional_policy};
use crate::custom_rules_v2::{
    TuningEffect, TuningTarget, decode_tuning_effect, decode_tuning_target,
};
use crate::json_decode::{self, DecodeTrace, JsonDecodeError, Value};
use wafio_domain::text_helpers::{eq_ignore_case, trim_whitespace_str};

/// Per-path semantic engine overrides.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PathSemanticOverride {
    pub sql: Option<SemanticPolicyJson>,
    pub xss: Option<SemanticPolicyJson>,
    pub cmd: Option<SemanticPolicyJson>,
    pub php: Option<SemanticPolicyJson>,
    pub python: Option<SemanticPolicyJson>,
    pub lfi: Option<SemanticPolicyJson>,
    pub ssrf: Option<SemanticPolicyJson>,
    pub java: Option<SemanticPolicyJson>,
    pub nosql: Option<SemanticPolicyJson>,
    pub ssti: Option<SemanticPolicyJson>,
    pub xxe: Option<SemanticPolicyJson>,
    pub deser: Option<SemanticPolicyJson>,
    pub ldap: Option<SemanticPolicyJson>,
    pub proto_pollution: Option<SemanticPolicyJson>,
    pub jwt: Option<SemanticPolicyJson>,
    pub graphql: Option<SemanticPolicyJson>,
    pub header_injection: Option<SemanticPolicyJson>,
    pub open_redirect: Option<SemanticPolicyJson>,
    pub prompt_injection: Option<SemanticPolicyJson>,
    pub anomaly: Option<SemanticPolicyJson>,
    /// Keys no detector has (a control plane newer than this agent): ignored, and logged at load.
    pub unknown_keys: Vec<String>,
}

/// The engine keys PathSemanticOverride accepts (exact spelling).
pub const PATH_SEMANTIC_OVERRIDE_KEYS: [&str; 20] = [
    "sql",
    "xss",
    "cmd",
    "php",
    "python",
    "lfi",
    "ssrf",
    "java",
    "nosql",
    "ssti",
    "xxe",
    "deser",
    "ldap",
    "proto_pollution",
    "jwt",
    "graphql",
    "header_injection",
    "open_redirect",
    "prompt_injection",
    "anomaly",
];

impl PathSemanticOverride {
    pub(super) fn slots(&mut self) -> [&mut Option<SemanticPolicyJson>; 20] {
        [
            &mut self.sql,
            &mut self.xss,
            &mut self.cmd,
            &mut self.php,
            &mut self.python,
            &mut self.lfi,
            &mut self.ssrf,
            &mut self.java,
            &mut self.nosql,
            &mut self.ssti,
            &mut self.xxe,
            &mut self.deser,
            &mut self.ldap,
            &mut self.proto_pollution,
            &mut self.jwt,
            &mut self.graphql,
            &mut self.header_injection,
            &mut self.open_redirect,
            &mut self.prompt_injection,
            &mut self.anomaly,
        ]
    }

    /// Every override by engine key, in field order.
    pub fn policies(&self) -> [(&'static str, Option<&SemanticPolicyJson>); 20] {
        [
            ("sql", self.sql.as_ref()),
            ("xss", self.xss.as_ref()),
            ("cmd", self.cmd.as_ref()),
            ("php", self.php.as_ref()),
            ("python", self.python.as_ref()),
            ("lfi", self.lfi.as_ref()),
            ("ssrf", self.ssrf.as_ref()),
            ("java", self.java.as_ref()),
            ("nosql", self.nosql.as_ref()),
            ("ssti", self.ssti.as_ref()),
            ("xxe", self.xxe.as_ref()),
            ("deser", self.deser.as_ref()),
            ("ldap", self.ldap.as_ref()),
            ("proto_pollution", self.proto_pollution.as_ref()),
            ("jwt", self.jwt.as_ref()),
            ("graphql", self.graphql.as_ref()),
            ("header_injection", self.header_injection.as_ref()),
            ("open_redirect", self.open_redirect.as_ref()),
            ("prompt_injection", self.prompt_injection.as_ref()),
            ("anomaly", self.anomaly.as_ref()),
        ]
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct PathIpRules {
    pub mode: String,
    pub ips: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct PathFieldRule {
    pub field: String,
    pub source: String,
    pub action: String,
    pub aes_key: String,
    pub methods: Vec<String>,
    /// `refuse`: a request whose field cannot be encrypted is not forwarded. Else it is.
    pub on_failure: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct PathLoginProtection {
    pub enabled: bool,
    pub max_attempts: i64,
    pub window_sec: i64,
    pub lockout_sec: i64,
    pub by_ip: bool,
    pub by_user_agent: bool,
    pub identifier_field: String,
    pub methods: Vec<String>,
}

/// An empty list matches every method.
pub fn allows_method(methods: &[String], method: &[u8]) -> bool {
    if methods.is_empty() {
        return true;
    }
    let method =
        wafio_bytetext::strings::to_uppercase(wafio_bytetext::strings::trim_whitespace(method));
    methods
        .iter()
        .any(|m| wafio_bytetext::strings::to_uppercase(trim_whitespace_str(m).as_bytes()) == method)
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ResponseFieldRule {
    pub field: String,
    pub action: String,
    pub aes_key: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct PathBlockConfig {
    pub status: i64,
    pub message: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct PathRateLimitConfig {
    pub max_requests: i64,
    pub window_sec: i64,
    /// An IPv6 client counts by its /64, not by the full address.
    pub ipv6_network: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct PathTuningConfig {
    pub target: TuningTarget,
    pub effect: TuningEffect,
}

/// One per-path WAF exception rule.
#[derive(Clone, Debug, Default)]
pub struct PathExceptionConfig {
    pub disabled: bool,
    pub path: String,
    /// JSON `match`.
    pub match_: String,
    pub case_insensitive: Option<bool>,
    /// Inspection is off on this path.
    pub inspection_off: bool,
    /// The key `inspection_off` replaced: still read as the same switch.
    pub disable_semantic: bool,
    pub comment: String,
    pub semantic_override: Option<PathSemanticOverride>,
    pub tuning: Option<PathTuningConfig>,
    pub ip_rules: Option<PathIpRules>,
    pub body_size_limit: i64,
    pub login_protection: Option<PathLoginProtection>,
    pub block: Option<PathBlockConfig>,
    /// The block and the IP rules also hold where a more specific exception decides.
    pub access_below: bool,
    /// `access_below` of less specific exceptions does not hold here.
    pub access_open: bool,
    /// An exemption by file ending also has to match the script a FastCGI application runs.
    pub match_script: bool,
    pub rate_limit: Option<PathRateLimitConfig>,
    pub field_rules: Vec<PathFieldRule>,
    pub response_decrypt_aes: String,
    pub response_field_rules: Vec<ResponseFieldRule>,
    compiled_regex: Option<CompiledRegex>,
    compiled_regex_fold: bool,
    compiled_fold_regex: Option<CompiledRegex>,
}

impl PartialEq for PathExceptionConfig {
    fn eq(&self, o: &Self) -> bool {
        self.disabled == o.disabled
            && self.path == o.path
            && self.match_ == o.match_
            && self.case_insensitive == o.case_insensitive
            && self.inspection_off == o.inspection_off
            && self.disable_semantic == o.disable_semantic
            && self.comment == o.comment
            && self.semantic_override == o.semantic_override
            && self.tuning == o.tuning
            && self.ip_rules == o.ip_rules
            && self.body_size_limit == o.body_size_limit
            && self.login_protection == o.login_protection
            && self.block == o.block
            && self.access_below == o.access_below
            && self.access_open == o.access_open
            && self.match_script == o.match_script
            && self.rate_limit == o.rate_limit
            && self.field_rules == o.field_rules
            && self.response_decrypt_aes == o.response_decrypt_aes
            && self.response_field_rules == o.response_field_rules
    }
}

impl PathExceptionConfig {
    pub fn matches_case_insensitively(&self) -> bool {
        self.case_insensitive
            .unwrap_or_else(|| self.limits_access())
    }

    pub fn limits_access(&self) -> bool {
        if self.block.is_some() || self.ip_rules.is_some() {
            return true;
        }
        self.has_any_limit() && !self.exempts()
    }

    pub fn has_any_limit(&self) -> bool {
        self.rate_limit.is_some() || self.login_protection.is_some() || self.body_size_limit > 0
    }

    /// Whether inspection is off on this path: `inspection_off`, or the older `disable_semantic`.
    pub fn is_inspection_off(&self) -> bool {
        self.inspection_off || self.disable_semantic
    }

    pub fn exempts(&self) -> bool {
        self.is_inspection_off()
            || self.semantic_override.is_some()
            || self.tuning.is_some()
            || !self.field_rules.is_empty()
            || self.access_open
    }

    /// Whether the pattern names a file ending: a `regex` that ends like `\.css$`, `\.jpe?g$` or
    /// `\.(css|js)$`. The dashboard reads patterns the same way.
    pub fn matches_a_file_ending(&self) -> bool {
        self.match_ == "regex" && names_a_file_ending(&self.path)
    }

    /// The parser compiled the regex this exception matches with.
    pub fn regex_compiled(&self) -> bool {
        self.compiled_regex.is_some()
    }

    /// The parser compiled the case-folding regex for the limit reading.
    pub fn fold_regex_compiled(&self) -> bool {
        self.compiled_fold_regex.is_some()
    }

    pub fn limit_matches_case_insensitively(&self) -> bool {
        self.case_insensitive.is_none_or(|v| v)
    }

    /// Compiles the regex a `regex` exception matches with, and the case-folding one the limits
    /// read the path with when the match itself is case-sensitive.
    pub(super) fn compile_regexes(&mut self) {
        if self.match_ != "regex" {
            return;
        }
        let fold = self.matches_case_insensitively();
        if let Ok(re) = crate::pattern_compile::compile(&exception_regex_source(&self.path, fold)) {
            self.compiled_regex = Some(re);
            self.compiled_regex_fold = fold;
        }
        if !fold
            && self.has_any_limit()
            && self.limit_matches_case_insensitively()
            && let Ok(re) =
                crate::pattern_compile::compile(&exception_regex_source(&self.path, true))
        {
            self.compiled_fold_regex = Some(re);
        }
    }
}

fn names_a_file_ending(pattern: &str) -> bool {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let Some(p) = pattern.strip_suffix('$') else {
        return false;
    };
    match p.strip_suffix(')') {
        Some(group) => group.rsplit_once("\\.(").is_some_and(|(_, names)| {
            let names = names.strip_prefix("?:").unwrap_or(names);
            !names.is_empty() && names.chars().all(|c| word(c) || c == '|' || c == '?')
        }),
        None => p.rsplit_once("\\.").is_some_and(|(_, name)| {
            name.starts_with(word) && name.chars().all(|c| word(c) || c == '?')
        }),
    }
}

pub(super) fn exception_regex_source(pattern: &str, fold: bool) -> String {
    if fold {
        format!("(?i){pattern}")
    } else {
        pattern.to_string()
    }
}

/// Decodes a path semantic override, except that a key no detector has is kept in `unknown_keys`
/// instead of failing the document: a control plane newer than this agent may name a detector this
/// build does not have. A key of a known name in the wrong case still fails.
fn decode_path_semantic_override(
    d: &mut DecodeTrace,
    v: &Value,
    out: &mut PathSemanticOverride,
) -> Result<(), JsonDecodeError> {
    let _ = d;
    let fields = json_decode::raw_map(v)?;
    let mut unknown_keys = Vec::new();
    if let Some(fields) = &fields {
        for key in fields.keys() {
            if PATH_SEMANTIC_OVERRIDE_KEYS.contains(&key.as_str()) {
                continue;
            }
            if PATH_SEMANTIC_OVERRIDE_KEYS
                .iter()
                .any(|k| eq_ignore_case(k.as_bytes(), key.as_bytes()))
            {
                return Err(JsonDecodeError::from_message(format!(
                    "semantic_override.{key} is unsupported"
                )));
            }
            unknown_keys.push(key.clone());
        }
    }
    let mut value = PathSemanticOverride::default();
    json_decode::decode_value_into(v, &mut value, |d, v, o| {
        json_decode::object(
            d,
            v,
            "engine.plain",
            "plain",
            &PATH_SEMANTIC_OVERRIDE_KEYS,
            |d, i, v| {
                let slot = o.slots().into_iter().nth(i).unwrap();
                decode_optional_policy(d, v, slot)
            },
        )
    })?;
    value.unknown_keys = unknown_keys;
    *out = value;
    Ok(())
}

pub(super) fn decode_path_exception(
    d: &mut DecodeTrace,
    v: &Value,
    e: &mut PathExceptionConfig,
) -> Result<(), JsonDecodeError> {
    const F: [&str; 20] = [
        "disabled",
        "path",
        "match",
        "case_insensitive",
        "inspection_off",
        "disable_semantic",
        "comment",
        "semantic_override",
        "tuning",
        "ip_rules",
        "body_size_limit",
        "login_protection",
        "block",
        "rate_limit",
        "field_rules",
        "response_decrypt_aes",
        "response_field_rules",
        "access_below",
        "access_open",
        "match_script",
    ];
    json_decode::object(
        d,
        v,
        "engine.PathExceptionConfig",
        "PathExceptionConfig",
        &F,
        |d, i, v| {
            match i {
                0 => json_decode::boolean(d, v, &mut e.disabled),
                1 => json_decode::string(d, v, &mut e.path),
                2 => json_decode::string(d, v, &mut e.match_),
                3 => json_decode::optional(d, v, &mut e.case_insensitive, |d, v, b| {
                    json_decode::boolean(d, v, b);
                    Ok(())
                })?,
                4 => json_decode::boolean(d, v, &mut e.inspection_off),
                5 => json_decode::boolean(d, v, &mut e.disable_semantic),
                6 => json_decode::string(d, v, &mut e.comment),
                7 => json_decode::optional(
                    d,
                    v,
                    &mut e.semantic_override,
                    decode_path_semantic_override,
                )?,
                8 => json_decode::optional(d, v, &mut e.tuning, decode_path_tuning)?,
                9 => json_decode::optional(d, v, &mut e.ip_rules, decode_path_ip_rules)?,
                10 => json_decode::int_as(d, v, &mut e.body_size_limit, "int64"),
                11 => json_decode::optional(
                    d,
                    v,
                    &mut e.login_protection,
                    decode_path_login_protection,
                )?,
                12 => json_decode::optional(d, v, &mut e.block, decode_path_block)?,
                13 => json_decode::optional(d, v, &mut e.rate_limit, decode_path_rate_limit)?,
                14 => json_decode::slice(
                    d,
                    v,
                    &mut e.field_rules,
                    "[]engine.PathFieldRule",
                    decode_path_field_rule,
                )?,
                15 => json_decode::string(d, v, &mut e.response_decrypt_aes),
                16 => json_decode::slice(
                    d,
                    v,
                    &mut e.response_field_rules,
                    "[]engine.ResponseFieldRule",
                    decode_response_field_rule,
                )?,
                17 => json_decode::boolean(d, v, &mut e.access_below),
                18 => json_decode::boolean(d, v, &mut e.access_open),
                _ => json_decode::boolean(d, v, &mut e.match_script),
            }
            Ok(())
        },
    )
}

fn decode_path_tuning(
    d: &mut DecodeTrace,
    v: &Value,
    t: &mut PathTuningConfig,
) -> Result<(), JsonDecodeError> {
    json_decode::object(
        d,
        v,
        "engine.PathTuningConfig",
        "PathTuningConfig",
        &["target", "effect"],
        |d, i, v| match i {
            0 => decode_tuning_target(d, v, &mut t.target),
            _ => decode_tuning_effect(d, v, &mut t.effect),
        },
    )
}

fn decode_path_ip_rules(
    d: &mut DecodeTrace,
    v: &Value,
    r: &mut PathIpRules,
) -> Result<(), JsonDecodeError> {
    json_decode::object(
        d,
        v,
        "engine.PathIPRules",
        "PathIPRules",
        &["mode", "ips"],
        |d, i, v| match i {
            0 => {
                json_decode::string(d, v, &mut r.mode);
                Ok(())
            }
            _ => json_decode::strings(d, v, &mut r.ips),
        },
    )
}

fn decode_path_login_protection(
    d: &mut DecodeTrace,
    v: &Value,
    l: &mut PathLoginProtection,
) -> Result<(), JsonDecodeError> {
    const F: [&str; 8] = [
        "enabled",
        "max_attempts",
        "window_sec",
        "lockout_sec",
        "by_ip",
        "by_user_agent",
        "identifier_field",
        "methods",
    ];
    json_decode::object(
        d,
        v,
        "engine.PathLoginProtection",
        "PathLoginProtection",
        &F,
        |d, i, v| {
            match i {
                0 => json_decode::boolean(d, v, &mut l.enabled),
                1 => json_decode::int(d, v, &mut l.max_attempts),
                2 => json_decode::int(d, v, &mut l.window_sec),
                3 => json_decode::int(d, v, &mut l.lockout_sec),
                4 => json_decode::boolean(d, v, &mut l.by_ip),
                5 => json_decode::boolean(d, v, &mut l.by_user_agent),
                6 => json_decode::string(d, v, &mut l.identifier_field),
                _ => json_decode::strings(d, v, &mut l.methods)?,
            }
            Ok(())
        },
    )
}

fn decode_path_block(
    d: &mut DecodeTrace,
    v: &Value,
    b: &mut PathBlockConfig,
) -> Result<(), JsonDecodeError> {
    json_decode::object(
        d,
        v,
        "engine.PathBlockConfig",
        "PathBlockConfig",
        &["status", "message"],
        |d, i, v| {
            match i {
                0 => json_decode::int(d, v, &mut b.status),
                _ => json_decode::string(d, v, &mut b.message),
            }
            Ok(())
        },
    )
}

fn decode_path_rate_limit(
    d: &mut DecodeTrace,
    v: &Value,
    r: &mut PathRateLimitConfig,
) -> Result<(), JsonDecodeError> {
    json_decode::object(
        d,
        v,
        "engine.PathRateLimitConfig",
        "PathRateLimitConfig",
        &["max_requests", "window_sec", "ipv6_network"],
        |d, i, v| {
            match i {
                0 => json_decode::int(d, v, &mut r.max_requests),
                1 => json_decode::int(d, v, &mut r.window_sec),
                _ => json_decode::boolean(d, v, &mut r.ipv6_network),
            }
            Ok(())
        },
    )
}

fn decode_path_field_rule(
    d: &mut DecodeTrace,
    v: &Value,
    f: &mut PathFieldRule,
) -> Result<(), JsonDecodeError> {
    json_decode::object(
        d,
        v,
        "engine.PathFieldRule",
        "PathFieldRule",
        &[
            "field",
            "source",
            "action",
            "aes_key",
            "methods",
            "on_failure",
        ],
        |d, i, v| {
            match i {
                0 => json_decode::string(d, v, &mut f.field),
                1 => json_decode::string(d, v, &mut f.source),
                2 => json_decode::string(d, v, &mut f.action),
                3 => json_decode::string(d, v, &mut f.aes_key),
                4 => json_decode::strings(d, v, &mut f.methods)?,
                _ => json_decode::string(d, v, &mut f.on_failure),
            }
            Ok(())
        },
    )
}

fn decode_response_field_rule(
    d: &mut DecodeTrace,
    v: &Value,
    f: &mut ResponseFieldRule,
) -> Result<(), JsonDecodeError> {
    json_decode::object(
        d,
        v,
        "engine.ResponseFieldRule",
        "ResponseFieldRule",
        &["field", "action", "aes_key"],
        |d, i, v| {
            match i {
                0 => json_decode::string(d, v, &mut f.field),
                1 => json_decode::string(d, v, &mut f.action),
                _ => json_decode::string(d, v, &mut f.aes_key),
            }
            Ok(())
        },
    )
}

pub fn exception_matches_path(
    clean_path: &[u8],
    folded_path: &[u8],
    exc: &PathExceptionConfig,
) -> bool {
    exception_matches_path_folded(
        clean_path,
        folded_path,
        exc,
        exc.matches_case_insensitively(),
    )
}

pub fn exception_matches_path_folded(
    clean_path: &[u8],
    folded_path: &[u8],
    exc: &PathExceptionConfig,
    fold: bool,
) -> bool {
    match exc.match_.as_str() {
        "exact" => {
            if fold {
                return folded_path
                    == wafio_bytetext::strings::to_lowercase(exc.path.as_bytes()).as_slice();
            }
            clean_path == exc.path.as_bytes()
        }
        "regex" => {
            if let Some(re) = &exc.compiled_regex
                && exc.compiled_regex_fold == fold
            {
                return re.is_match(clean_path);
            }
            if fold && let Some(re) = &exc.compiled_fold_regex {
                return re.is_match(clean_path);
            }
            match crate::pattern_compile::compile(&exception_regex_source(&exc.path, fold)) {
                Ok(re) => re.is_match(clean_path),
                Err(_) => false,
            }
        }
        _ => {
            let mut p = exc.path.as_bytes();
            while p.last() == Some(&b'/') {
                p = &p[..p.len() - 1];
            }
            if p.is_empty() {
                return true;
            }
            let (p, req): (Vec<u8>, &[u8]) = if fold {
                (wafio_bytetext::strings::to_lowercase(p), folded_path)
            } else {
                (p.to_vec(), clean_path)
            };
            req == p.as_slice() || (req.starts_with(&p) && req.get(p.len()) == Some(&b'/'))
        }
    }
}
