//! The project-level policy blocks of a rules document: SIEM, block policy, SSRF blocklist, semantic
//! policies, L7 flood and geoblocking.

use std::collections::BTreeSet;

use wafio_domain::text_helpers::trim_whitespace_str;

use crate::ip_network::{self, IpNetwork};
use crate::json_decode::{self, DecodeTrace, JsonDecodeError, Value};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SiemConfig {
    pub enabled: bool,
    pub webhook_url: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct BlockPolicyConfig {
    pub enabled: bool,
    pub block_after_n_blocks: i64,
    pub block_duration_sec: i64,
    pub key_field: String,
    pub key_fields: Vec<String>,
    /// Where a block window applies: "waf" (or empty) = this agent only, "kernel" = also the host
    /// firewall (the host agent's XDP jail).
    pub target: String,
    /// An IPv6 client counts by its /64, not by the full address.
    pub ipv6_network: bool,
    /// The count of blocks starts again this long after it began; 0 = never.
    pub count_window_sec: i64,
}

impl BlockPolicyConfig {
    /// The block window also reaches the host firewall.
    pub fn targets_kernel(&self) -> bool {
        self.target == "kernel"
    }
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SsrfBlocklistConfig {
    pub ssrf_blocklist_path: String,
    pub ssrf_blocklist: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct SemanticPoliciesConfig {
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
    /// The detectors below take only `disabled` and `action`: they have no thresholds.
    pub header_injection: Option<SemanticPolicyJson>,
    pub open_redirect: Option<SemanticPolicyJson>,
    pub prompt_injection: Option<SemanticPolicyJson>,
    pub anomaly: Option<SemanticPolicyJson>,
    /// Inspection is off for the whole project.
    pub inspection_off: bool,
    /// The key `inspection_off` replaced: still read as the same switch.
    pub disable_semantic: bool,
    pub scan_all_headers: Option<bool>,
    pub on_uninspected: String,
    /// What a compressed body that unpacks past the expansion ratio gets: "log" (absent) or "block".
    pub on_decompress_limit: String,
    /// Whether a weak detection becomes a LOG decision. Absent means true; false lets it through unrecorded.
    pub record_weak_detections: Option<bool>,
}

pub const UNINSPECTED_POLICY_LOG: &str = "log";
pub const UNINSPECTED_POLICY_BLOCK: &str = "block";

/// One engine's semantic policy.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct SemanticPolicyJson {
    /// How much evidence makes a strong detection, for the detectors that read one (0 = the engine's own).
    pub block_threshold: f64,
    /// How much evidence makes a weak one (0 = the engine's own).
    pub soft_threshold: f64,
    pub disabled: bool,
    /// "log" holds the engine's strong detections back as LOG; "" (absent) inherits, "block" blocks.
    pub action: String,
    /// The `base_score` a document of version 1 named. It means nothing but one thing: 0 reads as `disabled` on
    /// an engine that has a base score (not on `header_injection`, `open_redirect`, `prompt_injection` and
    /// `anomaly`, which only switch), and a category of score 0 switches off only the engines that named none.
    pub base_score: Option<i64>,
}

/// `action` value: the engine's strong detections become LOG.
pub const ENGINE_ACTION_LOG: &str = "log";
/// `action` value: the engine blocks (the default).
pub const ENGINE_ACTION_BLOCK: &str = "block";

impl SemanticPoliciesConfig {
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

    /// Whether the project switches inspection off: `inspection_off`, or the older `disable_semantic`.
    pub fn is_inspection_off(&self) -> bool {
        self.inspection_off || self.disable_semantic
    }

    /// The policies of the detectors that read evidence thresholds, in a fixed order.
    pub fn threshold_policy_map(&self) -> [(&'static str, Option<&SemanticPolicyJson>); 12] {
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
        ]
    }

    /// Every engine policy by engine key, in a fixed order (the engines with thresholds first, then the
    /// detectors that only take `disabled`).
    pub fn engine_policies(&self) -> [(&'static str, Option<&SemanticPolicyJson>); 20] {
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

/// L7 flood protection block.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct L7FloodConfig {
    pub enabled: bool,
    pub max_requests: i64,
    pub window_sec: i64,
    pub key_field: String,
    pub key_fields: Vec<String>,
    pub allow_ips: Vec<String>,
    /// Set by the parser; None for a config built in code.
    pub compiled_allow_nets: Option<Vec<IpNetwork>>,
    /// A second limit of the same window that counts by client address alone; 0 = none.
    pub max_requests_per_address: i64,
    /// An IPv6 client counts by its /64, not by the full address.
    pub ipv6_network: bool,
}

impl L7FloodConfig {
    /// The client in remote_addr ("ip" or "ip:port") is in allow_ips.
    pub fn exempts_ip(&self, remote_addr: &str) -> bool {
        if self.allow_ips.is_empty() {
            return false;
        }
        let client_ip = ip_network::parse_client_ip(remote_addr);
        let Some(nets) = &self.compiled_allow_nets else {
            return ip_network::ip_in_list(&client_ip, &self.allow_ips);
        };
        let Some(ip) = ip_network::parse_ip(&client_ip) else {
            return false;
        };
        nets.iter().any(|n| n.contains(&ip))
    }
}

/// Geoblocking block.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GeoConfig {
    pub block_countries: Vec<String>,
    pub allow_countries: Vec<String>,
    pub block_ips: Vec<String>,
    pub allow_ips: Vec<String>,
    /// With `allow_countries`: also refuse a public address the database has no country for.
    pub block_unknown_country: bool,
    compiled: Option<GeoCompiled>,
}

#[derive(Clone, Debug, Default, PartialEq)]
struct GeoCompiled {
    allow_nets: Vec<IpNetwork>,
    block_nets: Vec<IpNetwork>,
    allow_countries: BTreeSet<String>,
    block_countries: BTreeSet<String>,
}

pub fn compile_geo_config(g: &mut GeoConfig) {
    g.compiled = Some(GeoCompiled {
        allow_nets: parse_ip_networks(&g.allow_ips),
        block_nets: parse_ip_networks(&g.block_ips),
        allow_countries: normalize_country_codes(&g.allow_countries),
        block_countries: normalize_country_codes(&g.block_countries),
    });
}

pub(super) fn parse_ip_networks(list: &[String]) -> Vec<IpNetwork> {
    let mut out = Vec::with_capacity(list.len());
    for s in list {
        let s = trim_whitespace_str(s);
        if s.is_empty() {
            continue;
        }
        if s.contains('/') {
            if let Some((_, n)) = ip_network::parse_network_prefix(s) {
                out.push(n);
            }
        } else if let Some(ip) = ip_network::parse_ip(s) {
            out.push(match ip_network::to_ipv4_octets(&ip) {
                Some(v4) => IpNetwork {
                    ip: v4,
                    mask: vec![0xff; 4],
                },
                None => IpNetwork {
                    ip,
                    mask: vec![0xff; 16],
                },
            });
        }
    }
    out
}

fn normalize_country_codes(list: &[String]) -> BTreeSet<String> {
    list.iter()
        .map(|c| {
            String::from_utf8_lossy(&wafio_bytetext::strings::to_uppercase(
                trim_whitespace_str(c).as_bytes(),
            ))
            .into_owned()
        })
        .filter(|c| !c.is_empty())
        .collect()
}

impl GeoConfig {
    /// `ip` (as bytes) is in allow_ips.
    pub fn allows_ip(&self, ip: &[u8]) -> bool {
        match &self.compiled {
            Some(c) => c.allow_nets.iter().any(|n| n.contains(ip)),
            None => ip_network::ip_in_list(&ip_string(ip), &self.allow_ips),
        }
    }
    pub fn blocks_ip(&self, ip: &[u8]) -> bool {
        match &self.compiled {
            Some(c) => c.block_nets.iter().any(|n| n.contains(ip)),
            None => ip_network::ip_in_list(&ip_string(ip), &self.block_ips),
        }
    }
    pub fn allows_country(&self, country: &str) -> bool {
        if self.allow_countries.is_empty() {
            return false;
        }
        match &self.compiled {
            Some(c) => c.allow_countries.contains(country),
            None => self
                .allow_countries
                .iter()
                .any(|c| upper_trim(c) == country),
        }
    }
    pub fn blocks_country(&self, country: &str) -> bool {
        match &self.compiled {
            Some(c) => c.block_countries.contains(country),
            None => self
                .block_countries
                .iter()
                .any(|c| upper_trim(c) == country),
        }
    }
}

fn upper_trim(s: &str) -> String {
    String::from_utf8_lossy(&wafio_bytetext::strings::to_uppercase(
        trim_whitespace_str(s).as_bytes(),
    ))
    .into_owned()
}

/// The printed form of a parsed address (4 or 16 bytes).
fn ip_string(ip: &[u8]) -> String {
    if let Some(v4) = ip_network::to_ipv4_octets(ip) {
        return format!("{}.{}.{}.{}", v4[0], v4[1], v4[2], v4[3]);
    }
    if ip.len() == 16 {
        let mut b = [0u8; 16];
        b.copy_from_slice(ip);
        return std::net::Ipv6Addr::from(b).to_string();
    }
    String::new()
}

/// Decodes one semantic policy (only reached for a non-null value).
fn decode_semantic_policy(
    d: &mut DecodeTrace,
    v: &Value,
    out: &mut SemanticPolicyJson,
) -> Result<(), JsonDecodeError> {
    let _ = d;
    // Decoded as a plain struct: error messages name the type "plain".
    let mut p = SemanticPolicyJson::default();
    json_decode::decode_value_into(v, &mut p, |d, v, p| {
        json_decode::object(
            d,
            v,
            "engine.plain",
            "plain",
            &[
                "block_threshold",
                "soft_threshold",
                "base_score",
                "disabled",
                "action",
            ],
            |d, i, v| {
                match i {
                    0 => json_decode::float(d, v, &mut p.block_threshold),
                    1 => json_decode::float(d, v, &mut p.soft_threshold),
                    2 => json_decode::optional(d, v, &mut p.base_score, |d, v, n| {
                        json_decode::int(d, v, n);
                        Ok(())
                    })?,
                    3 => json_decode::boolean(d, v, &mut p.disabled),
                    _ => json_decode::string(d, v, &mut p.action),
                }
                Ok(())
            },
        )
    })?;
    *out = p;
    Ok(())
}

pub(super) fn decode_optional_policy(
    d: &mut DecodeTrace,
    v: &Value,
    out: &mut Option<SemanticPolicyJson>,
) -> Result<(), JsonDecodeError> {
    json_decode::optional(d, v, out, decode_semantic_policy)
}

pub(super) fn decode_semantic_policies(
    d: &mut DecodeTrace,
    v: &Value,
    sp: &mut SemanticPoliciesConfig,
) -> Result<(), JsonDecodeError> {
    const F: [&str; 26] = [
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
        "inspection_off",
        "disable_semantic",
        "scan_all_headers",
        "on_uninspected",
        "header_injection",
        "open_redirect",
        "prompt_injection",
        "anomaly",
        "record_weak_detections",
        "on_decompress_limit",
    ];
    json_decode::object(
        d,
        v,
        "engine.SemanticPoliciesConfig",
        "SemanticPoliciesConfig",
        &F,
        |d, i, v| {
            match i {
                0 => decode_optional_policy(d, v, &mut sp.sql)?,
                1 => decode_optional_policy(d, v, &mut sp.xss)?,
                2 => decode_optional_policy(d, v, &mut sp.cmd)?,
                3 => decode_optional_policy(d, v, &mut sp.php)?,
                4 => decode_optional_policy(d, v, &mut sp.python)?,
                5 => decode_optional_policy(d, v, &mut sp.lfi)?,
                6 => decode_optional_policy(d, v, &mut sp.ssrf)?,
                7 => decode_optional_policy(d, v, &mut sp.java)?,
                8 => decode_optional_policy(d, v, &mut sp.nosql)?,
                9 => decode_optional_policy(d, v, &mut sp.ssti)?,
                10 => decode_optional_policy(d, v, &mut sp.xxe)?,
                11 => decode_optional_policy(d, v, &mut sp.deser)?,
                12 => decode_optional_policy(d, v, &mut sp.ldap)?,
                13 => decode_optional_policy(d, v, &mut sp.proto_pollution)?,
                14 => decode_optional_policy(d, v, &mut sp.jwt)?,
                15 => decode_optional_policy(d, v, &mut sp.graphql)?,
                16 => json_decode::boolean(d, v, &mut sp.inspection_off),
                17 => json_decode::boolean(d, v, &mut sp.disable_semantic),
                18 => json_decode::optional(d, v, &mut sp.scan_all_headers, |d, v, b| {
                    json_decode::boolean(d, v, b);
                    Ok(())
                })?,
                19 => json_decode::string(d, v, &mut sp.on_uninspected),
                20 => decode_optional_policy(d, v, &mut sp.header_injection)?,
                21 => decode_optional_policy(d, v, &mut sp.open_redirect)?,
                22 => decode_optional_policy(d, v, &mut sp.prompt_injection)?,
                23 => decode_optional_policy(d, v, &mut sp.anomaly)?,
                24 => json_decode::optional(d, v, &mut sp.record_weak_detections, |d, v, b| {
                    json_decode::boolean(d, v, b);
                    Ok(())
                })?,
                _ => json_decode::string(d, v, &mut sp.on_decompress_limit),
            }
            Ok(())
        },
    )
}
