//! The `challenge` block of a rules document.

use crate::json_decode::{self, DecodeTrace, JsonDecodeError, Value};

/// The `challenge` block's JSON fields. The template defaults and the challenge preparation
/// belong to agent-pages: an empty template field here means "the built-in default".
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ChallengeConfig {
    pub enabled: bool,
    pub type_: String,
    pub site_key: String,
    pub secret_key: String,
    pub cookie_ttl_sec: i64,
    pub trigger: String,
    pub simulation: bool,
    pub pow_difficulty: i64,
    pub template_version: i64,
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
    /// The HTTP status of the check page, 200 or 403.
    pub page_status: i64,
    /// While the app only monitors, the check records and answers nobody.
    pub follow_mode: bool,
}

pub const CHALLENGE_TYPE_JS: &str = "js_challenge";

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

const CHALLENGE_FIELDS: [&str; 33] = [
    "enabled",
    "type",
    "site_key",
    "secret_key",
    "cookie_ttl_sec",
    "trigger",
    "simulation",
    "pow_difficulty",
    "template_version",
    "allow_local_ips",
    "ip_rep_enabled",
    "ip_rep_block_level1",
    "ip_rep_block_level2",
    "good_bot_allowlist",
    "custom_js_challenge_html",
    "custom_click_puzzle_html",
    "custom_ip_rep_block_html",
    "custom_block_html",
    "custom_policy_block_html",
    "custom_geo_block_html",
    "waf_block_format",
    "policy_block_format",
    "geo_block_format",
    "ip_rep_block_format",
    "custom_waf_block_json",
    "custom_policy_block_json",
    "custom_geo_block_json",
    "custom_ip_rep_block_json",
    "custom_waf_block_xml",
    "custom_policy_block_xml",
    "custom_geo_block_xml",
    "custom_ip_rep_block_xml",
    "follow_mode",
];

fn challenge_str_field(c: &mut ChallengeConfig, i: usize) -> &mut String {
    match i {
        1 => &mut c.type_,
        2 => &mut c.site_key,
        3 => &mut c.secret_key,
        5 => &mut c.trigger,
        14 => &mut c.custom_js_challenge_html,
        15 => &mut c.custom_click_puzzle_html,
        16 => &mut c.custom_ip_rep_block_html,
        17 => &mut c.custom_block_html,
        18 => &mut c.custom_policy_block_html,
        19 => &mut c.custom_geo_block_html,
        20 => &mut c.waf_block_format,
        21 => &mut c.policy_block_format,
        22 => &mut c.geo_block_format,
        23 => &mut c.ip_rep_block_format,
        24 => &mut c.custom_waf_block_json,
        25 => &mut c.custom_policy_block_json,
        26 => &mut c.custom_geo_block_json,
        27 => &mut c.custom_ip_rep_block_json,
        28 => &mut c.custom_waf_block_xml,
        29 => &mut c.custom_policy_block_xml,
        30 => &mut c.custom_geo_block_xml,
        _ => &mut c.custom_ip_rep_block_xml,
    }
}

pub(super) fn decode_challenge(
    d: &mut DecodeTrace,
    v: &Value,
    c: &mut ChallengeConfig,
) -> Result<(), JsonDecodeError> {
    json_decode::object(
        d,
        v,
        "engine.ChallengeConfig",
        "ChallengeConfig",
        &CHALLENGE_FIELDS,
        |d, i, v| {
            match i {
                0 => json_decode::boolean(d, v, &mut c.enabled),
                4 => json_decode::int(d, v, &mut c.cookie_ttl_sec),
                6 => json_decode::boolean(d, v, &mut c.simulation),
                7 => json_decode::int(d, v, &mut c.pow_difficulty),
                8 => json_decode::int(d, v, &mut c.template_version),
                9 => {
                    json_decode::optional(d, v, &mut c.allow_local_ips, |d, v, b| {
                        json_decode::boolean(d, v, b);
                        Ok(())
                    })?;
                }
                10 => json_decode::boolean(d, v, &mut c.ip_rep_enabled),
                11 => json_decode::boolean(d, v, &mut c.ip_rep_block_level1),
                12 => json_decode::boolean(d, v, &mut c.ip_rep_block_level2),
                13 => json_decode::strings(d, v, &mut c.good_bot_allowlist)?,
                32 => json_decode::boolean(d, v, &mut c.follow_mode),
                _ => json_decode::string(d, v, challenge_str_field(c, i)),
            }
            Ok(())
        },
    )
}
