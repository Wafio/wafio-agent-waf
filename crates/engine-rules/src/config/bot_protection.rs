//! The `bot_protection` block of a rules document.

use std::collections::BTreeSet;

use crate::json_decode::{self, DecodeTrace, JsonDecodeError, Value};

/// What a bot check in Score mode compares the bot score with when the document names no `score_threshold`.
pub const DEFAULT_BOT_SCORE_THRESHOLD: i64 = 150;

/// The `bot_protection` block's JSON fields.
/// The parser merges the user lists after the default lists it is given (engine-misc
/// owns the default bad-bot, JA4 and JA3 lists and `compile_bot_protection`): see
/// [`BotProtectionConfig::merge_default_lists`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct BotProtectionConfig {
    pub enabled: bool,
    pub mode: String,
    /// The score a detected bot gets.
    pub base_score: i64,
    /// In Score mode the bot score blocks from this value on; 0 in a document reads as the default.
    pub score_threshold: i64,
    pub empty_ua_block: bool,
    pub ua_blocklist: Vec<String>,
    pub ua_allowlist: Vec<String>,
    pub ja4_blocklist: Vec<String>,
    pub ja4_allowlist: Vec<String>,
    pub ja3_blocklist: Vec<String>,
    pub ja3_allowlist: Vec<String>,
    pub header_checks: bool,
    pub client_hints_check: bool,
    pub browser_impersonation_check: bool,
    pub block_ai_crawlers: bool,
}

impl BotProtectionConfig {
    /// The default-list merge the rules loader does: each list becomes the defaults
    /// followed by the user entries not already present (UA entries kept as written and
    /// "" dropped; JA4/JA3 entries trimmed and lower-cased).
    pub fn merge_default_lists(
        &mut self,
        default_ua: &[String],
        default_ja4: &[String],
        default_ja3: &[String],
    ) {
        fn merge(
            defaults: &[String],
            user: &[String],
            norm: impl Fn(&str) -> String,
        ) -> Vec<String> {
            let mut seen: BTreeSet<String> = defaults.iter().cloned().collect();
            let mut out = defaults.to_vec();
            for p in user {
                let p = norm(p);
                if p.is_empty() {
                    continue;
                }
                if seen.insert(p.clone()) {
                    out.push(p);
                }
            }
            out
        }
        let fp = |h: &str| {
            String::from_utf8_lossy(wafio_bytetext::strings::trim_whitespace(
                &wafio_bytetext::strings::to_lowercase(h.as_bytes()),
            ))
            .into_owned()
        };
        self.ua_blocklist = merge(default_ua, &self.ua_blocklist, |p| p.to_string());
        self.ja4_blocklist = merge(default_ja4, &self.ja4_blocklist, fp);
        self.ja3_blocklist = merge(default_ja3, &self.ja3_blocklist, fp);
    }
}

pub(super) fn decode_bot(
    d: &mut DecodeTrace,
    v: &Value,
    b: &mut BotProtectionConfig,
) -> Result<(), JsonDecodeError> {
    const F: [&str; 15] = [
        "enabled",
        "mode",
        "base_score",
        "score_threshold",
        "empty_ua_block",
        "ua_blocklist",
        "ua_allowlist",
        "ja4_blocklist",
        "ja4_allowlist",
        "ja3_blocklist",
        "ja3_allowlist",
        "header_checks",
        "client_hints_check",
        "browser_impersonation_check",
        "block_ai_crawlers",
    ];
    json_decode::object(
        d,
        v,
        "engine.BotProtectionConfig",
        "BotProtectionConfig",
        &F,
        |d, i, v| {
            match i {
                0 => json_decode::boolean(d, v, &mut b.enabled),
                1 => json_decode::string(d, v, &mut b.mode),
                2 => json_decode::int(d, v, &mut b.base_score),
                3 => json_decode::int(d, v, &mut b.score_threshold),
                4 => json_decode::boolean(d, v, &mut b.empty_ua_block),
                5 => json_decode::strings(d, v, &mut b.ua_blocklist)?,
                6 => json_decode::strings(d, v, &mut b.ua_allowlist)?,
                7 => json_decode::strings(d, v, &mut b.ja4_blocklist)?,
                8 => json_decode::strings(d, v, &mut b.ja4_allowlist)?,
                9 => json_decode::strings(d, v, &mut b.ja3_blocklist)?,
                10 => json_decode::strings(d, v, &mut b.ja3_allowlist)?,
                11 => json_decode::boolean(d, v, &mut b.header_checks),
                12 => json_decode::boolean(d, v, &mut b.client_hints_check),
                13 => json_decode::boolean(d, v, &mut b.browser_impersonation_check),
                _ => json_decode::boolean(d, v, &mut b.block_ai_crawlers),
            }
            Ok(())
        },
    )
}
