//! The `bot_protection` block of a rules document.

use std::collections::{BTreeMap, BTreeSet};

use wafio_domain::ip_address::IpPrefix;
use wafio_domain::{read_address_entry, too_broad};

use super::load::{IgnoredValue, shown};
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
    /// Programs let through, read whether `enabled` is true or not.
    pub good_bots: Vec<GoodBot>,
}

/// An entry of `bot_protection.good_bots`: a request is this program when everything the entry
/// names holds.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct GoodBot {
    /// Recorded as the `good_bot` of the decision.
    pub name: String,
    /// An id of [`GoodBotRanges`], whose addresses are the proof; empty = none.
    pub known: String,
    /// Text the User-Agent holds, ASCII case ignored; empty = none.
    pub user_agent: String,
    /// The address is in one of them; empty = none.
    pub cidrs: Vec<IpPrefix>,
    pub header: Option<GoodBotHeader>,
    pub skip_score: bool,
    pub skip_challenge: bool,
    pub skip_rate_limits: bool,
    /// Only for a name alone: the limits on how many pages it reads do not hold either.
    pub skip_page_limits: bool,
}

/// A secret header: the request holds it with a value of this SHA-256.
#[derive(Clone, Default, PartialEq)]
pub struct GoodBotHeader {
    pub name: String,
    pub sha256: [u8; 32],
}

/// Without the hash of the secret.
impl std::fmt::Debug for GoodBotHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GoodBotHeader")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

impl GoodBot {
    /// A User-Agent and no proof: anybody can send it.
    pub fn name_only(&self) -> bool {
        self.known.is_empty() && self.cidrs.is_empty() && self.header.is_none()
    }
}

/// `good_bot_ranges` of the bundle: the published addresses of the programs of the ready list, by
/// the id that `known` names.
pub type GoodBotRanges = BTreeMap<String, Vec<IpPrefix>>;

/// Reads the bundle's `good_bot_ranges`. Also says how many of its values could not be read.
pub fn read_good_bot_ranges(v: &Value) -> (GoodBotRanges, usize) {
    let mut out = GoodBotRanges::new();
    let mut unread = 0;
    match v {
        Value::Null => {}
        Value::Object(lists) => {
            for (id, list) in lists {
                let Value::Array(items) = list else {
                    unread += 1;
                    continue;
                };
                let ranges: Vec<IpPrefix> = items.iter().filter_map(read_range).collect();
                unread += items.len() - ranges.len();
                if !ranges.is_empty() {
                    out.insert(String::from_utf8_lossy(id).into_owned(), ranges);
                }
            }
        }
        _ => unread = 1,
    }
    (out, unread)
}

/// An IP or a CIDR that is not too broad.
fn read_range(v: &Value) -> Option<IpPrefix> {
    let Value::String(s) = v else { return None };
    read_address_entry(std::str::from_utf8(s).ok()?).filter(|range| !too_broad(range))
}

fn text(s: &[u8]) -> String {
    String::from_utf8_lossy(s).into_owned()
}

/// The header of an entry; the second value is false when part of it could not be read.
fn read_secret_header(members: &[(Vec<u8>, Value)]) -> (Option<GoodBotHeader>, bool) {
    let (mut name, mut sha256, mut read) = (None, None, true);
    for (key, v) in members {
        match (key.to_ascii_lowercase().as_slice(), v) {
            (b"name", Value::String(s)) if !s.is_empty() => name = Some(text(s)),
            (b"sha256", Value::String(s)) => sha256 = read_sha256(s),
            _ => read = false,
        }
    }
    match (name, sha256) {
        (Some(name), Some(sha256)) => (Some(GoodBotHeader { name, sha256 }), read),
        _ => (None, false),
    }
}

/// 64 lower-case hex digits.
fn read_sha256(hex: &[u8]) -> Option<[u8; 32]> {
    let digit = |c: u8| match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        _ => None,
    };
    let mut out = [0; 32];
    if hex.len() != 64 {
        return None;
    }
    for (byte, pair) in out.iter_mut().zip(hex.chunks_exact(2)) {
        *byte = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(out)
}

/// One entry, with the first key of it that this version cannot read and the value found there.
fn read_good_bot(members: &[(Vec<u8>, Value)]) -> (GoodBot, Option<(String, String)>) {
    let mut g = GoodBot::default();
    let mut fault = None;
    for (key, v) in members {
        let key = text(&key.to_ascii_lowercase());
        let unread = match (key.as_str(), v) {
            (_, Value::Null) | ("id", Value::String(_)) => None,
            ("name", Value::String(s)) => {
                g.name = text(s);
                None
            }
            ("known", Value::String(s)) => {
                g.known = text(s);
                None
            }
            ("user_agent", Value::String(s)) => {
                g.user_agent = text(s);
                None
            }
            ("cidrs", Value::Array(items)) => {
                g.cidrs = items.iter().filter_map(read_range).collect();
                items.iter().find(|i| read_range(i).is_none())
            }
            ("header", Value::Object(header)) => {
                let (header, read) = read_secret_header(header);
                g.header = header;
                (!read).then_some(v)
            }
            ("skip", Value::Array(items)) => {
                let mut unread = None;
                for item in items {
                    match item {
                        Value::String(s) if s == b"score" => g.skip_score = true,
                        Value::String(s) if s == b"challenge" => g.skip_challenge = true,
                        Value::String(s) if s == b"rate_limits" => g.skip_rate_limits = true,
                        other => unread = unread.or(Some(other)),
                    }
                }
                unread
            }
            ("skip_page_limits", Value::Bool(b)) => {
                g.skip_page_limits = *b;
                None
            }
            _ => Some(v),
        };
        if let Some(value) = unread
            && fault.is_none()
        {
            fault = Some((key, shown(value)));
        }
    }
    if fault.is_some() {
        (g.skip_score, g.skip_challenge) = (false, false);
        (g.skip_rate_limits, g.skip_page_limits) = (false, false);
    }
    if g.name_only() {
        g.skip_rate_limits = false;
    } else {
        g.skip_page_limits = false;
    }
    (g, fault)
}

/// `good_bots`. An entry with a part that cannot be read skips nothing; one without a name or
/// with nothing to match is left out. Each such entry is noted in `ignored`.
pub(super) fn read_good_bots(v: &Value, ignored: &mut Vec<IgnoredValue>) -> Vec<GoodBot> {
    let mut note = |key: String, value: String, want: &str, fallback: &str| {
        ignored.push(IgnoredValue {
            key,
            value,
            want: want.into(),
            fallback: fallback.into(),
        });
    };
    let items = match v {
        Value::Null => return Vec::new(),
        Value::Array(items) => items,
        other => {
            note(
                "bot_protection.good_bots".into(),
                shown(other),
                "a list",
                "no program is a good bot",
            );
            return Vec::new();
        }
    };
    let mut out = Vec::new();
    for (i, item) in items.iter().enumerate() {
        let key = format!("bot_protection.good_bots[{i}]");
        let read = match item {
            Value::Object(members) => Some(read_good_bot(members)),
            _ => None,
        };
        let Some((g, fault)) =
            read.filter(|(g, _)| !(g.name.is_empty() || g.name_only() && g.user_agent.is_empty()))
        else {
            let value = shown(item);
            note(
                key,
                value,
                "a name and something to match",
                "the entry matches nothing",
            );
            continue;
        };
        if let Some((field, value)) = fault {
            note(
                format!("{key}.{}", field.escape_default()),
                value,
                "a value this version knows",
                "the entry only records the program",
            );
        }
        out.push(g);
    }
    out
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
