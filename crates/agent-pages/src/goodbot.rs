//! Official Googlebot / Bingbot ranges: the merged IPv4 list, sorted by start (not merged: the
//! binary search runs over the raw ranges), and each crawler's own IPv4 and IPv6 prefixes.
//! Fetching every 24 h is the caller's: it downloads each source (2 MiB cap) and calls
//! `parse_bot_ip_ranges`, then `VerifiedBotChecker::refresh`; a bundle push calls
//! `load_ranges_from_cidrs` and `load_crawler_ranges`. The bot score asks `google_crawler`, with
//! the list of the ready good bots ([`crate::good_bots`]).

use crate::good_bots::{GOOGLE_LIST, GoodBots};
use crate::iprep::{
    AddressRange, contains_in_sorted_ranges, parse_dotted_quad, parse_network_prefix,
    to_ipv4_octets,
};
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use wafio_bytetext::strings::contains;
use wafio_domain::ip_address::{IpPrefix, parse_ip_address, parse_ip_prefix};
use wafio_domain::json_text::{Value, key_matches, parse, type_mismatch_text};

pub struct BotRangeSource {
    pub name: &'static str,
    pub url: &'static str,
}

pub const BOT_RANGE_SOURCES: [BotRangeSource; 2] = [
    BotRangeSource {
        name: "Googlebot",
        url: "https://developers.google.com/search/apis/ipranges/googlebot.json",
    },
    BotRangeSource {
        name: "Bingbot",
        url: "https://www.bing.com/toolbox/bingbot.json",
    },
];

/// A crawler that publishes its addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Crawler {
    Googlebot,
    Bingbot,
}

impl Crawler {
    pub const ALL: [Crawler; 2] = [Crawler::Googlebot, Crawler::Bingbot];

    pub fn name(self) -> &'static str {
        BOT_RANGE_SOURCES[self as usize].name
    }

    /// Whether `text` names this crawler, in any case. Bing's advertising crawler names Bingbot's
    /// page, and nothing says that it crawls from Bingbot's addresses.
    pub fn named_in(self, text: &[u8]) -> bool {
        let has = |name: &[u8]| {
            text.windows(name.len())
                .any(|w| w.eq_ignore_ascii_case(name))
        };
        has(self.name().as_bytes()) && !(self == Crawler::Bingbot && has(b"adidxbot"))
    }
}

/// The names, in lower case, of the crawlers on Google's two lists of addresses, the common and
/// the special-case ones. The other names Google uses are for fetches from other addresses.
const GOOGLE_CRAWLER_NAMES: [&str; 14] = [
    "googlebot",
    "google-inspectiontool",
    "googleother",
    "google-cloudvertexbot",
    "adsbot-google",
    "mediapartners-google",
    "storebot-google",
    "google-safety",
    "google-analytics-postbacks",
    "google-calendar-importer",
    "googledocs",
    "google-edu",
    "playstore-google",
    "pageburst",
];

/// A client with the name of one of Google's crawlers, and what the list of Google's addresses
/// says of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GoogleCrawler {
    /// The listed name the User-Agent holds, in lower case.
    pub name: &'static str,
    /// The id of the list of `good_bot_ranges` the address was looked up in.
    pub list: &'static str,
    /// The address is in that list.
    pub inside: bool,
    /// The list is more than 48 hours old.
    pub stale: bool,
    /// Not at the crawler's addresses: what `BotFacts::false_crawler` takes. Never true with a
    /// stale list, and only while a crawler came from the list on this host name within
    /// `CRAWLER_SEEN_SECONDS`: until then a proxy or CDN in front may be hiding the addresses.
    pub false_crawler: bool,
}

/// Response body cap of a source download (2 MiB).
pub const GOOD_BOT_BODY_LIMIT: usize = 2 << 20;

/// Host names of one app that a sighting is kept for. Anybody can point a domain name at an app,
/// so a full table takes no new name until one expires: foreign names cannot push out its own.
pub const CRAWLER_HOSTS_MAX: usize = 64;

/// Crawlers of an app seen from outside the ranges, and none from inside, before the agent says that
/// a proxy may hide their address. More than one, as anybody can claim the name.
const OUTSIDE_BEFORE_PROXY_HINT: u32 = 10;

/// How long one crawler from a published address keeps its operator's name from passing elsewhere.
pub const CRAWLER_SEEN_SECONDS: i64 = 7 * 24 * 60 * 60;

#[derive(Default)]
struct CrawlersSeen {
    /// By Host, then by `Crawler as usize`: when one last came from a published address.
    hosts: HashMap<Vec<u8>, [Option<i64>; 2]>,
    /// Crawlers from outside while none came from inside, up to the hint.
    outside: u32,
    /// The log said that `hosts` is full.
    full_logged: bool,
}

/// By app: where its crawlers came from, and on which host names.
type Sightings = Mutex<HashMap<Vec<u8>, CrawlersSeen>>;

/// Checks IPs against an atomically swapped range list.
#[derive(Default)]
pub struct VerifiedBotChecker {
    db: RwLock<Arc<Vec<AddressRange>>>,
    /// By `Crawler as usize`.
    crawlers: [RwLock<Arc<Vec<IpPrefix>>>; 2],
    /// Set once it was logged that a crawler's addresses of a family are not checked.
    unchecked: [[AtomicBool; 2]; 2],
    /// What the challenge saw.
    seen: Sightings,
    /// What the bot score saw, apart from `seen`: the score changes nothing of the challenge.
    scored: Sightings,
}

// CIDR → range (host bits from the mask; 1<<32 wraps to 0).
fn cidr_to_range(cidr: &[u8]) -> Option<AddressRange> {
    let (ip16, mask) = parse_network_prefix(cidr)?;
    let ip4 = to_ipv4_octets(&ip16, &mask)?;
    let ones: u32 = mask.iter().map(|b| b.count_ones()).sum();
    let bits = (mask.len() * 8) as u32;
    let host_bits = bits - ones;
    let start = u32::from_be_bytes(ip4);
    let end = start | 1u32.checked_shl(host_bits).unwrap_or(0).wrapping_sub(1);
    Some(AddressRange { start, end })
}

impl VerifiedBotChecker {
    pub fn new() -> Self {
        Self::default()
    }

    /// Replaces the ranges unless none parse. Returns the log line.
    pub fn load_ranges_from_cidrs<S: AsRef<[u8]>>(&self, cidrs: &[S]) -> Option<String> {
        let ranges = ranges_from_cidrs(cidrs);
        if ranges.is_empty() {
            return None;
        }
        let n = ranges.len();
        *self.db.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(ranges);
        Some(format!(
            "[goodbot] loaded {n} IPv4 ranges from control plane bundle"
        ))
    }

    /// Replaces the prefixes of one crawler unless none parse. Returns the log line.
    pub fn load_crawler_ranges<S: AsRef<[u8]>>(
        &self,
        crawler: Crawler,
        cidrs: &[S],
    ) -> Option<String> {
        let prefixes: Vec<IpPrefix> = cidrs
            .iter()
            .filter_map(|c| parse_ip_prefix(c.as_ref()).ok())
            .collect();
        if prefixes.is_empty() {
            return None;
        }
        let n = prefixes.len();
        *self.crawlers[crawler as usize]
            .write()
            .unwrap_or_else(|e| e.into_inner()) = Arc::new(prefixes);
        Some(format!("[goodbot] loaded {n} {} ranges", crawler.name()))
    }

    /// Replaces the list of each crawler whose source loaded, then publishes the merged IPv4 list
    /// of all of them: a crawler whose source did not load keeps the ranges it had.
    pub fn refresh<N: AsRef<str>, S: AsRef<[u8]>>(&self, per_source: &[(N, Vec<S>)]) {
        // With nothing new the merged list stays, also one the control plane sent.
        if per_source.is_empty() {
            return;
        }
        for (name, cidrs) in per_source {
            if let Some(c) = Crawler::ALL
                .into_iter()
                .find(|c| c.named_in(name.as_ref().as_bytes()))
            {
                self.load_crawler_ranges(c, cidrs);
            }
        }
        let kept: Vec<String> = self
            .crawlers
            .iter()
            .flat_map(|list| {
                let list = list.read().unwrap_or_else(|e| e.into_inner()).clone();
                list.iter().map(IpPrefix::to_string).collect::<Vec<_>>()
            })
            .collect();
        let all = ranges_from_cidrs(&kept);
        if !all.is_empty() {
            *self.db.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(all);
        }
    }

    /// Whether the address is in the loaded ranges of `crawler`. None with no range of the
    /// address's family loaded: it cannot be checked, and that is logged once.
    pub fn crawler_address(&self, crawler: Crawler, client_ip: &[u8]) -> Option<bool> {
        let Ok(ip) = parse_ip_address(client_ip) else {
            return Some(false);
        };
        let ip = ip.without_ipv4_mapping().with_zone(b"");
        let list = self.crawlers[crawler as usize]
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let mut family = list
            .iter()
            .filter(|p| p.address().is_ipv4() == ip.is_ipv4())
            .peekable();
        if family.peek().is_some() {
            return Some(family.any(|p| p.contains(&ip)));
        }
        if !self.unchecked[crawler as usize][usize::from(ip.is_ipv6())]
            .swap(true, Ordering::Relaxed)
        {
            tracing::warn!(
                "[goodbot] no {} range for {} is loaded: the address of a client that says it is {} is not checked",
                if ip.is_ipv4() { "IPv4" } else { "IPv6" },
                crawler.name(),
                crawler.name()
            );
        }
        None
    }

    /// Whether a client of an app that says it is `crawler` passes by that name. Its address is
    /// enforced only while the app has had that crawler from a published address, with the same
    /// Host, within `CRAWLER_SEEN_SECONDS`: until then a proxy or CDN in front of that name may be
    /// hiding the addresses, and turning real crawlers away would cost the site its place in search
    /// results.
    pub fn crawler_passes(
        &self,
        app: &[u8],
        host: &[u8],
        crawler: Crawler,
        client_ip: &[u8],
        now: i64,
    ) -> bool {
        let Some(inside) = self.crawler_address(crawler, client_ip) else {
            return true;
        };
        passes_by_sighting(&self.seen, app, host, crawler, inside, now)
    }

    /// Looks up a client that calls itself one of Google's crawlers in the `google` list of
    /// `good_bots`. None without such a name, or without a range of the address's family in the
    /// list. Ask for every scored request of an app with `verify_crawler_addresses`, so that the
    /// real crawlers are seen.
    ///
    /// The stale mark is only as fresh as the bundle that holds it: use `false_crawler` only with a
    /// live bundle and a control link that was up within the last 48 hours, and never for a request
    /// with `untrusted_address_header`.
    pub fn google_crawler(
        &self,
        app: &[u8],
        host: &[u8],
        user_agent: &[u8],
        client: IpAddr,
        good_bots: &GoodBots,
        now: i64,
    ) -> Option<GoogleCrawler> {
        let user_agent = user_agent.to_ascii_lowercase();
        let name = *GOOGLE_CRAWLER_NAMES
            .iter()
            .find(|name| contains(&user_agent, name.as_bytes()))?;
        let (inside, stale) = good_bots.google_address(client)?;
        // A stale list calls nobody false; an address in it is still a sighting.
        let false_crawler = (inside || !stale)
            && !passes_by_sighting(&self.scored, app, host, Crawler::Googlebot, inside, now);
        Some(GoogleCrawler {
            name,
            list: GOOGLE_LIST,
            inside,
            stale,
            false_crawler,
        })
    }

    /// Dotted IPv4 only (no port stripping, unlike iprep).
    pub fn is_verified_bot_address(&self, client_ip: &[u8]) -> bool {
        let Some(addr) = parse_dotted_quad(client_ip) else {
            return false;
        };
        let db = self.db.read().unwrap_or_else(|e| e.into_inner()).clone();
        contains_in_sorted_ranges(&db, addr)
    }
}

/// Keeps that a crawler came from inside or outside the published ranges, and says whether one
/// from there passes by its name.
fn passes_by_sighting(
    table: &Sightings,
    app: &[u8],
    host: &[u8],
    crawler: Crawler,
    inside: bool,
    now: i64,
) -> bool {
    let host = sighting_host(host);
    let mut apps = table.lock().unwrap_or_else(|e| e.into_inner());
    let seen = apps.entry(app.to_vec()).or_default();
    if inside {
        // The hint below says that all of them come from outside.
        seen.outside = OUTSIDE_BEFORE_PROXY_HINT;
        let Some(host) = host else {
            return true;
        };
        if seen.hosts.len() >= CRAWLER_HOSTS_MAX && !seen.hosts.contains_key(&host) {
            seen.hosts
                .retain(|_, at| at.iter().flatten().any(|&at| recent(at, now)));
        }
        if seen.hosts.len() < CRAWLER_HOSTS_MAX || seen.hosts.contains_key(&host) {
            seen.hosts.entry(host).or_default()[crawler as usize] = Some(now);
        } else if !std::mem::replace(&mut seen.full_logged, true) {
            tracing::warn!(
                "[goodbot] app {:?}: crawler addresses are checked on {CRAWLER_HOSTS_MAX} host names, the most an app keeps. On a further name, such as {:?}, crawlers are not checked and pass by name, until one of those names has had none for 7 days.",
                String::from_utf8_lossy(app),
                String::from_utf8_lossy(&host)
            );
        }
        return true;
    }
    if seen.outside < OUTSIDE_BEFORE_PROXY_HINT {
        seen.outside += 1;
        if seen.outside == OUTSIDE_BEFORE_PROXY_HINT {
            tracing::warn!(
                "[goodbot] app {:?}: clients that say they are a search engine crawler all come from outside its published ranges, so they pass by name. A proxy or CDN in front may hide their address: turn on trust_forwarded and list it in trusted_proxies.",
                String::from_utf8_lossy(app)
            );
        }
    }
    host.and_then(|host| seen.hosts.get(&host)?[crawler as usize])
        .is_none_or(|at| !recent(at, now))
}

/// A sighting counts for a week. One from the future, after the clock went back, counts as none.
fn recent(at: i64, now: i64) -> bool {
    (0..CRAWLER_SEEN_SECONDS).contains(&(now - at))
}

/// The Host a sighting counts for: lower case, without port and final dot. None for what is no
/// host name or address.
fn sighting_host(host: &[u8]) -> Option<Vec<u8>> {
    let name = match host.iter().rposition(|&b| b == b':') {
        Some(at) if host[at + 1..].iter().all(u8::is_ascii_digit) => &host[..at],
        _ => host,
    };
    let name = name.strip_suffix(b".").unwrap_or(name);
    let valid = match name {
        [b'[', address @ .., b']'] => {
            !address.is_empty()
                && address
                    .iter()
                    .all(|&b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        }
        _ => {
            !name.is_empty()
                && name
                    .iter()
                    .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_'))
        }
    };
    (valid && name.len() <= 253).then(|| name.to_ascii_lowercase())
}

/// The ranges `load_ranges_from_cidrs` installs: IPv4 (or v4-mapped) CIDRs, sorted by start,
/// not merged. The sort is stable: ranges with the same start keep their input order.
pub fn ranges_from_cidrs<S: AsRef<[u8]>>(cidrs: &[S]) -> Vec<AddressRange> {
    let mut ranges: Vec<AddressRange> = cidrs
        .iter()
        .filter_map(|c| cidr_to_range(c.as_ref()))
        .collect();
    ranges.sort_by_key(|r| r.start);
    ranges
}

/// After the download: `{"prefixes":[{"ipv4Prefix":…},{"ipv6Prefix":…}]}` → the CIDRs.
/// Err is the JSON decode failure or an answer without a range, such as an error object (the
/// source is skipped).
pub fn parse_bot_ip_ranges(body: &[u8]) -> Result<Vec<Vec<u8>>, String> {
    let doc = parse(body).map_err(|e| e.to_string())?;
    let mut ranges = Vec::new();
    // Wrong types are errors, null keeps zero values.
    let Value::Object(top) = &doc else {
        return Err(type_mismatch_text("", doc.type_name(), "object"));
    };
    let mut prefixes: Option<&Vec<Value>> = None;
    for (k, v) in top {
        if key_matches(k, "prefixes") {
            match v {
                Value::Array(a) => prefixes = Some(a),
                Value::Null => prefixes = None,
                other => {
                    return Err(type_mismatch_text(
                        "prefixes",
                        other.type_name(),
                        "[]object",
                    ));
                }
            }
        }
    }
    let mut err = None;
    for p in prefixes.into_iter().flatten() {
        let (mut v4, mut v6): (&[u8], &[u8]) = (b"", b"");
        match p {
            Value::Object(fields) => {
                for (k, v) in fields {
                    if key_matches(k, "ipv4Prefix") || key_matches(k, "ipv6Prefix") {
                        match v {
                            Value::String(s) if key_matches(k, "ipv4Prefix") => v4 = s,
                            Value::String(s) => v6 = s,
                            Value::Null => {}
                            _ => {
                                let name = if key_matches(k, "ipv4Prefix") {
                                    "prefixes.ipv4Prefix"
                                } else {
                                    "prefixes.ipv6Prefix"
                                };
                                err = Some(type_mismatch_text(name, &v.kind_text(), "string"));
                            }
                        }
                    }
                }
            }
            Value::Null => {}
            other => {
                err = Some(type_mismatch_text("prefixes", &other.kind_text(), "object"));
            }
        }
        ranges.extend(
            [v4, v6]
                .into_iter()
                .filter(|c| !c.is_empty())
                .map(<[u8]>::to_vec),
        );
    }
    match err {
        Some(e) => Err(e),
        None if !ranges.iter().any(|r| parse_ip_prefix(r).is_ok()) => {
            Err("no address range in the answer".into())
        }
        None => Ok(ranges),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wafio_engine_rules::{GoodBot, json_decode, read_good_bot_ranges};

    #[test]
    fn ranges_from_json_and_bundle() {
        let r = parse_bot_ip_ranges(br#"{"creationTime":"x","prefixes":[{"ipv6Prefix":"2001:4860::/32"},{"ipv4Prefix":"66.249.64.0/27"},{"IPV4PREFIX":"1.2.3.4/32"}]}"#).unwrap();
        assert_eq!(r.len(), 3);
        assert_eq!(
            ranges_from_cidrs(&r),
            vec![
                AddressRange {
                    start: 0x01020304,
                    end: 0x01020304
                },
                AddressRange {
                    start: 0x42F94000,
                    end: 0x42F9401F
                }
            ]
        );
        let c = VerifiedBotChecker::new();
        assert!(!c.is_verified_bot_address(b"66.249.64.1"));
        c.refresh(&[("Googlebot", r)]);
        assert!(c.is_verified_bot_address(b"66.249.64.31"));
        assert!(!c.is_verified_bot_address(b"66.249.64.32"));
        assert!(
            c.load_ranges_from_cidrs(&["bad", "::ffff:0:0/96"])
                .is_some()
        );
        assert!(c.is_verified_bot_address(b"9.9.9.9")); // /96 mapped: 1<<32 wraps, whole IPv4 space
        assert!(c.load_ranges_from_cidrs(&["nope"]).is_none());
        assert!(c.is_verified_bot_address(b"9.9.9.9"));
    }

    #[test]
    fn a_source_that_did_not_load_keeps_its_ranges() {
        let c = VerifiedBotChecker::new();
        c.refresh(&[
            ("Googlebot", vec!["66.249.64.0/27"]),
            ("Bingbot", vec!["157.55.39.0/24"]),
        ]);
        // Bing's download failed this time.
        c.refresh(&[("Googlebot", vec!["66.249.66.0/27"])]);
        assert!(c.is_verified_bot_address(b"157.55.39.1"));
        assert!(c.is_verified_bot_address(b"66.249.66.1"));
        assert!(!c.is_verified_bot_address(b"66.249.64.1"));
        // Every download failed: the merged list of a bundle is not replaced.
        c.load_ranges_from_cidrs(&["8.8.8.0/24"]);
        c.refresh::<&str, &str>(&[]);
        assert!(c.is_verified_bot_address(b"8.8.8.8"));
    }

    #[test]
    fn an_answer_without_a_range_is_no_list() {
        for body in [
            r#"{"error":{"code":429,"message":"quota"}}"#,
            r#"{"prefixes":[]}"#,
            r#"{"prefixes":[{"ipv4Prefix":"soon"}]}"#,
            "{}",
            "null",
        ] {
            assert!(parse_bot_ip_ranges(body.as_bytes()).is_err(), "{body}");
        }
    }

    #[test]
    fn a_crawler_address_is_checked_per_crawler_and_family() {
        let c = VerifiedBotChecker::new();
        // Nothing is loaded: nothing can be checked.
        assert_eq!(c.crawler_address(Crawler::Googlebot, b"203.0.113.5"), None);
        assert_eq!(c.crawler_address(Crawler::Googlebot, b"2001:db8::5"), None);
        let list = br#"{"prefixes":[{"ipv4Prefix":"66.249.64.0/27"},{"ipv6Prefix":"2001:4860:4801::/48"}]}"#;
        c.refresh(&[
            ("Googlebot", parse_bot_ip_ranges(list).unwrap()),
            ("Bingbot", vec![b"157.55.39.0/24".to_vec()]),
        ]);
        for (crawler, address, want) in [
            (Crawler::Googlebot, "66.249.64.5", Some(true)),
            (Crawler::Googlebot, "::ffff:66.249.64.5", Some(true)),
            (Crawler::Googlebot, "203.0.113.5", Some(false)),
            (Crawler::Googlebot, "157.55.39.1", Some(false)),
            (Crawler::Googlebot, "2001:4860:4801::1", Some(true)),
            (Crawler::Googlebot, "2001:db8::5", Some(false)),
            (Crawler::Bingbot, "157.55.39.1", Some(true)),
            (Crawler::Bingbot, "66.249.64.5", Some(false)),
            // No IPv6 range of Bingbot is loaded.
            (Crawler::Bingbot, "2001:db8::5", None),
            (Crawler::Bingbot, "not an address", Some(false)),
        ] {
            assert_eq!(
                c.crawler_address(crawler, address.as_bytes()),
                want,
                "{crawler:?} {address}"
            );
        }
        // A list that does not parse keeps the one before.
        assert!(
            c.load_crawler_ranges(Crawler::Googlebot, &["nope"])
                .is_none()
        );
        c.refresh(&[("Googlebot", Vec::<Vec<u8>>::new())]);
        assert_eq!(
            c.crawler_address(Crawler::Googlebot, b"203.0.113.5"),
            Some(false)
        );
    }

    #[test]
    fn an_address_is_enforced_for_a_week_after_that_crawler_came_from_a_published_one() {
        let c = VerifiedBotChecker::new();
        c.refresh(&[
            ("Googlebot", vec![b"66.249.64.0/27".to_vec()]),
            ("Bingbot", vec![b"157.55.39.0/24".to_vec()]),
        ]);
        let (inside, outside) = (&b"66.249.64.5"[..], &b"203.0.113.5"[..]);
        let google = |app: &[u8], ip: &[u8], now| {
            c.crawler_passes(app, b"shop.test", Crawler::Googlebot, ip, now)
        };
        // Nothing seen yet: the name passes.
        assert!(google(b"a", outside, 0));
        assert!(google(b"a", inside, 100));
        assert!(!google(b"a", outside, 101));
        // Another app, and another operator, have seen nothing.
        assert!(google(b"b", outside, 101));
        assert!(c.crawler_passes(b"a", b"shop.test", Crawler::Bingbot, outside, 101));
        assert!(!google(b"a", outside, 100 + CRAWLER_SEEN_SECONDS - 1));
        assert!(google(b"a", outside, 100 + CRAWLER_SEEN_SECONDS));
    }

    #[test]
    fn a_google_name_from_another_address_is_false_only_with_a_fresh_google_list_and_after_the_real_one()
     {
        use crate::good_bots::PublishedRanges;
        let ranges = read_good_bot_ranges(
            &json_decode::parse(br#"{"google":["66.249.64.0/27"],"bing":["157.55.39.0/24"]}"#)
                .unwrap(),
        )
        .0;
        let entry = [GoodBot {
            name: "Google".into(),
            known: "google".into(),
            ..GoodBot::default()
        }];
        let list = |stale: &[String]| GoodBots::new(&entry, &PublishedRanges::new(&ranges, stale));
        let (fresh, stale) = (list(&["bing".to_string()]), list(&["google".to_string()]));
        let none = GoodBots::default();
        let c = VerifiedBotChecker::new();
        let look = |list: &GoodBots, host: &str, ua: &str, ip: &str, now| {
            let ip: IpAddr = ip.parse().unwrap();
            c.google_crawler(b"a", host.as_bytes(), ua.as_bytes(), ip, list, now)
        };
        let ask = |list: &GoodBots, host: &str, ua: &str, ip: &str, now| {
            look(list, host, ua, ip, now).is_some_and(|g| g.false_crawler)
        };
        let (real, other) = ("66.249.64.5", "203.0.113.5");
        // No crawler from the list was seen: nothing says the addresses come through.
        assert!(!ask(&fresh, "a.test", "Googlebot", other, 0));
        // Without a list there is nothing to see.
        assert!(!ask(&none, "a.test", "Googlebot", real, 0));
        assert!(!ask(&fresh, "a.test", "Googlebot", other, 1));
        // The real one comes, also while the list is stale.
        assert!(!ask(
            &stale,
            "a.test",
            "Mozilla/5.0 AdsBot-Google",
            real,
            10
        ));
        for ua in [
            "Mozilla/5.0 (compatible; GOOGLEBOT/2.1)",
            "Googlebot-Image/1.0",
            "compatible; Google-InspectionTool/1.0;",
            "GoogleOther",
            "Google-CloudVertexBot",
            "AdsBot-Google",
            "Mediapartners-Google",
            "Storebot-Google/1.0",
            "Google-Safety",
            "Google-analytics-postbacks",
            "Google-Calendar-Importer",
            "GoogleDocs; apps-presentations",
            "Google-Edu",
            "PlayStore-Google",
            "pageburst",
        ] {
            assert!(ask(&fresh, "A.test:443", ua, other, 11), "{ua}");
            assert!(!ask(&fresh, "a.test", ua, real, 11), "{ua}");
        }
        // What the caller learns: the listed name, the list, the address and the list's age.
        let found = |list, ip| {
            look(list, "a.test", "x AdsBot-Google-Mobile", ip, 11)
                .map(|g| (g.name, g.list, g.inside, g.stale, g.false_crawler))
        };
        let (no, yes) = (false, true);
        for (list, ip, want) in [
            (&fresh, real, ("adsbot-google", "google", yes, no, no)),
            (&fresh, other, ("adsbot-google", "google", no, no, yes)),
            (&stale, real, ("adsbot-google", "google", yes, yes, no)),
            (&stale, other, ("adsbot-google", "google", no, yes, no)),
            (
                &fresh,
                "::ffff:66.249.64.5",
                ("adsbot-google", "google", yes, no, no),
            ),
            (
                &fresh,
                "::ffff:203.0.113.5",
                ("adsbot-google", "google", no, no, yes),
            ),
        ] {
            assert_eq!(found(list, ip), Some(want), "{ip}");
        }
        // Other crawlers, and Google's fetches that come from elsewhere, are not judged.
        for ua in [
            "bingbot",
            "APIs-Google",
            "FeedFetcher-Google; (+http://www.google.com/feedfetcher.html)",
            "Google-Read-Aloud",
            "Mozilla/5.0",
        ] {
            assert!(!ask(&fresh, "a.test", ua, other, 11), "{ua}");
        }
        for (list, host, ip, now) in [
            (&stale, "a.test", other, 11),
            (&none, "a.test", other, 11),
            (&fresh, "b.test", other, 11),
            // No IPv6 range in the list.
            (&fresh, "a.test", "2001:db8::5", 11),
            (&fresh, "a.test", other, 11 + CRAWLER_SEEN_SECONDS),
        ] {
            assert!(!ask(list, host, "Googlebot", ip, now), "{host} {ip} {now}");
        }
        // The challenge's own memory is another one: it saw nothing.
        c.load_crawler_ranges(Crawler::Googlebot, &["66.249.64.0/27"])
            .unwrap();
        assert!(c.crawler_passes(b"a", b"a.test", Crawler::Googlebot, other.as_bytes(), 11));
    }

    /// A checker that has Googlebot's range, and `crawler_passes` for one app as a function.
    fn googlebot_on() -> VerifiedBotChecker {
        let c = VerifiedBotChecker::new();
        c.load_crawler_ranges(Crawler::Googlebot, &["66.249.64.0/27"])
            .unwrap();
        c
    }

    #[test]
    fn a_sighting_from_the_future_counts_as_none() {
        let c = googlebot_on();
        let visit = |ip: &str, now| {
            c.crawler_passes(b"a", b"a.test", Crawler::Googlebot, ip.as_bytes(), now)
        };
        assert!(visit("66.249.64.5", 1_000));
        assert!(!visit("203.0.113.5", 1_000));
        assert!(visit("203.0.113.5", 999));
    }

    #[test]
    fn a_crawler_seen_on_one_host_name_is_checked_on_that_name_only() {
        let c = googlebot_on();
        let visit = |host: &str, ip: &str, now| {
            c.crawler_passes(
                b"a",
                host.as_bytes(),
                Crawler::Googlebot,
                ip.as_bytes(),
                now,
            )
        };
        let (inside, outside) = ("66.249.64.5", "203.0.113.5");
        assert!(visit("other.example", inside, 0));
        assert!(!visit("other.example", outside, 1));
        assert!(visit("shop.test", outside, 1));
        // Port, final dot and case are not part of the name.
        assert!(visit("Shop.TEST.:8443", inside, 2));
        for host in ["shop.test", "shop.test.", "SHOP.test:80", "shop.test.:443"] {
            assert!(!visit(host, outside, 3), "{host}");
        }
        assert!(visit("www.shop.test", outside, 3));
        assert!(visit("[2001:db8::1]:8080", inside, 4));
        assert!(!visit("[2001:db8::1]", outside, 5));
        // What is no host name gives no sighting.
        let long = "a".repeat(254);
        for host in [
            "",
            ".",
            ":80",
            "a b",
            "a/b",
            "[]",
            "[::1",
            "::1",
            long.as_str(),
        ] {
            assert!(visit(host, inside, 6), "{host:?}");
            assert!(visit(host, outside, 7), "{host:?}");
        }
    }

    #[test]
    fn a_full_table_of_host_names_takes_no_new_one_until_one_expires() {
        // The loops below fill the table and then go past it.
        const { assert!(CRAWLER_HOSTS_MAX <= 1000) };
        let c = googlebot_on();
        let visit = |host: String, ip: &str, now| {
            c.crawler_passes(
                b"a",
                host.as_bytes(),
                Crawler::Googlebot,
                ip.as_bytes(),
                now,
            )
        };
        let (inside, outside) = ("66.249.64.5", "203.0.113.5");
        let name = |n: usize| format!("h{n}.test");
        for n in 0..CRAWLER_HOSTS_MAX {
            visit(name(n), inside, i64::from(n > 0) * 100);
        }
        // Full: a new name is not taken, and a name in the table is still renewed.
        for n in 2000..4000 {
            visit(name(n), inside, 150);
        }
        let held = || c.seen.lock().unwrap()[b"a".as_slice()].hosts.len();
        assert_eq!(held(), CRAWLER_HOSTS_MAX);
        visit(name(1000), inside, 200);
        assert!(visit(name(1000), outside, 201));
        assert!(!visit(name(1), outside, 201));
        visit(name(1), inside, 300);
        assert!(!visit(name(1), outside, CRAWLER_SEEN_SECONDS + 200));
        // The first one has expired: there is room for one.
        let later = CRAWLER_SEEN_SECONDS + 50;
        visit(name(1000), inside, later);
        assert!(!visit(name(1000), outside, later + 1));
        visit(name(1001), inside, later);
        assert!(visit(name(1001), outside, later + 1));
        assert!(!visit(name(2), outside, later + 1));
    }
}
