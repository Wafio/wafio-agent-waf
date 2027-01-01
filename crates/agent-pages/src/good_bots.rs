//! The customer's good bots: the entries of `bot_protection.good_bots` made ready to match
//! requests, with the published addresses that came in the bundle.

use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

use sha2::{Digest, Sha256};
use wafio_bytetext::strings::contains;
use wafio_domain::ip_address::IpPrefix;
use wafio_engine_rules::{GoodBot, GoodBotRanges};

use crate::crypto::hmac_equal;

/// The id of the list that holds the addresses of Google's two crawler lists.
pub(crate) const GOOGLE_LIST: &str = "google";

/// A header value shorter than this is no secret and never matches.
const MIN_SECRET_BYTES: usize = 16;

/// The published addresses of one bundle (`good_bot_ranges`, `good_bot_ranges_stale`), by the id
/// that the `known` of an entry names. Made once for a bundle; the lists of its apps share it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct PublishedRanges(BTreeMap<String, Arc<PublishedList>>);

#[derive(Debug, Default, PartialEq)]
struct PublishedList {
    addresses: AddressSet,
    /// More than 48 hours old.
    stale: bool,
}

impl PublishedRanges {
    /// `stale`: the ids of the lists that are more than 48 hours old.
    pub fn new(ranges: &GoodBotRanges, stale: &[String]) -> PublishedRanges {
        let list = |(id, prefixes): (&String, &Vec<IpPrefix>)| {
            let list = PublishedList {
                addresses: AddressSet::new(prefixes),
                stale: stale.contains(id),
            };
            (id.clone(), Arc::new(list))
        };
        PublishedRanges(ranges.iter().map(list).collect())
    }
}

/// Ranges of both families, sorted and merged, so that a lookup is a binary search.
#[derive(Clone, Debug, Default, PartialEq)]
struct AddressSet {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl AddressSet {
    fn new(prefixes: &[IpPrefix]) -> AddressSet {
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for p in prefixes {
            let Ok(bits) = u32::try_from(p.bits()) else {
                continue;
            };
            match p.address().to_std() {
                Some(IpAddr::V4(a)) => {
                    let host = u32::MAX.checked_shr(bits).unwrap_or(0);
                    v4.push((u32::from(a) & !host, u32::from(a) | host));
                }
                Some(IpAddr::V6(a)) => {
                    let host = u128::MAX.checked_shr(bits).unwrap_or(0);
                    v6.push((u128::from(a) & !host, u128::from(a) | host));
                }
                None => {}
            }
        }
        AddressSet {
            v4: merged(v4),
            v6: merged(v6),
        }
    }

    /// None when there is no range of the address's family.
    fn holds(&self, ip: IpAddr) -> Option<bool> {
        match ip {
            IpAddr::V4(a) => within(&self.v4, u32::from(a)),
            IpAddr::V6(a) => within(&self.v6, u128::from(a)),
        }
    }
}

fn merged<T: Ord + Copy>(mut ranges: Vec<(T, T)>) -> Vec<(T, T)> {
    ranges.sort_unstable();
    let mut out: Vec<(T, T)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        match out.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => out.push((start, end)),
        }
    }
    out
}

fn within<T: Ord + Copy>(ranges: &[(T, T)], x: T) -> Option<bool> {
    if ranges.is_empty() {
        return None;
    }
    let after = ranges.partition_point(|r| r.0 <= x);
    Some(after > 0 && x <= ranges[after - 1].1)
}

/// How a skip was earned. The stronger of two is the greater.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Skip {
    #[default]
    No,
    /// By entries that go by name alone: anybody can send what made them hold.
    Named,
    /// By an entry with a proof: published addresses, own ranges or a secret header.
    Proven,
}

/// What the entries that hold of a request say about it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct GoodBotMatch<'a> {
    /// The `good_bot` of the decision.
    pub name: &'a str,
    /// `Named` leaves out only the signs of name and headers (`BotFacts::name_let_through`).
    pub skip_score: Skip,
    /// `Named` leaves out only the check of every visitor.
    pub skip_challenge: Skip,
    /// Never `Named`.
    pub skip_rate_limits: Skip,
    /// Never `Proven` (`BotFacts::no_page_limits`).
    pub skip_page_limits: Skip,
}

#[derive(Clone)]
struct Entry {
    name: String,
    /// It asks for more than a name.
    proof: bool,
    /// The match this entry alone gives, without its name.
    says: GoodBotMatch<'static>,
    published: Option<Arc<PublishedList>>,
    cidrs: Option<AddressSet>,
    /// Lower case.
    user_agent: Option<Vec<u8>>,
    /// An index into `GoodBots::secret_headers` and the SHA-256 the value has.
    header: Option<(usize, [u8; 32])>,
}

impl Entry {
    fn new(g: &GoodBot, published: &PublishedRanges, headers: &mut Vec<String>) -> Option<Entry> {
        // Named first: the header holds a secret even when the entry matches nothing.
        let header = g.header.as_ref().map(|h| {
            let name = h.name.to_ascii_lowercase();
            let at = headers.iter().position(|n| *n == name).unwrap_or_else(|| {
                headers.push(name);
                headers.len() - 1
            });
            (at, h.sha256)
        });
        let published = match g.known.as_str() {
            "" => None,
            // The bundle has no addresses for it: the entry matches nothing.
            id => Some(published.0.get(id)?.clone()),
        };
        let proof = !g.name_only();
        let earned = if proof { Skip::Proven } else { Skip::Named };
        let says = |skip| if skip { earned } else { Skip::No };
        Some(Entry {
            name: g.name.clone(),
            proof,
            says: GoodBotMatch {
                name: "",
                skip_score: says(g.skip_score),
                skip_challenge: says(g.skip_challenge),
                skip_rate_limits: says(g.skip_rate_limits),
                skip_page_limits: says(g.skip_page_limits),
            },
            published,
            cidrs: (!g.cidrs.is_empty()).then(|| AddressSet::new(&g.cidrs)),
            user_agent: (!g.user_agent.is_empty())
                .then(|| g.user_agent.to_ascii_lowercase().into_bytes()),
            header,
        })
    }

    /// Whether everything the entry names holds. `user_agent` is in lower case.
    fn holds(&self, client: IpAddr, user_agent: &[u8], digests: &[Option<[u8; 32]>]) -> bool {
        let at = |set: &AddressSet| set.holds(client) == Some(true);
        self.published.as_ref().is_none_or(|l| at(&l.addresses))
            && self.cidrs.as_ref().is_none_or(at)
            && self
                .user_agent
                .as_ref()
                .is_none_or(|text| contains(user_agent, text))
            && self
                .header
                .is_none_or(|(i, want)| digests[i].is_some_and(|got| hmac_equal(&got, &want)))
    }
}

/// The good bots of one app: the `good_bots` of its rules with the addresses of the bundle those
/// rules came in. Keep it beside the rules, so that both change in one step.
#[derive(Clone, Default)]
pub struct GoodBots {
    entries: Vec<Entry>,
    secret_headers: Vec<String>,
    google: Option<Arc<PublishedList>>,
}

/// Without the entries: they hold the hashes of the secrets.
impl fmt::Debug for GoodBots {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GoodBots")
            .field("secret_headers", &self.secret_headers)
            .finish_non_exhaustive()
    }
}

impl GoodBots {
    pub fn new(entries: &[GoodBot], published: &PublishedRanges) -> GoodBots {
        let mut secret_headers = Vec::new();
        let entries = entries
            .iter()
            .filter_map(|g| Entry::new(g, published, &mut secret_headers))
            .collect();
        GoodBots {
            entries,
            secret_headers,
            google: published.0.get(GOOGLE_LIST).cloned(),
        }
    }

    /// The names, in lower case, of the headers that carry a secret of the list. Their values go
    /// into no event and no log, whether they match or not.
    pub fn secret_headers(&self) -> &[String] {
        &self.secret_headers
    }

    /// The entries that hold of a request, or None when none does.
    ///
    /// Every entry that holds counts, and each skip is the strongest that one of them gives, so
    /// that a second entry never takes anything away. The name is that of the first entry with a
    /// proof, or else of the first by name alone.
    ///
    /// `client` is the visitor's address after the rules for trusted proxies. `https` is true only
    /// when the visitor is known to use HTTPS: the agent ended TLS, or a trusted proxy says so.
    /// `header` returns the first value of the header of that name, in any case of letters, and
    /// an empty one when the request has none.
    pub fn find<'h>(
        &self,
        client: IpAddr,
        user_agent: &[u8],
        https: bool,
        header: impl Fn(&str) -> &'h [u8],
    ) -> Option<GoodBotMatch<'_>> {
        if self.entries.is_empty() {
            return None;
        }
        let client = client.to_canonical();
        let user_agent = user_agent.to_ascii_lowercase();
        // Each secret is hashed once, however many entries name its header.
        let digests: Vec<Option<[u8; 32]>> = self
            .secret_headers
            .iter()
            .map(|name| {
                let value = header(name);
                (https && value.len() >= MIN_SECRET_BYTES).then(|| Sha256::digest(value).into())
            })
            .collect();
        let mut found: Option<GoodBotMatch<'_>> = None;
        let mut proven = false;
        for e in &self.entries {
            if !e.holds(client, &user_agent, &digests) {
                continue;
            }
            let takes_name = found.is_none() || (e.proof && !proven);
            proven |= e.proof;
            let m = found.get_or_insert_default();
            if takes_name {
                m.name = &e.name;
            }
            m.skip_score = m.skip_score.max(e.says.skip_score);
            m.skip_challenge = m.skip_challenge.max(e.says.skip_challenge);
            m.skip_rate_limits = m.skip_rate_limits.max(e.says.skip_rate_limits);
            m.skip_page_limits = m.skip_page_limits.max(e.says.skip_page_limits);
        }
        found
    }

    /// Whether `client` is at an address of Google's list, and whether that list is stale. None
    /// without a list, or without a range of the address's family in it.
    pub(crate) fn google_address(&self, client: IpAddr) -> Option<(bool, bool)> {
        let list = self.google.as_ref()?;
        Some((list.addresses.holds(client.to_canonical())?, list.stale))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wafio_domain::ip_address::IpAddress;
    use wafio_engine_rules::{json_decode, load_rules_json, read_good_bot_ranges};

    const TOKEN: &[u8] = b"0123456789abcdef";

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn published(json: &str, stale: &[&str]) -> PublishedRanges {
        let value = json_decode::parse(json.as_bytes()).unwrap();
        let (ranges, unread) = read_good_bot_ranges(&value);
        assert_eq!(unread, 0);
        let stale: Vec<String> = stale.iter().map(|s| s.to_string()).collect();
        PublishedRanges::new(&ranges, &stale)
    }

    /// The list of a `good_bots` value, read as the agent reads its rules.
    fn bots(list: &str, published: &PublishedRanges) -> GoodBots {
        let doc = format!(r#"{{"bot_protection":{{"good_bots":{list}}}}}"#);
        let rules = load_rules_json(doc.as_bytes()).unwrap();
        GoodBots::new(&rules.bot_protection.unwrap().good_bots, published)
    }

    fn secret(value: &[u8]) -> String {
        let hex: String = Sha256::digest(value)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        format!(r#"{{"name":"X-Bot-Token","sha256":"{hex}"}}"#)
    }

    fn find<'a>(
        b: &'a GoodBots,
        client: &str,
        user_agent: &str,
        https: bool,
        token: &[u8],
    ) -> Option<GoodBotMatch<'a>> {
        b.find(ip(client), user_agent.as_bytes(), https, |name| {
            if name == "x-bot-token" { token } else { b"" }
        })
    }

    #[test]
    fn everything_an_entry_names_must_hold() {
        let list = format!(
            r#"[{{"name":"Monitor","known":"google","user_agent":"UptimeThing",
                 "cidrs":["203.0.113.0/24"],"header":{},"skip":["challenge"]}}]"#,
            secret(TOKEN)
        );
        let b = bots(&list, &published(r#"{"google":["203.0.113.0/28"]}"#, &[]));
        let ua = "x UPTIMEthing/1.0";
        let m = find(&b, "203.0.113.5", ua, true, TOKEN).unwrap();
        assert_eq!(m.name, "Monitor");
        assert_eq!(
            (m.skip_challenge, m.skip_score, m.skip_rate_limits),
            (Skip::Proven, Skip::No, Skip::No)
        );
        for (client, ua, https, token) in [
            // Outside the published addresses, then outside the own ranges.
            ("203.0.113.99", ua, true, TOKEN),
            ("198.51.100.5", ua, true, TOKEN),
            ("203.0.113.5", "Mozilla/5.0", true, TOKEN),
            ("203.0.113.5", ua, false, TOKEN),
            ("203.0.113.5", ua, true, &b"0123456789abcdeF"[..]),
            ("203.0.113.5", ua, true, &b""[..]),
        ] {
            assert_eq!(
                find(&b, client, ua, https, token),
                None,
                "{client} {ua} {https} {token:?}"
            );
        }
    }

    #[test]
    fn each_entry_reads_its_own_header_and_the_whole_hash() {
        let other: &[u8] = b"fedcba9876543210";
        let list = format!(
            r#"[{{"name":"A","header":{}}},{{"name":"B","header":{}}}]"#,
            secret(TOKEN),
            secret(other).replace("X-Bot-Token", "X-Other")
        );
        let b = bots(&list, &PublishedRanges::default());
        let said = |header: &str, value: &[u8]| {
            let found = b.find(ip("203.0.113.5"), b"", true, |name| {
                if name == header { value } else { b"" }
            });
            found.map(|m| m.name)
        };
        assert_eq!(said("x-bot-token", TOKEN), Some("A"));
        assert_eq!(said("x-other", other), Some("B"));
        assert_eq!(said("x-bot-token", other), None);
        // Another value whose hash begins with the same byte.
        let want = Sha256::digest(TOKEN);
        let near = (0u32..)
            .map(|i| format!("another-secret-{i:08}"))
            .find(|v| Sha256::digest(v)[0] == want[0])
            .unwrap();
        assert_eq!(said("x-bot-token", near.as_bytes()), None);
    }

    #[test]
    fn a_secret_under_16_bytes_never_matches() {
        for (value, matches) in [(&TOKEN[..15], false), (TOKEN, true)] {
            let list = format!(r#"[{{"name":"M","header":{}}}]"#, secret(value));
            let b = bots(&list, &PublishedRanges::default());
            let found = find(&b, "203.0.113.5", "", true, value);
            assert_eq!(found.is_some(), matches, "{}", value.len());
        }
    }

    #[test]
    fn mapped_addresses_are_ipv4_on_both_sides_and_the_families_stay_apart() {
        let b = bots(
            r#"[{"name":"One","cidrs":["::ffff:1.2.3.4"]},{"name":"Net","cidrs":["203.0.113.0/24"]},
                {"name":"Six","cidrs":["::/16"]},{"name":"Known","known":"google"}]"#,
            &published(r#"{"google":["::ffff:198.51.100.0/120"]}"#, &[]),
        );
        for (client, want) in [
            ("1.2.3.4", Some("One")),
            ("::ffff:1.2.3.4", Some("One")),
            ("::ffff:203.0.113.9", Some("Net")),
            ("198.51.100.7", Some("Known")),
            ("::ffff:198.51.100.7", Some("Known")),
            ("::2", Some("Six")),
            ("1.2.3.5", None),
            ("2001:db8::1", None),
        ] {
            let found = find(&b, client, "", false, b"").map(|m| m.name);
            assert_eq!(found, want, "{client}");
        }
    }

    #[test]
    fn every_entry_that_holds_counts_and_the_strongest_skip_stays() {
        let list = format!(
            r#"[{{"name":"Check only","user_agent":"bot","skip":["challenge"]}},
                {{"name":"SEO tool","user_agent":"bot","skip":["score"],"skip_page_limits":true}},
                {{"name":"Monitor","header":{},"skip":["challenge"]}},
                {{"name":"Office","cidrs":["203.0.113.0/24"],"skip":["rate_limits"]}},
                {{"name":"Deploy","cidrs":["203.0.113.0/28"],"skip":["score"]}},
                {{"name":"Late","user_agent":"bot","skip":["challenge"]}}]"#,
            secret(TOKEN)
        );
        let b = bots(&list, &PublishedRanges::default());
        // Name, then how score, challenge, rate limits and page limits are skipped.
        let said = |client, ua, token| {
            find(&b, client, ua, true, token).map(|m| {
                let skips = [
                    m.skip_score,
                    m.skip_challenge,
                    m.skip_rate_limits,
                    m.skip_page_limits,
                ];
                (m.name, skips)
            })
        };
        let (no, named, proven) = (Skip::No, Skip::Named, Skip::Proven);
        assert_eq!(
            said("198.51.100.1", "bot", b""),
            Some(("Check only", [named, named, no, named]))
        );
        // The office's address adds to what the name gives, and takes nothing away.
        assert_eq!(
            said("203.0.113.200", "bot", b""),
            Some(("Office", [named, named, proven, named]))
        );
        assert_eq!(
            said("203.0.113.1", "curl", TOKEN),
            Some(("Monitor", [proven, proven, proven, no]))
        );
        assert_eq!(
            said("198.51.100.1", "bot", TOKEN),
            Some(("Monitor", [named, proven, no, named]))
        );
        assert_eq!(said("198.51.100.1", "curl", b""), None);
    }

    #[test]
    fn a_missing_or_empty_list_matches_nothing_and_a_stale_one_still_does() {
        let list = format!(
            r#"[{{"name":"G","known":"google","header":{}}}]"#,
            secret(TOKEN)
        );
        for ranges in ["{}", r#"{"google":[]}"#, r#"{"bing":["203.0.113.0/24"]}"#] {
            let b = bots(&list, &published(ranges, &[]));
            assert_eq!(find(&b, "203.0.113.5", "", true, TOKEN), None, "{ranges}");
            // The header is still a secret.
            assert_eq!(b.secret_headers(), ["x-bot-token"], "{ranges}");
        }
        let stale = published(r#"{"google":["203.0.113.0/24"]}"#, &["google"]);
        let b = bots(&list, &stale);
        assert!(find(&b, "203.0.113.5", "", true, TOKEN).is_some());
    }

    #[test]
    fn one_secret_header_is_named_once_in_lower_case() {
        let header = secret(TOKEN);
        let other = header.replace("X-Bot-Token", "x-bot-token");
        let list = format!(r#"[{{"name":"A","header":{header}}},{{"name":"B","header":{other}}}]"#);
        let b = bots(&list, &PublishedRanges::default());
        assert_eq!(b.secret_headers(), ["x-bot-token"]);
        assert!(GoodBots::default().secret_headers().is_empty());
        let shown = format!("{b:?}");
        assert_eq!(shown, r#"GoodBots { secret_headers: ["x-bot-token"], .. }"#);
    }

    /// Numbers that are the same in every run.
    fn numbers() -> impl FnMut() -> u64 {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        }
    }

    #[test]
    fn an_address_set_answers_as_its_prefixes_do() {
        let mut next = numbers();
        // Few distinct high bytes, so that prefixes overlap and addresses fall in them.
        let address = |v6: bool, x: u64| {
            if v6 {
                IpAddr::from((u128::from(x % 8) << 120 | u128::from(x)).to_be_bytes())
            } else {
                IpAddr::from(((x as u32 % 8) << 24 | (x >> 8) as u32 & 0x00ff_ffff).to_be_bytes())
            }
        };
        let prefixes: Vec<IpPrefix> = (0..200)
            .map(|i| {
                let v6 = i % 2 == 0;
                let bits = (next() % if v6 { 120 } else { 24 }) as i16 + 8;
                IpPrefix::new(&IpAddress::from_std(address(v6, next())), bits)
            })
            .collect();
        let set = AddressSet::new(&prefixes);
        let mut inside = 0;
        for p in &prefixes {
            let first = p.network().address().to_std().unwrap();
            assert_eq!(set.holds(first), Some(true), "{first}");
        }
        for i in 0..20_000 {
            let ip = address(i % 2 == 0, next());
            let want = prefixes
                .iter()
                .any(|p| p.contains(&IpAddress::from_std(ip)));
            assert_eq!(set.holds(ip), Some(want), "{ip}");
            inside += usize::from(want);
        }
        assert!((1_000..19_000).contains(&inside), "{inside}");
    }

    /// `cargo test --profile conformance -p wafio-agent-pages lookup_cost -- --ignored --nocapture`
    #[test]
    #[ignore = "a measurement, not a check"]
    fn lookup_cost() {
        let mut next = numbers();
        let mut address = || format!("\"{}/32\"", std::net::Ipv4Addr::from(next() as u32));
        let google = (0..5_000).map(|_| address()).collect::<Vec<_>>().join(",");
        let published = published(&format!(r#"{{"google":[{google}]}}"#), &[]);
        let ua = format!("Mozilla/5.0 (X11; Linux x86_64) {}", "Gecko ".repeat(30));
        let entries = |one: &str| {
            let list: Vec<String> = (0..100).map(|i| one.replace('#', &i.to_string())).collect();
            bots(&format!("[{}]", list.join(",")), &published)
        };
        let cidrs = vec!["\"198.51.100.0/24\""; 100].join(",");
        for (what, b) in [
            (
                "100 names",
                entries(r##"{"name":"n","user_agent":"Monitor#"}"##),
            ),
            (
                "100 entries with the 5,000 prefixes",
                entries(r##"{"name":"n#","known":"google"}"##),
            ),
            (
                "100 entries of 100 own ranges",
                entries(&format!(r#"{{"name":"n","cidrs":[{cidrs}]}}"#)),
            ),
        ] {
            const ROUNDS: u32 = 100_000;
            let start = std::time::Instant::now();
            for i in 0..ROUNDS {
                let client = IpAddr::from((0xcb00_7100u32 + i % 256).to_be_bytes());
                let client = std::hint::black_box(client);
                std::hint::black_box(b.find(client, ua.as_bytes(), true, |_| b""));
            }
            println!(
                "{what}: {} ns a request",
                (start.elapsed() / ROUNDS).as_nanos()
            );
        }
    }
}
