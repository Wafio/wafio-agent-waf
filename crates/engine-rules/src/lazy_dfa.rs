//! A rule pattern as a lazy DFA, for long text: the answer of the pattern's own matcher at one step
//! a byte. It stops when a text needs more states than it keeps, instead of
//! becoming slow, and the caller decides what that text is still worth.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use regex_automata::hybrid::dfa::{Cache, DFA};
use regex_automata::nfa::thompson;
use regex_automata::util::prefilter::Prefilter;
use regex_automata::util::syntax;
use regex_automata::{Input, MatchKind};
use wafio_bytetext::pattern::{CompiledRegex, Text};

/// The states one search may build. A search that fills this twice stops.
const CACHE_BYTES: usize = 1 << 20;
/// Units for one byte of states built: building costs far more than reading.
const BUILT_BYTE_UNITS: usize = 8;
/// A thread keeps the states of a pattern while they stay this small, so that a short text costs no
/// state building the next time, and drops them all when together they pass `KEPT_TOTAL`.
const KEPT_BYTES: usize = 128 << 10;
const KEPT_TOTAL: usize = 8 << 20;
/// What a cache counts of itself leaves out what its vectors and map reserve.
const HEAP_PER_COUNTED_BYTE: usize = 2;

#[derive(Default)]
struct Kept {
    caches: HashMap<u64, Cache>,
    bytes: usize,
}

impl Kept {
    fn take(&mut self, id: u64) -> Option<Cache> {
        let cache = self.caches.remove(&id)?;
        self.bytes -= heap_of(&cache);
        Some(cache)
    }

    fn put(&mut self, id: u64, cache: Cache) {
        let size = heap_of(&cache);
        if self.bytes + size > KEPT_TOTAL {
            *self = Kept::default();
        }
        self.bytes += size;
        if let Some(old) = self.caches.insert(id, cache) {
            self.bytes -= heap_of(&old);
        }
    }
}

fn heap_of(cache: &Cache) -> usize {
    cache.memory_usage() * HEAP_PER_COUNTED_BYTE
}

thread_local! {
    static KEPT: RefCell<Kept> = RefCell::default();
}

#[derive(Debug)]
pub(crate) struct LazyDfa {
    id: u64,
    dfa: DFA,
    /// The bytes of states a search fills before it clears them.
    capacity: usize,
    /// The size of a cache that has read nothing: a pattern of many instructions starts large.
    fresh: usize,
}

impl LazyDfa {
    /// None for a pattern this matcher cannot build or would answer differently.
    pub(crate) fn new(re: &CompiledRegex) -> Option<LazyDfa> {
        static IDS: AtomicU64 = AtomicU64::new(0);
        let pattern = re.inner().as_str();
        let syntax = syntax::Config::new().utf8(false);
        let hir = syntax::parse_with(pattern, &syntax).ok()?;
        // A matcher of bytes also finds `\B` inside a character. Only a match of no length can stand
        // there, and the pattern's own matcher does not count that one.
        if pattern.contains(r"(?-u:\B)") && hir.properties().minimum_len().unwrap_or(0) == 0 {
            return None;
        }
        // Skips to where a match can start, for a pattern that begins with known bytes.
        let prefilter =
            Prefilter::from_hir_prefix(MatchKind::LeftmostFirst, &hir).filter(Prefilter::is_fast);
        let dfa = DFA::builder()
            .configure(
                DFA::config()
                    .cache_capacity(CACHE_BYTES)
                    .skip_cache_capacity_check(true)
                    .minimum_cache_clear_count(Some(1))
                    .prefilter(prefilter),
            )
            .syntax(syntax)
            .thompson(
                thompson::Config::new()
                    .utf8(false)
                    .which_captures(thompson::WhichCaptures::None),
            )
            .build(pattern)
            .ok()?;
        let least = dfa.get_config().get_minimum_cache_capacity(dfa.get_nfa());
        Some(LazyDfa {
            id: IDS.fetch_add(1, Ordering::Relaxed),
            capacity: CACHE_BYTES.max(least.ok()?),
            fresh: dfa.create_cache().memory_usage(),
            dfa,
        })
    }
}

/// The search of one condition: the states built for a value serve the next one.
pub(crate) struct Search {
    lazy: Arc<LazyDfa>,
    cache: Option<Cache>,
    /// Units the last text costs on top of its length: the states it built, and the bytes it was
    /// longer to read than as sent.
    pub(crate) extra: i64,
}

impl Search {
    pub(crate) fn new(lazy: Arc<LazyDfa>) -> Search {
        Search {
            lazy,
            cache: None,
            extra: 0,
        }
    }

    /// Whether the pattern matches `text`, or None when the search stopped.
    pub(crate) fn is_match(&mut self, text: &[u8]) -> Option<bool> {
        let lazy = &self.lazy;
        let cache = self.cache.get_or_insert_with(|| {
            KEPT.with_borrow_mut(|kept| kept.take(lazy.id))
                .unwrap_or_else(|| lazy.dfa.create_cache())
        });
        let held = cache.memory_usage();
        let sent = text.len();
        let text = Text::new(text);
        let input = Input::new(text.haystack()).earliest(true);
        let found = lazy.dfa.try_search_fwd(cache, &input);
        let cleared = cache.clear_count() > 0;
        let filled = if cleared { lazy.capacity } else { 0 };
        let built = (cache.memory_usage() + filled).saturating_sub(held);
        self.extra = (built * BUILT_BYTE_UNITS + text.haystack().len() - sent) as i64;
        // The next value starts with no states, so that this one's cannot stop it.
        if cleared {
            self.cache = None;
        }
        found.ok().map(|m| m.is_some())
    }
}

impl Drop for Search {
    fn drop(&mut self) {
        // States that grew large are built for this text: the next starts afresh.
        if let Some(cache) = self.cache.take()
            && cache.memory_usage() <= self.lazy.fresh + KEPT_BYTES
        {
            KEPT.with_borrow_mut(|kept| kept.put(self.lazy.id, cache));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct XorShift(u64);

    impl XorShift {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % n as u64) as usize
        }

        fn of<'a>(&mut self, items: &[&'a str]) -> &'a str {
            items[self.below(items.len())]
        }
    }

    /// Letters with case pairs beyond ASCII, digits, separators, and the replacement character.
    const LETTERS: [&str; 16] = [
        "a", "b", "A", "k", "K", "\u{212a}", "s", "\u{17f}", "é", "É", "0", "7", "_", " ", "-",
        "\u{fffd}",
    ];

    fn atom(rng: &mut XorShift, depth: usize) -> String {
        const CLASSES: [&str; 22] = [
            r".",
            r"\d",
            r"\D",
            r"\w",
            r"\W",
            r"\s",
            r"\S",
            "[a-k]",
            "[^a]",
            "[é-ü]",
            r"[^\n]",
            r"\pL",
            r"\PL",
            r"\p{Greek}",
            "[[:alpha:]]",
            "[[:^digit:]]",
            r"\x{212A}",
            r"\.",
            "^",
            "$",
            r"\b",
            r"\B",
        ];
        const ANCHORS: [&str; 2] = [r"\A", r"\z"];
        match rng.below(12) {
            0..=4 => rng.of(&LETTERS).to_string(),
            5..=7 => rng.of(&CLASSES).to_string(),
            8 => rng.of(&ANCHORS).to_string(),
            9 => format!(
                "{}{}",
                rng.of(&["(?i)", "(?m)", "(?s)", "(?U)"]),
                rng.of(&LETTERS)
            ),
            _ if depth > 0 => {
                let open = rng.of(&["(", "(?:", "(?i:", "(?m:", "(?s:"]);
                format!("{open}{})", pattern(rng, depth - 1))
            }
            _ => "\n".to_string(),
        }
    }

    fn pattern(rng: &mut XorShift, depth: usize) -> String {
        let mut out = String::new();
        for _ in 0..1 + rng.below(5) {
            out.push_str(&atom(rng, depth));
            if rng.below(3) == 0 {
                out.push_str(rng.of(&["*", "+", "?", "{2}", "{1,3}", "{0,30}", "*?", "{20}"]));
            }
            if rng.below(9) == 0 {
                out.push('|');
            }
        }
        out
    }

    /// Words that start patterns and come up in texts, so that a search has places to skip to.
    const WORDS: [&str; 8] = ["ab_", "kas", "é-7", "bba", "s k", "\u{fffd}a", "AB_", "KAs"];

    fn text(rng: &mut XorShift) -> Vec<u8> {
        const INVALID: [&[u8]; 4] = [b"\xff", b"\xc3", b"\xe2\x84", b"\x80"];
        let length = match rng.below(16) {
            0 => rng.below(3000),
            _ => rng.below(24),
        };
        let mut out = Vec::new();
        for _ in 0..length {
            match rng.below(14) {
                0 => out.push(b'\n'),
                1 => out.extend_from_slice(INVALID[rng.below(INVALID.len())]),
                2 => out.extend_from_slice("αβ".as_bytes()),
                3 | 4 => out.extend_from_slice(rng.of(&WORDS).as_bytes()),
                _ => out.extend_from_slice(rng.of(&LETTERS).as_bytes()),
            }
        }
        out
    }

    /// The lazy DFA answers as the pattern's own matcher does, or stops. `WAFIO_REGEX_PAIRS` and
    /// `WAFIO_REGEX_SEED` run a longer comparison by hand.
    #[test]
    fn the_answer_is_that_of_the_patterns_own_matcher() {
        let env = |name: &str| std::env::var(name).ok().and_then(|v| v.parse::<u64>().ok());
        let pairs = env("WAFIO_REGEX_PAIRS").unwrap_or(40_000);
        let seed = env("WAFIO_REGEX_SEED").unwrap_or(0x5eed_0dfa_1234_5678);
        let mut rng = XorShift(seed);
        let (mut compared, mut matched, mut stopped, mut built) = (0u64, 0u64, 0u64, 0u64);
        while compared < pairs {
            let mut source = pattern(&mut rng, 2);
            if rng.below(3) == 0 {
                let start = rng.of(&["", "(?i)", "^", r"\b", "(?m)^", r"\A", "(?i)\\b"]);
                source = format!("{start}{}{source}", rng.of(&WORDS));
            }
            let Ok(re) = CompiledRegex::compile(&source) else {
                continue;
            };
            let Some(lazy) = LazyDfa::new(&re) else {
                assert!(re.inner().as_str().contains(r"(?-u:\B)"), "{source:?}");
                continue;
            };
            built += 1;
            let mut search = Search::new(Arc::new(lazy));
            for _ in 0..50 {
                let text = text(&mut rng);
                compared += 1;
                match search.is_match(&text) {
                    Some(hit) => {
                        matched += u64::from(hit);
                        assert_eq!(
                            hit,
                            re.is_match(&text),
                            "seed {seed}: pattern {source:?} on {:?}",
                            text.escape_ascii().to_string()
                        );
                    }
                    None => stopped += 1,
                }
            }
        }
        eprintln!(
            "lazy DFA: {compared} pairs of {built} patterns, {matched} matched, {stopped} stopped"
        );
        assert!(matched > compared / 10 && matched < compared - compared / 10);
        assert!(stopped < compared / 100, "{stopped}");
    }

    /// Patterns of the tests here and of the control plane, of the dashboard's script examples and
    /// of the kind an operator stores, each with a text it matches.
    const STORED: [(&str, &str); 36] = [
        (
            "secret=[0-9a-f]{40}$",
            "q=1&secret=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ),
        (r"(?i)\b(drop|truncate)\s+table\b", "x; DROP  TABLE users"),
        ("(?i).{0,30}(or|and)", "1 OR 1"),
        ("^(order|refund)$", "refund"),
        ("^[ab]+$", "abbaab"),
        (r"^\s*$", " \t\n"),
        ("^$", ""),
        ("^x$", "x"),
        ("^/p", "/p/a"),
        ("^/a+$", "/aaa"),
        ("^/re[0-9]+$", "/re42"),
        ("^/up/x/$", "/up/x/"),
        ("att.ck", "an attack"),
        (r"(?i)absent1\d+x", "ABSENT123x"),
        ("z{10}x", "zzzzzzzzzzx"),
        (
            "a[ab]{100}c",
            "aababababababababababababababababababababababababababababababababababababababababababababababababababac",
        ),
        ("^/admin/.*$", "/admin/users"),
        ("^/admin/[0-9]+$", "/admin/7"),
        ("^curl", "curl/8.5.0"),
        ("(?i)curl", "libCURL"),
        (r"^[\p{L} ]{2,100}$", "Ana Müller"),
        ("(?i)(sqlmap|nikto|masscan)", "Mozilla/5.0 Nikto/2.5"),
        (r"(?i)union\s+(all\s+)?select", "1 UNION ALL SELECT 2"),
        (r"(?i)<script[^>]*>", "<SCRIPT src=x>"),
        (r"\.(php|phtml|phar)$", "/a/b.phtml"),
        (r"(?i)(^|&)debug=(1|true)(&|$)", "a=b&Debug=TRUE&c=d"),
        (
            r"^Bearer [A-Za-z0-9._-]{20,}$",
            "Bearer abcdefghij.klmnopqrst_uv-12",
        ),
        (r"(?i)(%2e|\.){2}(%2f|/)", "a/%2E./etc"),
        (r"(?m)^x-debug:", "a\nx-debug: 1"),
        (r"(?s)begin.{0,40}end\z", "begin\nmiddle\nend"),
        ("adm.n", "superadmin"),
        ("^admin$", "admin"),
        (r"^/\p{^Greek}+$", "/abc"),
        (r"\Badmin\b", "superadmin"),
        (r"-\B-", "a--b"),
        (r"\Béa|x\By", " éa"),
    ];

    #[test]
    fn the_states_of_many_patterns_are_kept_for_the_next_text() {
        let patterns: Vec<_> = (0..500)
            .map(|i| {
                let re = CompiledRegex::compile(&format!("secret{i}=[0-9a-f]{{40}}$")).unwrap();
                Arc::new(LazyDfa::new(&re).unwrap())
            })
            .collect();
        for lazy in &patterns {
            assert_eq!(
                Search::new(lazy.clone()).is_match(b"secret1=ab"),
                Some(false)
            );
        }
        KEPT.with_borrow(|kept| {
            assert!(patterns.iter().all(|p| kept.caches.contains_key(&p.id)));
            let held: usize = kept.caches.values().map(heap_of).sum();
            assert_eq!(kept.bytes, held);
            assert!(held <= KEPT_TOTAL, "{held}");
        });
    }

    #[test]
    fn a_pattern_that_starts_large_keeps_its_states() {
        let re = CompiledRegex::compile(r"^[\p{L} ]{2,100}$").unwrap();
        let lazy = Arc::new(LazyDfa::new(&re).unwrap());
        assert!(lazy.fresh > KEPT_BYTES, "{}", lazy.fresh);
        assert_eq!(
            Search::new(lazy.clone()).is_match("Ana Müller".as_bytes()),
            Some(true)
        );
        KEPT.with_borrow(|kept| assert!(kept.caches.contains_key(&lazy.id)));
    }

    /// `é` is two bytes, and `\B` holds between them for a matcher of bytes.
    #[test]
    fn a_non_boundary_that_can_match_nothing_is_left_to_the_patterns_own_matcher() {
        let build = |source: &str| LazyDfa::new(&CompiledRegex::compile(source).unwrap());
        for source in [r"\B", r"x|\B", r"\Ba*", r"(\B)+"] {
            assert!(build(source).is_none(), "{source:?}");
        }
        for source in [r"\Bx", r"a\B.", r"\B[^a]\B"] {
            let lazy = Arc::new(build(source).expect(source));
            let re = CompiledRegex::compile(source).unwrap();
            for text in ["é", "aé", "éé x", "axxé", " é ", "ab\u{fffd}x"] {
                assert_eq!(
                    Search::new(lazy.clone()).is_match(text.as_bytes()),
                    Some(re.is_match(text.as_bytes())),
                    "{source:?} on {text:?}"
                );
            }
        }
    }

    /// The same answers on those patterns, for their texts changed at random, and with filler before or
    /// after them up to the length of the longest request head.
    #[test]
    fn a_stored_pattern_answers_the_same_in_a_long_text() {
        let mut rng = XorShift(0x0dfa_5eed_8765_4321);
        for (source, sample) in STORED {
            let re = CompiledRegex::compile(source).unwrap();
            let lazy = Arc::new(LazyDfa::new(&re).unwrap());
            assert!(re.is_match(sample.as_bytes()), "{source:?}");
            let (mut matched, mut missed) = (0, 0);
            for round in 0..400 {
                let mut value = sample.as_bytes().to_vec();
                for _ in 0..rng.below(3) {
                    let at = rng.below(value.len() + 1);
                    let cut = (at + rng.below(3)).min(value.len());
                    let piece = match rng.below(3) {
                        0 => Vec::new(),
                        1 => text(&mut rng),
                        _ => sample.as_bytes()[..rng.below(sample.len() + 1)].to_vec(),
                    };
                    value.splice(at..cut, piece);
                }
                let padding = match round {
                    0 => 1 << 20,
                    1..5 => 70_000,
                    _ => 0,
                };
                if padding > 0 {
                    let pad = vec![rng.of(&["b", " ", "/", "&", "\n"]).as_bytes()[0]; padding];
                    value = match rng.below(3) {
                        0 => [value, pad].concat(),
                        _ => [pad, value].concat(),
                    };
                }
                let own = re.is_match(&value);
                match Search::new(lazy.clone()).is_match(&value) {
                    Some(hit) => assert_eq!(
                        hit,
                        own,
                        "{source:?} round {round} on {:?}",
                        value[..value.len().min(200)].escape_ascii().to_string()
                    ),
                    None => assert_eq!(source, "a[ab]{100}c", "stopped in round {round}"),
                }
                *(if own { &mut matched } else { &mut missed }) += 1;
            }
            assert!(matched > 0 && missed > 0, "{source:?}: {matched} {missed}");
        }
    }
}
