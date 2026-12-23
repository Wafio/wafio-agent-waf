//! A rule pattern as a lazy DFA, for the text of a JSON body: the answer of the pattern's own
//! matcher at one step a byte. It stops when a text needs more states than it keeps, instead of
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
/// A thread keeps the states of this many patterns, each while they stay this small, so that a short
/// text costs no state building the next time.
const KEPT_PATTERNS: usize = 64;
const KEPT_BYTES: usize = 128 << 10;

thread_local! {
    static KEPT: RefCell<HashMap<u64, Cache>> = RefCell::default();
}

#[derive(Debug)]
pub(crate) struct LazyDfa {
    id: u64,
    dfa: DFA,
}

impl LazyDfa {
    /// None for a pattern this matcher cannot build or would answer differently.
    pub(crate) fn new(re: &CompiledRegex) -> Option<LazyDfa> {
        static IDS: AtomicU64 = AtomicU64::new(0);
        let pattern = re.inner().as_str();
        // `\B` only holds between characters, which a matcher of bytes does not see.
        if pattern.contains(r"(?-u:\B)") {
            return None;
        }
        let syntax = syntax::Config::new().utf8(false);
        // Skips to where a match can start, for a pattern that begins with known bytes.
        let prefilter = syntax::parse_with(pattern, &syntax)
            .ok()
            .and_then(|hir| Prefilter::from_hir_prefix(MatchKind::LeftmostFirst, &hir))
            .filter(Prefilter::is_fast);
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
        Some(LazyDfa {
            id: IDS.fetch_add(1, Ordering::Relaxed),
            dfa,
        })
    }
}

/// The search of one condition: the states built for a value serve the next one.
pub(crate) struct Search {
    lazy: Arc<LazyDfa>,
    cache: Option<Cache>,
}

impl Search {
    pub(crate) fn new(lazy: Arc<LazyDfa>) -> Search {
        Search { lazy, cache: None }
    }

    /// Whether the pattern matches `text`, or None when the search stopped.
    pub(crate) fn is_match(&mut self, text: &[u8]) -> Option<bool> {
        let lazy = &self.lazy;
        let cache = self.cache.get_or_insert_with(|| {
            KEPT.with_borrow_mut(|kept| kept.remove(&lazy.id))
                .unwrap_or_else(|| lazy.dfa.create_cache())
        });
        let text = Text::new(text);
        let input = Input::new(text.haystack()).earliest(true);
        let found = lazy.dfa.try_search_fwd(cache, &input);
        found.ok().map(|m| m.is_some())
    }
}

impl Drop for Search {
    fn drop(&mut self) {
        // States that overflowed once, or grew large, are built for this text: the next starts afresh.
        if let Some(cache) = self.cache.take()
            && cache.clear_count() == 0
            && cache.memory_usage() <= KEPT_BYTES
        {
            KEPT.with_borrow_mut(|kept| {
                if kept.len() >= KEPT_PATTERNS {
                    kept.clear();
                }
                kept.insert(self.lazy.id, cache);
            });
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
}
