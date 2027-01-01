//! Compiled rule regexes with a program-size budget (`RULE_REGEX_PROGRAM_LIMIT`) and per-request
//! work budgets, none taking from another. Text of a JSON body is matched by a lazy DFA and charged
//! from `REQUEST_JSON_REGEX_BUDGET`. Other text goes to the pattern's own matcher, charged
//! instructions × input bytes from `REQUEST_REGEX_BUDGET`, and past that to the lazy DFA, charged
//! from `REQUEST_SCAN_BUDGET`. The lazy DFA costs one unit a byte read, and more for a byte of states
//! it builds (lazy_dfa.rs).
//!
//! Program size and validity come from the regexp syntax parser (pattern_compile.rs): the
//! instruction count of the simplified program compiled from the pattern in Perl syntax.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock, Mutex};

use wafio_bytetext::pattern::CompiledRegex;

use crate::lazy_dfa::{LazyDfa, Search};

/// Compiled RE2 instructions a rule pattern may take.
pub const RULE_REGEX_PROGRAM_LIMIT: usize = 256;

/// Instructions × input bytes per request for a pattern's own matcher on text that is not from a JSON
/// body.
pub const REQUEST_REGEX_BUDGET: i64 = 1 << 19;

/// What the lazy DFA may spend on that text past the budget above: 200 conditions read the longest
/// request head, which is 1 MiB, and build their states.
pub const REQUEST_SCAN_BUDGET: i64 = 1 << 28;

/// The same for the text of a JSON body, which is far longer: 128 patterns read a body of 1 MiB and
/// build their states. Twice this when the body repeats a name.
pub const REQUEST_JSON_REGEX_BUDGET: i64 = 160 << 20;

/// Units for one instruction × byte of a pattern's own matcher, which is that much slower.
const OWN_MATCHER_UNITS: i64 = 16;

/// The error text for a pattern that compiles to too many instructions.
pub const RULE_REGEX_TOO_COMPLEX_MESSAGE: &str = "regex too complex";

static DROPPED_REGEX_RULE_COUNT: AtomicU64 = AtomicU64::new(0);

pub fn dropped_regex_rule_count() -> u64 {
    DROPPED_REGEX_RULE_COUNT.load(Ordering::Relaxed)
}

pub(crate) fn note_rule_dropped() {
    DROPPED_REGEX_RULE_COUNT.fetch_add(1, Ordering::Relaxed);
}

/// A compiled rule regex: None = invalid or over budget (never matches).
#[derive(Clone, Debug)]
pub struct RuleRegexEntry {
    pub regex: Option<CompiledRegex>,
    pub instruction_count: usize,
    lazy: Option<Arc<LazyDfa>>,
}

impl RuleRegexEntry {
    /// Whether the pattern matches `text` of a JSON body, `read` bytes long before any transform,
    /// paid from `budget`. None when `budget` does not cover it.
    pub(crate) fn matches_json_text(
        &self,
        re: &CompiledRegex,
        search: &mut Option<Search>,
        text: &[u8],
        read: usize,
        budget: &mut RegexBudget,
    ) -> Option<bool> {
        let read = read.max(1) as i64;
        let own = self.instruction_count as i64 * read;
        // The pattern's own matcher takes a text the lazy DFA cannot, while it is short.
        let short = own <= REQUEST_REGEX_BUDGET;
        if let Some(lazy) = &self.lazy {
            if !budget.take(read) {
                return None;
            }
            let search = search.get_or_insert_with(|| Search::new(lazy.clone()));
            let hit = search.is_match(text);
            budget.spend(search.extra);
            if hit.is_some() {
                return hit;
            }
        }
        if !short {
            budget.miss();
            return None;
        }
        if !budget.take(own * OWN_MATCHER_UNITS) {
            return None;
        }
        Some(re.is_match(text))
    }

    /// Whether the pattern matches `text`, which is not from a JSON body, `read` bytes long before
    /// any transform. The pattern's own matcher reads it while `budget` covers instructions × bytes;
    /// past that the lazy DFA does, at one unit a byte. None when neither can.
    pub(crate) fn matches_other_text(
        &self,
        re: &CompiledRegex,
        search: &mut Option<Search>,
        text: &[u8],
        read: usize,
        budget: &mut RegexBudget,
    ) -> Option<bool> {
        let read = read.max(1) as i64;
        let own = self.instruction_count as i64 * read;
        // Not `take`: a cost this budget does not cover leaves it unmarked while the DFA can read.
        if !budget.exhausted && own <= budget.remaining {
            budget.remaining -= own;
            return Some(re.is_match(text));
        }
        if let Some(lazy) = &self.lazy
            && budget.scanned + read <= REQUEST_SCAN_BUDGET
        {
            let search = search.get_or_insert_with(|| Search::new(lazy.clone()));
            let hit = search.is_match(text);
            budget.scanned += read + search.extra;
            if hit.is_some() {
                return hit;
            }
        }
        budget.miss();
        None
    }
}

/// Returns (regex, program size) or the error text.
pub fn compile_rule_pattern(pattern: &str) -> Result<(CompiledRegex, usize), String> {
    // Order: parse error, then the size budget, then compile.
    let n = crate::pattern_compile::program_size(pattern)?;
    if n > RULE_REGEX_PROGRAM_LIMIT {
        return Err(format!(
            "{RULE_REGEX_TOO_COMPLEX_MESSAGE}: compiles to {n} instructions (max {RULE_REGEX_PROGRAM_LIMIT})"
        ));
    }
    Ok((crate::pattern_compile::compile(pattern)?, n))
}

/// "" when the pattern is usable, else the error text.
pub fn unusable_pattern_error(pattern: &str) -> String {
    compile_rule_pattern(pattern).err().unwrap_or_default()
}

static CACHE: LazyLock<Mutex<HashMap<String, RuleRegexEntry>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// The cached entry of a pattern (compiled on first use).
pub fn cached_rule_regex(pattern: &str) -> RuleRegexEntry {
    let mut c = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(e) = c.get(pattern) {
        return e.clone();
    }
    let e = match compile_rule_pattern(pattern) {
        Ok((re, n)) => RuleRegexEntry {
            lazy: LazyDfa::new(&re).map(Arc::new),
            regex: Some(re),
            instruction_count: n,
        },
        Err(_) => RuleRegexEntry {
            regex: None,
            instruction_count: 0,
            lazy: None,
        },
    };
    // shortcut: this cache is unbounded; upgrade with the bundle-apply path by capping it at 16 MiB
    // of estimated bytes per generation and swapping generations on bundle apply.
    c.insert(pattern.to_string(), e.clone());
    e
}

/// RegexBudget bounds one request's regex condition work.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RegexBudget {
    units: i64,
    remaining: i64,
    exhausted: bool,
    second: Option<Box<RegexBudget>>,
    again: Option<Box<RegexBudget>>,
    /// What the lazy DFA has spent on text that is not from a JSON body.
    scanned: i64,
}

impl RegexBudget {
    pub fn new(units: i64) -> RegexBudget {
        RegexBudget {
            units,
            remaining: units,
            exhausted: false,
            second: None,
            again: None,
            scanned: 0,
        }
    }
    pub fn exhausted(&self) -> bool {
        self.exhausted || self.second.as_ref().is_some_and(|b| b.exhausted())
    }
    /// Whether a condition went unread in the second reading of a text: logged, and no decision changes with it.
    pub fn exhausted_again(&self) -> bool {
        self.again.as_ref().is_some_and(|b| b.exhausted())
            || self.second.as_ref().is_some_and(|b| b.exhausted_again())
    }
    /// A second budget as large as the first, for the longer of the two readings of a repeated JSON
    /// name: paid from the first, it would leave nothing for the shorter one of a later condition.
    pub fn second(&mut self) -> &mut RegexBudget {
        let units = self.units;
        self.second
            .get_or_insert_with(|| Box::new(RegexBudget::new(units)))
    }
    /// A budget as large again, for the second text a condition reads where transforms read one value in two ways:
    /// paid from the first, it would leave less for the conditions after it than in earlier releases.
    pub fn again(&mut self) -> &mut RegexBudget {
        let units = self.units;
        self.again
            .get_or_insert_with(|| Box::new(RegexBudget::new(units)))
    }
    /// Reserves `cost` when it is there; a smaller one may still be there afterwards.
    pub fn take(&mut self, cost: i64) -> bool {
        if cost > self.remaining {
            self.exhausted = true;
            return false;
        }
        self.remaining -= cost;
        true
    }
    /// Charges work already done: what is not there is gone with it.
    fn spend(&mut self, cost: i64) {
        self.remaining = (self.remaining - cost).max(0);
    }
    /// Notes a condition that went unread for another reason.
    pub fn miss(&mut self) {
        self.exhausted = true;
    }
}

/// The number of instructions the pattern compiles to, or None when the parser rejects it.
pub fn regex_program_size(pattern: &str) -> Option<usize> {
    crate::pattern_compile::program_size(pattern).ok()
}

/// The first unusable regex of a rule's conditions or target, "" if none.
pub fn first_unusable_regex(
    conds: &[crate::custom_rules::RuleCondition],
    target: &crate::custom_rules_v2::TuningTarget,
) -> String {
    for (i, c) in conds.iter().enumerate() {
        if is_regex_condition_operator(&c.operator) {
            let msg = unusable_pattern_error(&c.value);
            if !msg.is_empty() {
                return format!("condition {}: {msg}", i + 1);
            }
        }
    }
    let mut problem = String::new();
    target_regex_patterns(target, |p| {
        if problem.is_empty() {
            let msg = unusable_pattern_error(p);
            if !msg.is_empty() {
                problem = format!(
                    "target {}: {msg}",
                    wafio_domain::text_helpers::quote(p.as_bytes())
                );
            }
        }
    });
    problem
}

/// The rules whose every regex compiles within the budget; each
/// dropped rule is logged and counted (`dropped_regex_rule_count`).
pub fn retain_usable_regex_rules(
    gui: Vec<crate::custom_rules::CustomGuiRule>,
    tuning: Vec<crate::custom_rules_v2::TuningRule>,
) -> (
    Vec<crate::custom_rules::CustomGuiRule>,
    Vec<crate::custom_rules_v2::TuningRule>,
) {
    let dropped = |kind: &str, id: &str, problem: String| {
        if problem.is_empty() {
            return false;
        }
        note_rule_dropped();
        tracing::info!("custom {kind} rule {id} dropped: unusable regex: {problem}");
        true
    };
    let no_target = crate::custom_rules_v2::TuningTarget::default();
    let gui = gui
        .into_iter()
        .filter(|r| {
            !dropped(
                "gui",
                &r.id,
                first_unusable_regex(&r.conditions, &no_target),
            )
        })
        .collect();
    let tuning = tuning
        .into_iter()
        .filter(|r| {
            !dropped(
                "tuning",
                &r.id,
                first_unusable_regex(&r.scope.conditions, &r.target),
            )
        })
        .collect();
    (gui, tuning)
}

pub fn is_regex_condition_operator(op: &str) -> bool {
    op == "matches" || op == "regex"
}

/// The patterns a regex-mode tuning target compiles.
pub fn target_regex_patterns(t: &crate::custom_rules_v2::TuningTarget, mut f: impl FnMut(&str)) {
    if wafio_bytetext::strings::to_lowercase(wafio_bytetext::strings::trim_whitespace(
        t.match_.as_bytes(),
    )) != b"regex"
    {
        return;
    }
    for comp in &t.components {
        if let Some(name) =
            crate::tuning::component_name(wafio_domain::text_helpers::trim_whitespace_str(comp))
            && !name.is_empty()
        {
            f(&name);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::custom_rules::{CustomGuiRule, RuleCondition};
    use crate::custom_rules_v2::{TuningRule, TuningScope, TuningTarget};

    fn cond(op: &str, value: &str) -> RuleCondition {
        RuleCondition {
            field: "path".into(),
            operator: op.into(),
            value: value.into(),
            ..Default::default()
        }
    }

    /// Text with many places where a match of a pattern with a counted gap could start.
    fn starts(word: &[u8], n: usize) -> Vec<u8> {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut out = Vec::with_capacity(n + word.len());
        while out.len() < n {
            out.extend_from_slice(word);
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            out.extend(std::iter::repeat_n(b'x', (x % 7) as usize));
        }
        out.truncate(n);
        out
    }

    fn read_other(pattern: &str, text: &[u8], budget: &mut RegexBudget) -> Option<bool> {
        let entry = cached_rule_regex(pattern);
        let re = entry.regex.as_ref().unwrap();
        entry.matches_other_text(re, &mut None, text, text.len(), budget)
    }

    #[test]
    fn one_request_pays_for_the_states_it_builds() {
        let text = starts(b"union", 5_000);
        let mut budget = RegexBudget::new(0);
        let read = (0..200)
            .filter(|i| {
                let pattern = format!("(?i)union.{{0,100}}exec{i}");
                read_other(&pattern, &text, &mut budget).is_some()
            })
            .count();
        // 200 reads of 5,000 bytes are 1 Mi: the states are what is paid for.
        assert!(read > 10 && read < 100, "{read}");
        assert!(budget.exhausted());
    }

    #[test]
    fn one_request_pays_for_the_states_it_builds_on_json_text() {
        let text = starts(b"union", 5_000);
        let mut budget = RegexBudget::new(REQUEST_JSON_REGEX_BUDGET);
        let read = (0..200)
            .filter(|i| {
                let entry = cached_rule_regex(&format!("(?i)union.{{0,100}}exec{i}"));
                let re = entry.regex.as_ref().unwrap();
                entry
                    .matches_json_text(re, &mut None, &text, text.len(), &mut budget)
                    .is_some()
            })
            .count();
        assert!(read > 5 && read < 50, "{read}");
    }

    #[test]
    fn the_patterns_own_matcher_is_paid_for_after_the_search_stops() {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let text: Vec<u8> = (0..20_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                b"ab"[(x & 1) as usize]
            })
            .collect();
        let mut entry = cached_rule_regex("^[ab]*a[ab]{60}c$");
        // Small enough for the pattern's own matcher to take a text this long.
        entry.instruction_count = 1;
        let mut search = Search::new(entry.lazy.clone().unwrap());
        assert_eq!(search.is_match(&text), None);
        let mut budget = RegexBudget::new(REQUEST_JSON_REGEX_BUDGET);
        let re = entry.regex.as_ref().unwrap();
        let read = entry.matches_json_text(re, &mut None, &text, text.len(), &mut budget);
        assert_eq!(read, Some(false));
        let bytes = text.len() as i64;
        let paid = REQUEST_JSON_REGEX_BUDGET - budget.remaining;
        assert_eq!(paid, bytes + search.extra + bytes * OWN_MATCHER_UNITS);
    }

    #[test]
    fn an_invalid_byte_costs_what_it_reads() {
        let mut budget = RegexBudget::new(0);
        let text = vec![0xff; 100_000];
        assert_eq!(
            read_other("absent[0-9]{40}$", &text, &mut budget),
            Some(false)
        );
        assert!(budget.scanned >= 300_000, "{}", budget.scanned);
    }

    #[test]
    fn many_patterns_each_read_1_mib_of_json_text() {
        let line = b"name=A Person, note=lorem ipsum dolor sit amet 42, ref=/shop/items; ";
        let text = line.repeat((1 << 20) / line.len());
        let mut budget = RegexBudget::new(REQUEST_JSON_REGEX_BUDGET);
        for i in 0..128 {
            let pattern = match i % 5 {
                0 => format!("secret{i}=[0-9a-f]{{40}}$"),
                1 => format!(r"(?i)(union\s+select|or\s+{i}={i})"),
                2 => format!(r"(?i)\b(drop|truncate)\s+table{i}\b"),
                3 => format!("(?i)(sqlmap{i}|nikto|masscan)"),
                _ => format!("(?i)<script{i}[^>]*>"),
            };
            let entry = cached_rule_regex(&pattern);
            let re = entry.regex.as_ref().unwrap();
            let read = entry.matches_json_text(re, &mut None, &text, text.len(), &mut budget);
            assert!(read.is_some(), "{i}: {budget:?}");
        }
    }

    #[test]
    fn many_conditions_each_read_16_kib_of_a_head() {
        let head =
            b"id=42&sort=price&page=3&name=A+Person&ref=/shop/items&x=1234567890&".repeat(245);
        let mut budget = RegexBudget::new(REQUEST_REGEX_BUDGET);
        for i in 0..12_800 {
            let pattern = match i % 4 {
                0 => format!("secret{i}=[0-9a-f]{{40}}$"),
                1 => format!(r"(?i)(union\s+select|or\s+{i}={i})"),
                2 => format!(r"(?i)\b(drop|truncate)\s+table{i}\b"),
                _ => format!("(?i)(sqlmap{i}|nikto|masscan)"),
            };
            assert!(
                read_other(&pattern, &head, &mut budget).is_some(),
                "{i}: {budget:?}"
            );
        }
    }

    #[test]
    fn one_request_reads_no_more_of_its_head_than_the_scan_budget() {
        let entry = cached_rule_regex("secret=[0-9a-f]{40}$");
        let re = entry.regex.as_ref().unwrap();
        let head = vec![b'b'; 1 << 20];
        let mut budget = RegexBudget::new(REQUEST_REGEX_BUDGET);
        let read = (0..1100)
            .filter(|_| {
                entry
                    .matches_other_text(re, &mut None, &head, head.len(), &mut budget)
                    .is_some()
            })
            .count();
        assert_eq!(read, 255);
        assert!(budget.exhausted());
    }

    #[test]
    fn one_request_has_16_texts_stop_the_lazy_dfa_at_most() {
        let entry = cached_rule_regex("a[ab]{100}c");
        let re = entry.regex.as_ref().unwrap();
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let noise: Vec<u8> = (0..200_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                if x & 64 == 0 { b'a' } else { b'b' }
            })
            .collect();
        let mut budget = RegexBudget::new(REQUEST_REGEX_BUDGET);
        let mut searches = 0;
        for _ in 0..200 {
            let before = budget.scanned;
            let hit = entry.matches_other_text(re, &mut None, &noise, noise.len(), &mut budget);
            assert_eq!(hit, None);
            searches += i64::from(budget.scanned > before);
        }
        assert_eq!(searches, 16);
    }

    #[test]
    fn running_out_of_the_second_budget_leaves_the_first_whole() {
        let mut budget = RegexBudget::new(10);
        assert!(!budget.second().take(11));
        assert!(budget.exhausted());
        assert!(budget.take(10));
    }

    // A rule with an unusable regex never applies (a negated condition that
    // cannot match would match everything); the rest keep their order; each drop is counted.
    #[test]
    fn unusable_regex_rules_are_retained_out_and_counted() {
        let gui = |id: &str, c: RuleCondition| CustomGuiRule {
            id: id.into(),
            enabled: true,
            conditions: vec![c],
            ..Default::default()
        };
        let gui_rules = vec![
            gui("ok", cond("regex", "^/a")),
            gui("bad", cond("matches", "(")),
            gui("eq", cond("equals", "(")),
            gui("big", cond("regex", &"(a|b)".repeat(200))),
        ];
        let tuning = |id: &str, target: TuningTarget, c: Vec<RuleCondition>| TuningRule {
            id: id.into(),
            scope: TuningScope {
                logic: "and".into(),
                conditions: c,
            },
            target,
            ..Default::default()
        };
        let regex_target = TuningTarget {
            components: vec!["param:(".into()],
            match_: "regex".into(),
        };
        let exact_target = TuningTarget {
            components: vec!["param:(".into()],
            match_: "exact".into(),
        };
        let tuning_rules = vec![
            tuning("t-ok", exact_target, vec![cond("regex", "x")]),
            tuning("t-target", regex_target, vec![]),
            tuning("t-cond", TuningTarget::default(), vec![cond("regex", "[")]),
        ];
        let before = dropped_regex_rule_count();
        let (gui, tuning) = retain_usable_regex_rules(gui_rules, tuning_rules);
        let ids: Vec<_> = gui.iter().map(|r| r.id.as_str()).collect();
        assert_eq!(ids, ["ok", "eq"], "only regex operators are checked");
        assert_eq!(
            tuning.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            ["t-ok"]
        );
        assert_eq!(dropped_regex_rule_count() - before, 4);
    }
}
