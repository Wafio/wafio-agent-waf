//! Engines that a rule switches off for named fields of a body: they read the request with these fields empty, and every
//! other engine reads all of it. A refusal names the fields that such a rule would need.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use wafio_domain::body_fields::{BodyField, body_fields, without_fields};
use wafio_domain::json_text::unquote_json_string;
use wafio_domain::{AnalysisResult, IncomingRequest};
use wafio_engine_api::{ScanOutcome, ScanRequest, engine};

use super::inspect::SEMANTIC_ENGINE_KEYS;
use crate::deps::engine::{
    ScanCoverage, SemanticConfig, Tier, TuningPlan, disabled_key_from_reason,
    unescape_form_leniently,
};
use crate::login_protection::client_network_key;

/// Different lists of fields for which one request is read again.
const MAX_READINGS: usize = 4;
/// The longest body whose refusal names its fields.
const MAX_NAMED_BODY: usize = 256 << 10;
/// The longest name of a field in a decision, and the most of them.
const MAX_COMPONENT: usize = 256;
const MAX_COMPONENTS: usize = 8;
/// The fields that are looked at one by one, the longest first, and those that are left out one at a time.
const MAX_CANDIDATES: usize = 64;
const MAX_TRIES: usize = 4;

/// Engines, and the request as they read it.
pub(super) struct FieldExemption {
    engines: BTreeSet<String>,
    request: IncomingRequest,
}

/// The exemptions of the plan that hold for this request. One whose fields are not certain is left out, and its engines read
/// everything.
pub(super) fn exemptions(req: &IncomingRequest, plan: Option<&TuningPlan>) -> Vec<FieldExemption> {
    let mut fields: BTreeMap<&str, BTreeSet<&String>> = BTreeMap::new();
    for skip in plan.iter().flat_map(|plan| &plan.field_skips) {
        for key in SEMANTIC_ENGINE_KEYS {
            if skip.engines.contains(*key) {
                fields.entry(key).or_default().extend(&skip.components);
            }
        }
    }
    let mut engines: BTreeMap<BTreeSet<&String>, BTreeSet<String>> = BTreeMap::new();
    for (key, components) in fields {
        engines.entry(components).or_default().insert(key.into());
    }
    if engines.is_empty() || !is_whole(req) {
        return Vec::new();
    }
    let found = engines.into_iter().take(MAX_READINGS);
    found
        .filter_map(|(components, engines)| {
            let components: Vec<String> = components.into_iter().cloned().collect();
            let body = without_fields(&req.content_type, &req.body, &components)?;
            Some(FieldExemption {
                engines,
                request: req.reading(&body),
            })
        })
        .collect()
}

/// Whether the body at hand is all that was sent.
fn is_whole(req: &IncomingRequest) -> bool {
    req.body_scan_skipped.is_empty()
        && !req.several_members
        && req.body_size <= req.body.len() as i64
}

fn without_engines(config: &SemanticConfig, is_off: impl Fn(&str) -> bool) -> SemanticConfig {
    let mut config = config.clone();
    let off = config.disabled_engines.get_or_insert_with(HashMap::new);
    let keys = SEMANTIC_ENGINE_KEYS.iter().filter(|key| is_off(key));
    off.extend(keys.map(|key| (key.to_string(), true)));
    config
}

/// The scan of the request, with every engine reading what it may.
pub(super) fn scan(all: &ScanRequest<'_>, exemptions: &[FieldExemption]) -> ScanOutcome {
    if exemptions.is_empty() || !all.run_scan {
        return engine().scan_request(all);
    }
    let is_exempt = |key: &str| exemptions.iter().any(|e| e.engines.contains(key));
    let mut out = engine().scan_request(&ScanRequest {
        config: &without_engines(all.config, is_exempt),
        ..*all
    });
    for exemption in exemptions {
        if out.tier == Tier::Strong {
            break;
        }
        let next = engine().scan_request(&ScanRequest {
            request: &exemption.request,
            config: &without_engines(all.config, |key| !exemption.engines.contains(key)),
            // The names are learned from the whole request.
            track_params: None,
            ..*all
        });
        out = stronger(out, next);
    }
    out
}

/// The stronger of two outcomes over one request, with what neither covered.
fn stronger(a: ScanOutcome, b: ScanOutcome) -> ScanOutcome {
    let (mut out, other) = if b.tier > a.tier { (b, a) } else { (a, b) };
    out.held = out.held.or(other.held);
    out.coverage = both(out.coverage, other.coverage);
    out
}

fn both(a: ScanCoverage, b: ScanCoverage) -> ScanCoverage {
    let text = |a: String, b: String| if a.is_empty() { b } else { a };
    ScanCoverage {
        truncated: a.truncated || b.truncated,
        engine_panic: a.engine_panic || b.engine_panic,
        budget: a.budget || b.budget,
        field_cap: a.field_cap || b.field_cap,
        query_cap: a.query_cap || b.query_cap,
        body_skipped: text(a.body_skipped, b.body_skipped),
        binary_text: a.binary_text || b.binary_text,
        transport: text(a.transport, b.transport),
        header_count: a.header_count || b.header_count,
        header_len: a.header_len || b.header_len,
        header_skip: a.header_skip || b.header_skip,
        regex_budget: a.regex_budget || b.regex_budget,
        body_scan_gap: a.body_scan_gap || b.body_scan_gap,
        other_scan_gap: a.other_scan_gap || b.other_scan_gap,
        engine_absent: a.engine_absent || b.engine_absent,
    }
}

/// A part of one CPU, and how much of it may be used at once after a quiet time.
struct Share {
    one_in: u32,
    at_once: Duration,
}

/// What naming fields may take for all senders together, and for one of them: a sender whose requests are refused one
/// after the other leaves room for the others.
const OF_ALL: Share = Share {
    one_in: 20,
    at_once: Duration::from_secs(10),
};
const OF_ONE: Share = Share {
    one_in: 100,
    at_once: Duration::from_secs(2),
};
/// The most senders that are remembered.
const MAX_SENDERS: usize = 4096;

impl Share {
    /// How long it takes until all of it is there again.
    fn quiet_time(&self) -> Duration {
        self.at_once * self.one_in
    }

    /// When the share is empty until, after `spent` more was taken from one that was empty until `until`.
    fn take(&self, until: Option<Instant>, spent: Duration, now: Instant) -> Instant {
        let start = match until {
            Some(until) if now.saturating_duration_since(until) < self.quiet_time() => until,
            _ => now.checked_sub(self.quiet_time()).unwrap_or(now),
        };
        start + spent * self.one_in
    }
}

/// The most requests whose fields are named at the same time, one of each sender.
const AT_ONCE: usize = 4;

/// The time that naming fields has taken. What one takes beyond the share, the next ones wait for.
#[derive(Default)]
struct Allowance {
    /// Nothing is left before this. None as long as nothing was taken.
    empty_until: Option<Instant>,
    /// The same for each sender.
    senders: BTreeMap<Vec<u8>, Instant>,
    /// Whose request has its fields named now.
    named_now: Vec<Vec<u8>>,
}

static ALLOWANCE: Mutex<Allowance> = Mutex::new(Allowance {
    empty_until: None,
    senders: BTreeMap::new(),
    named_now: Vec::new(),
});

fn allowance() -> MutexGuard<'static, Allowance> {
    ALLOWANCE.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The turn of one request to have its fields named. The time it took is counted when it ends, however it ends.
struct Turn {
    sender: Vec<u8>,
    start: Instant,
}

impl Turn {
    fn take(sender: Vec<u8>) -> Option<Turn> {
        let start = Instant::now();
        let mut allowance = allowance();
        if !allowance.has_time(&sender, start) {
            return None;
        }
        allowance.named_now.push(sender.clone());
        Some(Turn { sender, start })
    }
}

impl Drop for Turn {
    fn drop(&mut self) {
        let sender = std::mem::take(&mut self.sender);
        let end = Instant::now();
        let mut allowance = allowance();
        allowance.named_now.retain(|other| *other != sender);
        allowance.take(sender, end - self.start, end);
    }
}

impl Allowance {
    fn has_time(&mut self, sender: &[u8], now: Instant) -> bool {
        if self.empty_until.is_some_and(|until| until >= now)
            || self.named_now.len() >= AT_ONCE
            || self.named_now.iter().any(|other| other == sender)
        {
            return false;
        }
        if let Some(until) = self.senders.get(sender) {
            return *until < now;
        }
        if self.senders.len() >= MAX_SENDERS {
            let quiet = OF_ONE.quiet_time();
            self.senders
                .retain(|_, until| now.saturating_duration_since(*until) < quiet);
        }
        self.senders.len() < MAX_SENDERS
    }

    fn take(&mut self, sender: Vec<u8>, spent: Duration, now: Instant) {
        self.empty_until = Some(OF_ALL.take(self.empty_until, spent, now));
        let until = OF_ONE.take(self.senders.get(&sender).copied(), spent, now);
        self.senders.insert(sender, until);
    }
}

/// Puts into the verdict of a refusal the fields that were refused and every engine that refuses them. Nothing when an
/// exemption for fields would not let the body through.
pub(super) fn name_refused_fields(
    out: &mut AnalysisResult,
    all: &ScanRequest<'_>,
    exemptions: &[FieldExemption],
    found: &ScanOutcome,
) {
    let is_named = found.source.starts_with(b"body")
        && all.request.body.len() <= MAX_NAMED_BODY
        && is_whole(all.request);
    if !is_named {
        return;
    }
    let Some(_turn) = Turn::take(client_network_key(all.request)) else {
        return;
    };
    if let Some((components, engines)) = refused_fields(all, exemptions, found) {
        (out.tuning_components, out.tuning_engines) = (components, engines);
    }
}

/// Characters that a screen does not show, or that change the order of the others.
fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{ad}'
                | '\u{61c}'
                | '\u{180e}'
                | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}'
                | '\u{feff}'
        )
}

fn refused_fields(
    all: &ScanRequest<'_>,
    exemptions: &[FieldExemption],
    found: &ScanOutcome,
) -> Option<(Vec<String>, Vec<String>)> {
    let req = all.request;
    let mut fields = body_fields(&req.content_type, &req.body)?;
    fields.retain(|field| {
        !field.is_ambiguous
            && field.component.len() <= MAX_COMPONENT
            && !field.component.chars().any(is_hidden)
    });
    fields.sort_by_key(|field| std::cmp::Reverse(field.range.len()));

    let mut engines = vec![disabled_key_from_reason(&found.reason)];
    loop {
        if !SEMANTIC_ENGINE_KEYS.contains(&engines.last()?.as_str()) {
            return None;
        }
        let next = scan(
            &ScanRequest {
                config: &without_engines(all.config, |key| engines.iter().any(|e| e == key)),
                track_params: None,
                ..*all
            },
            exemptions,
        );
        if next.tier < Tier::Strong {
            break;
        }
        let key = disabled_key_from_reason(&next.reason);
        // Refused for another reason than its body, so no field lets it through.
        if engines.contains(&key) || !next.source.starts_with(b"body") {
            return None;
        }
        engines.push(key);
    }

    let only = without_engines(all.config, |key| !engines.iter().any(|e| e == key));
    let passes = |components: &[String]| {
        without_fields(&req.content_type, &req.body, components).is_some_and(|body| {
            let next = engine().scan_request(&ScanRequest {
                request: &req.reading(&body),
                config: &only,
                track_params: None,
                ..*all
            });
            next.tier < Tier::Strong
        })
    };
    let refused = fields
        .iter()
        .take(MAX_CANDIDATES)
        .filter(|field| engine().scan_value(&value_of(req, field), &only).tier == Tier::Strong);
    let components: BTreeSet<String> = refused.map(|field| field.component.clone()).collect();
    let components: Vec<String> = components.into_iter().collect();
    if !components.is_empty() && components.len() <= MAX_COMPONENTS && passes(&components) {
        return Some((components, engines));
    }
    // A value that is read in parts says nothing as a whole: the field without which the body passes is the one.
    let mut tried = fields.iter().take(MAX_TRIES);
    let field = tried.find(|field| passes(std::slice::from_ref(&field.component)))?;
    Some((vec![field.component.clone()], engines))
}

fn value_of(req: &IncomingRequest, field: &BodyField) -> Vec<u8> {
    let sent = &req.body[field.range.clone()];
    if field.component.starts_with("json:") {
        unquote_json_string(sent).unwrap_or_default()
    } else if field.component.starts_with("form:") {
        unescape_form_leniently(sent)
    } else {
        sent.to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn after(ms: u64) -> Instant {
        static START: std::sync::LazyLock<Instant> =
            std::sync::LazyLock::new(|| Instant::now() + Duration::from_secs(36_000));
        *START + Duration::from_millis(ms)
    }

    #[test]
    fn naming_fields_takes_a_share_of_the_time() {
        let mut allowance = Allowance::default();
        let mut take = |sender: &str, ms, at| {
            let has_time = allowance.has_time(sender.as_bytes(), after(at));
            if has_time {
                allowance.take(sender.into(), Duration::from_millis(ms), after(at));
            }
            has_time
        };
        // 11.4 seconds for six senders, with ten there: the rest is paid back before anyone has more.
        for sender in ["a", "b", "c", "d", "e", "f"] {
            assert!(take(sender, 1_900, 0));
        }
        assert!(!take("g", 1, 27_900));
        assert!(take("g", 1, 28_100));
        // A long quiet time leaves room for ten seconds, no more.
        for sender in ["a", "b", "c", "d", "e", "f"] {
            assert!(take(sender, 1_900, 7_200_000));
        }
        assert!(!take("g", 1, 7_200_100));
    }

    #[test]
    fn one_sender_leaves_time_for_the_others() {
        let mut allowance = Allowance::default();
        let mut named = 0;
        // An hour of refusals, ten in a second, each of which takes 50 ms.
        for i in 0..36_000 {
            if allowance.has_time(b"flood", after(i * 100)) {
                allowance.take(b"flood".to_vec(), Duration::from_millis(50), after(i * 100));
                named += 1;
            }
            assert!(allowance.has_time(b"editor", after(i * 100)), "{i}");
        }
        assert!((700..800).contains(&named), "{named}");
    }

    #[test]
    fn a_long_turn_of_one_sender_holds_up_nobody_else() {
        let mut allowance = Allowance {
            named_now: vec![b"flood".to_vec()],
            ..Default::default()
        };
        assert!(!allowance.has_time(b"flood", after(0)));
        assert!(allowance.has_time(b"editor", after(0)));
        allowance.named_now.resize(AT_ONCE, b"others".to_vec());
        assert!(!allowance.has_time(b"editor", after(0)));
    }

    #[test]
    fn the_senders_that_are_remembered_have_a_limit() {
        let mut allowance = Allowance::default();
        for i in 0..MAX_SENDERS {
            allowance.take(
                i.to_string().into_bytes(),
                Duration::from_millis(1),
                after(0),
            );
        }
        assert!(!allowance.has_time(b"another", after(0)));
        assert!(allowance.has_time(b"another", after(200_001)));
        assert!(allowance.senders.is_empty());
    }

    #[test]
    fn a_name_that_does_not_show_what_it_is_is_hidden() {
        assert!("a\u{202e}b".chars().any(is_hidden));
        assert!(!"judul é 日本 /*".chars().any(is_hidden));
    }
}
