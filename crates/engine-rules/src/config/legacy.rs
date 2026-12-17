//! What a rules document of version 1 still means: its thresholds and its category scores.

use super::path_exception::PATH_SEMANTIC_OVERRIDE_KEYS;
use super::policies::{SemanticPoliciesConfig, SemanticPolicyJson};
use crate::json_decode::{self, DecodeTrace, JsonDecodeError, Value};

/// The thresholds of version 1 documents: only their relation is still read (see `weak_detections_off`).
const LEGACY_BLOCK_THRESHOLD: i64 = 150;
const LEGACY_LOG_THRESHOLD: i64 = 80;

/// A category of a document of version 1: only its `base_score` is read, to find out that it is 0.
fn decode_category_base_score(
    d: &mut DecodeTrace,
    v: &Value,
    base_score: &mut Option<i64>,
) -> Result<(), JsonDecodeError> {
    json_decode::object(
        d,
        v,
        "engine.CategoryMeta",
        "CategoryMeta",
        &["base_score"],
        |d, _, v| {
            json_decode::optional(d, v, base_score, |d, v, n| {
                json_decode::int(d, v, n);
                Ok(())
            })
        },
    )
}

/// Whether the `thresholds` of a document of version 1 leave no room for a weak detection: the log threshold,
/// which a value of 0 or none sets to its default, is not below the block threshold.
pub(super) fn weak_detections_off(v: &Value) -> bool {
    let mut th: (Option<i64>, Option<i64>) = (None, None);
    let r = json_decode::decode_value_into(v, &mut th, |d, v, th| {
        json_decode::object(
            d,
            v,
            "struct { Block *int \"json:\\\"block\\\"\"; Log *int \"json:\\\"log\\\"\" }",
            "",
            &["block", "log"],
            |d, i, v| {
                let slot = if i == 0 { &mut th.0 } else { &mut th.1 };
                json_decode::optional(d, v, slot, |d, v, n| {
                    json_decode::int(d, v, n);
                    Ok(())
                })
            },
        )
    });
    if r.is_err() {
        return false;
    }
    let mut block = th.0.unwrap_or(LEGACY_BLOCK_THRESHOLD);
    let mut log = th.1.unwrap_or(LEGACY_LOG_THRESHOLD.min(block));
    if block <= 0 {
        block = LEGACY_BLOCK_THRESHOLD;
    }
    if log <= 0 {
        log = LEGACY_LOG_THRESHOLD;
    }
    log >= block
}

/// The engines that a category of version 1 stood for when they named no base score of their own.
const CATEGORY_ENGINES: [(&str, &str); 8] = [
    ("SQLi", "sql"),
    ("XSS", "xss"),
    ("RCE", "cmd"),
    ("PHP", "php"),
    ("Python", "python"),
    ("LFI", "lfi"),
    ("SSRF", "ssrf"),
    ("Java", "java"),
];

/// The engines of the categories whose `base_score` is 0. Anything else in `categories` means nothing now,
/// and a block that does not parse is left out.
pub(super) fn categories_scored_zero(v: &Value) -> Vec<&'static str> {
    let Ok(Some(map)) = json_decode::raw_map(v) else {
        return Vec::new();
    };
    CATEGORY_ENGINES
        .iter()
        .filter(|(name, _)| {
            let Some(meta) = map.get(*name) else {
                return false;
            };
            let mut base: Option<i64> = None;
            json_decode::decode_value_into(meta, &mut base, decode_category_base_score).is_ok()
                && base == Some(0)
        })
        .map(|(_, key)| *key)
        .collect()
}

/// A `base_score` of 0 switched an engine off in documents of version 1; it reads as `disabled` now. The four
/// detectors that only switch (the last of the twenty keys) had no base score, so theirs means nothing.
pub(super) fn read_base_scores_of_zero(slots: [&mut Option<SemanticPolicyJson>; 20]) {
    for p in slots.into_iter().take(16).flatten() {
        if p.base_score == Some(0) {
            p.disabled = true;
        }
    }
}

/// Switches the engines off that did not name a base score of their own.
pub(super) fn switch_off_engines_of(sp: &mut SemanticPoliciesConfig, keys: &[&str]) {
    for (slot, key) in sp.slots().into_iter().zip(PATH_SEMANTIC_OVERRIDE_KEYS) {
        if !keys.contains(&key) || slot.as_ref().is_some_and(|p| p.base_score.is_some()) {
            continue;
        }
        slot.get_or_insert_with(SemanticPolicyJson::default)
            .disabled = true;
    }
}
