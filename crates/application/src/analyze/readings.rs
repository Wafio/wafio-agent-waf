//! A body an application may read in more than one way. Each reading is judged on its own, the
//! strictest verdict wins and the coverage marks add up.

use std::panic::{AssertUnwindSafe, catch_unwind};

use wafio_domain::{AnalysisResult, IncomingRequest};

use super::inspect::inspect_request;
use super::{AnalyzeConfig, Defers};
use crate::deps::engine::{CustomGuiRule, RuleCondition};
use crate::script_rules::merge_coverage_flags;
use crate::uninspected::apply_uninspected_action;

/// The coverage flag of a hit in the text of a body declared to be a file.
const DECLARED_FILE: &str = "body_declared_binary";

/// Which reading of the body a walk is over, and what the walks before it counted.
#[derive(Default)]
pub(crate) struct Pass {
    /// Not the first reading: what counts a request has already counted it.
    pub(crate) extra: bool,
    /// See `BodyReading::as_sent`.
    pub(crate) as_sent: bool,
    /// See `BodyReading::in_file`.
    pub(crate) in_file: bool,
    /// Login attempt buckets the request is counted in.
    pub(crate) counted: Vec<(Vec<u8>, Vec<u8>)>,
}

/// The verdict over every reading; `None` when judging the first one panicked.
pub(super) fn judge(req: &IncomingRequest, cfg: &AnalyzeConfig) -> Option<AnalysisResult> {
    let mut pass = Pass::default();
    let mut out = walk(req, cfg, &mut pass)?;
    for (i, reading) in req.other_readings.iter().enumerate() {
        // Nothing is stricter, and the block is recorded once.
        if out.action == "block" {
            break;
        }
        (pass.extra, pass.as_sent, pass.in_file) = (true, reading.as_sent, reading.in_file);
        let Some(mut verdict) = walk(&req.reading(&reading.body), cfg, &mut pass) else {
            continue;
        };
        if reading.in_file {
            only_logged(&mut verdict, cfg);
        }
        verdict.decided_by = Some(i);
        out = stricter(out, verdict);
    }
    Some(out)
}

/// One walk; a panic in it is that walk's alone.
fn walk(req: &IncomingRequest, cfg: &AnalyzeConfig, pass: &mut Pass) -> Option<AnalysisResult> {
    catch_unwind(AssertUnwindSafe(|| {
        let mut d = Defers::default();
        let r = inspect_request(req, cfg, pass, &mut d);
        d.run(r)
    }))
    .map_err(|e| super::log_panic(&*e))
    .ok()
}

/// A hit in a file is a log line; `on_uninspected: block` refuses the request.
fn only_logged(r: &mut AnalysisResult, cfg: &AnalyzeConfig) {
    if r.action != "block" && r.action != "log" && r.action != "challenge" {
        return;
    }
    r.action = apply_uninspected_action(cfg.semantic_policies.as_ref()).into();
    r.message = format!("inspection_incomplete:{DECLARED_FILE}").into_bytes();
    r.coverage = merge_coverage_flags(&r.coverage, DECLARED_FILE);
    r.coverage_raised = true;
    r.status_code = 0;
    r.block_until = None;
}

/// The verdict that stands of two, with the marks of both.
fn stricter(a: AnalysisResult, b: AnalysisResult) -> AnalysisResult {
    let rank = |r: &AnalysisResult| {
        let action = match r.action.as_str() {
            "block" => 3,
            "challenge" => 2,
            "log" => 1,
            _ => 0,
        };
        // What was found says more than what was not looked at.
        (action, !r.coverage_raised)
    };
    let (mut win, other) = if rank(&b) > rank(&a) { (b, a) } else { (a, b) };
    win.coverage = merge_coverage_flags(&win.coverage, &other.coverage);
    for engine in other.engines_log_only {
        if !win.engines_log_only.contains(&engine) {
            win.engines_log_only.push(engine);
        }
    }
    win
}

/// The custom rules that are held against the bytes as sent: those bytes may be a compressed
/// stream, which lacks whatever a rule asks a body to have.
pub(super) fn rules_for_bytes(rules: &[CustomGuiRule]) -> Vec<CustomGuiRule> {
    rules
        .iter()
        .filter_map(|rule| {
            let mut rule = rule.clone();
            if rule.logic.eq_ignore_ascii_case("or") {
                rule.conditions.retain(|c| !asks_what_a_body_lacks(c));
            } else if rule.conditions.iter().any(asks_what_a_body_lacks) {
                return None;
            }
            (!rule.conditions.is_empty()).then_some(rule)
        })
        .collect()
}

fn asks_what_a_body_lacks(c: &RuleCondition) -> bool {
    let of_body = ["body", "body_truncated", "args", "request"].contains(&c.field.as_str())
        || ["json:", "form:", "multipart:"]
            .iter()
            .any(|p| c.field.starts_with(p));
    let negative = matches!(
        c.operator.as_str(),
        "not_equals" | "not_contains" | "not_in" | "not_cidr"
    ) != c.negate;
    let short = matches!(c.operator.as_str(), "len_lt" | "num_lt" | "num_le")
        || c.transforms.iter().any(|t| t == "length");
    of_body && (negative || short)
}
