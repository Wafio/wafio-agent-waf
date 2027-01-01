//! What the script rules of a request came to, and how two readings of it merge.

pub const COVERAGE_FLAG_SCRIPT_TIMEOUT: &str = "script_timeout";
pub const COVERAGE_FLAG_SCRIPT_ERROR: &str = "script_error";

/// The outcome of a request's script rules.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScriptResult {
    pub action: String,
    pub rule_id: String,
    pub incomplete: bool,
    pub incomplete_rule: String,
    pub incomplete_reason: String,
    pub content_incomplete: bool,
    pub coverage: String,
}

pub fn is_script_load_reason(reason: &str) -> bool {
    matches!(reason, "timeout" | "budget" | "busy" | "canceled")
}

impl ScriptResult {
    pub fn record_incomplete(&mut self, rule_id: &str, reason: &str) {
        if !self.incomplete {
            self.incomplete = true;
            self.incomplete_rule = rule_id.into();
            self.incomplete_reason = reason.into();
        }
        if !is_script_load_reason(reason) {
            self.content_incomplete = true;
        }
        self.merge_coverage(if reason == "error" {
            COVERAGE_FLAG_SCRIPT_ERROR
        } else {
            COVERAGE_FLAG_SCRIPT_TIMEOUT
        });
    }

    pub fn merge_coverage(&mut self, flags: &str) {
        for f in flags.split(',') {
            if f.is_empty() || self.coverage.split(',').any(|x| x == f) {
                continue;
            }
            if !self.coverage.is_empty() {
                self.coverage.push(',');
            }
            self.coverage.push_str(f);
        }
    }
}

/// The outcome for a body with data after its document: `empty`, read with nothing of the body,
/// unless the reading of the document restricts more. An allow needs both readings. What did not
/// finish on the document only logs.
pub fn merge_script_readings(empty: ScriptResult, document: ScriptResult) -> ScriptResult {
    let rank = |action: &str| match action {
        "block" => 3,
        "challenge" => 2,
        "log" => 1,
        _ => 0,
    };
    let mut out = empty;
    if rank(&document.action) > rank(&out.action)
        || (out.action == "allow" && document.action != "allow")
    {
        out.action = document.action;
        out.rule_id = document.rule_id;
    }
    if document.incomplete && !out.incomplete {
        out.incomplete = true;
        out.incomplete_rule = document.incomplete_rule;
        out.incomplete_reason = document.incomplete_reason;
    }
    out.merge_coverage(&document.coverage);
    if out.incomplete && out.action == "allow" {
        out.action.clear();
        out.rule_id.clear();
    }
    out
}

pub fn merge_script_results(
    rp: &crate::forwarded_path::RequestPathReadings,
    primary: &ScriptResult,
    alternate: &ScriptResult,
) -> ScriptResult {
    let mut out = ScriptResult::default();
    (out.action, out.rule_id) = crate::path_rules::merge_script_actions(
        rp,
        &primary.action,
        &primary.rule_id,
        &alternate.action,
        &alternate.rule_id,
    );
    for r in [primary, alternate] {
        if r.incomplete && !out.incomplete {
            out.incomplete = true;
            out.incomplete_rule = r.incomplete_rule.clone();
            out.incomplete_reason = r.incomplete_reason.clone();
        }
        out.content_incomplete |= r.content_incomplete;
        out.merge_coverage(&r.coverage);
    }
    if out.incomplete && out.action == "allow" {
        out.action.clear();
        out.rule_id.clear();
    }
    out
}
