//! GUI rule types, decoding and evaluation, the script-rule result types. Script evaluation
//! itself is the agent's (`script_rules.rs` of `wafio-waf-agent`).

use std::borrow::Cow;
use std::sync::{Arc, Mutex, OnceLock};

use crate::custom_rules_v2::{FormValue, ParsedBody};
use crate::json_decode::{self, DecodeTrace, JsonDecodeError, Value};
use crate::parsed_body::{Members, RuleBody, read_form_pairs};
use crate::rule_operators::{Operand, Prepared};
use crate::rule_regex::{
    RegexBudget, RuleRegexEntry, cached_rule_regex, is_regex_condition_operator,
};
use crate::rule_values::{BodyBudgets, any_value, leaves_values_out, read_text};
use wafio_bytetext::strings;

/// One condition of a GUI rule.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct RuleCondition {
    pub field: String,
    pub operator: String,
    pub value: String,
    pub negate: bool,
    pub case_sensitive: bool,
    pub transforms: Vec<String>,
    pub body_scope: String,
    pub prepared: Prepared,
}

/// A visual condition rule evaluated pre-semantic.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CustomGuiRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub priority: i64,
    pub created_at: i64,
    pub logic: String,
    pub conditions: Vec<RuleCondition>,
    pub action: String,
}

/// A script rule; the agent compiles its source and runs it.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct CustomScriptRule {
    pub id: String,
    pub name: String,
    pub enabled: bool,
    pub priority: i64,
    pub created_at: i64,
    pub script: String,
}

pub fn decode_rule_condition(
    d: &mut DecodeTrace,
    v: &Value,
    c: &mut RuleCondition,
) -> Result<(), JsonDecodeError> {
    json_decode::object(
        d,
        v,
        "engine.RuleCondition",
        "RuleCondition",
        &[
            "field",
            "operator",
            "value",
            "negate",
            "case_sensitive",
            "transforms",
            "body_scope",
        ],
        |d, i, v| {
            match i {
                0 => json_decode::string(d, v, &mut c.field),
                1 => json_decode::string(d, v, &mut c.operator),
                2 => json_decode::string(d, v, &mut c.value),
                3 => json_decode::boolean(d, v, &mut c.negate),
                4 => json_decode::boolean(d, v, &mut c.case_sensitive),
                5 => json_decode::strings(d, v, &mut c.transforms)?,
                _ => json_decode::string(d, v, &mut c.body_scope),
            }
            Ok(())
        },
    )
}

pub fn decode_custom_gui_rule(
    d: &mut DecodeTrace,
    v: &Value,
    r: &mut CustomGuiRule,
) -> Result<(), JsonDecodeError> {
    json_decode::object(
        d,
        v,
        "engine.CustomGUIRule",
        "CustomGUIRule",
        &[
            "id",
            "name",
            "enabled",
            "priority",
            "created_at",
            "logic",
            "conditions",
            "action",
        ],
        |d, i, v| {
            match i {
                0 => json_decode::string(d, v, &mut r.id),
                1 => json_decode::string(d, v, &mut r.name),
                2 => json_decode::boolean(d, v, &mut r.enabled),
                3 => json_decode::int(d, v, &mut r.priority),
                4 => json_decode::int_as(d, v, &mut r.created_at, "int64"),
                5 => json_decode::string(d, v, &mut r.logic),
                6 => json_decode::slice(
                    d,
                    v,
                    &mut r.conditions,
                    "[]engine.RuleCondition",
                    decode_rule_condition,
                )?,
                _ => json_decode::string(d, v, &mut r.action),
            }
            Ok(())
        },
    )
}

pub fn decode_custom_script_rule(
    d: &mut DecodeTrace,
    v: &Value,
    r: &mut CustomScriptRule,
) -> Result<(), JsonDecodeError> {
    json_decode::object(
        d,
        v,
        "engine.CustomScriptRule",
        "CustomScriptRule",
        &["id", "name", "enabled", "priority", "created_at", "script"],
        |d, i, v| {
            match i {
                0 => json_decode::string(d, v, &mut r.id),
                1 => json_decode::string(d, v, &mut r.name),
                2 => json_decode::boolean(d, v, &mut r.enabled),
                3 => json_decode::int(d, v, &mut r.priority),
                4 => json_decode::int_as(d, v, &mut r.created_at, "int64"),
                _ => json_decode::string(d, v, &mut r.script),
            }
            Ok(())
        },
    )
}

/// Request + decision context for rule evaluation. Request data are byte strings.
#[derive(Clone, Debug, Default)]
pub struct RequestRuleContext {
    pub method: Vec<u8>,
    pub path: Vec<u8>,
    pub query: Vec<u8>,
    pub ip: Vec<u8>,
    pub country: Vec<u8>,
    pub ua: Vec<u8>,
    /// One entry per name; among equal-fold duplicates the first entry wins.
    pub headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// Truncated to 4 KiB.
    pub body: Vec<u8>,
    pub host: Vec<u8>,
    pub cookies: Vec<(Vec<u8>, Vec<u8>)>,
    /// Values a name has beyond the one in `headers` and `cookies`. Only rules that restrict read them.
    pub other_headers: Vec<(Vec<u8>, Vec<u8>)>,
    pub other_cookies: Vec<(Vec<u8>, Vec<u8>)>,
    pub uri: Vec<u8>,
    pub path_extension: Vec<u8>,
    pub body_size: i64,
    pub body_truncated: bool,
    /// The request body, parsed by the first condition or script that reads it.
    pub parsed: Option<RuleBody>,
    /// Regex work over text that is not from a JSON body. Shared by both path readings (copies share
    /// the pointer). None = unlimited.
    pub regex_budget: Option<Arc<Mutex<RegexBudget>>>,
    /// None = unlimited.
    pub body_budgets: Option<Arc<BodyBudgets>>,
    /// `query` as pairs, split by the first condition that reads one.
    pub query_pairs: Arc<OnceLock<Vec<FormValue>>>,
    pub score: f64,
    pub action: String,
    pub detected: Vec<String>,
}

impl RequestRuleContext {
    /// The parsed body, parsed now if no rule has read it yet.
    pub fn parsed_body(&self) -> Option<&ParsedBody> {
        self.parsed.as_ref().map(RuleBody::get)
    }

    /// The parsed body for a reader of its JSON. None, and nothing parsed, when its type is not JSON.
    pub fn json_body(&self) -> Option<&ParsedBody> {
        self.parsed.as_ref().and_then(RuleBody::json)
    }

    pub(crate) fn all_json_scalars(&self, members: Members) -> &[u8] {
        self.parsed.as_ref().map_or(&[], |b| b.all_scalars(members))
    }

    pub(crate) fn body_repeats_a_name(&self) -> bool {
        (self.parsed.as_ref()).is_some_and(|b| b.is_parsed() && b.get().repeats)
    }

    /// Whether a rule or script found data after the body's JSON document.
    pub fn has_trailing_data(&self) -> bool {
        self.parsed
            .as_ref()
            .is_some_and(RuleBody::has_trailing_data)
    }

    /// The request as it reads when nothing of its body does.
    pub fn without_body(&self) -> RequestRuleContext {
        RequestRuleContext {
            parsed: None,
            ..self.clone()
        }
    }

    pub fn query_pairs(&self) -> &[FormValue] {
        self.query_pairs
            .get_or_init(|| read_form_pairs(&self.query))
    }

    fn pays_for_regex(&self, pays: Pays, instructions: usize, n: usize) -> bool {
        match pays {
            Pays::Request => self.regex_budget.as_ref().is_none_or(|b| {
                let mut b = b.lock().unwrap_or_else(|p| p.into_inner());
                b.charge(instructions, n)
            }),
            Pays::Json => {
                (self.body_budgets.as_ref()).is_none_or(|b| b.regex().charge(instructions, n))
            }
            Pays::LongerJson => (self.body_budgets.as_ref())
                .is_none_or(|b| b.regex().second().charge(instructions, n)),
            Pays::Nothing => true,
        }
    }

    /// Whether some regex condition on text of this kind went unread.
    fn regex_spent(&self, json: bool) -> bool {
        if json {
            (self.body_budgets.as_ref()).is_some_and(|b| b.regex().exhausted())
        } else {
            self.regex_budget
                .as_ref()
                .is_some_and(|b| b.lock().unwrap_or_else(|p| p.into_inner()).exhausted())
        }
    }
}

/// Stable rule order: priority asc, created_at asc, id asc (stable sort of a copy).
pub fn sorted_by_priority<T: Clone>(rules: &[T], key: impl Fn(&T) -> (i64, i64, String)) -> Vec<T> {
    let mut v = rules.to_vec();
    v.sort_by_key(|r| key(r));
    v
}

/// Transform hook: engine-core owns the transforms (`apply_known_transforms`); the crate that
/// wires the pipeline installs it once. Without it a condition with transforms panics
/// rather than silently comparing the untransformed value.
pub static TRANSFORMS_HOOK: OnceLock<TransformsFn> = OnceLock::new();

/// Signature of `apply_known_transforms`.
pub type TransformsFn = fn(&[u8], &[String]) -> Vec<u8>;

/// The first matching enabled rule (action, id).
pub fn evaluate_gui_rules(rules: &[CustomGuiRule], ctx: &RequestRuleContext) -> (String, String) {
    for r in sorted_by_priority(rules, |r| (r.priority, r.created_at, r.id.clone())) {
        if r.enabled && gui_rule_matches(&r, ctx) {
            return (r.action.clone(), r.id.clone());
        }
    }
    (String::new(), String::new())
}

pub fn gui_rule_matches(r: &CustomGuiRule, ctx: &RequestRuleContext) -> bool {
    gui_rule_match(r, ctx).is_some()
}

/// `Some` when the rule matches, saying whether it read the body's JSON to find out.
pub(crate) fn gui_rule_match(r: &CustomGuiRule, ctx: &RequestRuleContext) -> Option<bool> {
    let holds = |ctx: &RequestRuleContext| gui_conditions(r, ctx, |c| rule_condition(r, c, ctx));
    let (mut hit, read) = holds(ctx);
    // A body with data after its document was read as empty before: a rule that restricts holds on
    // that reading too.
    if !hit && read && restricts(r) && ctx.has_trailing_data() {
        hit = holds(&ctx.without_body()).0;
    }
    hit.then_some(read)
}

/// Whether `r` matches for the script that runs. A condition that says what a value is not must
/// hold for the path that was asked for too: a rule for "every path but /admin/" leaves `/admin/`
/// open whatever its script is called.
pub(crate) fn gui_rule_matches_script(
    r: &CustomGuiRule,
    asked: &RequestRuleContext,
    script: &RequestRuleContext,
) -> bool {
    let holds = |asked: &RequestRuleContext, script: &RequestRuleContext| {
        gui_conditions(r, script, |c| {
            rule_condition(r, c, script) && (!says_not(c) || rule_condition(r, c, asked))
        })
    };
    let (hit, read) = holds(asked, script);
    hit || read
        && restricts(r)
        && script.has_trailing_data()
        && holds(&asked.without_body(), &script.without_body()).0
}

fn says_not(c: &RuleCondition) -> bool {
    let not = matches!(
        c.operator.as_str(),
        "not_equals" | "not_contains" | "not_in" | "not_cidr"
    );
    not != c.negate
}

fn restricts(r: &CustomGuiRule) -> bool {
    let action = strings::trim_whitespace(r.action.as_bytes());
    [&b"block"[..], b"challenge", b"log"]
        .iter()
        .any(|a| action.eq_ignore_ascii_case(a))
}

fn gui_conditions(
    r: &CustomGuiRule,
    ctx: &RequestRuleContext,
    holds: impl Fn(&RuleCondition) -> bool,
) -> (bool, bool) {
    if r.conditions.is_empty() {
        return (false, false);
    }
    let or = strings::to_lowercase(r.logic.as_bytes()) == b"or";
    conditions_hold(&r.conditions, or, ctx, holds)
}

fn reads_json(c: &RuleCondition, ctx: &RequestRuleContext) -> bool {
    let base = c.field.split(':').next().unwrap_or_default();
    (base.eq_ignore_ascii_case("json") || base.eq_ignore_ascii_case("param"))
        && ctx.parsed.as_ref().is_some_and(RuleBody::is_json)
}

/// Whether the conditions hold, and whether finding out read the body's JSON. The conditions that
/// read it are asked last, so that a rule its other conditions settle leaves the body alone.
pub(crate) fn conditions_hold(
    conditions: &[RuleCondition],
    or: bool,
    ctx: &RequestRuleContext,
    holds: impl Fn(&RuleCondition) -> bool,
) -> (bool, bool) {
    let mut read = false;
    for of_json in [false, true] {
        for c in conditions.iter().filter(|c| reads_json(c, ctx) == of_json) {
            read |= of_json;
            if holds(c) == or {
                return (or, read);
            }
        }
    }
    (!or, read)
}

/// A rule that blocks, challenges or logs holds a condition when any reading of its target does:
/// the text of every value, the text a repeated JSON name had when only its last value was kept, and,
/// for a condition that looks for something, any single value. An allow rule needs both texts and
/// reads no single value.
fn rule_condition(r: &CustomGuiRule, c: &RuleCondition, ctx: &RequestRuleContext) -> bool {
    if !restricts(r) {
        return evaluate_condition(c, ctx);
    }
    let matcher = Matcher::new(c);
    let (every, last) = matcher.on_joined_texts(ctx);
    every || last == Some(true) || matcher.on_a_value(ctx)
}

/// A condition as an exemption (an allow or a tuning rule) reads it: against the joined text of its
/// target, and when the body repeats a JSON name, against both readings of it.
pub fn evaluate_condition(c: &RuleCondition, ctx: &RequestRuleContext) -> bool {
    let matcher = Matcher::new(c);
    let holds = |ctx: &RequestRuleContext| {
        let (every, last) = matcher.on_joined_texts(ctx);
        every && last != Some(false)
    };
    let held = holds(ctx);
    // An exemption reads a body with data after its document as empty, as before it was read.
    if reads_json(c, ctx) && ctx.has_trailing_data() {
        return holds(&ctx.without_body());
    }
    held
}

/// What a regex over a value is paid from.
#[derive(Clone, Copy)]
enum Pays {
    /// Text that is not from a JSON body.
    Request,
    Json,
    /// The longer reading of a repeated JSON name.
    LongerJson,
    /// The value is inside a text that was paid for.
    Nothing,
}

/// A condition ready to be held against values.
struct Matcher<'a> {
    c: &'a RuleCondition,
    /// A clone of a compiled pattern has its own match cache, so one serves all the values.
    regex: Option<RuleRegexEntry>,
    operand: Cow<'a, Operand>,
}

impl<'a> Matcher<'a> {
    fn new(c: &'a RuleCondition) -> Matcher<'a> {
        Matcher {
            c,
            regex: is_regex_condition_operator(&c.operator).then(|| cached_rule_regex(&c.value)),
            operand: c.operand(),
        }
    }

    /// The condition against the joined text of its target and, when that reads a body with a
    /// repeated JSON name, against the text with only the last value of each.
    fn on_joined_texts(&self, ctx: &RequestRuleContext) -> (bool, Option<bool>) {
        let c = self.c;
        let every = read_text(&c.field, &c.body_scope, Members::Every, ctx);
        // Reading the value above parsed the body, if the target reads it.
        let json = reads_json(c, ctx);
        let pays = if json { Pays::Json } else { Pays::Request };
        if !(json && ctx.body_repeats_a_name()) {
            return (self.holds(&every, ctx, pays, false), None);
        }
        let last = read_text(&c.field, &c.body_scope, Members::Last, ctx);
        (
            self.holds(&every, ctx, Pays::LongerJson, false),
            Some(self.holds(&last, ctx, Pays::Json, false)),
        )
    }

    /// Whether the condition asks what is in its target. One that says what is missing or short
    /// would hold for most targets with two values, so it reads the joined text only.
    fn looks_for_something(&self) -> bool {
        !self.c.negate
            // The length of one value says how short it is.
            && !self.c.transforms.iter().any(|t| t == "length")
            && matches!(
                self.c.operator.as_str(),
                "contains"
                    | "starts_with"
                    | "ends_with"
                    | "equals"
                    | "matches"
                    | "regex"
                    | "wildcard"
                    | "contains_word"
                    | "cidr"
                    | "in"
                    | "len_gt"
                    | "num_gt"
                    | "num_ge"
                    | "num_lt"
                    | "num_le"
            )
    }

    /// The condition against each value of a target that has more than one.
    fn on_a_value(&self, ctx: &RequestRuleContext) -> bool {
        let c = self.c;
        // Such a target shows only some of its values, so each one is news and pays its own way.
        let partial = leaves_values_out(&c.field);
        // The joined text of another target holds all of its values: none of them can contain or
        // outgrow what the whole does not, and their regex work is paid for with it.
        let implied = c.transforms.is_empty()
            && matches!(c.operator.as_str(), "contains" | "contains_word" | "len_gt");
        let unpaid = self.regex.is_some() && !partial && ctx.regex_spent(reads_json(c, ctx));
        if !self.looks_for_something() || !partial && (implied || unpaid) {
            return false;
        }
        // With one value and nothing left out, the joined text is that value. Not so under a JSON
        // pointer: a container has its member names or positions in the joined text too.
        let under_pointer = c
            .field
            .split_once(':')
            .is_some_and(|(base, name)| base.eq_ignore_ascii_case("json") && !name.is_empty());
        let mut seen = usize::from(partial || under_pointer);
        if !any_value(&c.field, &c.body_scope, ctx, &mut |_| {
            seen += 1;
            seen > 1
        }) {
            return false;
        }
        let pays = if partial {
            Pays::Request
        } else {
            Pays::Nothing
        };
        let mut held = false;
        any_value(&c.field, &c.body_scope, ctx, &mut |v| {
            // Header and cookie values are few; a body can hold a great many.
            let out_of_budget = !partial
                && (ctx.body_budgets.as_ref())
                    .is_some_and(|b| !b.pays_for_a_value(&c.transforms, v.len()));
            if out_of_budget {
                return true;
            }
            held = self.holds(v, ctx, pays, true);
            held
        });
        held
    }

    /// `single` marks one value of several: one with nothing left after the transforms never holds.
    fn holds(&self, value: &[u8], ctx: &RequestRuleContext, pays: Pays, single: bool) -> bool {
        let sent = value.len();
        let mut value = Cow::Borrowed(value);
        if !self.c.transforms.is_empty() {
            let f = TRANSFORMS_HOOK
                .get()
                .expect("engine-rules: APPLY_TRANSFORMS_SAFE not installed");
            value = Cow::Owned(f(&value, &self.c.transforms));
        }
        if single && value.is_empty() {
            return false;
        }
        if let Some(e) = &self.regex {
            let Some(re) = &e.regex else { return false };
            // A transform that shortens the text still read all of it.
            if !ctx.pays_for_regex(pays, e.instruction_count, value.len().max(sent)) {
                return false;
            }
            return re.is_match(&value) != self.c.negate;
        }
        self.operand.holds(&value) != self.c.negate
    }
}

pub const COVERAGE_FLAG_SCRIPT_TIMEOUT: &str = "script_timeout";
pub const COVERAGE_FLAG_SCRIPT_ERROR: &str = "script_error";
pub const COVERAGE_FLAG_REGEX_BUDGET: &str = "regex_budget";
/// A rule read the body and did not see all of it.
pub const COVERAGE_FLAG_RULE_BODY_UNREAD: &str = "rule_body_unread";
/// A rule did not test every value of its target.
pub const COVERAGE_FLAG_RULE_VALUE_LIMIT: &str = "rule_value_limit";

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
/// unless the reading of the document restricts more. What did not finish on the document only
/// logs.
pub fn merge_script_readings(empty: ScriptResult, document: ScriptResult) -> ScriptResult {
    let rank = |action: &str| match action {
        "block" => 3,
        "challenge" => 2,
        "log" => 1,
        _ => 0,
    };
    let mut out = empty;
    if rank(&document.action) > rank(&out.action) {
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
