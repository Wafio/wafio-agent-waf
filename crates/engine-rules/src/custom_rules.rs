//! GUI and script rule types, their decoding, and the evaluation of GUI rules. Script evaluation
//! is the agent's (`script_rules.rs` of `wafio-waf-agent`).

use std::borrow::Cow;
use std::cell::RefCell;
use std::sync::{Arc, Mutex, OnceLock};

use crate::custom_rules_v2::{FormValue, ParsedBody};
use crate::json_decode::{self, DecodeTrace, JsonDecodeError, Value};
use crate::lazy_dfa::Search;
use crate::parsed_body::{Members, RuleBody, read_form_pairs};
use crate::rule_operators::{Operand, Prepared};
use crate::rule_regex::{
    RegexBudget, RuleRegexEntry, cached_rule_regex, is_regex_condition_operator,
};
use crate::rule_values::{BodyBudgets, any_value, read_text};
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

    /// The text `make` joins for a target, made once a request when the body is JSON.
    pub(crate) fn kept_text(
        &self,
        field: &str,
        body_scope: &str,
        members: Members,
        make: impl FnOnce() -> Vec<u8>,
    ) -> Cow<'_, [u8]> {
        match &self.parsed {
            Some(body) if body.is_json() => body.kept_text((field, body_scope, members), make),
            _ => Cow::Owned(make()),
        }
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

    fn pays_for_regex(&self, instructions: usize, n: usize) -> bool {
        self.regex_budget.as_ref().is_none_or(|b| {
            let mut b = b.lock().unwrap_or_else(|p| p.into_inner());
            b.charge(instructions, n)
        })
    }

    /// Whether the body is JSON that is longer than a form or multipart reader takes.
    fn has_long_json(&self) -> bool {
        self.parsed
            .as_ref()
            .is_some_and(|b| b.is_json() && b.is_large())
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
    // Some frameworks ignore data after a document and some refuse the body: a rule that restricts
    // also holds on the reading with nothing of such a body.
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
/// the text of every value, the text a repeated JSON name has with only its last value kept, and,
/// for a condition that looks for something, any single value of a JSON body. An allow rule needs
/// both texts and reads no single value.
fn rule_condition(r: &CustomGuiRule, c: &RuleCondition, ctx: &RequestRuleContext) -> bool {
    if !restricts(r) {
        return evaluate_condition(c, ctx);
    }
    let matcher = Matcher::new(c, true);
    let (every, last) = matcher.on_joined_texts(ctx);
    every || last == Some(true) || matcher.on_a_value(ctx)
}

/// A condition as an exemption (an allow or a tuning rule) reads it: against the joined text of its
/// target, and when the body repeats a JSON name, against both readings of it.
pub fn evaluate_condition(c: &RuleCondition, ctx: &RequestRuleContext) -> bool {
    let matcher = Matcher::new(c, false);
    let holds = |ctx: &RequestRuleContext| {
        let (every, last) = matcher.on_joined_texts(ctx);
        every && last != Some(false)
    };
    let held = holds(ctx);
    // An exemption also reads a body with data after its document as empty, and that reading rules.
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
}

/// A condition ready to be held against values.
struct Matcher<'a> {
    c: &'a RuleCondition,
    regex: Option<RuleRegexEntry>,
    operand: Cow<'a, Operand>,
    /// The regex search of JSON text, kept from value to value.
    search: RefCell<Option<Search>>,
    /// The condition is of a rule that blocks, challenges or logs.
    restricts: bool,
}

impl<'a> Matcher<'a> {
    fn new(c: &'a RuleCondition, restricts: bool) -> Matcher<'a> {
        Matcher {
            c,
            regex: is_regex_condition_operator(&c.operator).then(|| cached_rule_regex(&c.value)),
            operand: c.operand(),
            search: RefCell::default(),
            restricts,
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
            return (self.on_text(&every, Members::Every, pays, ctx), None);
        }
        let last = read_text(&c.field, &c.body_scope, Members::Last, ctx);
        (
            self.on_text(&every, Members::Every, Pays::LongerJson, ctx),
            Some(self.on_text(&last, Members::Last, Pays::Json, ctx)),
        )
    }

    /// The condition against one joined text. When that of a long JSON body cannot be paid for, a
    /// rule that restricts reads the target as if nothing of the body had been read.
    fn on_text(&self, text: &[u8], members: Members, pays: Pays, ctx: &RequestRuleContext) -> bool {
        self.holds(text, ctx, pays, false).unwrap_or_else(|| {
            if !(self.restricts && ctx.has_long_json()) {
                return false;
            }
            let bare = ctx.without_body();
            let text = read_text(&self.c.field, &self.c.body_scope, members, &bare);
            self.holds(&text, &bare, Pays::Request, false) == Some(true)
        })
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

    /// The condition against each value of a JSON body by itself. A target outside a JSON body has
    /// its joined text only.
    fn on_a_value(&self, ctx: &RequestRuleContext) -> bool {
        let c = self.c;
        // The joined text holds all of the values: none of them can contain or outgrow what the
        // whole does not.
        let implied = c.transforms.is_empty()
            && matches!(c.operator.as_str(), "contains" | "contains_word" | "len_gt");
        if implied || !self.looks_for_something() || !reads_json(c, ctx) {
            return false;
        }
        let joined = read_text(&c.field, &c.body_scope, Members::Every, ctx);
        let mut held = false;
        any_value(&c.field, &c.body_scope, ctx, &mut |v| {
            // A value that is the whole text has been tested.
            if v == &joined[..] {
                return false;
            }
            let out_of_budget = (ctx.body_budgets.as_ref())
                .is_some_and(|b| !b.pays_for_a_value(&c.transforms, v.len()));
            if out_of_budget {
                return true;
            }
            held = self.holds(v, ctx, Pays::Json, true) == Some(true);
            held
        });
        held
    }

    /// Whether the condition holds for `value`, or None when its regex cannot be paid for from the
    /// budget of JSON text. `single` marks one value of several: a blank one never holds.
    fn holds(
        &self,
        value: &[u8],
        ctx: &RequestRuleContext,
        pays: Pays,
        single: bool,
    ) -> Option<bool> {
        let sent = value.len();
        let mut value = Cow::Borrowed(value);
        if !self.c.transforms.is_empty() {
            let f = TRANSFORMS_HOOK
                .get()
                .expect("engine-rules: APPLY_TRANSFORMS_SAFE not installed");
            value = Cow::Owned(f(&value, &self.c.transforms));
        }
        if single && strings::trim_whitespace(&value).is_empty() {
            return Some(false);
        }
        let Some(e) = &self.regex else {
            return Some(self.operand.holds(&value) != self.c.negate);
        };
        let Some(re) = &e.regex else {
            return Some(false);
        };
        // A transform that shortens the text still read all of it.
        let read = value.len().max(sent);
        let longer = match pays {
            Pays::Request => {
                let hit = ctx.pays_for_regex(e.instruction_count, read)
                    && re.is_match(&value) != self.c.negate;
                return Some(hit);
            }
            Pays::Json => false,
            Pays::LongerJson => true,
        };
        let Some(budgets) = &ctx.body_budgets else {
            return Some(re.is_match(&value) != self.c.negate);
        };
        let mut budget = budgets.regex();
        let budget = if longer {
            budget.second()
        } else {
            &mut *budget
        };
        let mut search = self.search.borrow_mut();
        let found = e.matches_json_text(re, &mut search, &value, read, budget);
        found.map(|hit| hit != self.c.negate)
    }
}

pub const COVERAGE_FLAG_REGEX_BUDGET: &str = "regex_budget";
/// A rule read the body and did not see all of it.
pub const COVERAGE_FLAG_RULE_BODY_UNREAD: &str = "rule_body_unread";
/// A rule did not test every value of its target.
pub const COVERAGE_FLAG_RULE_VALUE_LIMIT: &str = "rule_value_limit";
