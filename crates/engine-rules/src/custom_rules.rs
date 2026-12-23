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
    /// The condition of a rule that blocks, challenges or logs also holds for any one value of its
    /// target. Off in a stored rule, which reads its target as before this existed.
    pub each_value: bool,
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
            "each_value",
        ],
        |d, i, v| {
            match i {
                0 => json_decode::string(d, v, &mut c.field),
                1 => json_decode::string(d, v, &mut c.operator),
                2 => json_decode::string(d, v, &mut c.value),
                3 => json_decode::boolean(d, v, &mut c.negate),
                4 => json_decode::boolean(d, v, &mut c.case_sensitive),
                5 => json_decode::strings(d, v, &mut c.transforms)?,
                6 => json_decode::string(d, v, &mut c.body_scope),
                _ => json_decode::boolean(d, v, &mut c.each_value),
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
    /// The values of a header name that `headers` does not show.
    pub more_headers: Vec<(Vec<u8>, Vec<u8>)>,
    /// Truncated to 4 KiB.
    pub body: Vec<u8>,
    pub host: Vec<u8>,
    pub cookies: Vec<(Vec<u8>, Vec<u8>)>,
    /// The values of a cookie name that `cookies` does not show.
    pub more_cookies: Vec<(Vec<u8>, Vec<u8>)>,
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

    pub(crate) fn scalars_by_name(&self) -> Option<&[u8]> {
        self.parsed.as_ref().and_then(RuleBody::scalars_by_name)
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

    /// Notes a regex condition that went without its text, so that the decision is as incomplete as
    /// when the request's own regex budget runs out.
    fn miss_regex(&self) {
        if let Some(b) = &self.regex_budget {
            b.lock().unwrap_or_else(|p| p.into_inner()).miss();
        }
    }

    /// Takes `cost` from what the request may spend on matching JSON text.
    fn pays_for_json_text(&self, longer: bool, cost: usize) -> bool {
        self.body_budgets.as_ref().is_none_or(|b| {
            let mut budget = b.regex();
            let budget = if longer {
                budget.second()
            } else {
                &mut *budget
            };
            budget.take(cost as i64)
        })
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

fn is_bare_json(field: &str) -> bool {
    let (base, name) = field.split_once(':').unwrap_or((field, ""));
    name.is_empty() && base.eq_ignore_ascii_case("json")
}

/// Whether `text`, what the condition reads, has all of the values of its target in it.
fn holds_every_value(c: &RuleCondition, ctx: &RequestRuleContext, text: &[u8]) -> bool {
    if reads_json(c, ctx) {
        return match is_bare_json(&c.field) {
            true => text == &*read_text(&c.field, &c.body_scope, Members::Every, ctx),
            false => !ctx.body_repeats_a_name(),
        };
    }
    let (base, name) = c.field.split_once(':').unwrap_or((&c.field, ""));
    match base.to_ascii_lowercase().as_str() {
        "query" | "form" | "param" => true,
        // These two show one part of a name only.
        "multipart" => name != "filename" && name != "content_type",
        _ => false,
    }
}

/// Whether the field is one of the request body.
pub fn names_body(field: &str) -> bool {
    let base = field.split(':').next().unwrap_or_default().trim();
    let of_body = [
        "body",
        "body_size",
        "body_truncated",
        "files_count",
        "json",
        "form",
        "multipart",
        "param",
    ];
    of_body.iter().any(|f| base.eq_ignore_ascii_case(f))
}

fn reads_json(c: &RuleCondition, ctx: &RequestRuleContext) -> bool {
    let base = c.field.split(':').next().unwrap_or_default();
    (base.eq_ignore_ascii_case("json") || base.eq_ignore_ascii_case("param"))
        && ctx.parsed.as_ref().is_some_and(RuleBody::is_json)
}

/// Whether the conditions hold, and whether finding out read the body's JSON. They are asked in
/// the order they are written, so that each regex is paid for at its turn. Before the first one
/// that reads the body, a later condition that costs nothing may settle the rule and spare it.
pub(crate) fn conditions_hold(
    conditions: &[RuleCondition],
    or: bool,
    ctx: &RequestRuleContext,
    holds: impl Fn(&RuleCondition) -> bool,
) -> (bool, bool) {
    let free = |c: &RuleCondition| {
        !reads_json(c, ctx) && !is_regex_condition_operator(&c.operator) && !c.each_value
    };
    let mut read = false;
    for (i, c) in conditions.iter().enumerate() {
        if !read && reads_json(c, ctx) {
            if conditions[i + 1..]
                .iter()
                .any(|c| free(c) && holds(c) == or)
            {
                return (or, false);
            }
            read = true;
        }
        if holds(c) == or {
            return (or, read);
        }
    }
    (!or, read)
}

/// A condition of a rule that blocks, challenges or logs reads the text of its target as a reader
/// that keeps the last value of a repeated JSON name has it. One that says what is missing or short
/// also holds on the text with every value. With `each_value`, one that looks for something also
/// holds for any one value. An allow rule needs every text and reads no single value.
fn rule_condition(r: &CustomGuiRule, c: &RuleCondition, ctx: &RequestRuleContext) -> bool {
    if !restricts(r) {
        return evaluate_condition(c, ctx);
    }
    let matcher = Matcher::new(c, true);
    let looks = matcher.looks_for_something();
    let (any_text, _) = matcher.on_joined_texts(ctx, !looks);
    any_text || c.each_value && looks && matcher.on_a_value(ctx)
}

/// A condition as an exemption (an allow or a tuning rule) reads it: against the joined text of its
/// target, and when the body repeats a JSON name, against both readings of it.
pub fn evaluate_condition(c: &RuleCondition, ctx: &RequestRuleContext) -> bool {
    let matcher = Matcher::new(c, false);
    let holds = |ctx: &RequestRuleContext| matcher.on_joined_texts(ctx, true).1;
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

    /// Whether the condition holds on any, and on all, of the texts of its target: the one with the
    /// last value of each JSON name; for `json` without a pointer also the one with the later of two
    /// paths that share a dotted name; and, when `every`, the one with every value.
    fn on_joined_texts(&self, ctx: &RequestRuleContext, every: bool) -> (bool, bool) {
        let c = self.c;
        let text = read_text(&c.field, &c.body_scope, Members::Last, ctx);
        // Reading the value above parsed the body, if the target reads it.
        let json = reads_json(c, ctx);
        let bare = json && is_bare_json(&c.field);
        let by_name = bare.then(|| ctx.scalars_by_name()).flatten();
        let every = (every && json && (bare || ctx.body_repeats_a_name()))
            .then(|| read_text(&c.field, &c.body_scope, Members::Every, ctx))
            .filter(|every| *every != text);
        let pays = if json { Pays::Json } else { Pays::Request };
        let mut any = self.on_text(&text, pays, ctx);
        let mut all = any;
        for other in by_name.map(Cow::Borrowed).into_iter().chain(every) {
            let hit = self.on_text(&other, Pays::LongerJson, ctx);
            (any, all) = (any || hit, all && hit);
        }
        (any, all)
    }

    /// The condition against one joined text. When that of a long JSON body cannot be paid for, a
    /// rule that restricts reads the target as if nothing of the body had been read.
    fn on_text(&self, text: &[u8], pays: Pays, ctx: &RequestRuleContext) -> bool {
        self.paid(text, ctx, pays, false).unwrap_or_else(|| {
            if !(self.restricts && ctx.has_long_json()) {
                return false;
            }
            let bare = ctx.without_body();
            let text = read_text(&self.c.field, &self.c.body_scope, Members::Last, &bare);
            self.holds(&text, &bare, Pays::Request, false) == Some(true)
        })
    }

    /// [`Matcher::holds`] for text or a value of the request. A regex that a body of up to 64 KiB
    /// leaves unpaid counts against the request's own budget too: the decision is as incomplete as
    /// when any other regex goes unread, and `on_uninspected` and allow rules take it so.
    fn paid(
        &self,
        value: &[u8],
        ctx: &RequestRuleContext,
        pays: Pays,
        single: bool,
    ) -> Option<bool> {
        let held = self.holds(value, ctx, pays, single);
        if held.is_none() && !ctx.has_long_json() {
            ctx.miss_regex();
        }
        held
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

    /// The condition against each value of its target by itself.
    fn on_a_value(&self, ctx: &RequestRuleContext) -> bool {
        let c = self.c;
        let text = read_text(&c.field, &c.body_scope, Members::Last, ctx);
        // A text that holds all of the values needs no more: none of them can contain or outgrow
        // what the whole does not.
        if c.transforms.is_empty()
            && matches!(c.operator.as_str(), "contains" | "contains_word" | "len_gt")
            && holds_every_value(c, ctx, &text)
        {
            return false;
        }
        let mut held = false;
        any_value(&c.field, &c.body_scope, ctx, &mut |v| {
            // A value that is the whole text has been tested.
            if v == &text[..] {
                return false;
            }
            let out_of_budget = (ctx.body_budgets.as_ref())
                .is_some_and(|b| !b.pays_for_a_value(&c.transforms, v.len()));
            if out_of_budget {
                return true;
            }
            held = self.paid(v, ctx, Pays::Json, true) == Some(true);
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
            let long = !single && !matches!(pays, Pays::Request) && ctx.has_long_json();
            if long
                && (ctx.body_budgets.as_ref())
                    .is_some_and(|b| !b.pays_for_transforms(&self.c.transforms, sent))
            {
                return None;
            }
            let f = TRANSFORMS_HOOK
                .get()
                .expect("engine-rules: APPLY_TRANSFORMS_SAFE not installed");
            value = Cow::Owned(f(&value, &self.c.transforms));
        }
        if single && strings::trim_whitespace(&value).is_empty() {
            return Some(false);
        }
        let Some(e) = &self.regex else {
            // A wildcard that may try every place of a long JSON text is paid for like a regex.
            let work = self.operand.work_per_byte();
            if work > 0
                && !matches!(pays, Pays::Request)
                && ctx.has_long_json()
                && !ctx.pays_for_json_text(matches!(pays, Pays::LongerJson), work * value.len())
            {
                return None;
            }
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
