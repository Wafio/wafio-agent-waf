//! GUI and script rule types, their decoding, and the evaluation of GUI rules. Script evaluation
//! is the agent's (`script_rules.rs` of `wafio-waf-agent`).

use std::borrow::Cow;
use std::cell::{Cell, RefCell};
use std::sync::{Arc, Mutex, OnceLock};

use crate::custom_rules_v2::{FormValue, ParsedBody, TuningRule};
use crate::custom_rules_validate::{
    ALLOWED_CONDITION_OPERATORS, ALLOWED_TRANSFORMS, CONDITION_FIELD_SPECS,
};
use crate::json_decode::{self, DecodeTrace, JsonDecodeError, Value};
use crate::lazy_dfa::Search;
use crate::parsed_body::{Members, RuleBody, read_form_pairs};
use crate::rule_operators::{Operand, Prepared};
use crate::rule_regex::{
    RegexBudget, RuleRegexEntry, cached_rule_regex, is_regex_condition_operator,
};
use crate::rule_values::{BodyBudgets, Transformed, any_value, other_header_lines, read_text};
use wafio_bytetext::strings;
use wafio_domain::text_helpers::{same_header, trim_whitespace_str};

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

/// What conditions name that is not known, one line for each. Operators and transforms are matched as written: such
/// an operator never holds (a negated one always does) and such a transform is skipped. Such a field reads as empty.
/// A line says what to write where only letter case or spaces around the name are wrong.
pub fn misspelled_names(conditions: &[RuleCondition]) -> Vec<String> {
    let meant = |name: &str, known: &[&str]| {
        let name = trim_whitespace_str(name).to_ascii_lowercase();
        match known.contains(&name.as_str()) {
            true => format!("write {name:?}"),
            false => "change it in the rule".to_string(),
        }
    };
    let mut out = Vec::new();
    for c in conditions {
        if !reads_field(&c.field) {
            let base = c.field.split(':').next().unwrap_or_default();
            let (what, so) = match base.eq_ignore_ascii_case("json") {
                true => ("reads as empty", "a JSON pointer starts with \"/\""),
                false => ("is unknown and reads as empty", "change it in the rule"),
            };
            out.push(format!(
                "field {:?} {what}, so the condition does not depend on the request: {so}",
                c.field
            ));
        }
        if !ALLOWED_CONDITION_OPERATORS.contains(&c.operator.as_str()) {
            let so = if c.negate {
                "the negated condition always holds"
            } else {
                "the condition never holds"
            };
            out.push(format!(
                "operator {:?} is unknown, so {so}: {}",
                c.operator,
                meant(&c.operator, &ALLOWED_CONDITION_OPERATORS)
            ));
        }
        for transform in &c.transforms {
            if !ALLOWED_TRANSFORMS.contains(&transform.as_str()) {
                out.push(format!(
                    "transform {transform:?} is unknown and skipped: {}",
                    meant(transform, &ALLOWED_TRANSFORMS)
                ));
            }
        }
    }
    out
}

/// Whether a condition has something to read for this field name. The part before a colon counts in any letter case,
/// and nothing is trimmed.
fn reads_field(field: &str) -> bool {
    let (base, name) = match field.split_once(':') {
        Some((base, name)) => (base, Some(name)),
        None => (field, None),
    };
    match base.to_ascii_lowercase().as_str() {
        "header" | "cookie" | "form" | "multipart" | "param" => name.is_some_and(|n| !n.is_empty()),
        "query" => name.is_none_or(|n| !n.is_empty()),
        "json" => name.is_none_or(|n| n.is_empty() || n.starts_with('/')),
        base => CONDITION_FIELD_SPECS
            .iter()
            .any(|f| f.name.split(':').next() == Some(base)),
    }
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

/// Header values by lower-cased name, as `headers` and `more_headers` hold them.
pub type HeaderValues = Vec<(Vec<u8>, Vec<u8>)>;

/// The other ways to read a request: with the trailer lines of its body, and with a multipart body as the
/// strict reader alone has it.
#[derive(Debug, Default)]
pub struct RequestViews {
    trailers: OnceLock<Option<Box<RequestRuleContext>>>,
    strict: OnceLock<Option<Box<RequestRuleContext>>>,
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
    /// `headers` and `more_headers` with the trailer lines of the body in them; None without any.
    /// Those two hold the header lines only, which are all the application gets.
    pub trailed: Option<Arc<(HeaderValues, HeaderValues)>>,
    /// The other ways the custom rules read this request, each made once for all of them. A copy that
    /// changes what a rule reads starts with its own.
    pub views: Arc<RequestViews>,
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
    /// The results of transforms over long texts, shared by every rule.
    pub transformed: Arc<Transformed>,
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
            views: Arc::default(),
            ..self.clone()
        }
    }

    /// The request as it reads with the trailer lines of its body; None when it has none.
    pub fn with_trailers(&self) -> Option<RequestRuleContext> {
        let (headers, more_headers) = self.trailed.as_deref()?;
        Some(RequestRuleContext {
            headers: headers.clone(),
            more_headers: more_headers.clone(),
            trailed: None,
            views: Arc::default(),
            ..self.clone()
        })
    }

    /// [`RequestRuleContext::with_trailers`], made for the first rule that asks and read by the
    /// others: a copy for each rule would cost as much as the request is large.
    fn shared_trailer_view(&self) -> Option<&RequestRuleContext> {
        self.views
            .trailers
            .get_or_init(|| self.with_trailers().map(Box::new))
            .as_deref()
    }

    /// [`RequestRuleContext::strict_reading`], made once as well.
    fn shared_strict_view(&self) -> Option<&RequestRuleContext> {
        self.views
            .strict
            .get_or_init(|| self.strict_reading().map(Box::new))
            .as_deref()
    }

    /// The request with its multipart body as the strict reader alone has it; None when its readers agree.
    pub fn strict_reading(&self) -> Option<RequestRuleContext> {
        let parsed = self.parsed.as_ref()?.strict()?;
        Some(RequestRuleContext {
            parsed: Some(parsed),
            views: Arc::default(),
            ..self.clone()
        })
    }

    /// Whether the body has been parsed, so that asking for another reading of it costs no parse.
    pub fn has_read_body(&self) -> bool {
        self.parsed.as_ref().is_some_and(RuleBody::is_parsed)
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
    fn pays_for_json_text(&self, pays: Pays, again: bool, cost: usize) -> bool {
        self.body_budgets.as_ref().is_none_or(|b| {
            let mut budget = b.regex();
            pays.from(&mut budget, again).take(cost as i64)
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

/// Transform hook: engine-core owns the transforms (`transform_readings`); the crate that
/// wires the pipeline installs it once. Without it a condition with transforms panics
/// rather than silently comparing the untransformed value.
pub static TRANSFORMS_HOOK: OnceLock<TransformsFn> = OnceLock::new();

/// Signature of `transform_readings`: what the named transform makes of a text, and what it made in earlier releases
/// where that is another text.
pub type TransformsFn = for<'a> fn(&'a [u8], &str) -> (Cow<'a, [u8]>, Option<Cow<'a, [u8]>>);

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
    // The new reading of a value makes a condition of a rule that restricts hold, and one of an exemption not. Under
    // OR for the first and AND for the other that ends the rule; otherwise it goes on to further conditions.
    let restricts = restricts(r);
    let goes_on = r.conditions.len() > 1 && is_or(r) != restricts;
    let (hit, read) = hold_in_runs(restricts, goes_on, |run| {
        let holds =
            |ctx: &RequestRuleContext| gui_conditions(r, ctx, |c| rule_condition(r, c, ctx, run));
        let (mut hit, read) = holds(ctx);
        // Some frameworks ignore data after a document and some refuse the body: a rule that restricts
        // also holds on the reading with nothing of such a body.
        if !hit && read && restricts && ctx.has_trailing_data() {
            hit = holds(&ctx.without_body()).0;
        }
        (hit, read)
    });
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
    let restricts = restricts(r);
    // A condition that restricts may be asked twice here, so the rule can always go on past one.
    let goes_on = restricts || r.conditions.len() > 1;
    hold_in_runs(restricts, goes_on, |run| {
        let holds = |asked: &RequestRuleContext, script: &RequestRuleContext| {
            gui_conditions(r, script, |c| {
                rule_condition(r, c, script, run)
                    && (!says_not(c) || rule_condition(r, c, asked, run))
            })
        };
        let (hit, read) = holds(asked, script);
        let hit = hit
            || read
                && restricts
                && script.has_trailing_data()
                && holds(&asked.without_body(), &script.without_body()).0;
        (hit, read)
    })
    .0
}

/// How a run over the conditions of a rule reads a text that transforms read in two ways. What earlier releases did not
/// read is paid from second budgets, so that what they tested is paid for as they paid for it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Reading {
    /// Both readings of each text.
    Both,
    /// As earlier releases read it.
    Earlier,
    /// Both readings after a run as earlier releases read, all paid from the second budgets.
    Again,
}

/// One run over the conditions of a rule.
pub(crate) struct Run {
    reading: Reading,
    /// A text of this run read differently in the two ways.
    differs: Cell<bool>,
}

impl Run {
    fn new(reading: Reading) -> Run {
        Run {
            reading,
            differs: Cell::new(false),
        }
    }
}

/// Whether the rule holds by `run`, and whether finding out read the body's JSON. One run reads both ways. A rule that
/// `goes_on` past a condition the new reading changes would pay for what earlier releases never asked: it runs as they
/// read it first, and again where that did not settle it. `restricts`: either run matches the rule, an exemption needs
/// both.
pub(crate) fn hold_in_runs(
    restricts: bool,
    goes_on: bool,
    run: impl Fn(&Run) -> (bool, bool),
) -> (bool, bool) {
    if !goes_on {
        return run(&Run::new(Reading::Both));
    }
    let first = Run::new(Reading::Earlier);
    let (hit, read) = run(&first);
    if hit == restricts || !first.differs.get() {
        return (hit, read);
    }
    let (hit, again) = run(&Run::new(Reading::Again));
    (hit, read || again)
}

/// How often the regex conditions of a rule set read each part of a request.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RegexReads {
    target: usize,
    body: usize,
    headers: Vec<(Vec<u8>, usize)>,
}

impl RegexReads {
    pub fn of(gui: &[CustomGuiRule], tuning: &[TuningRule]) -> RegexReads {
        let exempting = tuning.iter().filter(|t| t.enabled);
        let conditions = gui
            .iter()
            .filter(|r| r.enabled)
            .flat_map(|r| &r.conditions)
            .chain(exempting.flat_map(|t| &t.scope.conditions));
        let mut reads = RegexReads::default();
        for c in conditions.filter(|c| is_regex_condition_operator(&c.operator)) {
            // The joined text, and then each value of it.
            let times = 1 + usize::from(c.each_value);
            let (base, name) = c.field.split_once(':').unwrap_or((&c.field, ""));
            let header = match base.to_ascii_lowercase().as_str() {
                "path" | "path_ext" | "uri" | "query" => {
                    reads.target += times;
                    continue;
                }
                "body" | "json" | "form" | "multipart" => {
                    reads.body += times;
                    continue;
                }
                "param" => {
                    reads.target += times;
                    reads.body += times;
                    continue;
                }
                "user_agent" => "user-agent",
                "host" => "host",
                "cookie" => "cookie",
                "header" => name,
                // The others are a few bytes, or nothing.
                _ => continue,
            };
            let header = header.as_bytes();
            match reads.headers.iter_mut().find(|h| same_header(&h.0, header)) {
                Some(h) => h.1 += times,
                None => reads.headers.push((header.to_vec(), times)),
            }
        }
        reads
    }

    /// The bytes those conditions may read of a request whose target and body are this long, with
    /// these header lines as name and value length.
    pub fn bytes<'a>(
        &self,
        target: usize,
        body: usize,
        lines: impl Iterator<Item = (&'a [u8], usize)>,
    ) -> usize {
        let parts = self
            .target
            .saturating_mul(target)
            .saturating_add(self.body.saturating_mul(body));
        lines.fold(parts, |sum, (name, len)| {
            let header = self.headers.iter().find(|h| same_header(&h.0, name));
            sum.saturating_add(header.map_or(0, |h| h.1.saturating_mul(len)))
        })
    }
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
    conditions_hold(&r.conditions, is_or(r), ctx, holds)
}

fn is_or(r: &CustomGuiRule) -> bool {
    strings::to_lowercase(r.logic.as_bytes()) == b"or"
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

/// The request as the condition reads it with the strict reader's parts, when the field is one of parts
/// that the readers of the body take differently.
fn strict_parts<'a>(
    c: &RuleCondition,
    ctx: &'a RequestRuleContext,
) -> Option<&'a RequestRuleContext> {
    let base = c.field.split(':').next().unwrap_or_default().trim();
    let of_parts = ["multipart", "param", "files_count"];
    (of_parts.iter().any(|f| base.eq_ignore_ascii_case(f)))
        .then(|| ctx.shared_strict_view())
        .flatten()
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
/// A trailer line of the body makes such a condition hold too, unless the condition says what a
/// value is not. An allow rule reads no trailer line.
/// Where the readers of a multipart body differ, such a condition holds on the strict reader's parts
/// or on what all of them take, and one that says what a value is not holds on the strict parts alone.
fn rule_condition(
    r: &CustomGuiRule,
    c: &RuleCondition,
    ctx: &RequestRuleContext,
    run: &Run,
) -> bool {
    if !restricts(r) {
        return exemption_condition(c, ctx, run);
    }
    let matcher = Matcher::new(c, true, run);
    let looks = matcher.looks_for_something();
    let holds = |ctx: &RequestRuleContext| {
        matcher.on_joined_texts(ctx, !looks).0 || c.each_value && looks && matcher.on_a_value(ctx)
    };
    let strict = strict_parts(c, ctx);
    if says_not(c) {
        return holds(strict.unwrap_or(ctx));
    }
    // The trailer lines change the headers only: any other field would pay twice for one text.
    let header = c.field.split(':').next().unwrap_or_default();
    holds(ctx)
        || strict.is_some_and(holds)
        || header.eq_ignore_ascii_case("header") && ctx.shared_trailer_view().is_some_and(holds)
}

/// A condition as an exemption (an allow or a tuning rule) reads it: against the joined text of its
/// target, when the body repeats a JSON name against both readings of it, and when the readers of a
/// multipart body differ against the strict reader's parts too.
pub fn evaluate_condition(c: &RuleCondition, ctx: &RequestRuleContext) -> bool {
    exemption_condition(c, ctx, &Run::new(Reading::Both))
}

pub(crate) fn exemption_condition(c: &RuleCondition, ctx: &RequestRuleContext, run: &Run) -> bool {
    let matcher = Matcher::new(c, false, run);
    let holds = |ctx: &RequestRuleContext| matcher.on_joined_texts(ctx, true).1;
    let held = holds(ctx);
    // An exemption also reads a body with data after its document as empty, and that reading rules.
    if reads_json(c, ctx) && ctx.has_trailing_data() {
        return holds(&ctx.without_body());
    }
    held && strict_parts(c, ctx).is_none_or(holds)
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

impl Pays {
    /// The budget that pays for it, `again` for the second text of one that transforms read in two ways.
    fn from(self, budget: &mut RegexBudget, again: bool) -> &mut RegexBudget {
        let budget = match self {
            Pays::LongerJson => budget.second(),
            Pays::Request | Pays::Json => budget,
        };
        if again { budget.again() } else { budget }
    }
}

/// A condition ready to be held against values.
struct Matcher<'a> {
    c: &'a RuleCondition,
    regex: Option<RuleRegexEntry>,
    operand: Cow<'a, Operand>,
    /// The lazy DFA search, kept from value to value.
    search: RefCell<Option<Search>>,
    /// The condition is of a rule that blocks, challenges or logs.
    restricts: bool,
    run: &'a Run,
}

impl<'a> Matcher<'a> {
    fn new(c: &'a RuleCondition, restricts: bool, run: &'a Run) -> Matcher<'a> {
        Matcher {
            c,
            regex: is_regex_condition_operator(&c.operator).then(|| cached_rule_regex(&c.value)),
            operand: c.operand(),
            search: RefCell::default(),
            restricts,
            run,
        }
    }

    /// Whether the condition holds on any, and on all, of the texts of its target: the one with the
    /// last value of each JSON name; for `json` without a pointer also the one with the later of two
    /// paths that share a dotted name; and, when `every`, the one with every value. A header has a
    /// text for each line, in any spelling: an exemption reads them all, and a rule that restricts
    /// the first of another spelling where the name itself is not there.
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
        let (lines, named) = other_header_lines(&c.field, ctx);
        let read = match self.restricts {
            true => usize::from(!named),
            false => lines.len(),
        };
        for line in lines.into_iter().take(read) {
            let hit = self.on_text(line, Pays::Request, ctx);
            (any, all) = (any || hit, all && hit);
        }
        (any, all)
    }

    /// The condition against one joined text. When that of a long JSON body cannot be paid for, a
    /// rule that restricts reads the target as if nothing of the body had been read.
    fn on_text(&self, text: &[u8], pays: Pays, ctx: &RequestRuleContext) -> bool {
        self.paid(text, ctx, pays, false).unwrap_or_else(|| {
            // A second run has nothing to fall back on: the first one decided.
            if !(self.restricts && ctx.has_long_json()) || self.run.reading == Reading::Again {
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
        if held.is_none() && !ctx.has_long_json() && self.run.reading != Reading::Again {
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
            let again = self.run.reading == Reading::Again;
            let out_of_budget = (ctx.body_budgets.as_ref())
                .is_some_and(|b| !b.pays_for_a_value(&c.transforms, v.len(), again));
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
    ///
    /// Where a transform reads the value differently than in earlier releases, a rule that restricts
    /// holds when the condition holds for either text, and an exemption needs both: what matched a
    /// rule still matches it, and no exemption takes a request it did not.
    fn holds(
        &self,
        value: &[u8],
        ctx: &RequestRuleContext,
        pays: Pays,
        single: bool,
    ) -> Option<bool> {
        let sent = value.len();
        let again = self.run.reading == Reading::Again;
        if self.c.transforms.is_empty() {
            return self.holds_for(value, sent, ctx, pays, single, again);
        }
        let long = !single && !matches!(pays, Pays::Request) && ctx.has_long_json();
        if long
            && (ctx.body_budgets.as_ref())
                .is_some_and(|b| !b.pays_for_transforms(&self.c.transforms, sent, again))
        {
            return None;
        }
        let f = TRANSFORMS_HOOK
            .get()
            .expect("engine-rules: APPLY_TRANSFORMS_SAFE not installed");
        let (now, before) = ctx.transformed.apply(value, &self.c.transforms, *f);
        let Some(before) = before else {
            return self.holds_for(&now, sent, ctx, pays, single, again);
        };
        // A value read in two ways is charged for both before either is tested.
        if single
            && (ctx.body_budgets.as_ref())
                .is_some_and(|b| !b.pays_for_two_readings(&self.c.transforms, sent, again))
        {
            return Some(false);
        }
        // The text of earlier releases first, paid from the budget as they paid it.
        let first = self.holds_for(&before, sent, ctx, pays, single, again);
        if self.run.reading == Reading::Earlier {
            self.run.differs.set(true);
            return first;
        }
        if first == Some(self.restricts) {
            return first;
        }
        // The second text, and one value of several that is read twice, are paid from the second budgets. Where the
        // second text is not paid for, a rule that restricts has what the first says, and an exemption is not met.
        if single
            && (ctx.body_budgets.as_ref())
                .is_some_and(|b| !b.pays_for_a_value(&self.c.transforms, sent, true))
        {
            return first.and(Some(false));
        }
        let second = self.holds_for(&now, sent, ctx, pays, single, true);
        if second == Some(self.restricts) {
            second
        } else if self.restricts {
            first
        } else {
            first.and(Some(second.is_some()))
        }
    }

    /// The condition against `value`, what the transforms made of `sent` bytes.
    fn holds_for(
        &self,
        value: &[u8],
        sent: usize,
        ctx: &RequestRuleContext,
        pays: Pays,
        single: bool,
        again: bool,
    ) -> Option<bool> {
        if single && strings::trim_whitespace(value).is_empty() {
            return Some(false);
        }
        let Some(e) = &self.regex else {
            // A wildcard that may try every place of a long JSON text is paid for like a regex.
            let work = self.operand.work_per_byte();
            if work > 0
                && !matches!(pays, Pays::Request)
                && ctx.has_long_json()
                && !ctx.pays_for_json_text(pays, again, work * value.len())
            {
                return None;
            }
            return Some(self.operand.holds(value) != self.c.negate);
        };
        let Some(re) = &e.regex else {
            return Some(false);
        };
        // A transform that shortens the text still read all of it.
        let read = value.len().max(sent);
        if let Pays::Request = pays {
            // A condition that goes unread does not hold, negated or not.
            let hit = match &ctx.regex_budget {
                Some(b) => e.matches_other_text(
                    re,
                    &mut self.search.borrow_mut(),
                    value,
                    read,
                    pays.from(&mut b.lock().unwrap_or_else(|p| p.into_inner()), again),
                ),
                None => Some(re.is_match(value)),
            };
            return Some(hit.is_some_and(|hit| hit != self.c.negate));
        }
        let Some(budgets) = &ctx.body_budgets else {
            return Some(re.is_match(value) != self.c.negate);
        };
        let mut budget = budgets.regex();
        let budget = pays.from(&mut budget, again);
        let mut search = self.search.borrow_mut();
        let found = e.matches_json_text(re, &mut search, value, read, budget);
        found.map(|hit| hit != self.c.negate)
    }
}

pub const COVERAGE_FLAG_REGEX_BUDGET: &str = "regex_budget";
/// A rule read the body and did not see all of it.
pub const COVERAGE_FLAG_RULE_BODY_UNREAD: &str = "rule_body_unread";
/// A rule did not test every value of its target.
pub const COVERAGE_FLAG_RULE_VALUE_LIMIT: &str = "rule_value_limit";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rules_read_one_trailer_view_and_a_changed_copy_has_its_own() {
        let lines = vec![(b"x-a".to_vec(), b"1".to_vec())];
        let ctx = RequestRuleContext {
            path: b"/a".to_vec(),
            parsed: Some(RuleBody::new(b"application/json", b"{}", false)),
            trailed: Some(Arc::new((lines.clone(), Vec::new()))),
            ..Default::default()
        };
        let view = ctx.shared_trailer_view().unwrap();
        assert!(std::ptr::eq(view, ctx.shared_trailer_view().unwrap()));
        assert_eq!(view.headers, lines);
        assert!(view.parsed.is_some());
        let alt = ctx.with_alternate_path(b"/b");
        assert_eq!(alt.shared_trailer_view().unwrap().path, b"/b");
        let bare = ctx.without_body();
        assert!(bare.shared_trailer_view().unwrap().parsed.is_none());
    }
}

#[cfg(test)]
mod regex_reads_tests {
    use super::*;

    #[test]
    fn a_header_condition_counts_the_header_it_names() {
        let rule = |field: &str| CustomGuiRule {
            enabled: true,
            conditions: vec![RuleCondition {
                field: field.into(),
                operator: "matches".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let rules = ["user_agent", "header:x-a", "header:X-A", "query", "ip"].map(rule);
        let lines: [(&[u8], usize); 3] = [(b"User-Agent", 100), (b"X-A", 10), (b"Cookie", 5000)];
        let reads = RegexReads::of(&rules, &[]);
        assert_eq!(reads.bytes(7, 9, lines.into_iter()), 100 + 2 * 10 + 7);
    }

    #[test]
    fn a_condition_on_each_value_reads_its_text_twice() {
        let rules = ["query", "body"].map(|field| CustomGuiRule {
            enabled: true,
            conditions: vec![RuleCondition {
                field: field.into(),
                operator: "matches".into(),
                each_value: true,
                ..Default::default()
            }],
            ..Default::default()
        });
        let reads = RegexReads::of(&rules, &[]);
        assert_eq!(reads.bytes(7, 9, [].into_iter()), 2 * 7 + 2 * 9);
    }
}
