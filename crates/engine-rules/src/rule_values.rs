//! The text that the field of a condition or a script names, and the single values behind it.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex};

use crate::custom_rules::{RequestRuleContext, TransformsFn};
use crate::custom_rules_v2::{FormValue, MultipartPart, ParsedBody};
use crate::field_names::{FormField, follow_json_path, split_form_name};
use crate::parsed_body::{
    Members, any_scalar, any_single, join_values_in_key_order, json_node_values,
    json_pointer_value, resolve_pointer_nodes,
};
use crate::rule_regex::{REQUEST_JSON_REGEX_BUDGET, RegexBudget};
use wafio_bytetext::strings;
use wafio_bytetext::transforms::has_two_readings;
use wafio_domain::text_helpers::{eq_ignore_case, same_header};

/// The work one request may put into testing single values, one unit a short value without a transform, which keeps the
/// most it can cost near half a second of CPU. Past it the conditions read the joined text only, and the decision is
/// logged.
pub const REQUEST_VALUE_BUDGET: i64 = 1 << 23;

/// Bytes the transforms of a request's conditions may read of JSON text over 64 KiB: a hash counts
/// as four of the others.
pub const REQUEST_TRANSFORM_BUDGET: i64 = 192 << 20;

/// What the four decoders of `has_two_readings` made of the long texts of one request, so that rules that read one text
/// through one of them run it once. Shared by both path readings.
#[derive(Debug, Default)]
pub struct Transformed(Mutex<Made>);

#[derive(Debug, Default)]
struct Made {
    bytes: usize,
    entries: Vec<Entry>,
    /// The result made last that found no room: rules that follow each other read the same text.
    last: Option<Entry>,
}

/// A decoder, the text it read and what it made of it. One copy is kept of equal texts.
#[derive(Debug)]
struct Entry {
    by: String,
    read: Arc<Vec<u8>>,
    step: Step,
}

/// A text as it was read, or what transforms made of it.
#[derive(Debug, Clone)]
pub enum Text<'a> {
    Read(&'a [u8]),
    Made(Vec<u8>),
    Kept(Arc<Vec<u8>>),
}

impl std::ops::Deref for Text<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Text::Read(text) => text,
            Text::Made(text) => text,
            Text::Kept(text) => text,
        }
    }
}

/// What a chain of transforms makes of a text and, where a transform of it reads differently than in earlier releases,
/// what they made.
pub type Readings<'a> = (Text<'a>, Option<Text<'a>>);

/// What one transform made of a text, none being the text itself: now, and as earlier releases did where that is
/// another text.
#[derive(Debug, Clone)]
struct Step {
    now: Option<Text<'static>>,
    before: Option<Option<Text<'static>>>,
}

/// Shorter texts are cheaper to transform again than to look for.
const KEPT_FROM: usize = 1024;
/// How many results a request keeps, and how many bytes of texts and results.
const KEPT_ENTRIES: usize = 64;
const KEPT_BYTES: usize = 8 << 20;

impl Transformed {
    /// What `transforms` make of `text`, one after the other, each run by `run`.
    pub fn apply<'a>(
        &self,
        text: &'a [u8],
        transforms: &[String],
        run: TransformsFn,
    ) -> Readings<'a> {
        let mut now = Text::Read(text);
        let mut before: Option<Text> = None;
        for name in transforms {
            let step = self.step(&now, name, run);
            // Earlier releases went on from what they had made.
            let earlier = before.take().map(|earlier| {
                let of = self.step(&earlier, name, run);
                of.before.unwrap_or(of.now).unwrap_or(earlier)
            });
            let read = step.now.map(|made| std::mem::replace(&mut now, made));
            before = earlier.or_else(|| step.before.and_then(|made| made.map_or(read, Some)));
            // Two equal readings go on as one.
            before = before.filter(|before| **before != *now);
        }
        (now, before)
    }

    fn step(&self, input: &[u8], name: &str, run: TransformsFn) -> Step {
        // The other transforms cost what their text is long, kept or not, and would take the room.
        let keep = input.len() >= KEPT_FROM && has_two_readings(name);
        let lock = || self.0.lock().unwrap_or_else(|p| p.into_inner());
        if keep {
            let made = lock();
            let mut held = made.entries.iter().chain(&made.last);
            if let Some(entry) = held.find(|e| e.by == name && e.read.as_slice() == input) {
                return entry.step.clone();
            }
        }
        let (now, before) = run(input, name);
        // What a transform left as it was is not copied.
        let changed = |made: Cow<[u8]>| (*made != *input).then(|| made.into_owned());
        let now = changed(now);
        let before = before.map(changed);
        if keep {
            return lock().keep(name, input, now, before);
        }
        Step {
            now: now.map(Text::Made),
            before: before.map(|before| before.map(Text::Made)),
        }
    }
}

impl Made {
    /// Keeps what `by` made of `read`. Where there is no room for the texts that are not held yet, until the next result
    /// that finds none.
    fn keep(
        &mut self,
        by: &str,
        read: &[u8],
        now: Option<Vec<u8>>,
        before: Option<Option<Vec<u8>>>,
    ) -> Step {
        let texts = [
            Some(read),
            now.as_deref(),
            before.as_ref().and_then(Option::as_deref),
        ];
        let size: usize = (texts.into_iter().flatten())
            .filter(|text| self.held(text).is_none())
            .map(<[u8]>::len)
            .sum();
        if self.entries.len() == KEPT_ENTRIES || self.bytes + size > KEPT_BYTES {
            let made = |text| Text::Kept(Arc::new(text));
            let step = Step {
                now: now.map(made),
                before: before.map(|before| before.map(made)),
            };
            self.last = Some(Entry {
                by: by.to_owned(),
                read: Arc::new(read.to_vec()),
                step: step.clone(),
            });
            return step;
        }
        let read = self.shared(Cow::Borrowed(read));
        let step = Step {
            now: now.map(|now| Text::Kept(self.shared(Cow::Owned(now)))),
            before: before
                .map(|before| before.map(|before| Text::Kept(self.shared(Cow::Owned(before))))),
        };
        self.entries.push(Entry {
            by: by.to_owned(),
            read,
            step: step.clone(),
        });
        step
    }

    fn held(&self, text: &[u8]) -> Option<&Arc<Vec<u8>>> {
        fn kept<'a>(made: Option<&'a Text<'static>>) -> Option<&'a Arc<Vec<u8>>> {
            match made {
                Some(Text::Kept(kept)) => Some(kept),
                _ => None,
            }
        }
        (self.entries.iter())
            .flat_map(|e| {
                let before = e.step.before.as_ref().and_then(Option::as_ref);
                [Some(&e.read), kept(e.step.now.as_ref()), kept(before)]
            })
            .flatten()
            .find(|held| held.as_slice() == text)
    }

    /// The one copy that is kept of `text`.
    fn shared(&mut self, text: Cow<[u8]>) -> Arc<Vec<u8>> {
        if let Some(held) = self.held(&text) {
            return held.clone();
        }
        self.bytes += text.len();
        Arc::new(text.into_owned())
    }
}

/// What a request's custom rules may still spend on the values of its body. Shared by both path
/// readings.
#[derive(Debug)]
pub struct BodyBudgets {
    /// Regex work over text of a JSON body.
    regex: Mutex<RegexBudget>,
    /// Single values, and the bytes that transforms may still read of JSON text over 64 KiB. The second of each pays for
    /// what earlier releases did not read.
    values: [AtomicI64; 2],
    transforms: [AtomicI64; 2],
}

impl Default for BodyBudgets {
    fn default() -> BodyBudgets {
        BodyBudgets::new(REQUEST_JSON_REGEX_BUDGET, REQUEST_VALUE_BUDGET)
    }
}

impl BodyBudgets {
    pub fn new(regex_units: i64, value_units: i64) -> BodyBudgets {
        BodyBudgets {
            regex: Mutex::new(RegexBudget::new(regex_units)),
            values: [value_units; 2].map(AtomicI64::new),
            transforms: [REQUEST_TRANSFORM_BUDGET; 2].map(AtomicI64::new),
        }
    }

    pub fn regex(&self) -> std::sync::MutexGuard<'_, RegexBudget> {
        self.regex.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Takes the cost of testing one value of `n` bytes, `again` from the second budget; false when it is not there.
    pub fn pays_for_a_value(&self, transforms: &[String], n: usize, again: bool) -> bool {
        self.takes(value_cost(transforms, n, false), again)
    }

    /// Takes what is left of the full rate for a value that the transforms read in two ways; false when it is not there.
    pub fn pays_for_two_readings(&self, transforms: &[String], n: usize, again: bool) -> bool {
        let rest = value_cost(transforms, n, true) - value_cost(transforms, n, false);
        self.takes(rest, again)
    }

    fn takes(&self, cost: i64, again: bool) -> bool {
        self.values[usize::from(again)].fetch_sub(cost, Ordering::Relaxed) >= cost
    }

    /// Takes the cost of running `transforms` over a text of `n` bytes; false when it is not there.
    pub fn pays_for_transforms(&self, transforms: &[String], n: usize, again: bool) -> bool {
        let weight = |t: &String| if t == "sha256" { 4 } else { 1 };
        let cost = (n * transforms.iter().map(weight).sum::<usize>()) as i64;
        self.transforms[usize::from(again)].fetch_sub(cost, Ordering::Relaxed) >= cost
    }

    /// Whether a rule went without testing something for lack of a budget: an allow rule that
    /// follows proves nothing.
    pub fn spent(&self) -> bool {
        self.values_spent() || self.regex().exhausted()
    }

    /// Whether a value or a text went untested for lack of budget.
    pub fn values_spent(&self) -> bool {
        self.spent_of(0)
    }

    /// The same of the second budgets, for what earlier releases did not read: logged, and no decision changes with it.
    pub fn values_spent_again(&self) -> bool {
        self.spent_of(1)
    }

    fn spent_of(&self, budget: usize) -> bool {
        self.values[budget].load(Ordering::Relaxed) < 0
            || self.transforms[budget].load(Ordering::Relaxed) < 0
    }
}

/// Units of testing one value of `n` bytes. A short value costs one unit for the test and one for each transform, a hash
/// counting as four, and one more where it is transformed at all. A longer one costs that much again for every 16 bytes
/// of the test, and twice as much of each transform, which reads it and writes it.
///
/// `md5` and `sha1` take several times as long as the others, and two readings double the work: such a value costs the
/// full rate, four for the test and eight for each transform, `sha256` 32, and that again for every 64 bytes. No value
/// costs more than the full rate.
fn value_cost(transforms: &[String], n: usize, two_readings: bool) -> i64 {
    let weights = |sha256: usize, other: usize| -> usize {
        transforms
            .iter()
            .map(|t| if t == "sha256" { sha256 } else { other })
            .sum()
    };
    let cost = if two_readings || transforms.iter().any(|t| t == "md5" || t == "sha1") {
        4 * (1 + weights(8, 2)) * (1 + n / 64)
    } else {
        let w = weights(4, 1);
        1 + w + w.min(1) + (1 + 2 * w) * (n / 16)
    };
    cost as i64
}

fn lower(s: &[u8]) -> Vec<u8> {
    strings::to_lowercase(s)
}

fn header_lookup<'a>(list: &'a [(Vec<u8>, Vec<u8>)], name: &[u8]) -> &'a [u8] {
    list.iter()
        .find(|(k, _)| eq_ignore_case(k, name))
        .map_or(&[], |(_, v)| v)
}

/// The lines of the header that `field` names, in every spelling an application may read as that name, without the line
/// that [`read_text`] takes. Whether that one is there comes with them.
pub(crate) fn other_header_lines<'a>(
    field: &str,
    ctx: &'a RequestRuleContext,
) -> (Vec<&'a [u8]>, bool) {
    let name = match field.split_once(':') {
        Some((base, name)) if base.eq_ignore_ascii_case("header") => name.as_bytes(),
        _ => return (Vec::new(), true),
    };
    let first = (ctx.headers.iter()).position(|(k, _)| eq_ignore_case(k, name));
    let lines = (ctx.headers.iter().chain(&ctx.more_headers).enumerate())
        .filter(|(i, (k, _))| Some(*i) != first && same_header(k, name))
        .map(|(_, (_, v))| v.as_slice())
        .collect();
    (lines, first.is_some())
}

/// The text of a field, with every value of a repeated name.
pub fn read_field_value(field: &str, body_scope: &str, ctx: &RequestRuleContext) -> Vec<u8> {
    read_field(field, body_scope, Members::Every, ctx)
}

/// The text of a field, a JSON body read with the members asked for.
pub fn read_field(
    field: &str,
    body_scope: &str,
    members: Members,
    ctx: &RequestRuleContext,
) -> Vec<u8> {
    read_text(field, body_scope, members, ctx).into_owned()
}

/// [`read_field`] without the copy where the text is already there.
pub(crate) fn read_text<'a>(
    field: &str,
    body_scope: &str,
    members: Members,
    ctx: &'a RequestRuleContext,
) -> Cow<'a, [u8]> {
    let (base, name, has_name) = match field.split_once(':') {
        Some((b, n)) => (b, n, true),
        None => (field, "", false),
    };
    let name_b = name.as_bytes();
    let kept: &[u8] = match lower(base.as_bytes()).as_slice() {
        b"path" => &ctx.path,
        b"method" => &ctx.method,
        b"ip" => &ctx.ip,
        b"country" => &ctx.country,
        b"user_agent" => &ctx.ua,
        b"host" => &ctx.host,
        b"uri" => &ctx.uri,
        b"path_ext" => &ctx.path_extension,
        b"body" => &ctx.body,
        b"body_size" => return ctx.body_size.to_string().into_bytes().into(),
        b"body_truncated" => return ctx.body_truncated.to_string().into_bytes().into(),
        b"files_count" => {
            let count = ctx.parsed_body().map_or(0, |p| p.files_count);
            return count.to_string().into_bytes().into();
        }
        b"json" if name.is_empty() => ctx.all_json_scalars(members),
        b"json" => {
            return ctx.kept_text(field, body_scope, members, || {
                json_pointer_value(ctx.json_body(), name, body_scope, members)
            });
        }
        b"header" if has_name => header_lookup(&ctx.headers, name_b),
        b"cookie" if has_name => header_lookup(&ctx.cookies, name_b),
        b"query" if !has_name => &ctx.query,
        b"query" => {
            return strings::join(&form_values(ctx.query_pairs(), name), b",").into();
        }
        b"form" if has_name => {
            return ctx.parsed_body().map_or_else(Cow::default, |p| {
                strings::join(&form_values(&p.form_pairs, name), b",").into()
            });
        }
        b"multipart" if has_name => {
            return ctx
                .parsed_body()
                .map_or_else(Cow::default, |p| multipart_first_value(p, name).into());
        }
        b"param" if has_name => {
            return ctx.kept_text(field, "", members, || {
                strings::join(&param_values(ctx, name, members), b"\n")
            });
        }
        _ => &[],
    };
    Cow::Borrowed(kept)
}

pub fn form_values(pairs: &[FormValue], field: &str) -> Vec<Vec<u8>> {
    let f = FormField::new(field);
    pairs
        .iter()
        .filter(|kv| f.matches(&kv.name, &split_form_name(&kv.name)))
        .map(|kv| kv.value.clone())
        .collect()
}

fn part_has_name(f: &FormField, part: &MultipartPart) -> bool {
    part.names.iter().any(|n| f.matches(n, &split_form_name(n)))
}

pub fn param_values(ctx: &RequestRuleContext, field: &str, members: Members) -> Vec<Vec<u8>> {
    let mut vals = form_values(ctx.query_pairs(), field);
    if let Some(p) = ctx.parsed_body() {
        vals.extend(form_values(&p.form_pairs, field));
        let f = FormField::new(field);
        for part in &p.multipart_parts {
            if part_has_name(&f, part) {
                vals.push(part.value.clone());
            }
        }
    }
    if let Some(j) = ctx.json_body().and_then(|p| p.json.as_ref()) {
        follow_json_path(j, field, members, &mut |v| {
            any_scalar(v, members, &mut |s| {
                vals.push(s.to_vec());
                false
            });
        });
    }
    vals
}

fn multipart_first_value(p: &ParsedBody, name: &str) -> Vec<u8> {
    match name {
        "filename" => join_values_in_key_order(&p.multipart_filenames, false).into_bytes(),
        "content_type" => join_values_in_key_order(&p.multipart_content_types, true).into_bytes(),
        _ => strings::join(&multipart_field_values(p, name), b","),
    }
}

fn multipart_field_values(p: &ParsedBody, name: &str) -> Vec<Vec<u8>> {
    let (field, filename) = match name.strip_prefix("filename:") {
        Some(f) => (f, true),
        None => (name, false),
    };
    let f = FormField::new(field);
    let mut vals = Vec::new();
    for part in &p.multipart_parts {
        if !part_has_name(&f, part) {
            continue;
        }
        if !filename {
            vals.push(part.value.clone());
        } else if !part.filename.is_empty() {
            vals.push(part.filename.clone());
            vals.extend(part.other_filenames.iter().cloned());
        }
    }
    vals
}

/// Every value a field resolves to (script builtins `waf_values`).
pub fn all_field_values(field: &str, ctx: &RequestRuleContext) -> Vec<Vec<u8>> {
    // What a reader of the last value of each JSON name has comes first, in its order, as a script
    // may take a value by its place; then what only the other values show.
    let both = |read: &dyn Fn(Members) -> Vec<Vec<u8>>| {
        let mut values = read(Members::Last);
        if !ctx.body_repeats_a_name() {
            return values;
        }
        let mut shown: HashMap<Vec<u8>, usize> = HashMap::new();
        for v in &values {
            *shown.entry(v.clone()).or_default() += 1;
        }
        for v in read(Members::Every) {
            match shown.get_mut(&v) {
                Some(n) if *n > 0 => *n -= 1,
                _ => values.push(v),
            }
        }
        values
    };
    let t = wafio_domain::text_helpers::trim_whitespace_str(field);
    let (base, name, has_name) = match t.split_once(':') {
        Some((b, n)) => (b, n, true),
        None => (t, "", false),
    };
    match lower(base.as_bytes()).as_slice() {
        b"header" if has_name => {
            return named_values(&ctx.headers, &ctx.more_headers, name, same_header);
        }
        b"cookie" if has_name => {
            return named_values(&ctx.cookies, &ctx.more_cookies, name, eq_ignore_case);
        }
        b"query" if has_name => return form_values(ctx.query_pairs(), name),
        b"form" if has_name => {
            return ctx
                .parsed_body()
                .map_or_else(Vec::new, |p| form_values(&p.form_pairs, name));
        }
        b"form" => return Vec::new(),
        b"multipart" => {
            if has_name
                && name != "filename"
                && name != "content_type"
                && let Some(p) = ctx.parsed_body()
            {
                return multipart_field_values(p, name);
            }
        }
        b"param" => {
            return if has_name {
                both(&|members| param_values(ctx, name, members))
            } else {
                Vec::new()
            };
        }
        b"json" => {
            if has_name
                && !name.is_empty()
                && let Some(p) = ctx.json_body()
            {
                let Some(root) = &p.json else {
                    return Vec::new();
                };
                return both(&|members| {
                    let nodes = resolve_pointer_nodes(root, name, members);
                    json_node_values(&nodes, "", members)
                        .into_iter()
                        .map(Cow::into_owned)
                        .collect()
                });
            }
        }
        _ => {}
    }
    both(&|members| {
        let v = read_field(field, "", members, ctx);
        if v.is_empty() { Vec::new() } else { vec![v] }
    })
}

/// Feeds `f` every single value behind `field`, the values of a repeated name too, until it says to
/// stop, and returns whether it did. A field with one text of its own (the path, say) has none.
pub(crate) fn any_value(
    field: &str,
    body_scope: &str,
    ctx: &RequestRuleContext,
    f: &mut dyn FnMut(&[u8]) -> bool,
) -> bool {
    let (base, name) = field.split_once(':').unwrap_or((field, ""));
    let root = || ctx.json_body().and_then(|p| p.json.as_ref());
    match lower(base.as_bytes()).as_slice() {
        b"json" if name.is_empty() => root().is_some_and(|r| any_scalar(r, Members::Every, f)),
        b"json" => root().is_some_and(|r| {
            resolve_pointer_nodes(r, name, Members::Every)
                .into_iter()
                .any(|node| any_single(node, body_scope, Members::Every, f))
        }),
        _ if name.is_empty() => false,
        b"param" => param_values(ctx, name, Members::Every).iter().any(|v| f(v)),
        b"query" => form_values(ctx.query_pairs(), name).iter().any(|v| f(v)),
        b"form" => ctx
            .parsed_body()
            .is_some_and(|p| form_values(&p.form_pairs, name).iter().any(|v| f(v))),
        b"multipart" => ctx.parsed_body().is_some_and(|p| {
            let mut parts = p.multipart_parts.iter();
            match name {
                "filename" => parts.any(|p| {
                    !p.filename.is_empty()
                        && (f(&p.filename) || p.other_filenames.iter().any(|n| f(n)))
                }),
                "content_type" => parts.any(|p| !p.content_type.is_empty() && f(&p.content_type)),
                _ => multipart_field_values(p, name).iter().any(|v| f(v)),
            }
        }),
        b"header" => any_named(&ctx.headers, &ctx.more_headers, name, same_header, f),
        b"cookie" => any_named(&ctx.cookies, &ctx.more_cookies, name, eq_ignore_case, f),
        _ => false,
    }
}

fn any_named(
    shown: &[(Vec<u8>, Vec<u8>)],
    more: &[(Vec<u8>, Vec<u8>)],
    name: &str,
    is_name: fn(&[u8], &[u8]) -> bool,
    f: &mut dyn FnMut(&[u8]) -> bool,
) -> bool {
    (shown.iter().chain(more))
        .filter(|(k, _)| is_name(k, name.as_bytes()))
        .any(|(_, v)| f(v))
}

/// The values of every line of a name, the one a condition reads first.
fn named_values(
    shown: &[(Vec<u8>, Vec<u8>)],
    more: &[(Vec<u8>, Vec<u8>)],
    name: &str,
    is_name: fn(&[u8], &[u8]) -> bool,
) -> Vec<Vec<u8>> {
    let mut values = Vec::new();
    any_named(shown, more, name, is_name, &mut |v| {
        if !v.is_empty() {
            values.push(v.to_vec());
        }
        false
    });
    values
}

#[cfg(test)]
mod budget_tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    #[test]
    fn a_hash_costs_more_than_another_transform() {
        for (name, paid) in [("lowercase", true), ("sha256", false)] {
            let transforms = [name.to_string()];
            // A value costs 3 under a plain transform and 6 under a hash.
            let budgets = BodyBudgets::new(0, 5);
            assert_eq!(
                budgets.pays_for_a_value(&transforms, 1, false),
                paid,
                "{name}"
            );
            assert_eq!(budgets.spent(), !paid);
            // A byte of a text under a hash counts as four.
            let half = REQUEST_TRANSFORM_BUDGET as usize / 2;
            assert_eq!(
                BodyBudgets::new(0, 0).pays_for_transforms(&transforms, half, false),
                paid,
                "{name}"
            );
        }
    }

    /// The full rate is what a budget a quarter of this size charged. A value costs it under `md5` and `sha1` and where
    /// it is read in two ways, and never more than it.
    #[test]
    fn no_value_costs_more_than_the_full_rate() {
        let chains: [&[&str]; 8] = [
            &[],
            &["lowercase"],
            &["url_decode_uni", "html_entity_decode", "lowercase"],
            &["sha256"],
            &["md5"],
            &["sha1"],
            &["html_entity_decode", "md5"],
            &["sha256", "sha256", "trim", "trim", "trim", "trim"],
        ];
        for chain in chains {
            let transforms: Vec<String> = chain.iter().map(|t| t.to_string()).collect();
            let sum: usize = chain
                .iter()
                .map(|&t| if t == "sha256" { 8 } else { 2 })
                .sum();
            let slow = chain.iter().any(|&t| t == "md5" || t == "sha1");
            for n in (0..2000).chain([1 << 20]) {
                let full = (4 * (1 + sum) * (1 + n / 64)) as i64;
                let once = value_cost(&transforms, n, false);
                assert_eq!(value_cost(&transforms, n, true), full, "{chain:?} {n}");
                assert!(once <= full, "{chain:?} {n}: {once} of {full}");
                assert!(!slow || once == full, "{chain:?} {n}");
            }
        }
        let md5 = ["md5".to_owned()];
        let budgets = BodyBudgets::new(0, 11);
        assert!(!budgets.pays_for_a_value(&md5, 15, false));
        // The rest of a value read in two ways comes out of the same budget.
        let html = ["html_entity_decode".to_owned()];
        let budgets = BodyBudgets::new(0, 11);
        assert!(budgets.pays_for_a_value(&html, 15, false));
        assert!(!budgets.pays_for_two_readings(&html, 15, false));
        assert!(budgets.values_spent() && !budgets.values_spent_again());
    }

    #[test]
    fn a_long_text_goes_through_a_transform_once_for_all_rules() {
        static RUNS: AtomicUsize = AtomicUsize::new(0);
        // "js_decode" read something else in earlier releases, "url_decode_uni" changes nothing and "lowercase" is no
        // decoder.
        fn run<'a>(text: &'a [u8], name: &str) -> (Cow<'a, [u8]>, Option<Cow<'a, [u8]>>) {
            RUNS.fetch_add(1, Ordering::Relaxed);
            if name == "url_decode_uni" {
                return (Cow::Borrowed(text), None);
            }
            let before = (name == "js_decode").then(|| Cow::Owned([text, b"2"].concat()));
            (Cow::Owned([text, name.as_bytes()].concat()), before)
        }
        let one = ["base64_decode".to_owned()];
        let both = ["base64_decode".to_owned(), "js_decode".to_owned()];
        let long = vec![b'x'; 4096];
        let other = vec![b'y'; 4096];
        let made = Transformed::default();
        let runs = || RUNS.swap(0, Ordering::Relaxed);
        let texts = |text: &[u8], transforms: &[String]| {
            let (now, before) = made.apply(text, transforms, run);
            (now.to_vec(), before.map(|before| before.to_vec()))
        };
        let text = |parts: &[&[u8]]| parts.concat();
        let as_both = (
            text(&[&long, b"base64_decodejs_decode"]),
            Some(text(&[&long, b"base64_decode2"])),
        );
        assert_eq!(texts(&long, &both), as_both);
        assert_eq!(runs(), 2);
        assert_eq!(texts(&long, &one), (text(&[&long, b"base64_decode"]), None));
        assert_eq!(texts(&long, &both), as_both);
        assert_eq!(runs(), 0);
        // Another decoder of a text that is kept is run.
        let two = ["js_decode".to_owned()];
        let want = (text(&[&long, b"js_decode"]), Some(text(&[&long, b"2"])));
        assert_eq!(texts(&long, &two), want);
        assert_eq!(runs(), 1);
        // A step after the two readings part runs on both.
        let after = ["js_decode".to_owned(), "base64_decode".to_owned()];
        let want = (
            text(&[&long, b"js_decodebase64_decode"]),
            Some(text(&[&long, b"2base64_decode"])),
        );
        assert_eq!(texts(&long, &after), want);
        assert_eq!(runs(), 2);
        assert_eq!(
            texts(&other, &one),
            (text(&[&other, b"base64_decode"]), None)
        );
        assert_eq!(runs(), 1);
        // A short text, another transform and what a transform leaves as it was are not kept.
        for _ in 0..2 {
            texts(b"short", &one);
            texts(&long, &["lowercase".to_owned()]);
        }
        assert_eq!(runs(), 4);
        // Past the room, the result made last is still there for the next rule.
        let made = Transformed::default();
        let big = |n: usize| vec![b'a' + n as u8; KEPT_BYTES / 4];
        for n in 0..5 {
            made.apply(&big(n), &one, run);
        }
        assert_eq!(runs(), 5);
        for _ in 0..2 {
            made.apply(&big(5), &one, run);
        }
        made.apply(&big(0), &one, run);
        assert_eq!(runs(), 1);
        // What a decoder leaves as it was is not copied, and takes no room beside the text it read.
        let made = Transformed::default();
        let unchanged = ["url_decode_uni".to_owned()];
        for _ in 0..2 {
            let (now, before) = made.apply(&long, &unchanged, run);
            assert!(matches!(now, Text::Read(_)) && before.is_none());
        }
        assert_eq!(runs(), 1);
        assert_eq!(made.0.lock().unwrap().bytes, long.len());
    }
}
