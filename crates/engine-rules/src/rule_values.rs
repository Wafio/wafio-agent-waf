//! The text that the field of a condition or a script names.

use std::borrow::Cow;
use std::sync::Mutex;

use crate::custom_rules::RequestRuleContext;
use crate::custom_rules_v2::{FormValue, MultipartPart, ParsedBody};
use crate::field_names::{FormField, follow_json_path, split_form_name};
use crate::parsed_body::{
    Members, any_scalar, join_values_in_key_order, json_node_values, json_pointer_value,
    resolve_pointer_nodes,
};
use crate::rule_regex::{REQUEST_JSON_REGEX_BUDGET, RegexBudget};
use wafio_bytetext::strings;
use wafio_domain::text_helpers::eq_ignore_case;

/// What a request's custom rules may still spend on the values of its body. Shared by both path
/// readings.
#[derive(Debug)]
pub struct BodyBudgets {
    /// Regex work over text of a JSON body.
    regex: Mutex<RegexBudget>,
}

impl Default for BodyBudgets {
    fn default() -> BodyBudgets {
        BodyBudgets::new(REQUEST_JSON_REGEX_BUDGET)
    }
}

impl BodyBudgets {
    pub fn new(regex_units: i64) -> BodyBudgets {
        BodyBudgets {
            regex: Mutex::new(RegexBudget::new(regex_units)),
        }
    }

    pub fn regex(&self) -> std::sync::MutexGuard<'_, RegexBudget> {
        self.regex.lock().unwrap_or_else(|p| p.into_inner())
    }
}

fn lower(s: &[u8]) -> Vec<u8> {
    strings::to_lowercase(s)
}

fn header_lookup<'a>(list: &'a [(Vec<u8>, Vec<u8>)], name: &[u8]) -> &'a [u8] {
    list.iter()
        .find(|(k, _)| eq_ignore_case(k, name))
        .map_or(&[], |(_, v)| v)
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
            return json_pointer_value(ctx.json_body(), name, body_scope, members).into();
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
            return strings::join(&param_values(ctx, name, members), b"\n").into();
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
        }
    }
    vals
}

/// Every value a field resolves to (script builtins `waf_values`).
pub fn all_field_values(field: &str, ctx: &RequestRuleContext) -> Vec<Vec<u8>> {
    // None when the last value of a repeated JSON name leaves nothing, as when only that one was kept.
    let both = |read: &dyn Fn(Members) -> Vec<Vec<u8>>| {
        let last = read(Members::Last);
        if last.is_empty() || !ctx.body_repeats_a_name() {
            last
        } else {
            read(Members::Every)
        }
    };
    let t = wafio_domain::text_helpers::trim_whitespace_str(field);
    let (base, name, has_name) = match t.split_once(':') {
        Some((b, n)) => (b, n, true),
        None => (t, "", false),
    };
    match lower(base.as_bytes()).as_slice() {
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
