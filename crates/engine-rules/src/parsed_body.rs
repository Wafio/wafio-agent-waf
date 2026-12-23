//! The content-type-aware body parse custom rules read.

use std::any::Any;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use crate::custom_rules_v2::{FormValue, ParsedBody};
use crate::field_names::unescape_form_leniently;
use wafio_domain::json_text::{self, Value};
use wafio_domain::text_helpers::eq_ignore_case;

/// A form or multipart body is read up to this.
pub const BODY_PARSE_LIMIT_BYTES: usize = 64 * 1024;
/// A JSON body is read up to this.
pub const JSON_PARSE_LIMIT_BYTES: usize = 1 << 20;
pub const MULTIPART_PART_LIMIT: usize = 64;
pub const PART_VALUE_LIMIT_BYTES: usize = 64 * 1024;
pub const FILE_PREVIEW_LIMIT_BYTES: usize = 4 * 1024;
/// Of the joined texts of the targets rules name, a request keeps this many and this much.
const KEPT_TEXTS: usize = 16;
const KEPT_TEXT_BYTES: usize = 8 << 20;

/// Multipart hook: multipart parsing needs a media-type parser and a multipart reader, which this
/// crate does not have. The pipeline crate installs it (it must fill multipart, multipart_parts,
/// multipart_filenames, multipart_content_types, files_count and parse_error).
pub static MULTIPART_PARSE_HOOK: OnceLock<MultipartParseFn> = OnceLock::new();

/// Signature of the multipart parse hook: (content type, raw body, result to fill).
pub type MultipartParseFn = fn(&[u8], &[u8], &mut ParsedBody);

/// One request body as the rules read it: parsed when the first rule asks, once, and shared by the
/// copies of the rule context.
#[derive(Clone, Debug)]
pub struct RuleBody(Arc<Source>);

#[derive(Debug, Default)]
struct Source {
    content_type: Vec<u8>,
    raw: Vec<u8>,
    /// The body is over the limit of its type, or did not arrive whole.
    partial: bool,
    /// The content type says JSON.
    json: bool,
    parsed: OnceLock<ParsedBody>,
    parse_time: OnceLock<Duration>,
    /// A condition or a script asked for the JSON.
    json_asked: AtomicBool,
    /// Every scalar of the document in tree order, with every or the last value of a name.
    scalars: [OnceLock<Vec<u8>>; 2],
    texts: [OnceLock<(TextKey, Vec<u8>)>; KEPT_TEXTS],
    text_bytes: AtomicUsize,
    /// What a script engine made of the document.
    converted: OnceLock<Box<dyn Any + Send + Sync>>,
    /// A script was not given the document, though it asked for it.
    withheld: AtomicBool,
}

/// The field, body scope and reading of names that a joined text is of.
type TextKey = (String, String, Members);

impl RuleBody {
    /// `cut` says `body` is not all the client sent.
    pub fn new(content_type: &[u8], body: &[u8], cut: bool) -> RuleBody {
        let media_type = media_type_of(content_type);
        let (kept, over) = readable(&media_type, body);
        RuleBody(Arc::new(Source {
            content_type: content_type.to_vec(),
            raw: kept.to_vec(),
            partial: over || cut && is_json(&media_type) && !is_framed_json(&media_type),
            json: is_json(&media_type),
            ..Default::default()
        }))
    }

    pub fn get(&self) -> &ParsedBody {
        self.0.parsed.get_or_init(|| {
            let started = Instant::now();
            let mut p = read_body(&self.0.content_type, &self.0.raw);
            if self.0.partial {
                p.mark_partial();
            }
            let _ = self.0.parse_time.set(started.elapsed());
            p
        })
    }

    pub fn is_parsed(&self) -> bool {
        self.0.parsed.get().is_some()
    }

    /// How long [`RuleBody::get`] took the one time it parsed.
    pub fn parse_time(&self) -> Duration {
        self.0.parse_time.get().copied().unwrap_or_default()
    }

    pub fn is_json(&self) -> bool {
        self.0.json
    }

    /// The parsed body for a reader of its JSON. None, and nothing parsed, when the type is not JSON.
    pub fn json(&self) -> Option<&ParsedBody> {
        if !self.0.json {
            return None;
        }
        self.0.json_asked.store(true, Ordering::Relaxed);
        Some(self.get())
    }

    /// Whether a rule asked for the JSON and did not see all of it.
    pub fn unread(&self) -> bool {
        self.0.withheld.load(Ordering::Relaxed)
            || self.0.json_asked.load(Ordering::Relaxed)
                && self.0.parsed.get().is_some_and(|p| p.unread)
    }

    /// Marks that a script was refused the document.
    pub fn withhold(&self) {
        self.0.withheld.store(true, Ordering::Relaxed);
    }

    /// The length of the body as it is read.
    pub fn len(&self) -> usize {
        self.0.raw.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.raw.is_empty()
    }

    pub fn has_trailing_data(&self) -> bool {
        self.0.parsed.get().is_some_and(|p| p.trailing)
    }

    /// Whether this is more body than a form or multipart reader takes.
    pub fn is_large(&self) -> bool {
        self.0.raw.len() > BODY_PARSE_LIMIT_BYTES
    }

    /// What `json` without a pointer reads: every scalar of the document, one a line. Joined once.
    pub fn all_scalars(&self, members: Members) -> &[u8] {
        let Some(p) = self.json() else {
            return &[];
        };
        let which = usize::from(members == Members::Last && p.repeats);
        self.0.scalars[which].get_or_init(|| json_pointer_value(Some(p), "", "", members))
    }

    /// The joined text of the target `(field, body scope, members)` names: made by `make` and kept
    /// while there is room.
    pub(crate) fn kept_text(
        &self,
        (field, scope, members): (&str, &str, Members),
        make: impl FnOnce() -> Vec<u8>,
    ) -> Cow<'_, [u8]> {
        for slot in &self.0.texts {
            match slot.get() {
                Some(((f, s, m), text)) if f == field && s == scope && *m == members => {
                    return Cow::Borrowed(text);
                }
                Some(_) => {}
                None => {
                    let text = make();
                    let held = self.0.text_bytes.load(Ordering::Relaxed);
                    if held + text.len() > KEPT_TEXT_BYTES {
                        return Cow::Owned(text);
                    }
                    let key = (field.to_owned(), scope.to_owned(), members);
                    return match slot.set((key, text)) {
                        Ok(()) => {
                            let text = &slot.get().expect("set just now").1;
                            self.0
                                .text_bytes
                                .store(held + text.len(), Ordering::Relaxed);
                            Cow::Borrowed(text)
                        }
                        Err((_, text)) => Cow::Owned(text),
                    };
                }
            }
        }
        Cow::Owned(make())
    }

    /// The document as a script engine holds it, converted once a request by `make`. None without a
    /// document.
    pub fn converted<T: Any + Send + Sync>(&self, make: impl FnOnce(&Value) -> T) -> Option<&T> {
        let root = self.json()?.json.as_ref()?;
        let kept = self.0.converted.get_or_init(|| Box::new(make(root)));
        kept.downcast_ref()
    }
}

impl From<ParsedBody> for RuleBody {
    fn from(p: ParsedBody) -> RuleBody {
        RuleBody(Arc::new(Source {
            content_type: p.content_type.clone().into_bytes(),
            json: p.json.is_some() || is_json(&p.content_type),
            parsed: OnceLock::from(p),
            ..Default::default()
        }))
    }
}

impl ParsedBody {
    fn mark_partial(&mut self) {
        self.unread = true;
        if self.parse_error.is_empty() {
            // The control plane's dry run reports the same text.
            self.parse_error = "body exceeds MaxBodyParseBytes".into();
        }
    }
}

pub fn parse_body_for_rules(content_type: &[u8], raw: &[u8]) -> ParsedBody {
    let (kept, over) = readable(&media_type_of(content_type), raw);
    let mut p = read_body(content_type, kept);
    if over {
        p.mark_partial();
    }
    p
}

fn is_json(media_type: &str) -> bool {
    media_type == "application/json" || media_type == "text/json" || media_type.ends_with("+json")
}

/// JSON between binary frame headers (Connect and gRPC streams): the whole body up to 64 KiB is read
/// as one document or not at all, and it is never marked unread.
fn is_framed_json(media_type: &str) -> bool {
    matches!(
        media_type,
        "application/connect+json"
            | "application/grpc+json"
            | "application/grpc-web+json"
            | "application/grpc-web-text+json"
    )
}

/// The part of `body` to parse, and whether that leaves a JSON document unread.
fn readable<'a>(media_type: &str, body: &'a [u8]) -> (&'a [u8], bool) {
    if is_framed_json(media_type) {
        let fits = body.len() <= BODY_PARSE_LIMIT_BYTES;
        (if fits { body } else { &[] }, false)
    } else if is_json(media_type) {
        // Half a JSON document does not parse, so none of a longer one is kept.
        let over = body.len() > JSON_PARSE_LIMIT_BYTES;
        (if over { &[] } else { body }, over)
    } else if media_type == "application/x-www-form-urlencoded"
        || media_type.starts_with("multipart/")
    {
        // shortcut: a longer form or multipart body is read up to here without a mark, until large
        // bodies are handled.
        (&body[..body.len().min(BODY_PARSE_LIMIT_BYTES)], false)
    } else {
        (&[], false)
    }
}

fn read_body(content_type: &[u8], raw: &[u8]) -> ParsedBody {
    let mut p = ParsedBody {
        content_type: media_type_of(content_type),
        ..Default::default()
    };
    if raw.is_empty() {
        return p;
    }
    if is_json(&p.content_type) {
        read_json_body(raw, &mut p);
    } else if p.content_type == "application/x-www-form-urlencoded" {
        read_form_body(raw, &mut p);
    } else if p.content_type.starts_with("multipart/") {
        let f = MULTIPART_PARSE_HOOK
            .get()
            .expect("engine-rules: PARSE_MULTIPART_BODY not installed");
        f(content_type, raw, &mut p);
    }
    p
}

fn media_type_of(ct: &[u8]) -> String {
    let ct = ct.split(|&c| c == b';').next().unwrap_or_default();
    String::from_utf8_lossy(&wafio_bytetext::strings::to_lowercase(
        wafio_bytetext::strings::trim_whitespace(ct),
    ))
    .into_owned()
}

fn read_json_body(mut raw: &[u8], p: &mut ParsedBody) {
    let framed = is_framed_json(&p.content_type);
    if !framed {
        // Most frameworks drop a byte order mark before they parse.
        raw = raw.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(raw);
        // A client with nothing to send may still name the type.
        if raw
            .iter()
            .all(|c| matches!(c, b' ' | b'\t' | b'\r' | b'\n'))
        {
            return;
        }
    }
    // Some frameworks read the first document and ignore the rest, so the rules read it too. The
    // body still counts as unread: it is not the JSON its type says.
    match json_text::parse_for_search(raw) {
        Ok(found) if !(framed && found.trailing) => {
            p.json = Some(found.value);
            p.repeats = found.repeats;
            p.trailing = found.trailing;
            if !found.trailing {
                return;
            }
        }
        _ => {}
    }
    p.unread = !framed;
    p.parse_error = "invalid json body".into();
}

fn read_form_body(raw: &[u8], p: &mut ParsedBody) {
    p.form_pairs = read_form_pairs(raw);
    for kv in &p.form_pairs {
        let k = String::from_utf8_lossy(&kv.name).into_owned();
        let v = String::from_utf8_lossy(&kv.value).into_owned();
        match p.form.get_mut(&k) {
            Some(prev) => {
                prev.push(',');
                prev.push_str(&v);
            }
            None => {
                p.form.insert(k, v);
            }
        }
    }
}

/// Every '&'-separated pair, leniently unescaped.
pub fn read_form_pairs(s: &[u8]) -> Vec<FormValue> {
    s.split(|&c| c == b'&')
        .filter(|p| !p.is_empty())
        .map(|pair| {
            let (k, v) = match pair.iter().position(|&c| c == b'=') {
                Some(i) => (&pair[..i], &pair[i + 1..]),
                None => (pair, &b""[..]),
            };
            FormValue {
                name: unescape_form_leniently(k),
                value: unescape_form_leniently(v),
            }
        })
        .collect()
}

pub fn append_map_entry(m: &mut BTreeMap<String, String>, key: &str, value: &str) {
    if let Some(prev) = m.get_mut(key)
        && !prev.is_empty()
    {
        prev.push(',');
        prev.push_str(value);
        return;
    }
    m.insert(key.to_string(), value.to_string());
}

/// A scalar as the rules compare it; null and containers have none.
pub fn scalar_text(v: &Value) -> Option<&[u8]> {
    match v {
        Value::String(s) | Value::Number(s) => Some(s),
        Value::Bool(b) => Some(if *b { b"true" } else { b"false" }),
        _ => None,
    }
}

/// Which members of a JSON object a rule reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Members {
    Every,
    /// Only the last of a repeated name, as a reader that keeps one of them has it.
    Last,
}

impl Members {
    pub fn of(self, m: &[(Vec<u8>, Value)]) -> impl Iterator<Item = &(Vec<u8>, Value)> {
        // Members are sorted stably, so the last of a name here is the last in the document.
        m.iter()
            .enumerate()
            .filter(move |(i, (name, _))| {
                self == Members::Every || m.get(i + 1).is_none_or(|(next, _)| next != name)
            })
            .map(|(_, member)| member)
    }
}

/// Feeds `f` every scalar at or below `v`, in tree order, until it says to stop, and returns whether it did.
pub fn any_scalar<'a>(v: &'a Value, members: Members, f: &mut dyn FnMut(&'a [u8]) -> bool) -> bool {
    match v {
        Value::Object(m) => members.of(m).any(|(_, c)| any_scalar(c, members, f)),
        Value::Array(a) => a.iter().any(|c| any_scalar(c, members, f)),
        _ => scalar_text(v).is_some_and(f),
    }
}

/// Every node a pointer names ("*" segments, keys case-insensitive).
pub fn resolve_pointer_nodes<'a>(
    root: &'a Value,
    pointer: &str,
    members: Members,
) -> Vec<&'a Value> {
    if pointer.is_empty() {
        return vec![root];
    }
    let Some(rest) = pointer.strip_prefix('/') else {
        return Vec::new();
    };
    let mut cur = vec![root];
    for raw in rest.split('/') {
        let seg = raw.replace("~1", "/").replace("~0", "~");
        let mut next = Vec::new();
        for node in cur {
            match node {
                Value::Object(m) => next.extend(
                    members
                        .of(m)
                        .filter(|(k, _)| raw == "*" || eq_ignore_case(k, seg.as_bytes()))
                        .map(|(_, v)| v),
                ),
                Value::Array(a) => {
                    if raw == "*" {
                        next.extend(a);
                    } else if let Ok(idx) = wafio_bytetext::literal::parse_decimal(seg.as_bytes())
                        && idx >= 0
                    {
                        next.extend(a.get(idx as usize));
                    }
                }
                _ => {}
            }
        }
        if next.is_empty() {
            return Vec::new();
        }
        cur = next;
    }
    cur
}

/// Values joined with newlines as they arrive; an empty one still takes its line.
#[derive(Default)]
struct Lines {
    text: Vec<u8>,
    any: bool,
}

impl Lines {
    fn push(&mut self, value: &[u8]) {
        if std::mem::replace(&mut self.any, true) {
            self.text.push(b'\n');
        }
        self.text.extend_from_slice(value);
    }
}

pub fn json_pointer_value(
    p: Option<&ParsedBody>,
    pointer: &str,
    body_scope: &str,
    members: Members,
) -> Vec<u8> {
    let Some(root) = p.and_then(|p| p.json.as_ref()) else {
        return Vec::new();
    };
    if pointer.is_empty() {
        let mut all = Lines::default();
        any_scalar(root, members, &mut |v| {
            all.push(v);
            false
        });
        return all.text;
    }
    let nodes = resolve_pointer_nodes(root, pointer, members);
    if let [node] = nodes[..] {
        return json_node_text(node, body_scope, members)
            .map(Cow::into_owned)
            .unwrap_or_default();
    }
    json_node_values(&nodes, body_scope, members).join(&b"\n"[..])
}

pub fn json_node_values<'a>(
    nodes: &[&'a Value],
    body_scope: &str,
    members: Members,
) -> Vec<Cow<'a, [u8]>> {
    nodes
        .iter()
        .filter_map(|n| json_node_text(n, body_scope, members))
        .filter(|s| !s.is_empty())
        .collect()
}

/// The values one node holds as a condition reads them when it tests each alone: a scalar itself, a
/// container its scalar members, or with the scope `key` the member names of an object. A position in
/// an array is not a value.
pub(crate) fn any_single(
    node: &Value,
    body_scope: &str,
    members: Members,
    f: &mut dyn FnMut(&[u8]) -> bool,
) -> bool {
    let scope = scope_of(body_scope);
    match node {
        Value::Object(m) if scope == b"key" => names(m).any(|k| f(k)),
        Value::Object(m) => members.of(m).filter_map(|(_, v)| scalar_text(v)).any(f),
        Value::Array(_) if scope == b"key" => false,
        Value::Array(a) => a.iter().filter_map(scalar_text).any(f),
        v => scalar_text(v).is_some_and(f),
    }
}

fn scope_of(body_scope: &str) -> Vec<u8> {
    wafio_bytetext::strings::to_lowercase(wafio_bytetext::strings::trim_whitespace(
        body_scope.as_bytes(),
    ))
}

/// Each member name once: members are sorted, so a repeated name follows itself.
fn names(m: &[(Vec<u8>, Value)]) -> impl Iterator<Item = &Vec<u8>> {
    (0..m.len())
        .filter(|&i| i == 0 || m[i - 1].0 != m[i].0)
        .map(|i| &m[i].0)
}

/// Feeds `f` the values one node holds until it says to stop, and returns whether it did: a scalar
/// itself, a container its member names and/or its scalar members (`body_scope`).
pub fn any_part(
    node: &Value,
    body_scope: &str,
    members: Members,
    f: &mut dyn FnMut(&[u8]) -> bool,
) -> bool {
    let scope = scope_of(body_scope);
    let (keys, values) = (scope != b"value", scope != b"key");
    match node {
        Value::Object(m) => {
            keys && names(m).any(|k| f(k))
                || values && members.of(m).filter_map(|(_, v)| scalar_text(v)).any(f)
        }
        Value::Array(a) => {
            keys && (0..a.len()).any(|i| f(i.to_string().as_bytes()))
                || values && a.iter().filter_map(scalar_text).any(f)
        }
        v => scalar_text(v).is_some_and(f),
    }
}

/// One node as a condition value: a scalar as it is, a container as its parts, one a line. None for
/// null.
fn json_node_text<'a>(
    node: &'a Value,
    body_scope: &str,
    members: Members,
) -> Option<Cow<'a, [u8]>> {
    if !matches!(node, Value::Object(_) | Value::Array(_)) {
        return scalar_text(node).map(Cow::Borrowed);
    }
    let mut out = Lines::default();
    any_part(node, body_scope, members, &mut |v| {
        out.push(v);
        false
    });
    Some(Cow::Owned(out.text))
}

/// Values in key order, "\n"-joined.
pub fn join_values_in_key_order(m: &BTreeMap<String, String>, skip_empty: bool) -> String {
    m.values()
        .filter(|v| !(skip_empty && v.is_empty()))
        .cloned()
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::custom_rules::{RequestRuleContext, RuleCondition, evaluate_condition};
    use crate::rule_values::{read_field, read_field_value};

    fn context(content_type: &[u8], body: &[u8]) -> RequestRuleContext {
        RequestRuleContext {
            parsed: Some(RuleBody::new(content_type, body, false)),
            ..Default::default()
        }
    }

    fn field(ctx: &RequestRuleContext, name: &str, scope: &str) -> String {
        String::from_utf8(read_field_value(name, scope, ctx)).unwrap()
    }

    #[test]
    fn paths_that_share_a_name_keep_every_value() {
        let contains = RuleCondition {
            field: "json".into(),
            operator: "contains".into(),
            value: "attack".into(),
            ..Default::default()
        };
        // The join follows the tree, so the order of keys in the document does not matter.
        for (body, want) in [
            (r#"{"a":{"b":"attack"},"a.b":"x"}"#, "attack\nx"),
            (r#"{"a.b":"x","a":{"b":"attack"}}"#, "attack\nx"),
            (r#"{"a":{"b":"x"},"a.b":"attack"}"#, "x\nattack"),
            (r#"{"a.b":"attack","a":{"b":"x"}}"#, "x\nattack"),
            (r#"{"a":["attack"],"a.0":"x"}"#, "attack\nx"),
            (r#"[{"a.b":"x","a":{"b":"attack"}}]"#, "attack\nx"),
            (r#"{"a.":"x","a":{"":"attack"}}"#, "attack\nx"),
            (r#"{"":{"":"attack"},".":"x"}"#, "attack\nx"),
        ] {
            let ctx = context(b"application/json", body.as_bytes());
            assert!(evaluate_condition(&contains, &ctx), "{body}");
            assert_eq!(field(&ctx, "json", ""), want, "{body}");
        }
    }

    #[test]
    fn every_value_of_a_repeated_key_is_read() {
        let body = br#"{"b":{"k":"1","k":"2"},"a":"x","a":"y"}"#;
        let ctx = context(b"application/json", body);
        assert_eq!(field(&ctx, "json", ""), "x\ny\n1\n2");
        assert_eq!(field(&ctx, "json:/a", ""), "x\ny");
        assert_eq!(field(&ctx, "param:a", ""), "x\ny");
        assert_eq!(field(&ctx, "json:/b", "key"), "k");
        assert_eq!(field(&ctx, "json:/b", "value"), "1\n2");
        assert_eq!(field(&ctx, "json:/b", ""), "k\n1\n2");
        let last =
            |name: &str| String::from_utf8(read_field(name, "", Members::Last, &ctx)).unwrap();
        assert_eq!(last("json"), "y\n2");
        assert_eq!(last("json:/a"), "y");
        assert_eq!(last("param:a"), "y");
        assert_eq!(last("json:/b"), "k\n2");
    }

    #[test]
    fn a_body_the_rules_cannot_read_is_marked_once_one_reads_it() {
        let limit = JSON_PARSE_LIMIT_BYTES;
        let json = |len: usize| format!(r#"{{"a":"{}"}}"#, "x".repeat(len - 8)).into_bytes();
        for (body, unread, value_len) in [
            (json(limit), false, limit - 8),
            (json(limit + 1), true, 0),
            (b"\xEF\xBB\xBF{\"a\":1}".to_vec(), false, 1),
            (b"{\"a\":1}\r\n".to_vec(), false, 1),
            (b"{\"a\":1}x".to_vec(), true, 1),
            (b"{\"a\":1}\n{\"a\":2}\n".to_vec(), true, 1),
            (b"{\"a\":1".to_vec(), true, 0),
            (Vec::new(), false, 0),
            (b" \r\n\t".to_vec(), false, 0),
            (b"\xEF\xBB\xBF\n".to_vec(), false, 0),
        ] {
            let ctx = context(b"application/problem+json", &body);
            let parsed = ctx.parsed.as_ref().unwrap();
            assert!(!parsed.unread() && !parsed.is_parsed(), "not read yet");
            assert_eq!(field(&ctx, "json:/a", "").len(), value_len);
            assert_eq!(parsed.unread(), unread, "{} bytes", body.len());
        }
        // A stream of binary frames is read as a whole document up to 64 KiB, or not at all.
        let frame = b"\0\0\0\0\x07{\"a\":1}".to_vec();
        for (body, value_len) in [
            (b"{\"a\":1}".to_vec(), 1),
            (frame, 0),
            (b"{\"a\":1}x".to_vec(), 0),
            (json(BODY_PARSE_LIMIT_BYTES + 1), 0),
        ] {
            for kind in ["connect", "grpc", "grpc-web", "grpc-web-text"] {
                let ctx = context(format!("application/{kind}+json").as_bytes(), &body);
                assert_eq!(field(&ctx, "json:/a", "").len(), value_len);
                assert!(!ctx.parsed.as_ref().unwrap().unread());
            }
        }
        // A form body is read up to its own limit, without a mark.
        let form = format!("a=1&b={}", "x".repeat(BODY_PARSE_LIMIT_BYTES));
        let ctx = context(b"application/x-www-form-urlencoded", form.as_bytes());
        assert_eq!(field(&ctx, "form:a", ""), "1");
        assert!(!ctx.parsed.as_ref().unwrap().unread());
        // A body that did not arrive whole marks JSON only.
        for (content_type, unread) in [
            (&b"application/json"[..], true),
            (b"application/x-www-form-urlencoded", false),
            (b"application/connect+json", false),
            (b"text/plain", false),
        ] {
            let body = RuleBody::new(content_type, b"{}", true);
            body.json();
            assert_eq!(body.unread(), unread);
        }
    }
}
