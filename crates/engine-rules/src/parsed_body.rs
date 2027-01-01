//! The content-type-aware body parse custom rules read.

use std::any::Any;
use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use crate::custom_rules_v2::{FormValue, ParsedBody};
use crate::field_names::unescape_form_leniently;
use crate::rule_memory::{RULE_MEMORY, Room, memory_of};
use wafio_domain::charset::{body_declares_iso2022, strip_designations};
use wafio_domain::json_text::{self, Value};
use wafio_domain::text_helpers::eq_ignore_case;

/// A form or multipart body is read up to this.
pub const BODY_PARSE_LIMIT_BYTES: usize = 64 * 1024;
/// A JSON body is read up to this.
pub const JSON_PARSE_LIMIT_BYTES: usize = 1 << 20;
pub const PART_VALUE_LIMIT_BYTES: usize = 64 * 1024;
pub const FILE_PREVIEW_LIMIT_BYTES: usize = 4 * 1024;
/// Of the joined texts of the targets rules name, a request keeps this many and this much.
const KEPT_TEXTS: usize = 16;
const KEPT_TEXT_BYTES: usize = 8 << 20;

/// Bodies of newline-delimited JSON that rules asked for, since the agent started.
pub static JSON_LINES_BODIES: AtomicU64 = AtomicU64::new(0);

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
    /// The body is over the limit of its type, and `raw` is only its start.
    over: bool,
    /// The body is over the limit of its type, or did not arrive whole.
    partial: bool,
    /// The content type says JSON.
    json: bool,
    parsed: OnceLock<ParsedBody>,
    parse_time: OnceLock<Duration>,
    /// A condition or a script asked for the JSON.
    json_asked: AtomicBool,
    /// Every scalar of the document by dotted name, with every or the last value of a repeated
    /// name, and whether two of them have one dotted name.
    scalars: [OnceLock<(Vec<u8>, bool)>; 2],
    /// The same with the last value of a repeated name and one value to a dotted name.
    by_name: OnceLock<Vec<u8>>,
    texts: [OnceLock<(TextKey, Vec<u8>)>; KEPT_TEXTS],
    text_bytes: AtomicUsize,
    /// The parts of a multipart body as the strict reader alone has them.
    strict: OnceLock<Option<RuleBody>>,
    /// What a script engine made of the document.
    converted: OnceLock<Box<dyn Any + Send + Sync>>,
    /// A script was not given the document, though it asked for it.
    withheld: AtomicBool,
    /// The length of the first document of a long body of documents one to a line: all the rules
    /// read of it.
    first: OnceLock<usize>,
    /// The share of the memory for long JSON bodies, held while the body is. It stands after the
    /// fields that hold that memory: they are freed before it is given back.
    room: OnceLock<Room>,
    /// A reader went without the document, or part of it, for lack of room.
    starved: AtomicBool,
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
            over,
            partial: over || cut && is_json(&media_type) && !is_framed_json(&media_type),
            json: is_json(&media_type),
            ..Default::default()
        }))
    }

    pub fn get(&self) -> &ParsedBody {
        self.0.parsed.get_or_init(|| {
            if let Some(lines) = long_lines(&self.0.content_type, &self.0.raw, self.0.over) {
                return lines;
            }
            let started = Instant::now();
            let mut long = self.0.json && self.is_large();
            // Of documents one to a line the rules read the first alone. A short one is read as a
            // short body is, with nothing taken of the memory for long bodies.
            if long && let Some(first) = first_of_lines(&self.0.raw) {
                let _ = self.0.first.set(first.len());
                long = first.len() > BODY_PARSE_LIMIT_BYTES;
            }
            let room = long.then(|| RULE_MEMORY.take(memory_of(&self.0.raw)));
            let mut p = match room {
                // Read as a body over the limit: its start, when that holds the whole document.
                Some(None) => {
                    let first = &self.0.raw[..BODY_PARSE_LIMIT_BYTES];
                    let mut p = read_body(&self.0.content_type, first, true);
                    if p.unread {
                        self.starve();
                        p.mark_partial();
                    }
                    p
                }
                room => {
                    if let Some(Some(room)) = room {
                        let _ = self.0.room.set(room);
                    }
                    read_body(&self.0.content_type, &self.0.raw, self.0.over)
                }
            };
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

    /// A multipart body as the strict reader alone has it; None when its readers agree.
    pub(crate) fn strict(&self) -> Option<RuleBody> {
        if self.0.json {
            return None;
        }
        self.0
            .strict
            .get_or_init(|| self.get().strict.as_deref().map(|p| p.clone().into()))
            .clone()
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
            || self.starved()
            || self.0.json_asked.load(Ordering::Relaxed)
                && self.0.parsed.get().is_some_and(|p| p.unread)
    }

    /// Marks that a script was refused the document.
    pub fn withhold(&self) {
        self.0.withheld.store(true, Ordering::Relaxed);
    }

    /// Whether a script was refused the document for what is in it.
    pub fn refused(&self) -> bool {
        self.0.withheld.load(Ordering::Relaxed)
    }

    /// Marks that a reader went without the document, or part of it, because other requests had
    /// taken the room. Such a decision is logged, never blocked for it, and exempts nothing.
    pub fn starve(&self) {
        self.0.starved.store(true, Ordering::Relaxed);
    }

    pub fn starved(&self) -> bool {
        self.0.starved.load(Ordering::Relaxed)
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

    /// The length of the document that is read: the first line of a long body of documents one to a
    /// line, else the body.
    pub fn document_len(&self) -> usize {
        self.0.first.get().copied().unwrap_or_else(|| self.len())
    }

    /// What `json` without a pointer reads: every scalar of the document, one a line. Joined once.
    pub fn all_scalars(&self, members: Members) -> &[u8] {
        self.scalars(members).map_or(&[], |(text, _)| text)
    }

    /// [`RuleBody::all_scalars`] with the last value of a repeated name, and only the later of two
    /// paths with one dotted name. None when no two paths share one.
    pub fn scalars_by_name(&self) -> Option<&[u8]> {
        let (_, shared) = self.scalars(Members::Last)?;
        let root = self.json()?.json.as_ref()?;
        let text = shared.then(|| {
            self.0
                .by_name
                .get_or_init(|| dotted_text(root, Members::Last, true).0)
        });
        text.map(Vec::as_slice)
    }

    fn scalars(&self, members: Members) -> Option<(&[u8], bool)> {
        let root = self.json()?.json.as_ref()?;
        let which = usize::from(members == Members::Last);
        let (text, shared) =
            self.0.scalars[which].get_or_init(|| dotted_text(root, members, false));
        Some((text, *shared))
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
    if let Some(lines) = long_lines(content_type, kept, over) {
        return lines;
    }
    let mut p = read_body(content_type, kept, over);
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
    let first = &body[..body.len().min(BODY_PARSE_LIMIT_BYTES)];
    if is_framed_json(media_type) {
        (first, false)
    } else if is_json(media_type) {
        // Of a longer one only the first bytes are kept, and only a whole document in them is read:
        // one that was padded with blanks.
        let over = body.len() > JSON_PARSE_LIMIT_BYTES;
        (if over { first } else { body }, over)
    } else if media_type == "application/x-www-form-urlencoded"
        || media_type.starts_with("multipart/")
    {
        // shortcut: a longer form or multipart body is read up to here without a mark, until large
        // bodies are handled.
        (first, false)
    } else {
        (&[], false)
    }
}

fn read_body(content_type: &[u8], raw: &[u8], over: bool) -> ParsedBody {
    let mut p = ParsedBody {
        content_type: media_type_of(content_type),
        ..Default::default()
    };
    if raw.is_empty() {
        return p;
    }
    // A multipart body gives its parts both ways itself.
    let iso2022 = body_declares_iso2022(content_type, raw);
    if is_json(&p.content_type) {
        read_json_body(raw, over, &mut p);
        if iso2022 {
            p.json.iter_mut().for_each(strip_json_escapes);
        }
    } else if p.content_type == "application/x-www-form-urlencoded" {
        read_form_body(raw, iso2022, &mut p);
    } else if p.content_type.starts_with("multipart/") {
        let f = MULTIPART_PARSE_HOOK
            .get()
            .expect("engine-rules: PARSE_MULTIPART_BODY not installed");
        f(content_type, raw, &mut p);
    }
    p
}

/// Takes the escape sequences of an ISO 2022 charset out of a text, as the application's decoder does.
fn strip_escapes(text: &mut Vec<u8>) {
    if let Cow::Owned(plain) = strip_designations(text) {
        *text = plain;
    }
}

fn strip_json_escapes(value: &mut Value) {
    match value {
        Value::String(s) => strip_escapes(s),
        Value::Array(all) => all.iter_mut().for_each(strip_json_escapes),
        Value::Object(members) => members.iter_mut().for_each(|(name, v)| {
            strip_escapes(name);
            strip_json_escapes(v);
        }),
        _ => {}
    }
}

fn media_type_of(ct: &[u8]) -> String {
    let ct = ct.split(|&c| c == b';').next().unwrap_or_default();
    String::from_utf8_lossy(&wafio_bytetext::strings::to_lowercase(
        wafio_bytetext::strings::trim_whitespace(ct),
    ))
    .into_owned()
}

fn read_json_body(mut raw: &[u8], over: bool, p: &mut ParsedBody) {
    let framed = is_framed_json(&p.content_type);
    // Frames, and the start of a longer body, are read as one whole document or not at all.
    let whole_only = framed || over;
    if !whole_only {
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
        Ok(found) if !(whole_only && found.trailing) => {
            // Documents one to a line (bulk requests, log shipping) are a format of their own and
            // not a document with data after it: nothing is marked. Up to 64 KiB the rules read
            // none, of a longer body the first, so that it is tested whatever follows.
            let lines = found.trailing && is_json_lines(raw);
            if lines {
                JSON_LINES_BODIES.fetch_add(1, Ordering::Relaxed);
                if raw.len() <= BODY_PARSE_LIMIT_BYTES {
                    p.parse_error = "invalid json body".into();
                    return;
                }
            }
            p.json = Some(found.value);
            p.repeats = found.repeats;
            p.trailing = found.trailing;
            if lines || !found.trailing {
                return;
            }
        }
        _ => {}
    }
    p.unread = !framed;
    // For the start of a longer body the caller says why.
    if !over {
        p.parse_error = "invalid json body".into();
    }
}

/// Documents one to a line over the limit of their type, told by `start`: the rules read none of them
/// and nothing is marked. None for any other body.
fn long_lines(content_type: &[u8], start: &[u8], over: bool) -> Option<ParsedBody> {
    if !over {
        return None;
    }
    // shortcut: the line that the end of the start cuts is not checked, and nothing after it.
    let end = start.iter().rposition(|&c| c == b'\n')?;
    // Two lines at least: one document and blank lines is not such a body.
    let mut lines = start.split(|&c| c == b'\n').filter(|line| !is_blank(line));
    if lines.nth(1).is_none() || !is_json_lines(&start[..end]) {
        return None;
    }
    JSON_LINES_BODIES.fetch_add(1, Ordering::Relaxed);
    Some(ParsedBody {
        content_type: media_type_of(content_type),
        ..Default::default()
    })
}

/// The first document of a body of two or more, one to a line.
fn first_of_lines(raw: &[u8]) -> Option<&[u8]> {
    let raw = raw.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(raw);
    let mut lines = raw.split(|&c| c == b'\n').filter(|line| !is_blank(line));
    let first = lines.next()?;
    // Looked for before the whole body is checked: one long document has no second line.
    lines.next()?;
    is_json_lines(raw).then_some(first)
}

fn is_blank(line: &[u8]) -> bool {
    line.iter().all(|c| matches!(c, b' ' | b'\t' | b'\r'))
}

/// Whether each line of `raw` that is not blank is a whole document.
fn is_json_lines(raw: &[u8]) -> bool {
    raw.split(|&c| c == b'\n')
        .all(|line| is_blank(line) || json_text::is_valid_json(line))
}

fn read_form_body(raw: &[u8], iso2022: bool, p: &mut ParsedBody) {
    p.form_pairs = if iso2022 {
        read_form_pairs_without_escapes(raw)
    } else {
        read_form_pairs(raw)
    };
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

/// [`read_form_pairs`] as an application that decodes them with an ISO 2022 charset has them.
pub fn read_form_pairs_without_escapes(s: &[u8]) -> Vec<FormValue> {
    let mut pairs = read_form_pairs(s);
    for pair in &mut pairs {
        strip_escapes(&mut pair.name);
        strip_escapes(&mut pair.value);
    }
    pairs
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

/// One step of the walk in [`in_dotted_name_order`].
enum Walk<'a> {
    One(&'a Value),
    /// The nodes whose dotted names are equal so far, each with what is left of its last name.
    Alike(Vec<(Cow<'a, [u8]>, usize, &'a Value)>),
}

/// Every scalar as `json` without a pointer joins them: by their dotted names ("a.b", "a.10", "a.2"),
/// which is not the order of the tree. Two paths can have one name (a key "a.b", and "b" inside
/// "a"): both values are given, or with `one_per_name` the later one, and the walk returns true. No
/// name is built: the names of a deep document are far longer than it is.
fn in_dotted_name_order<'a>(
    root: &'a Value,
    members: Members,
    one_per_name: bool,
    f: &mut dyn FnMut(&'a [u8]),
) -> bool {
    let mut shared = false;
    let mut left = vec![Walk::One(root)];
    while let Some(step) = left.pop() {
        match step {
            // A name that goes on past a sibling and then sorts before "." or ".x" comes between
            // the sibling and what is inside it.
            Walk::One(node @ Value::Object(m)) if names_interleave(m, members) => {
                left.push(Walk::Alike(vec![(Cow::default(), 0, node)]));
            }
            Walk::One(Value::Object(m)) => {
                let at = left.len();
                left.extend(members.of(m).map(|(_, v)| Walk::One(v)));
                left[at..].reverse();
            }
            Walk::One(Value::Array(a)) => {
                let at = left.len();
                left.extend(written_order(a.len()).map(|i| Walk::One(&a[i])));
                left[at..].reverse();
            }
            Walk::One(v) => {
                if let Some(s) = scalar_text(v) {
                    f(s);
                }
            }
            Walk::Alike(nodes) => {
                let (mut here, mut values) = (None, 0);
                let mut next = Vec::new();
                for (name, at, node) in nodes {
                    if let Some(&byte) = name.get(at) {
                        next.push((byte, (name, at + 1, node)));
                        continue;
                    }
                    match node {
                        Value::Object(m) => next.extend(
                            members
                                .of(m)
                                .map(|(k, v)| (b'.', (Cow::Borrowed(&k[..]), 0, v))),
                        ),
                        Value::Array(a) => {
                            next.extend(a.iter().enumerate().map(|(i, v)| {
                                (b'.', (Cow::Owned(i.to_string().into_bytes()), 0, v))
                            }))
                        }
                        v => {
                            if let Some(s) = scalar_text(v) {
                                values += 1;
                                match one_per_name {
                                    true => here = Some(s),
                                    false => f(s),
                                }
                            }
                        }
                    }
                }
                shared |= values > 1;
                if let Some(s) = here {
                    f(s);
                }
                // Stable, so nodes with one name stay in the order of the tree.
                next.sort_by_key(|&(byte, _)| byte);
                while let Some(&(byte, _)) = next.last() {
                    let from = next.partition_point(|&(b, _)| b < byte);
                    let alike: Vec<_> = next.drain(from..).map(|(_, node)| node).collect();
                    // Alone with some of its name left, a node has nothing to sort against.
                    let alone = matches!(&alike[..], [(name, at, _)] if *at < name.len());
                    left.push(if alone {
                        Walk::One(alike[0].2)
                    } else {
                        Walk::Alike(alike)
                    });
                }
            }
        }
    }
    shared
}

fn dotted_text(root: &Value, members: Members, one_per_name: bool) -> (Vec<u8>, bool) {
    let mut all = Lines::default();
    let shared = in_dotted_name_order(root, members, one_per_name, &mut |v| all.push(v));
    (all.text, shared)
}

fn names_interleave(m: &[(Vec<u8>, Value)], members: Members) -> bool {
    let mut names = members.of(m).map(|(k, _)| k);
    let Some(mut before) = names.next() else {
        return false;
    };
    names.any(|name| {
        let longer = name.len() > before.len() && name.starts_with(before);
        let hit = longer && name[before.len()] <= b'.';
        before = name;
        hit
    })
}

/// `0..n` in the order of the numbers written out: 0, 1, 10, 11, .., 2.
fn written_order(n: usize) -> impl Iterator<Item = usize> {
    let max = n.saturating_sub(1);
    let rest = std::iter::successors((max > 0).then_some(1), move |&i| {
        if i * 10 <= max {
            return Some(i * 10);
        }
        let mut i = i;
        while i % 10 == 9 || i >= max {
            i /= 10;
        }
        (i > 0).then_some(i + 1)
    });
    (n > 0).then_some(0).into_iter().chain(rest)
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
        return dotted_text(root, members, false).0;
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
    use crate::custom_rules::{
        CustomGuiRule, RequestRuleContext, RuleCondition, evaluate_condition, gui_rule_matches,
    };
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
    fn of_two_paths_with_one_name_a_rule_reads_both_values_and_the_later_alone() {
        let rule = |operator: &str, value: &str| CustomGuiRule {
            enabled: true,
            action: "block".into(),
            conditions: vec![RuleCondition {
                field: "json".into(),
                operator: operator.into(),
                value: value.into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        // The order of keys in the document does not matter.
        for (body, both, later) in [
            (r#"{"a":{"b":"attack"},"a.b":"x"}"#, "attack\nx", "x"),
            (r#"{"a.b":"x","a":{"b":"attack"}}"#, "attack\nx", "x"),
            (r#"{"a":{"b":"x"},"a.b":"attack"}"#, "x\nattack", "attack"),
            (r#"{"a.b":"attack","a":{"b":"x"}}"#, "x\nattack", "attack"),
            (r#"{"a":["attack"],"a.0":"x"}"#, "attack\nx", "x"),
            (r#"[{"a.b":"x","a":{"b":"attack"}}]"#, "attack\nx", "x"),
            (r#"{"a.":"x","a":{"":"attack"}}"#, "attack\nx", "x"),
            (r#"{"":{"":"attack"},".":"x"}"#, "attack\nx", "x"),
        ] {
            let ctx = context(b"application/json", body.as_bytes());
            assert_eq!(field(&ctx, "json", ""), both, "{body}");
            assert!(
                gui_rule_matches(&rule("contains", "attack"), &ctx),
                "{body}"
            );
            assert!(gui_rule_matches(&rule("equals", both), &ctx), "{body}");
            assert!(gui_rule_matches(&rule("equals", later), &ctx), "{body}");
            assert!(!evaluate_condition(
                &rule("equals", later).conditions[0],
                &ctx
            ));
        }
    }

    /// What `json` without a pointer had when every name was built: the values of each name.
    fn by_built_names<'a>(v: &'a Value, name: &str, out: &mut BTreeMap<String, Vec<&'a [u8]>>) {
        match v {
            Value::Object(m) => Members::Last.of(m).for_each(|(k, v)| {
                by_built_names(v, &format!("{name}.{}", String::from_utf8_lossy(k)), out)
            }),
            Value::Array(a) => a
                .iter()
                .enumerate()
                .for_each(|(i, v)| by_built_names(v, &format!("{name}.{i}"), out)),
            v => {
                if let Some(s) = scalar_text(v) {
                    out.entry(name.to_owned()).or_default().push(s);
                }
            }
        }
    }

    /// A document whose names run into each other: dots, names that start alike, long arrays.
    fn document(next: &mut impl FnMut(usize) -> usize, depth: usize, out: &mut String) {
        const NAMES: [&str; 12] = [
            "a", "b", "a.b", "a-", "a b", "a.", ".", "", "1", "a.1", "a.10", "ab",
        ];
        match if depth == 0 { 0 } else { next(4) } {
            0 | 1 => out.push_str(&format!("\"{}\"", next(1000))),
            2 => {
                out.push('[');
                for i in 0..[0, 1, 2, 13][next(4)] {
                    out.push_str(if i == 0 { "" } else { "," });
                    document(next, depth - 1, out);
                }
                out.push(']');
            }
            _ => {
                out.push('{');
                for i in 0..next(6) {
                    out.push_str(if i == 0 { "" } else { "," });
                    out.push_str(&format!("\"{}\":", NAMES[next(NAMES.len())]));
                    document(next, depth - 1, out);
                }
                out.push('}');
            }
        }
    }

    #[test]
    fn the_joined_order_is_that_of_the_dotted_names() {
        let mut x = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = move |n: usize| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % n as u64) as usize
        };
        for _ in 0..30_000 {
            let mut body = String::new();
            document(&mut next, 4, &mut body);
            let parsed = parse_body_for_rules(b"application/json", body.as_bytes());
            let root = parsed.json.as_ref().unwrap();
            let mut built = BTreeMap::new();
            by_built_names(root, "json", &mut built);
            let walk = |members, one_per_name| {
                let mut read = Vec::new();
                let shared =
                    in_dotted_name_order(root, members, one_per_name, &mut |v| read.push(v));
                (read, shared)
            };
            let shared = built.values().any(|v| v.len() > 1);
            let all: Vec<_> = built.values().flatten().copied().collect();
            assert_eq!(walk(Members::Last, false), (all, shared), "{body}");
            let later: Vec<_> = built.values().map(|v| v[v.len() - 1]).collect();
            assert_eq!(walk(Members::Last, true), (later, shared), "{body}");
            // With every member nothing is left out.
            let mut every = walk(Members::Every, false).0;
            let mut tree = Vec::new();
            any_scalar(root, Members::Every, &mut |v| {
                tree.push(v);
                false
            });
            every.sort();
            tree.sort();
            assert_eq!(every, tree, "{body}");
        }
    }

    #[test]
    fn array_elements_come_as_their_positions_are_written() {
        for n in [0, 1, 2, 9, 10, 11, 100, 101, 1234] {
            let mut written: Vec<usize> = (0..n).collect();
            written.sort_by_key(|i| i.to_string());
            assert_eq!(written_order(n).collect::<Vec<_>>(), written, "{n}");
        }
    }

    #[test]
    fn the_start_of_a_longer_body_is_read_when_it_is_a_whole_document() {
        let doc = r#"{"cmd":"run"}"#;
        let blanks = " ".repeat(JSON_PARSE_LIMIT_BYTES);
        let framed = format!("{doc}{}x", " ".repeat(BODY_PARSE_LIMIT_BYTES));
        for (content_type, body, value, unread) in [
            ("application/json", format!("{doc}{blanks}"), "run", true),
            ("application/json", format!("{doc}{blanks}x"), "run", true),
            (
                "application/json",
                format!("\u{feff}{doc}{blanks}"),
                "",
                true,
            ),
            ("application/json", format!("{doc}x{blanks}"), "", true),
            ("application/json", format!("{blanks}{doc}"), "", true),
            ("application/grpc+json", framed, "run", false),
        ] {
            let ctx = context(content_type.as_bytes(), body.as_bytes());
            assert_eq!(field(&ctx, "json:/cmd", ""), value);
            let body = ctx.parsed.as_ref().unwrap();
            assert_eq!(body.unread(), unread, "{content_type}");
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
    fn a_declared_iso_2022_body_is_read_without_its_escapes() {
        let read = |media: &str, body: &[u8]| {
            let content_type = format!("{media}; charset=iso-2022-jp");
            parse_body_for_rules(content_type.as_bytes(), body)
        };
        let form = read("application/x-www-form-urlencoded", b"q=UN%1B%28BION");
        assert_eq!(form.form_pairs[0].value, b"UNION");
        assert_eq!(form.form["q"], "UNION");
        let json = read("application/json", br#"{"q":["UN\u001b(BION"]}"#);
        let Some(Value::Object(members)) = &json.json else {
            panic!("no document")
        };
        assert_eq!(
            members[0].1,
            Value::Array(vec![Value::String(b"UNION".to_vec())])
        );
        let undeclared = parse_body_for_rules(b"application/x-www-form-urlencoded", b"q=%1B%28B");
        assert_eq!(undeclared.form_pairs[0].value, b"\x1b(B");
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
            (b"{\"a\":1}\n{\"a\":2}x".to_vec(), true, 1),
            (b"{\"a\":1} {\"a\":2}".to_vec(), true, 1),
            // Documents one to a line are never marked. The first is read only of a body over 64 KiB
            // and within the limit of its type.
            (b"{\"a\":1}\r\n\n{\"a\":2}\n".to_vec(), false, 0),
            (
                [json(BODY_PARSE_LIMIT_BYTES), b"\n{}".to_vec()].concat(),
                false,
                BODY_PARSE_LIMIT_BYTES - 8,
            ),
            (b"{\"a\":1}\n".repeat(limit / 8 + 1), false, 0),
            // Data after a document that is not such lines is marked, on either side.
            (
                [json(BODY_PARSE_LIMIT_BYTES), b"\nx".to_vec()].concat(),
                true,
                BODY_PARSE_LIMIT_BYTES - 8,
            ),
            (
                [b"{\"a\":1}\n".to_vec(), vec![b' '; limit]].concat(),
                true,
                1,
            ),
            (
                [b"x\n".to_vec(), vec![b' '; limit], b"x".to_vec()].concat(),
                true,
                0,
            ),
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

    #[test]
    fn a_text_longer_than_its_body_is_kept() {
        // The names of an array are several times as long as the array.
        let body = RuleBody::new(b"application/json", b"[1]", false);
        let key = ("json", "key", Members::Last);
        let make = || vec![b'x'; 4 << 20];
        assert!(matches!(body.kept_text(key, make), Cow::Borrowed(_)));
        assert!(matches!(
            body.kept_text(key, || unreachable!()),
            Cow::Borrowed(_)
        ));
    }
}
