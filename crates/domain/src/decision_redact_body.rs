//! Body redaction of stored decisions: form, JSON (any depth, cut prefixes), XML element text and
//! attributes, multipart text parts and labelled lines of text; every other byte kept (a JSON value of a form field is
//! written back percent-encoded), never panics.

use std::ops::Range;

use crate::decision_redact::{
    DECISION_REDACTED_MARKER, Evidence, Kind, MatchEvidence, is_redaction_marker,
    is_sensitive_field_name, redact_query_pairs, resembles_attack_payload,
};
use crate::multipart::{Boundary, form_boundaries, read_parts};
use crate::text_helpers::{
    CodePoint, REPLACEMENT_CODE_POINT, decode_query_component, eq_ignore_case, is_valid_utf8,
    push_code_point, to_lowercase, trim_whitespace,
};

/// URL-decodes a key carrying '%'.
fn decode_percent_json_key(key: &[u8]) -> Vec<u8> {
    if key.contains(&b'%') {
        return decode_query_component(key).into_owned();
    }
    key.to_vec()
}

const MARKER: &[u8] = DECISION_REDACTED_MARKER.as_bytes();

#[derive(Clone, Copy, PartialEq, Eq)]
enum BodyKind {
    Form,
    Json,
    Xml,
    Multipart,
}

/// Redacts a stored body copy taken as the whole request body.
pub fn redact_stored_body(body: &[u8], content_type: &[u8], m: &MatchEvidence) -> Vec<u8> {
    redact_stored_body_copy(body, content_type, m, true)
}

/// The agent keeps the first 512 runes as body_preview.
pub const BODY_PREVIEW_LIMIT: usize = 512;
/// The agent keeps the first 4096 bytes as request_body.
pub const REQUEST_BODY_CAPTURE_LIMIT: usize = 4096;

/// Reports whether a stored copy of at most `limit` bytes (or runes) is the
/// whole body of `body_size` bytes.
pub fn is_body_copy_complete(copy: &[u8], body_size: i64, limit: i64) -> bool {
    body_size > 0 && body_size <= limit && copy.len() as i64 == body_size && is_valid_utf8(copy)
}

/// Redacts a stored copy that holds the whole body only when `complete`.
pub fn redact_stored_body_copy(
    body: &[u8],
    content_type: &[u8],
    m: &MatchEvidence,
    complete: bool,
) -> Vec<u8> {
    if body.is_empty() {
        return Vec::new();
    }
    let (kind, boundaries, or_form) = classify_decision_body(body, content_type);
    let mut e = m.parse();
    e.cut = !complete;
    let out = match kind {
        BodyKind::Form => return redact_form_or_text(body, content_type, &e),
        BodyKind::Json => redact_json_text(body, &e),
        BodyKind::Xml => mask_fields(body, xml_secret_fields(body), &e),
        BodyKind::Multipart => redact_multipart_text(body, &boundaries, &e),
    };
    if or_form && out == body {
        return redact_query_pairs(body, &e, Kind::Body, false);
    }
    out
}

/// A body read as a form. One that is a text too, by its label and its white space, also gets the lines that give a
/// value under a secret name.
fn redact_form_or_text(body: &[u8], content_type: &[u8], e: &Evidence) -> Vec<u8> {
    let out = redact_query_pairs(body, e, Kind::Body, false);
    let urlencoded = to_lowercase(trim_whitespace(content_type))
        .starts_with(b"application/x-www-form-urlencoded");
    let text = body.iter().any(u8::is_ascii_whitespace) && (!urlencoded || body.contains(&b'\n'));
    if !text {
        return out;
    }
    mask_fields(&out, labelled_fields(&out), e)
}

fn contains(h: &[u8], n: &[u8]) -> bool {
    memchr::memmem::find(h, n).is_some()
}

fn find(h: &[u8], n: &[u8]) -> Option<usize> {
    memchr::memmem::find(h, n)
}

/// How a stored body is read, the boundaries of a multipart one, and whether it is read as a form too when that reading
/// changes nothing. The label is the client's word, so a body that shows its kind is read as that kind under any label.
fn classify_decision_body(body: &[u8], content_type: &[u8]) -> (BodyKind, Vec<Boundary>, bool) {
    let ct = to_lowercase(trim_whitespace(content_type));
    let (mt, params) = match ct.iter().position(|&c| c == b';') {
        Some(i) => (&ct[..i], &ct[i + 1..]),
        None => (&ct[..], &b""[..]),
    };
    let mt = trim_whitespace(mt);
    let multipart = mt == b"multipart" || mt.starts_with(b"multipart/");
    if multipart {
        let mut boundaries = form_boundaries(content_type);
        boundaries.retain(|b| contains(body, &[b"--", b.value.as_slice()].concat()));
        // Text may stand before the first boundary.
        let preamble =
            !boundaries.is_empty() && contains(&to_lowercase(body), b"content-disposition");
        if body.starts_with(b"--") || preamble {
            if !boundaries.iter().any(Boundary::is_shared) {
                let fallback = boundary_of_content_type(content_type, params, body);
                boundaries.push(Boundary::shared(fallback));
            }
            return (BodyKind::Multipart, boundaries, false);
        }
    }
    let form_label = multipart || mt == b"form" || mt == b"application/x-www-form-urlencoded";
    let t = body.strip_prefix(b"\xef\xbb\xbf").unwrap_or(body);
    let st = t
        .iter()
        .position(|c| !matches!(c, b' ' | b'\t' | b'\r' | b'\n'))
        .unwrap_or(t.len());
    let t = &t[st..];
    if t.starts_with(b"--") && contains(&to_lowercase(t), b"content-disposition") {
        let boundary = boundary_of_content_type(b"", b"", t);
        return (
            BodyKind::Multipart,
            vec![Boundary::shared(boundary)],
            form_label,
        );
    }
    match t.first() {
        Some(b'{' | b'[') => (BodyKind::Json, Vec::new(), form_label),
        Some(b'<') => (BodyKind::Xml, Vec::new(), form_label),
        _ if contains(mt, b"json") => (BodyKind::Json, Vec::new(), true),
        _ => (BodyKind::Form, Vec::new(), false),
    }
}

/// The boundary from the Content-Type parameters, else the body's first line.
fn boundary_of_content_type(content_type: &[u8], lower_params: &[u8], body: &[u8]) -> Vec<u8> {
    if let Some(i) = find(lower_params, b"boundary=") {
        let orig_params = content_type
            .iter()
            .position(|&c| c == b';')
            .map_or(&b""[..], |j| &content_type[j + 1..]);
        if orig_params.len() == lower_params.len() {
            let mut b = &orig_params[i + b"boundary=".len()..];
            if let Some(j) = b.iter().position(|&c| c == b';') {
                b = &b[..j];
            }
            let b = trim_whitespace(b);
            let st = b.iter().position(|&c| c != b'"').unwrap_or(b.len());
            let en = b.iter().rposition(|&c| c != b'"').map_or(st, |k| k + 1);
            let b = &b[st..en.max(st)];
            if !b.is_empty() {
                return b.to_vec();
            }
        }
    }
    let line = match body.iter().position(|&c| c == b'\r' || c == b'\n') {
        Some(i) => &body[..i],
        None => body,
    };
    trim_whitespace(line.strip_prefix(b"--").unwrap_or(line)).to_vec()
}

/// Copies s lazily: nothing is allocated until the first replacement.
struct BodyRewriter<'a> {
    s: &'a [u8],
    b: Vec<u8>,
    copied: usize,
    changed: bool,
}

impl<'a> BodyRewriter<'a> {
    fn new(s: &'a [u8]) -> Self {
        BodyRewriter {
            s,
            b: Vec::new(),
            copied: 0,
            changed: false,
        }
    }

    fn replace(&mut self, start: usize, end: usize, with: &[u8]) {
        if start < self.copied || end < start || end > self.s.len() {
            return;
        }
        if &self.s[start..end] == with {
            return;
        }
        if !self.changed {
            self.b.reserve(self.s.len() + 16);
            self.changed = true;
        }
        self.b.extend_from_slice(&self.s[self.copied..start]);
        self.b.extend_from_slice(with);
        self.copied = end;
    }

    fn result(mut self) -> Vec<u8> {
        if !self.changed {
            return self.s.to_vec();
        }
        self.b.extend_from_slice(&self.s[self.copied..]);
        self.b
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Mode {
    Keep,
    Redact,
    Named,
    PerItem,
}

#[derive(Clone, Copy)]
struct Frame {
    object: bool,
    mode: Mode,
}

const MAX_REDACT_JSON_DEPTH: usize = 64;

fn redact_json_text(s: &[u8], e: &Evidence) -> Vec<u8> {
    let s = &mask_json_pairs(s);
    let mut e = e.clone();
    if e.kind == Kind::Body && e.counts_targets() && (e.cut || redact_json_walk(s, &e, true).1 > 1)
    {
        e.multi = true;
    }
    redact_json_walk(s, &e, false).0
}

/// A JSON text carried as the value of a parameter or of a form field: its secrets are replaced, and the value is
/// written back percent-encoded where it has to be. `None` when there is nothing to hide.
pub(crate) fn redact_embedded_json(value: &[u8]) -> Option<Vec<u8>> {
    let text = decode_query_component(value);
    if !holds_json(&text) {
        return None;
    }
    let redacted = redact_json_text(&text, &Evidence::default());
    (redacted != *text).then(|| encode_value(&redacted))
}

fn holds_json(text: &[u8]) -> bool {
    matches!(text.trim_ascii_start().first(), Some(b'{' | b'['))
}

/// Addresses inside addresses that are read; a deeper one that has a query is hidden whole.
const MAX_ADDRESS_DEPTH: u8 = 3;

/// An address with a query carried as the value of a parameter or of a form field: the secrets of its query are
/// replaced, and the value is written back percent-encoded. `None` when there is nothing to hide.
pub(crate) fn redact_embedded_address(value: &[u8], e: &Evidence) -> Option<Vec<u8>> {
    let text = decode_query_component(value);
    let at = text.iter().position(|&c| c == b'?')?;
    // A text with white space before its '?' is a sentence, not an address.
    if holds_json(&text) || text[..at].iter().any(u8::is_ascii_whitespace) {
        return None;
    }
    let query = &text[at + 1..];
    if e.depth == MAX_ADDRESS_DEPTH {
        return query.contains(&b'=').then(|| MARKER.to_vec());
    }
    let inner = Evidence {
        depth: e.depth + 1,
        ..Evidence::default()
    };
    let redacted = redact_query_pairs(query, &inner, Kind::Query, false);
    (redacted != query).then(|| encode_value(&[&text[..=at], redacted.as_slice()].concat()))
}

/// Percent-encodes what would end a value or decode to something else.
fn encode_value(value: &[u8]) -> Vec<u8> {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = Vec::with_capacity(value.len());
    for &c in value {
        if !c.is_ascii_graphic() || matches!(c, b'%' | b'&' | b';' | b'+' | b'=' | b'#') {
            out.extend_from_slice(&[b'%', HEX[usize::from(c >> 4)], HEX[usize::from(c & 15)]]);
        } else {
            out.push(c);
        }
    }
    out
}

/// What a container of a JSON text has said so far about a pair of a name and a value.
struct Pair {
    start: usize,
    object: bool,
    member: Member,
    elements: usize,
    secret: bool,
    value: Option<Range<usize>>,
}

#[derive(Clone, Copy)]
enum Member {
    Name,
    Value,
    Other,
}

impl Pair {
    /// Takes the value at `span`; `text` is the inside of a string.
    fn take(&mut self, span: Range<usize>, text: Option<&[u8]>, word: bool) {
        let names = || text.is_some_and(|t| is_sensitive_field_name(&collect_json_key_names(t).1));
        if self.object {
            match self.member {
                Member::Name => self.secret |= names(),
                Member::Value => self.value = (!word).then_some(span),
                Member::Other => {}
            }
            self.member = Member::Other;
        } else {
            match self.elements {
                0 => self.secret = names(),
                1 => self.value = (!word).then_some(span),
                _ => {}
            }
            self.elements += 1;
        }
    }

    /// The value to hide, when the container is a pair with a secret name.
    fn hidden(&mut self) -> Option<Range<usize>> {
        let pair = self.object || self.elements == 2;
        self.value.take().filter(|_| pair && self.secret)
    }
}

fn member_of(raw_key: &[u8]) -> Member {
    let key = collect_json_key_names(raw_key).0;
    let is = |name: &[u8]| eq_ignore_case(&key, name);
    if is(b"name") || is(b"key") || is(b"field") || is(b"id") {
        Member::Name
    } else if is(b"value") {
        Member::Value
    } else {
        Member::Other
    }
}

/// Hides the values that a name beside them says are secret: `{"name":"password","value":"x"}` and `["password","x"]`.
fn mask_json_pairs(s: &[u8]) -> Vec<u8> {
    let mut open: Vec<Pair> = Vec::new();
    let mut deeper = 0usize;
    let mut hidden: Vec<Range<usize>> = Vec::new();
    let mut close = |open: &mut Vec<Pair>, end: usize| {
        let Some(mut pair) = open.pop() else {
            return;
        };
        hidden.extend(pair.hidden());
        if let Some(around) = open.last_mut() {
            around.take(pair.start..end, None, false);
        }
    };
    let mut i = 0;
    while i < s.len() {
        match s[i] {
            b' ' | b'\t' | b'\r' | b'\n' | b':' | b',' => i += 1,
            c @ (b'{' | b'[') => {
                if deeper > 0 || open.len() == MAX_REDACT_JSON_DEPTH {
                    deeper += 1;
                } else {
                    open.push(Pair {
                        start: i,
                        object: c == b'{',
                        member: Member::Other,
                        elements: 0,
                        secret: false,
                        value: None,
                    });
                }
                i += 1;
            }
            b'}' | b']' => {
                i += 1;
                if deeper > 0 {
                    deeper -= 1;
                } else {
                    close(&mut open, i);
                }
            }
            c => {
                let (end, text) = if c == b'"' {
                    let (end, closed) = end_of_json_string(s, i);
                    (end, Some(&s[i + 1..end - usize::from(closed)]))
                } else {
                    let len = s[i + 1..].iter().position(|&c| is_json_delimiter(c));
                    (len.map_or(s.len(), |len| i + 1 + len), None)
                };
                if deeper == 0
                    && let Some(pair) = open.last_mut()
                {
                    if pair.object && is_key_position(s, end) {
                        pair.member = text.map_or(Member::Other, member_of);
                    } else {
                        let word = matches!(&s[i..end], b"true" | b"false" | b"null");
                        pair.take(i..end, text, word);
                    }
                }
                i = end;
            }
        }
    }
    // A cut text leaves its containers open.
    while !open.is_empty() {
        close(&mut open, s.len());
    }
    hidden.sort_unstable_by_key(|span| span.start);
    let mut w = BodyRewriter::new(s);
    let marker = quoted(MARKER);
    for span in hidden {
        w.replace(span.start, span.end, &marker);
    }
    w.result()
}

fn quoted(v: &[u8]) -> Vec<u8> {
    [b"\"", v, b"\""].concat()
}

/// One pass over a JSON text. Containers deeper than `MAX_REDACT_JSON_DEPTH` are only counted in
/// `over`, and every value inside them is redacted. In `count` mode nothing is rewritten and `n` counts
/// the values under the evidence's target.
struct JsonWalk<'a> {
    s: &'a [u8],
    e: &'a Evidence,
    count: bool,
    w: BodyRewriter<'a>,
    stack: [Frame; MAX_REDACT_JSON_DEPTH],
    depth: usize,
    over: usize,
    expect_key: bool,
    pending: Mode,
    count_next: bool,
    n: usize,
}

fn redact_json_walk(s: &[u8], e: &Evidence, count: bool) -> (Vec<u8>, usize) {
    JsonWalk {
        s,
        e,
        count,
        w: BodyRewriter::new(s),
        stack: [Frame {
            object: false,
            mode: Mode::Keep,
        }; MAX_REDACT_JSON_DEPTH],
        depth: 0,
        over: 0,
        expect_key: false,
        pending: Mode::Keep,
        count_next: false,
        n: 0,
    }
    .run()
}

impl<'a> JsonWalk<'a> {
    fn run(mut self) -> (Vec<u8>, usize) {
        let s = self.s;
        let mut i = 0;
        while i < s.len() {
            let c = s[i];
            match c {
                b' ' | b'\t' | b'\r' | b'\n' | b':' => i += 1,
                b',' => {
                    if self.in_object() {
                        self.expect_key = true;
                    }
                    i += 1;
                }
                b'{' | b'[' => {
                    self.open(c);
                    i += 1;
                }
                b'}' | b']' => {
                    self.close();
                    i += 1;
                }
                b'"' => i = self.string(i),
                _ => i = self.literal(i),
            }
        }
        (self.w.result(), self.n)
    }

    fn in_object(&self) -> bool {
        self.over == 0 && self.depth > 0 && self.stack[self.depth - 1].object
    }

    /// How the next value is handled: by the key before it inside an object, by the container
    /// inside an array.
    fn value_mode(&self) -> Mode {
        if self.over > 0 {
            Mode::Redact
        } else if self.depth == 0 {
            Mode::Keep
        } else if self.stack[self.depth - 1].object {
            self.pending
        } else {
            self.stack[self.depth - 1].mode
        }
    }

    /// Counts a value of the target and clears the mark that asked for it.
    fn count_value(&mut self) {
        if self.count_next {
            self.n += 1;
            self.count_next = false;
        }
    }

    fn open(&mut self, c: u8) {
        self.count_value();
        let mut mode = self.value_mode();
        if mode == Mode::Named {
            mode = if self.e.cred || self.e.value_known {
                Mode::Redact
            } else {
                Mode::Keep
            };
        }
        if self.over > 0 || self.depth == self.stack.len() {
            self.over += 1;
        } else {
            self.stack[self.depth] = Frame {
                object: c == b'{',
                mode,
            };
            self.depth += 1;
        }
        self.expect_key = c == b'{';
        self.pending = Mode::Keep;
    }

    fn close(&mut self) {
        if self.over > 0 {
            self.over -= 1;
        } else {
            self.depth = self.depth.saturating_sub(1);
        }
        self.expect_key = false;
        self.count_next = false;
    }

    /// Handles the string at `s[i]`, a key or a value; returns the index after it.
    fn string(&mut self, i: usize) -> usize {
        let s = self.s;
        let (end, closed) = end_of_json_string(s, i);
        let inner = &s[i + 1..end - usize::from(closed)];
        if self.over > 0 {
            if !is_key_position(s, end) && !is_redaction_marker(inner) && !self.count {
                self.w.replace(i, end, &quoted(MARKER));
            }
            return end;
        }
        if self.in_object() && self.expect_key {
            self.pending = key_mode_for_json_key(inner, self.stack[self.depth - 1].mode, self.e);
            self.count_next = self.count && self.pending >= Mode::Named;
            self.expect_key = false;
            return end;
        }
        if self.count_next {
            if !is_redaction_marker(inner) {
                self.n += 1;
            }
            self.count_next = false;
        }
        if !self.count {
            match self.value_mode() {
                Mode::Redact => {
                    if !is_redaction_marker(inner) {
                        self.w.replace(i, end, &quoted(MARKER));
                    }
                }
                Mode::PerItem => {
                    if !resembles_attack_payload(inner) && !is_redaction_marker(inner) {
                        self.w.replace(i, end, &quoted(MARKER));
                    }
                }
                Mode::Named => {
                    let nv = self.e.named_value(inner);
                    if nv != inner {
                        self.w.replace(i, end, &quoted(&nv));
                    }
                }
                Mode::Keep => {}
            }
        }
        end
    }

    /// Handles the bare number, `true`, `false`, `null` or stray text at `s[i]`; returns the index
    /// after it.
    fn literal(&mut self, i: usize) -> usize {
        let s = self.s;
        let mut j = i;
        while j < s.len() && !is_json_delimiter(s[j]) {
            j += 1;
        }
        if j == i {
            j += 1;
        }
        let lit = &s[i..j];
        if (self.in_object() && self.expect_key) || (self.over > 0 && is_key_position(s, j)) {
            return j;
        }
        self.count_value();
        if lit != b"true" && lit != b"false" && lit != b"null" && !self.count {
            match self.value_mode() {
                Mode::Redact | Mode::PerItem => self.w.replace(i, j, &quoted(MARKER)),
                Mode::Named => {
                    let nv = self.e.named_value(lit);
                    if nv != lit {
                        self.w.replace(i, j, &quoted(&nv));
                    }
                }
                Mode::Keep => {}
            }
        }
        j
    }
}

fn key_mode_for_json_key(raw_key: &[u8], inherited: Mode, e: &Evidence) -> Mode {
    let (unescaped, decoded) = collect_json_key_names(raw_key);
    let secret = is_sensitive_field_name(&decoded)
        || (unescaped != decoded && is_sensitive_field_name(&unescaped));
    if !secret {
        return inherited;
    }
    if e.kind == Kind::Body && eq_ignore_case(&decoded, &e.target) {
        return if e.multi { Mode::PerItem } else { Mode::Named };
    }
    Mode::Redact
}

fn is_key_position(s: &[u8], mut i: usize) -> bool {
    while i < s.len() && matches!(s[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    i < s.len() && s[i] == b':'
}

fn is_json_delimiter(c: u8) -> bool {
    matches!(
        c,
        b' ' | b'\t' | b'\r' | b'\n' | b',' | b':' | b'{' | b'}' | b'[' | b']' | b'"'
    )
}

/// The index just past the string starting at s[i] and whether it closed.
fn end_of_json_string(s: &[u8], i: usize) -> (usize, bool) {
    let mut j = i + 1;
    while j < s.len() {
        match s[j] {
            b'\\' => j += 1,
            b'"' => return (j + 1, true),
            _ => {}
        }
        j += 1;
    }
    (s.len(), false)
}

fn collect_json_key_names(raw: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let unescaped = unescape_json_string(raw).unwrap_or_else(|| raw.to_vec());
    let decoded = decode_percent_json_key(&unescaped);
    (unescaped, decoded)
}

/// Decodes the escapes of a raw JSON string body as encoding/json does (lone
/// surrogate → U+FFFD); None for a malformed escape.
pub(crate) fn unescape_json_string(raw: &[u8]) -> Option<Vec<u8>> {
    if !raw.contains(&b'\\') {
        return Some(raw.to_vec());
    }
    let mut b = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        let c = raw[i];
        if c != b'\\' {
            b.push(c);
            i += 1;
            continue;
        }
        i += 1;
        if i >= raw.len() {
            return None;
        }
        match raw[i] {
            b'"' | b'\\' | b'/' => b.push(raw[i]),
            b'b' => b.push(0x08),
            b'f' => b.push(0x0C),
            b'n' => b.push(b'\n'),
            b'r' => b.push(b'\r'),
            b't' => b.push(b'\t'),
            b'u' => {
                let mut r = parse_json_hex4(raw, i + 1)?;
                i += 4;
                if (0xD800..0xE000).contains(&r) {
                    let mut r2 = None;
                    if i + 2 < raw.len() && raw[i + 1] == b'\\' && raw[i + 2] == b'u' {
                        r2 = parse_json_hex4(raw, i + 3);
                    }
                    match r2 {
                        Some(r2)
                            if (0xD800..0xDC00).contains(&r) && (0xDC00..0xE000).contains(&r2) =>
                        {
                            r = (((r - 0xD800) << 10) | (r2 - 0xDC00)) + 0x10000;
                            i += 6;
                        }
                        _ => r = REPLACEMENT_CODE_POINT,
                    }
                }
                push_code_point(&mut b, r);
            }
            _ => return None,
        }
        i += 1;
    }
    Some(b)
}

fn parse_json_hex4(raw: &[u8], i: usize) -> Option<CodePoint> {
    if i + 4 > raw.len() {
        return None;
    }
    let mut r: CodePoint = 0;
    for &c in &raw[i..i + 4] {
        let d = (c as char).to_digit(16)?;
        r = (r << 4) | d as CodePoint;
    }
    Some(r)
}

/// Replaces the content of secret-named text parts of a raw multipart body, as any reader finds them.
fn redact_multipart_text(s: &[u8], boundaries: &[Boundary], e: &Evidence) -> Vec<u8> {
    let form = read_parts(s, boundaries);
    let fields: Vec<(&[u8], Range<usize>)> = form
        .parts
        .iter()
        .filter(|p| p.is_field)
        .filter_map(|p| {
            let secret = p.names.iter().find(|n| is_sensitive_field_name(n));
            let name = secret.or_else(|| p.names.first())?;
            Some((name.as_slice(), p.offset..p.offset + p.body.len()))
        })
        .collect();
    redact_json_parts(mask_fields(s, fields, e), boundaries)
}

/// Hides the secrets of a JSON text that a part without a secret name holds.
fn redact_json_parts(s: Vec<u8>, boundaries: &[Boundary]) -> Vec<u8> {
    let form = read_parts(&s, boundaries);
    let mut w = BodyRewriter::new(&s);
    for part in form.parts.iter().filter(|p| p.is_field) {
        let span = part.offset..part.offset + part.body.len();
        let body = &s[span.clone()];
        if !part.names.iter().any(|n| is_sensitive_field_name(n)) && holds_json(body) {
            w.replace(
                span.start,
                span.end,
                &redact_json_text(body, &Evidence::default()),
            );
        }
    }
    w.result()
}

/// The values that a line of text gives under a secret name, as a mail or a log writes them: `password: x`, `token="x"`.
fn labelled_fields(s: &[u8]) -> Vec<(&[u8], Range<usize>)> {
    let in_name =
        |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-' | b'[' | b']');
    let mut fields = Vec::new();
    let mut line_end = 0;
    for at in memchr::memchr2_iter(b':', b'=', s) {
        let mut end = at;
        while end > 0 && matches!(s[end - 1], b' ' | b'\t' | b'"' | b'\'') {
            end -= 1;
        }
        let start = s[..end]
            .iter()
            .rposition(|&c| !in_name(c))
            .map_or(0, |i| i + 1);
        let name = &s[start..end];
        if !is_sensitive_field_name(name) {
            continue;
        }
        let mut from = at + 1;
        while matches!(s.get(from), Some(b' ' | b'\t')) {
            from += 1;
        }
        if line_end < from {
            line_end = memchr::memchr2(b'\r', b'\n', &s[from..]).map_or(s.len(), |i| from + i);
        }
        let rest = &s[from..line_end];
        let value = match rest.first() {
            Some(&quote @ (b'"' | b'\'')) => {
                let len = memchr::memchr(quote, &rest[1..]).unwrap_or(rest.len() - 1);
                from + 1..from + 1 + len
            }
            // After ':' the value is the rest of the line, after '=' it ends where a word or a pair does.
            _ if s[at] == b':' => from..from + rest.trim_ascii_end().len(),
            _ => {
                let len = rest
                    .iter()
                    .position(|&c| c.is_ascii_whitespace() || matches!(c, b'&' | b';' | b','));
                from..from + len.unwrap_or(rest.len())
            }
        };
        if !value.is_empty() {
            fields.push((name, value));
        }
    }
    fields
}

/// Replaces the values that stand under secret names. `fields` are in the order of the body.
fn mask_fields(s: &[u8], fields: Vec<(&[u8], Range<usize>)>, e: &Evidence) -> Vec<u8> {
    let mut e = e.clone();
    if e.kind == Kind::Body && e.counts_targets() {
        let n = fields
            .iter()
            .filter(|(name, span)| *name == e.target && !is_redaction_marker(&s[span.clone()]))
            .count();
        e.multi = n > 1 || e.cut;
    }
    // Readings that overlap are masked as one.
    let mut masked: Vec<(&[u8], Range<usize>)> = Vec::new();
    for (name, span) in fields {
        if !is_sensitive_field_name(name) {
            continue;
        }
        match masked.last_mut() {
            Some((_, last)) if span.start < last.end => last.end = last.end.max(span.end),
            _ => masked.push((name, span)),
        }
    }
    let mut w = BodyRewriter::new(s);
    for (name, span) in masked {
        let val = &s[span.clone()];
        if val.is_empty() || is_redaction_marker(val) {
            continue;
        }
        let mut nv = MARKER.to_vec();
        if e.kind == Kind::Body && name == e.target {
            if e.exact && e.multi {
                if resembles_attack_payload(val) {
                    continue;
                }
            } else {
                nv = e.named_value(val);
            }
        }
        w.replace(span.start, span.end, &nv);
    }
    w.result()
}

/// The secret name of an XML element or attribute: its part after the namespace prefix, else the whole of it.
fn secret_xml_name(name: &[u8]) -> Option<&[u8]> {
    let local = name.rsplit(|&c| c == b':').next().unwrap_or(name);
    [local, name]
        .into_iter()
        .find(|n| is_sensitive_field_name(n))
}

/// Where the next `end` after `from` stops, or the end of `s`.
fn past(s: &[u8], from: usize, end: &[u8]) -> usize {
    let from = from.min(s.len());
    find(&s[from..], end).map_or(s.len(), |i| from + i + end.len())
}

fn skip_xml_space(s: &[u8], mut i: usize) -> usize {
    while s.get(i).is_some_and(u8::is_ascii_whitespace) {
        i += 1;
    }
    i
}

fn end_of_xml_name(s: &[u8], mut i: usize) -> usize {
    while s
        .get(i)
        .is_some_and(|&c| !c.is_ascii_whitespace() && !matches!(c, b'=' | b'/' | b'>'))
    {
        i += 1;
    }
    i
}

/// Elements of an XML body that are followed by name. Deeper ones are only counted, and what stands in them is hidden.
const MAX_XML_DEPTH: usize = 64;

#[derive(Clone, Copy)]
struct Element<'a> {
    tag: &'a [u8],
    /// The secret name the element's text stands under: its own, or the one that its `name` attribute gives.
    secret: Option<&'a [u8]>,
    /// The element is, or is inside, the `value` that goes with a secret `name`.
    paired: Option<&'a [u8]>,
    /// A `name` or `key` child holds a secret name: the `value` that follows is its value.
    next_value: Option<&'a [u8]>,
    /// The secret name of the element or of the nearest one around it: a `value` element below it holds that value.
    under: Option<&'a [u8]>,
}

/// The XML-RPC calls that take a password by position or in a list.
#[derive(Clone, Copy)]
enum Call {
    Blog,
    Multicall,
    Other,
}

struct XmlWalk<'a> {
    s: &'a [u8],
    fields: Vec<(&'a [u8], Range<usize>)>,
    open: Vec<Element<'a>>,
    deeper: usize,
    call: Call,
    /// `param` elements of `params` opened so far.
    params: usize,
}

/// The name that stands for a value that is hidden by its place.
const BY_PLACE: &[u8] = b"password";

fn local_name(name: &[u8]) -> &[u8] {
    name.rsplit(|&c| c == b':').next().unwrap_or(name)
}

impl<'a> XmlWalk<'a> {
    /// The password of a WordPress call is its second, third or fourth parameter, or stands in a list of a
    /// `system.multicall`.
    fn by_place(&self) -> Option<&'static [u8]> {
        if self.open.first()?.tag != b"methodCall" {
            return None;
        }
        let container = |e: &&Element| matches!(e.tag, b"struct" | b"array");
        let hidden = match self.call {
            Call::Blog => {
                (2..=4).contains(&self.params)
                    && self.open.iter().any(|e| e.tag == b"param")
                    && !self.open.iter().any(|e| container(&e))
            }
            Call::Multicall => self
                .open
                .iter()
                .rev()
                .find(container)
                .is_some_and(|e| e.tag == b"array"),
            Call::Other => false,
        };
        hidden.then_some(BY_PLACE)
    }

    /// The run of text in `run`, judged by the element it stands in directly.
    fn text(&mut self, run: Range<usize>) {
        let s = self.s;
        let t = &s[run.clone()];
        let start = run.start + t.len() - t.trim_ascii_start().len();
        let text = t.trim_ascii();
        if text.is_empty() {
            return;
        }
        let span = start..start + text.len();
        if self.deeper > 0 {
            self.fields.push((BY_PLACE, span));
            return;
        }
        let Some(&element) = self.open.last() else {
            return;
        };
        if let Some(name) = element
            .paired
            .or(element.secret)
            .or_else(|| self.by_place())
        {
            self.fields.push((name, span));
        }
        if self.open.len() == 2 && self.open[0].tag == b"methodCall" && element.tag == b"methodName"
        {
            let blog = [&b"wp."[..], b"blogger.", b"metaWeblog.", b"mt."];
            if blog.iter().any(|prefix| text.starts_with(prefix)) {
                self.call = Call::Blog;
            } else if text == b"system.multicall" {
                self.call = Call::Multicall;
            }
        }
        let tag = local_name(element.tag);
        if (tag.eq_ignore_ascii_case(b"name") || tag.eq_ignore_ascii_case(b"key"))
            && is_sensitive_field_name(text)
            && let Some(around) = self.open.iter_mut().rev().nth(1)
        {
            around.next_value = Some(text);
        }
    }

    /// Reads the start tag at `at` and returns the index after it.
    fn start_tag(&mut self, at: usize) -> usize {
        let s = self.s;
        let mut j = end_of_xml_name(s, at + 1);
        let tag = &s[at + 1..j];
        let mut attributes: Vec<(&[u8], Range<usize>)> = Vec::new();
        loop {
            while s
                .get(j)
                .is_some_and(|&c| c.is_ascii_whitespace() || c == b'/')
            {
                j += 1;
            }
            if j >= s.len() || s[j] == b'>' {
                break;
            }
            // The first byte belongs to the name whatever it is, so that the loop moves on.
            let end = end_of_xml_name(s, j + 1);
            let attribute = &s[j..end];
            j = skip_xml_space(s, end);
            if s.get(j) != Some(&b'=') {
                continue;
            }
            j = skip_xml_space(s, j + 1);
            let value = match s.get(j) {
                Some(&quote @ (b'"' | b'\'')) => {
                    let start = j + 1;
                    let end = memchr::memchr(quote, &s[start..]).map_or(s.len(), |k| start + k);
                    j = (end + 1).min(s.len());
                    start..end
                }
                _ => {
                    let start = j;
                    while s
                        .get(j)
                        .is_some_and(|&c| !c.is_ascii_whitespace() && c != b'>')
                    {
                        j += 1;
                    }
                    start..j
                }
            };
            attributes.push((attribute, value));
        }
        let own = secret_xml_name(tag);
        let named = attributes.iter().find_map(|(attribute, value)| {
            let attribute = local_name(attribute);
            let names = [&b"name"[..], b"key", b"id", b"field"];
            let value = &s[value.clone()];
            (names.iter().any(|n| attribute.eq_ignore_ascii_case(n))
                && is_sensitive_field_name(value))
            .then_some(value)
        });
        let is_value = local_name(tag).eq_ignore_ascii_case(b"value");
        let paired = self.open.last_mut().and_then(|around| {
            around.paired.or_else(|| {
                if is_value {
                    around.next_value.take().or(around.under)
                } else {
                    None
                }
            })
        });
        let hidden = self.deeper > 0 || self.open.len() == MAX_XML_DEPTH;
        for (attribute, value) in attributes {
            let name = secret_xml_name(attribute)
                .or_else(|| {
                    let declares = attribute.starts_with(b"xmlns");
                    own.or(paired).filter(|_| !declares)
                })
                .or_else(|| named.filter(|_| local_name(attribute).eq_ignore_ascii_case(b"value")))
                .or(hidden.then_some(BY_PLACE));
            if let Some(name) = name {
                self.fields.push((name, value));
            }
        }
        let next = (j + 1).min(s.len());
        if s[..next].ends_with(b"/>") {
            return next;
        }
        if hidden {
            self.deeper += 1;
            return next;
        }
        if tag == b"param" && self.open.last().is_some_and(|e| e.tag == b"params") {
            self.params += 1;
        }
        let under = own.or(named).or(self.open.last().and_then(|e| e.under));
        self.open.push(Element {
            tag,
            secret: own.or(named),
            paired,
            next_value: None,
            under,
        });
        next
    }

    fn run(mut self) -> Vec<(&'a [u8], Range<usize>)> {
        let s = self.s;
        let mut i = 0;
        while i < s.len() {
            // A '<' that starts no markup is text.
            let markup = memchr::memchr_iter(b'<', &s[i..])
                .map(|k| i + k)
                .find(|&k| {
                    s.get(k + 1).is_some_and(|&c| {
                        c.is_ascii_alphabetic()
                            || matches!(c, b'_' | b':' | b'/' | b'!' | b'?')
                            || c >= 0x80
                    })
                });
            let at = markup.unwrap_or(s.len());
            self.text(i..at);
            if at == s.len() {
                break;
            }
            let tag = &s[at..];
            if tag.starts_with(b"<!--") {
                i = past(s, at + 4, b"-->");
            } else if tag.starts_with(b"<![CDATA[") {
                let start = at + 9;
                i = past(s, start, b"]]>");
                let end = if s[..i].ends_with(b"]]>") { i - 3 } else { i };
                self.text(start..end);
            } else if matches!(tag[1], b'!' | b'?') {
                i = past(s, at + 2, b">");
            } else if tag[1] == b'/' {
                let closed = &s[at + 2..end_of_xml_name(s, at + 2)];
                if self.deeper > 0 {
                    self.deeper -= 1;
                } else if let Some(k) = self.open.iter().rposition(|e| e.tag == closed) {
                    self.open.truncate(k);
                }
                i = past(s, at + 2, b">");
            } else {
                i = self.start_tag(at);
            }
        }
        self.fields
    }
}

/// The values of an XML body that stand under a secret name: the text and CDATA directly inside a secret-named element,
/// its attributes, secret-named attributes, the value beside a secret name, a `value` element below a secret name and
/// the password of a WordPress call. A cut body leaves its elements open, so its end is covered.
fn xml_secret_fields(s: &[u8]) -> Vec<(&[u8], Range<usize>)> {
    XmlWalk {
        s,
        fields: Vec::new(),
        open: Vec::new(),
        deeper: 0,
        call: Call::Other,
        params: 0,
    }
    .run()
}
