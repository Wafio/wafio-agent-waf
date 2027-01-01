//! One reading of a multipart/form-data body for every caller. Applications read the same bytes in
//! different ways, so the body is read as this crate's strict reader, PHP, the CRLF readers (python-multipart,
//! Rack, busboy), Django and Werkzeug each read it, and the parts are merged by where their bytes are. An
//! honest body reads the same to all of them: one entry per part.
//!
//! Every reading walks the body once, and its parts do not overlap, so the parts of one boundary hold at most
//! [`READINGS`] bodies of bytes.

use std::borrow::Cow;
use std::ops::Range;

use memchr::memmem;
use wafio_bytetext::html::unescape;

use super::{
    MultipartParser, PartHeaders, ReadError, decode_quoted_printable, last_path_component,
    split_media_type,
};
use crate::charset::{names_iso2022, strip_designations};
use crate::text_helpers::{to_lowercase, trim_whitespace};

/// How many times one part's bytes can be read: the five readings, and the shorter end busboy takes.
pub const READINGS: usize = 6;
/// The most names, and the most file names, kept for one part.
const PART_NAME_LIMIT: usize = 16;
/// The smallest line buffer of PHP's reader; a longer line reaches it in pieces of this size.
const PHP_LINE_BYTES: usize = 5120;
/// A part header value is read up to this many bytes, and one reading takes up to this many parts: far past
/// what a client sends. A body past one of them is malformed, and the agent refuses a longer header.
pub(super) const HEADER_VALUE_BYTES: usize = 16 * 1024;
const PART_LIMIT: usize = 4096;

/// One part, with everything any reading takes it for.
#[derive(Clone, Debug, Default)]
pub struct FormPart<'a> {
    /// Field names, the one PHP reads first.
    pub names: Vec<Vec<u8>>,
    /// File names as written (plain, `filename*` and continuations), empty ones left out.
    pub file_names: Vec<Vec<u8>>,
    /// Some reading hands the part to the application as a field value.
    pub is_field: bool,
    /// The Content-Type values the readings look at.
    pub content_types: Vec<Vec<u8>>,
    /// The Content-Disposition values the readings look at.
    pub dispositions: Vec<Vec<u8>>,
    /// The Content-Transfer-Encoding values.
    pub encodings: Vec<Vec<u8>>,
    /// The part's bytes as sent.
    pub body: &'a [u8],
    /// Where `body` starts in the whole body.
    pub offset: usize,
    /// Every reading takes these bytes, and only these, as one whole file that has a Content-Type.
    pub only_a_file: bool,
    /// The body ends inside this part.
    pub truncated: bool,
    /// The request or the part names a charset of the ISO 2022 family.
    pub iso2022: bool,
    /// The strict reader takes a part of these bytes.
    pub strict: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Form<'a> {
    /// In the order of the body.
    pub parts: Vec<FormPart<'a>>,
    /// The strict reading stopped before the end: a part header did not parse, a part was missing where
    /// one was due, or the body ends inside a part.
    pub malformed: bool,
    /// The readings do not take the same parts.
    pub differ: bool,
    /// A part header value is longer than what is read.
    pub long_header: bool,
}

impl FormPart<'_> {
    /// The first Content-Type of the part, empty when it has none.
    pub fn content_type(&self) -> &[u8] {
        self.content_types.first().map_or(b"", Vec::as_slice)
    }

    /// A file for the readers above that formidable hands over as a field: it has no Content-Type.
    pub fn may_be_field(&self) -> bool {
        !self.is_field && !self.file_names.is_empty() && self.content_types.is_empty()
    }

    /// The body as UTF-16 text, when a reader decodes it so: a byte order mark says which (ASP.NET), or
    /// the part names little-endian UTF-16 (busboy).
    fn utf16(&self) -> Option<Vec<u8>> {
        let named = || {
            self.content_types.iter().any(|value| {
                params(value, b"\"").iter().any(|(key, values)| {
                    key == b"charset"
                        && values.iter().any(|charset| {
                            [&b"utf16le"[..], b"utf-16le", b"ucs2", b"ucs-2"]
                                .iter()
                                .any(|n| charset.eq_ignore_ascii_case(n))
                        })
                })
            })
        };
        let (text, little) = match self.body {
            [0xff, 0xfe, rest @ ..] => (rest, true),
            [0xfe, 0xff, rest @ ..] => (rest, false),
            _ if named() => (self.body, true),
            _ => return None,
        };
        let units = text.chunks_exact(2).map(|p| {
            if little {
                u16::from_le_bytes([p[0], p[1]])
            } else {
                u16::from_be_bytes([p[0], p[1]])
            }
        });
        let text: String = char::decode_utf16(units)
            .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
            .collect();
        Some(text.into_bytes())
    }

    /// The body, then what each Content-Transfer-Encoding label or UTF-16 turns it into when that differs.
    /// A byte that is not valid in the encoding is passed over, never the end of the value.
    pub fn values(&self) -> Vec<Cow<'_, [u8]>> {
        let labelled = |name: &[u8]| {
            self.encodings.iter().any(|encoding| {
                let token = encoding.split(|&c| c == b';').next().unwrap_or_default();
                to_lowercase(trim_whitespace(token)) == name
            })
        };
        let mut decoded = Vec::new();
        decoded.extend(self.utf16());
        if labelled(b"quoted-printable") {
            decoded.push(
                decode_quoted_printable(self.body)
                    .unwrap_or_else(|| decode_quoted_printable_lenient(self.body)),
            );
        }
        if labelled(b"base64") {
            // Some decoders stop at the first padding, others read on.
            let mut segments = self.body.split(|&c| c == b'=').map(decode_base64_lenient);
            let first = segments.next().unwrap_or_default();
            let mut all = first.clone();
            segments.for_each(|s| all.extend(s));
            decoded.extend([first, all]);
        }
        let mut out = vec![Cow::Borrowed(self.body)];
        for v in decoded {
            if !out.iter().any(|o| **o == *v) {
                out.push(Cow::Owned(v));
            }
        }
        if self.iso2022 {
            let plain: Vec<Vec<u8>> = out
                .iter()
                .filter_map(|v| match strip_designations(v) {
                    Cow::Owned(plain) => Some(plain),
                    Cow::Borrowed(_) => None,
                })
                .collect();
            out.extend(plain.into_iter().map(Cow::Owned));
        }
        out
    }

    /// The file names an application can store the upload under: each as written and as its last path
    /// component, with `/` alone or `\` too, and cleaned as Django cleans one.
    pub fn base_names(&self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for name in &self.file_names {
            let base = last_path_component(name);
            let windows = name.rsplit(|&c| c == b'/' || c == b'\\').next();
            let windows = windows.unwrap_or_default().to_vec();
            let mut cleaned = unescape(&windows);
            cleaned.retain(|&c| c >= 0x20 && c != 0x7f);
            for candidate in [base, windows, cleaned] {
                push_name(&mut out, candidate);
            }
        }
        out
    }
}

/// A boundary a reader can take from the Content-Type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Boundary {
    pub value: Vec<u8>,
    /// The one kind of reader that takes it from a header the others read otherwise; `None`: every reading.
    only: Option<Reader>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reader {
    Php,
    /// Those that stop at a character a token cannot hold: Werkzeug and `@fastify/busboy`.
    Token,
}

impl Boundary {
    /// A boundary every reading uses.
    pub fn shared(value: Vec<u8>) -> Self {
        Self { value, only: None }
    }

    /// Whether the header gives it to more than one kind of reader.
    pub fn is_shared(&self) -> bool {
        self.only.is_none()
    }
}

/// The boundaries a reader can take from `content_type`. The shared ones are the strict reading, what PHP
/// takes (the text after the first `boundary`) and every `boundary` parameter; an honest header gives one.
/// Two more are read by their own readers alone: PHP's with the blank it keeps before a `;`, and the token
/// that Werkzeug stops at.
pub fn form_boundaries(content_type: &[u8]) -> Vec<Boundary> {
    let content_type = trim_whitespace(content_type);
    let mut shared: Vec<Vec<u8>> = Vec::new();
    let mut add = |b: &[u8]| {
        if !b.is_empty() && shared.len() < 3 && !shared.iter().any(|o| o == b) {
            shared.push(b.to_vec());
        }
    };
    if let Some((_, params)) = split_media_type(content_type)
        && let Some(b) = params.get(&b"boundary"[..])
    {
        add(b);
    }
    let php = php_boundary(content_type);
    if let Some((b, quoted)) = php {
        add(if quoted { b } else { b.trim_ascii_end() });
    }
    for (key, values) in params(content_type, b"\"") {
        if key == b"boundary" {
            values.iter().for_each(|v| add(v));
        }
    }
    let mut out: Vec<Boundary> = shared.into_iter().map(Boundary::shared).collect();
    let token = token_params(content_type)
        .into_iter()
        .rfind(|(key, _)| key == b"boundary")
        .and_then(|(_, values)| values.into_iter().next());
    for (value, reader) in [
        (php.map(|(b, _)| b.to_vec()), Reader::Php),
        (token, Reader::Token),
    ] {
        if let Some(value) = value
            && !value.is_empty()
            && !out.iter().any(|b| b.value == value)
        {
            out.push(Boundary {
                value,
                only: Some(reader),
            });
        }
    }
    out
}

/// PHP's boundary, and whether it stood in quotes.
fn php_boundary(content_type: &[u8]) -> Option<(&[u8], bool)> {
    let at = memmem::find(content_type, b"boundary")
        .or_else(|| memmem::find(&content_type.to_ascii_lowercase(), b"boundary"))?;
    let rest = &content_type[at..];
    let value = &rest[rest.iter().position(|&c| c == b'=')? + 1..];
    let value = cstr(value);
    match value.strip_prefix(b"\"") {
        Some(quoted) => Some((&quoted[..quoted.iter().position(|&c| c == b'"')?], true)),
        None => Some((value.split(|&c| c == b',' || c == b';').next()?, false)),
    }
}

/// The parts of a multipart body; `None` when the Content-Type names no boundary.
pub fn read_form<'a>(content_type: &[u8], body: &'a [u8]) -> Option<Form<'a>> {
    let boundaries = form_boundaries(content_type);
    if boundaries.is_empty() {
        return None;
    }
    let mut form = read_parts(body, &boundaries);
    if names_iso2022(content_type) {
        form.parts.iter_mut().for_each(|part| part.iso2022 = true);
    }
    Some(form)
}

/// The parts of a body whose boundaries are known.
pub fn read_parts<'a>(body: &'a [u8], boundaries: &[Boundary]) -> Form<'a> {
    let mut merged: Vec<Head> = Vec::new();
    let (mut malformed, mut differ) = (false, false);
    let (mut found, mut readings) = (0, 0);
    for boundary in boundaries
        .iter()
        .filter(|b| b.is_shared() && !b.value.is_empty())
    {
        let boundary = boundary.value.as_slice();
        let dash = [b"--", boundary].concat();
        let mut heads = Vec::new();
        malformed |= !read_strict(body, boundary, &mut heads);
        for read in [read_php as Reading, read_crlf, read_django, read_werkzeug] {
            found += heads.len();
            malformed |= fold(&mut merged, std::mem::take(&mut heads));
            read(body, &dash, &mut heads);
        }
        found += heads.len();
        malformed |= fold(&mut merged, heads);
        readings += 5;
    }
    differ |= found != merged.len() * readings;
    merged
        .iter_mut()
        .for_each(|h| h.everywhere = h.seen == readings);
    for boundary in boundaries.iter().filter(|b| !b.value.is_empty()) {
        let reads: &[Reading] = match boundary.only {
            Some(Reader::Php) => &[read_php],
            Some(Reader::Token) => &[read_werkzeug, read_crlf],
            None => continue,
        };
        for read in reads {
            let mut heads = Vec::new();
            read(
                body,
                &[b"--", boundary.value.as_slice()].concat(),
                &mut heads,
            );
            let before = merged.len();
            malformed |= fold(&mut merged, heads);
            differ |= merged.len() != before;
        }
    }
    let long_header = merged.iter().any(|h| h.cut);
    let mut parts: Vec<FormPart> = Vec::with_capacity(merged.len());
    // Where the parts so far end: a part that starts before it, or ends behind the next one's start, shares
    // bytes with another.
    let mut end = 0;
    let mut merged = merged.into_iter().peekable();
    while let Some(head) = merged.next() {
        let shared = head.span.start < end
            || merged
                .peek()
                .is_some_and(|next| next.span.start < head.span.end);
        end = end.max(head.span.end);
        let whole = head.everywhere && !head.truncated && !shared;
        let mut part = head.into_part(body);
        part.only_a_file = whole
            && !part.is_field
            && !part.file_names.is_empty()
            && !part.content_types.is_empty();
        parts.push(part);
    }
    Form {
        parts,
        malformed: malformed || long_header,
        differ,
        long_header,
    }
}

/// One reading of a body for the delimiter lines `dash`.
type Reading = fn(&[u8], &[u8], &mut Vec<Head>);

/// Adds what one reading found: parts at the same place become one, the earlier reading first. True when the
/// reading has more parts than are read.
fn fold(merged: &mut Vec<Head>, mut found: Vec<Head>) -> bool {
    let over = found.len() > PART_LIMIT;
    found.truncate(PART_LIMIT);
    found.iter_mut().for_each(|h| {
        h.limit();
        h.seen = 1;
    });
    merged.append(&mut found);
    merged.sort_by_key(|h| (h.span.start, h.span.end));
    merged.dedup_by(|next, kept| {
        let same = next.span == kept.span;
        if same {
            kept.merge(std::mem::take(next));
        }
        same
    });
    over
}

/// The header of one part as one reading takes it, and where its bytes are.
#[derive(Default)]
struct Head {
    truncated: bool,
    /// A header value is longer than what is read.
    cut: bool,
    /// The strict reading took the part.
    strict: bool,
    /// How many readings took this part, and whether that is all of them.
    seen: usize,
    everywhere: bool,
    span: Range<usize>,
    dispositions: Vec<Vec<u8>>,
    content_types: Vec<Vec<u8>>,
    encodings: Vec<Vec<u8>>,
}

fn push_distinct(out: &mut Vec<Vec<u8>>, values: impl IntoIterator<Item = Vec<u8>>) {
    for v in values {
        if !out.contains(&v) {
            out.push(v);
        }
    }
}

fn push_name(out: &mut Vec<Vec<u8>>, name: Vec<u8>) {
    if !name.is_empty() && out.len() < PART_NAME_LIMIT && !out.contains(&name) {
        out.push(name);
    }
}

impl Head {
    /// Cuts the header values to what is read.
    fn limit(&mut self) {
        let mut cut = false;
        let mut to = |v: &mut Vec<u8>, end: usize| {
            if end < v.len() {
                v.truncate(end);
                v.shrink_to_fit();
                cut = true;
            }
        };
        let values = self.dispositions.iter_mut().chain(&mut self.content_types);
        for v in values.chain(&mut self.encodings) {
            to(v, HEADER_VALUE_BYTES);
        }
        self.cut |= cut;
    }

    fn merge(&mut self, other: Head) {
        self.truncated |= other.truncated;
        self.cut |= other.cut;
        self.strict |= other.strict;
        self.seen += other.seen;
        push_distinct(&mut self.dispositions, other.dispositions);
        push_distinct(&mut self.encodings, other.encodings);
        push_distinct(&mut self.content_types, other.content_types);
    }

    fn into_part(self, body: &[u8]) -> FormPart<'_> {
        let mut read = Disposition::default();
        // A part with no Content-Disposition has no file name anywhere.
        let mut is_field = self.dispositions.is_empty();
        for value in &self.dispositions {
            is_field |= read.add(value);
        }
        let mut names = Vec::new();
        for list in [read.php_names, read.strict_names, read.names] {
            for name in list {
                let trimmed = trim_whitespace(&name).to_vec();
                push_name(&mut names, name);
                push_name(&mut names, trimmed);
            }
        }
        let mut file_names = Vec::new();
        for name in [read.strict_files, read.php_files, read.files].concat() {
            push_name(&mut file_names, name);
        }
        FormPart {
            iso2022: self.content_types.iter().any(|v| names_iso2022(v)),
            names,
            file_names,
            is_field,
            content_types: self.content_types,
            dispositions: self.dispositions,
            encodings: self.encodings,
            offset: self.span.start,
            only_a_file: false,
            body: &body[self.span],
            truncated: self.truncated,
            strict: self.strict,
        }
    }
}

/// The names and file names the readings take from Content-Disposition values.
#[derive(Default)]
struct Disposition {
    php_names: Vec<Vec<u8>>,
    strict_names: Vec<Vec<u8>>,
    names: Vec<Vec<u8>>,
    php_files: Vec<Vec<u8>>,
    strict_files: Vec<Vec<u8>>,
    files: Vec<Vec<u8>>,
}

impl Disposition {
    /// Reads one value; true when some reading of it finds no plain file name, or an empty one.
    fn add(&mut self, value: &[u8]) -> bool {
        let (php_name, php_file) = php_disposition(cstr(value));
        let php_has_file = php_file.is_some();
        self.php_names.extend(php_name);
        self.php_files.extend(php_file);
        let mut strict_has_file = false;
        if let Some((kind, mut p)) = split_media_type(value) {
            if kind == b"form-data" {
                self.strict_names.extend(p.remove(&b"name"[..]));
            }
            let file = p.remove(&b"filename"[..]);
            strict_has_file = file.as_ref().is_some_and(|f| !f.is_empty());
            self.strict_files.extend(file);
        }
        let (mut token_has_file, mut empty_file) = (false, false);
        let double = params(value, b"\"");
        let tokens = token_params(value);
        for (i, all) in [&double, &params(value, b"\"'"), &tokens]
            .into_iter()
            .enumerate()
        {
            // Readers keep the first or the last of a repeated parameter.
            for (key, list) in [
                (&b"name"[..], &mut self.names),
                (b"filename", &mut self.files),
            ] {
                let mut found = all.iter().filter(|(k, _)| k == key).map(|(_, v)| v);
                let first = found.next();
                let last = found.next_back();
                if key == b"filename" {
                    let kept = [first, last];
                    empty_file |= kept.iter().flatten().copied().flatten().any(Vec::is_empty);
                    token_has_file |= i == 2
                        && last
                            .or(first)
                            .is_some_and(|v| v.iter().any(|v| !v.is_empty()));
                }
                list.extend(last.into_iter().chain(first).flatten().cloned());
            }
        }
        for (key, list) in [
            (&b"name*"[..], &mut self.names),
            (b"filename*", &mut self.files),
        ] {
            let extended = extended_values(&double, key);
            // Django lets an extended name, an empty one too, replace the plain one.
            empty_file |= key == b"filename*" && extended.iter().any(Vec::is_empty);
            list.extend(extended);
        }
        // A file for every reader only when PHP, the strict reader and a token reader all name one.
        !(php_has_file && strict_has_file && token_has_file) || empty_file
    }
}

/// The parameters of a header value: each with its key and the values its readers can take.
type Params = Vec<(Vec<u8>, Vec<Vec<u8>>)>;

/// Whether a parameter key is one that is used: a header can hold thousands of others, and they are passed
/// over before anything is copied.
fn used_key(key: &[u8]) -> bool {
    [&b"name"[..], b"filename", b"boundary", b"charset"]
        .iter()
        .any(|used| {
            key.get(..used.len())
                .is_some_and(|k| k.eq_ignore_ascii_case(used))
        })
}

/// `key=value` pairs as Werkzeug takes them: the key right before the `=`, the value a token or a quoted
/// string, and the next pair after the next `;`, whether or not that `;` stands in quotes. Werkzeug reads a
/// quoted value's `\x` as `x` and `%22` as a quote.
fn token_params(value: &[u8]) -> Params {
    let token = |c: &u8| c.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(c);
    let mut out = Vec::new();
    let mut at = 0;
    while let Some(semi) = memchr::memchr(b';', &value[at..]) {
        at += semi + 1;
        at += value[at..]
            .iter()
            .take_while(|&&c| c == b' ' || c == b'\t')
            .count();
        let key = &value[at..at + value[at..].iter().take_while(|&c| token(c)).count()];
        if key.is_empty() || value.get(at + key.len()) != Some(&b'=') {
            continue;
        }
        let used = used_key(key);
        at += key.len() + 1;
        let word = value[at..].iter().take_while(|&c| token(c)).count();
        if word > 0 {
            if used {
                out.push((to_lowercase(key), vec![value[at..at + word].to_vec()]));
            }
            at += word;
        } else if value.get(at) == Some(&b'"') {
            let mut end = at + 1;
            while end < value.len() && value[end] != b'"' {
                let escaped =
                    value[end] == b'\\' && matches!(value.get(end + 1), Some(b'"' | b'\\'));
                end += if escaped { 2 } else { 1 };
            }
            if end >= value.len() {
                break;
            }
            if used {
                let mut read = vec![unescape_quoted(&value[at + 1..], b'"')];
                let slashless = unslash(&value[at + 1..end]);
                if slashless != read[0] {
                    read.push(slashless);
                }
                out.push((to_lowercase(key), read));
            }
            at = end + 1;
        }
    }
    out
}

/// The RFC 2231 readings of `key*`: one extended value, or the continuations in number order and as sent.
fn extended_values(all: &Params, key: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut pieces = Vec::new();
    for (k, values) in all {
        let Some((rest, v)) = k.strip_prefix(key).zip(values.first()) else {
            continue;
        };
        if rest.is_empty() {
            out.push(decode_extended(v, true));
            continue;
        }
        let (digits, encoded) = match rest.strip_suffix(b"*") {
            Some(d) => (d, true),
            None => (rest, false),
        };
        if let Some(n) = std::str::from_utf8(digits)
            .ok()
            .and_then(|d| d.parse::<u32>().ok())
        {
            let value = if encoded {
                decode_extended(v, n == 0)
            } else {
                v.clone()
            };
            pieces.push((n, value));
        }
    }
    let join = |pieces: &[(u32, Vec<u8>)]| pieces.iter().flat_map(|(_, v)| v.clone()).collect();
    if !pieces.is_empty() {
        out.push(join(&pieces));
        pieces.sort_by_key(|&(n, _)| n);
        out.push(join(&pieces));
    }
    out
}

/// `charset'language'percent-encoded`, or percent-encoded alone.
pub(crate) fn decode_extended(v: &[u8], with_charset: bool) -> Vec<u8> {
    let mut data = v;
    if with_charset {
        let mut fields = v.splitn(3, |&c| c == b'\'');
        if let (Some(_), Some(_), Some(rest)) = (fields.next(), fields.next(), fields.next()) {
            data = rest;
        }
    }
    let hex = |c: u8| (c as char).to_digit(16);
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        let pair = data
            .get(i + 1..i + 3)
            .and_then(|p| Some((hex(p[0])?, hex(p[1])?)));
        match pair {
            Some((h, l)) if data[i] == b'%' => {
                out.push((h * 16 + l) as u8);
                i += 3;
            }
            _ => {
                out.push(data[i]);
                i += 1;
            }
        }
    }
    out
}

/// The parameters of a header value as tolerant readers take them: split at `;` outside `quotes`, the key
/// trimmed and lowercased, the value without its quotes. A quoted value is read up to its closing quote,
/// with its escapes read and as written; as Django and python-multipart take it, between the first and the
/// last character when both are quotes and whole when they are not; and `<value>` also without the angle
/// brackets.
fn params(value: &[u8], quotes: &[u8]) -> Params {
    let mut pieces = Vec::new();
    let (mut start, mut i, mut open) = (0, 0, None);
    while i < value.len() {
        let c = value[i];
        match open {
            Some(q) if c == b'\\' && value.get(i + 1).is_some_and(|&n| n == q || n == b'\\') => {
                i += 1
            }
            Some(q) if c == q => open = None,
            Some(_) => {}
            None if quotes.contains(&c) => open = Some(c),
            None if c == b';' => {
                pieces.push(&value[start..i]);
                start = i + 1;
            }
            None => {}
        }
        i += 1;
    }
    pieces.push(&value[start..]);
    let mut out = Vec::new();
    for piece in pieces {
        let Some(eq) = piece.iter().position(|&c| c == b'=') else {
            continue;
        };
        let key = trim_whitespace(&piece[..eq]);
        if !used_key(key) {
            continue;
        }
        let key = to_lowercase(key);
        let v = trim_whitespace(&piece[eq + 1..]);
        let mut read = Vec::new();
        match v.first() {
            Some(&q) if quotes.contains(&q) => {
                read.push(unescape_quoted(&v[1..], q));
                let written = &v[1..];
                let written = &written[..written
                    .iter()
                    .position(|&c| c == q)
                    .unwrap_or(written.len())];
                if written.contains(&b'\\') {
                    read.push(written.to_vec());
                }
                if q == b'"' {
                    read.push(match v {
                        [_, inner @ .., b'"'] => unescape_whole(inner),
                        _ => v.to_vec(),
                    });
                }
            }
            Some(b'<') if v.ends_with(b">") => {
                read.extend([v[1..v.len() - 1].to_vec(), v.to_vec()]);
            }
            _ => read.push(v.to_vec()),
        }
        let mut values: Vec<Vec<u8>> = Vec::new();
        push_distinct(&mut values, read);
        out.push((key, values));
    }
    out
}

/// All of `v`, `\"` and `\\` read as the character.
fn unescape_whole(v: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len());
    let mut i = 0;
    while i < v.len() {
        i += usize::from(v[i] == b'\\' && matches!(v.get(i + 1), Some(b'"' | b'\\')));
        out.push(v[i]);
        i += 1;
    }
    out
}

/// Every `\x` read as `x`, then `%22` as a quote.
fn unslash(v: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(v.len());
    let mut escaped = false;
    for &c in v {
        if c == b'\\' && !escaped {
            escaped = true;
            continue;
        }
        escaped = false;
        out.push(c);
    }
    while let Some(n) = memmem::find(&out, b"%22") {
        out.splice(n..n + 3, [b'"']);
    }
    out
}

/// The text up to the closing `quote`, `\quote` and `\\` read as the character.
fn unescape_quoted(v: &[u8], quote: u8) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < v.len() && v[i] != quote {
        if v[i] == b'\\' && v.get(i + 1).is_some_and(|&n| n == quote || n == b'\\') {
            i += 1;
        }
        out.push(v[i]);
        i += 1;
    }
    out
}

/// The bytes before the first NUL: what a C string holds.
fn cstr(v: &[u8]) -> &[u8] {
    &v[..memchr::memchr(0, v).unwrap_or(v.len())]
}

fn is_c_space(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | 0x0b | 0x0c | b'\r')
}

fn skip_c_space(v: &[u8]) -> &[u8] {
    &v[v.iter().position(|&c| !is_c_space(c)).unwrap_or(v.len())..]
}

/// PHP's `php_ap_getword`: the text up to `stop` outside quotes, and what follows the run of `stop`.
fn php_word(line: &[u8], stop: u8) -> (&[u8], &[u8]) {
    let mut i = 0;
    while i < line.len() && line[i] != stop {
        let quote = line[i];
        i += 1;
        if quote == b'"' || quote == b'\'' {
            while i < line.len() && line[i] != quote {
                i += if line[i] == b'\\' && line.get(i + 1) == Some(&quote) {
                    2
                } else {
                    1
                };
            }
            i += usize::from(i < line.len());
        }
    }
    let word = &line[..i];
    while line.get(i) == Some(&stop) {
        i += 1;
    }
    (word, &line[i..])
}

/// PHP's `php_ap_getword_conf`.
fn php_value(v: &[u8]) -> Vec<u8> {
    let v = skip_c_space(v);
    match v.first() {
        Some(&q) if q == b'"' || q == b'\'' => unescape_quoted(&v[1..], q),
        _ => {
            let end = v.iter().position(|&c| is_c_space(c)).unwrap_or(v.len());
            unescape_quoted(&v[..end], 0)
        }
    }
}

/// `name` and `filename` as PHP takes them: the key exact but for case, the last one counts.
fn php_disposition(value: &[u8]) -> (Option<Vec<u8>>, Option<Vec<u8>>) {
    let (mut name, mut file) = (None, None);
    let mut rest = skip_c_space(value);
    while !rest.is_empty() {
        let (pair, after) = php_word(rest, b';');
        rest = skip_c_space(after);
        if pair.contains(&b'=') {
            let (key, value) = php_word(pair, b'=');
            if key.eq_ignore_ascii_case(b"name") {
                name = Some(php_value(value));
            } else if key.eq_ignore_ascii_case(b"filename") {
                file = Some(php_value(value));
            }
        }
    }
    (name, file)
}

/// The header lines of a block, split at any line break. The first and the last Content-Disposition are
/// listed, each also with the lines a reader can join to it.
fn head_of_block(block: &[u8], span: Range<usize>) -> Head {
    let mut head = Head {
        span,
        ..Head::default()
    };
    // The first and the last Content-Disposition and Content-Type line, each alone and with the lines a
    // reader can join to it.
    let mut found: [Vec<[Vec<u8>; 2]>; 2] = Default::default();
    let mut open: Option<usize> = None;
    for line in block
        .split(|&c| c == b'\r' || c == b'\n')
        .filter(|l| !l.is_empty())
    {
        let folded = line[0] == b' ' || line[0] == b'\t';
        let colon = line.iter().position(|&c| c == b':');
        if let Some(header) = open
            && (folded || colon.is_none())
        {
            if let Some([_, joined]) = found[header].last_mut() {
                joined.extend_from_slice(line);
            }
            continue;
        }
        open = None;
        let Some(colon) = colon else {
            continue;
        };
        let value = trim_whitespace(&line[colon + 1..]).to_vec();
        let header = match to_lowercase(trim_whitespace(&line[..colon])).as_slice() {
            b"content-disposition" => 0,
            b"content-type" => 1,
            b"content-transfer-encoding" if head.encodings.len() < 4 => {
                head.encodings.push(value);
                continue;
            }
            _ => continue,
        };
        if found[header].len() == 2 {
            found[header].pop();
        }
        found[header].push([value.clone(), value]);
        open = Some(header);
    }
    // Readers take the first or the last of a repeated header.
    for (lines, out) in found
        .into_iter()
        .zip([&mut head.dispositions, &mut head.content_types])
    {
        let last = lines.len().saturating_sub(1);
        for (i, pair) in lines.into_iter().enumerate() {
            if i == 0 || i == last {
                push_distinct(out, pair);
            }
        }
    }
    head
}

/// This crate's strict reading (Go's mime/multipart); false when it stops before the end of the body.
fn read_strict(body: &[u8], boundary: &[u8], out: &mut Vec<Head>) -> bool {
    let mut reader = MultipartParser::new(body, boundary);
    while out.len() <= PART_LIMIT {
        match reader.next_part_span() {
            Ok((part, span, complete)) => {
                let mut head = head_of_map(&part.header, span);
                (head.truncated, head.strict) = (!complete, true);
                out.push(head);
                if !complete {
                    return false;
                }
            }
            Err(e) => return e == ReadError::Eof,
        }
    }
    true
}

fn head_of_map(header: &PartHeaders, span: Range<usize>) -> Head {
    let all = |key: &[u8]| header.get(key).cloned().unwrap_or_default();
    Head {
        span,
        dispositions: all(b"Content-Disposition").into_iter().take(1).collect(),
        content_types: all(b"Content-Type").into_iter().take(1).collect(),
        encodings: all(b"Content-Transfer-Encoding")
            .into_iter()
            .take(4)
            .collect(),
        ..Head::default()
    }
}

/// PHP's next line from `at`: LF-terminated, or the buffer's worth of a longer one, as a C string.
fn php_line<'a>(body: &'a [u8], at: &mut usize, limit: usize) -> Option<&'a [u8]> {
    let window = &body[*at..body.len().min(*at + limit)];
    let line = match memchr::memchr(b'\n', window) {
        Some(lf) => {
            *at += lf + 1;
            window[..lf].strip_suffix(b"\r").unwrap_or(&window[..lf])
        }
        None if window.len() == limit => {
            *at += limit;
            window
        }
        None => return None,
    };
    Some(cstr(line))
}

/// PHP's reader: LF-terminated lines taken as C strings, a long line in buffer-sized pieces, a part ends at
/// the next LF and boundary, and no boundary closes the body.
fn read_php(body: &[u8], dash: &[u8], out: &mut Vec<Head>) {
    let limit = PHP_LINE_BYTES.max(dash.len() + 4);
    let delimiter = [b"\n", dash].concat();
    let end = memmem::Finder::new(&delimiter);
    let mut at = 0;
    while out.len() <= PART_LIMIT {
        loop {
            match php_line(body, &mut at, limit) {
                Some(line) if line == dash => break,
                Some(_) => {}
                None => return,
            }
        }
        // The first of each of these headers, and the lines that continue it.
        let mut headers: [Option<Vec<u8>>; 3] = Default::default();
        let mut open = None;
        while let Some(line) = php_line(body, &mut at, limit).filter(|l| !l.is_empty()) {
            let colon = line.iter().position(|&c| c == b':');
            match colon.filter(|_| !is_c_space(line[0])) {
                Some(colon) => {
                    open = [
                        &b"content-disposition"[..],
                        b"content-type",
                        b"content-transfer-encoding",
                    ]
                    .iter()
                    .position(|name| line[..colon].eq_ignore_ascii_case(name))
                    .filter(|&i| headers[i].is_none());
                    if let Some(i) = open {
                        headers[i] = Some(skip_c_space(&line[colon + 1..]).to_vec());
                    }
                }
                None => {
                    if let Some(value) = open.and_then(|i| headers[i].as_mut()) {
                        value.extend_from_slice(line);
                    }
                }
            }
        }
        let [disposition, content_type, encoding] = headers;
        let Some(disposition) = disposition else {
            continue;
        };
        // PHP gives up on a part that has neither a name nor a file name.
        if matches!(php_disposition(&disposition), (None, None)) {
            return;
        }
        // PHP also leaves off a delimiter that the end of the body cuts short.
        let cut = || {
            (1..delimiter.len())
                .rev()
                .find(|&n| body[at..].ends_with(&delimiter[..n]))
                .map(|n| body.len() - n)
        };
        let stop = match end.find(&body[at..]).map(|n| at + n).or_else(cut) {
            Some(n) => n - usize::from(n > at && body[n - 1] == b'\r'),
            None => body.len(),
        };
        out.push(Head {
            span: at..stop,
            dispositions: vec![disposition],
            content_types: content_type.into_iter().collect(),
            encodings: encoding.into_iter().collect(),
            ..Head::default()
        });
        at = stop;
    }
}

/// The readers that take CRLF only: python-multipart, Rack, Tomcat, busboy.
fn read_crlf(body: &[u8], dash: &[u8], out: &mut Vec<Head>) {
    let delimiter = [b"\r\n", dash].concat();
    let finder = memmem::Finder::new(&delimiter);
    let find = |from: usize| finder.find(&body[from..]).map(|n| from + n);
    // python-multipart passes over line breaks before the first boundary.
    let lead = body
        .iter()
        .take_while(|&&c| c == b'\r' || c == b'\n')
        .count();
    let mut at = if body[lead..].starts_with(dash) {
        lead + dash.len()
    } else {
        match find(0) {
            Some(n) => n + delimiter.len(),
            None => return,
        }
    };
    // busboy reads on after a closing line: it is one more line that no headers follow.
    while out.len() <= PART_LIMIT {
        let padding = body[at..]
            .iter()
            .take_while(|&&c| c == b' ' || c == b'\t')
            .count();
        if !body[at + padding..].starts_with(b"\r\n") {
            match find(at) {
                Some(n) => at = n + delimiter.len(),
                None => return,
            }
            continue;
        }
        let headers = at + padding + 2;
        let (block, start) = if body[headers..].starts_with(b"\r\n") {
            (&body[..0], headers + 2)
        } else {
            match memmem::find(&body[headers..], b"\r\n\r\n") {
                Some(n) => (&body[headers..headers + n], headers + n + 4),
                None => return,
            }
        };
        let mut push = |span: Range<usize>| {
            let head = head_of_block(block, span);
            if !head.dispositions.is_empty() {
                out.push(head);
            }
        };
        // The CRLF that ends the headers can begin the delimiter of an empty part.
        let Some(first) = find(start - 2) else {
            push(start..body.len());
            return;
        };
        // busboy ends the part at the first delimiter; the others at the first that ends a line.
        let mut stop = Some(first);
        while let Some(n) = stop {
            let after = &body[n + delimiter.len()..];
            if after.starts_with(b"\r\n")
                || after.starts_with(b"--")
                || after.starts_with(b" ")
                || after.starts_with(b"\t")
            {
                break;
            }
            stop = find(n + 2);
        }
        push(start..first.max(start));
        if stop != Some(first) {
            push(start..stop.map_or(body.len(), |n| n.max(start)));
        }
        match stop {
            Some(n) => at = n + delimiter.len(),
            None => return,
        }
    }
}

/// Django: the body is cut at every boundary wherever it stands, the text before the first one too, and a
/// part's headers end at the first CRLF CRLF.
fn read_django(body: &[u8], dash: &[u8], out: &mut Vec<Head>) {
    let finder = memmem::Finder::new(dash);
    let mut start = 0;
    while out.len() <= PART_LIMIT {
        let next = finder.find(&body[start..]).map(|n| start + n);
        let segment = &body[start..next.unwrap_or(body.len())];
        if let Some(n) = memmem::find(segment, b"\r\n\r\n") {
            let value = start + n + 4;
            let mut stop = start + segment.len();
            if next.is_some() {
                stop -= usize::from(stop > value && body[stop - 1] == b'\n');
                stop -= usize::from(stop > value && body[stop - 1] == b'\r');
            }
            let head = head_of_block(&segment[..n], value..stop);
            if !head.dispositions.is_empty() {
                out.push(head);
            }
        }
        match next {
            Some(n) => start = n + dash.len(),
            None => return,
        }
    }
}

/// The bytes of the line break at `at`, 0 when there is none.
fn line_break(body: &[u8], at: usize) -> usize {
    match body.get(at) {
        Some(b'\r') if body.get(at + 1) == Some(&b'\n') => 2,
        Some(b'\r' | b'\n') => 1,
        _ => 0,
    }
}

/// What follows a boundary for Werkzeug: `--`, or padding and a line break. (closing, where it ends)
fn werkzeug_suffix(body: &[u8], at: usize) -> Option<(bool, usize)> {
    if body[at..].starts_with(b"--") {
        return Some((true, at + 2));
    }
    let padding = body[at..]
        .iter()
        .take_while(|&&c| matches!(c, b' ' | b'\t' | 0x0b | 0x0c))
        .count();
    let n = line_break(body, at + padding);
    (n > 0).then(|| (false, at + padding + n))
}

/// The first blank line (CRLF CRLF, CR CR or LF LF) from `from`: its start and end.
fn blank_line(body: &[u8], from: usize) -> Option<(usize, usize)> {
    memchr::memchr2_iter(b'\r', b'\n', &body[from..]).find_map(|n| {
        let at = from + n;
        let rest = &body[at..];
        if rest.starts_with(b"\r\n\r\n") {
            Some((at, at + 4))
        } else if rest.starts_with(b"\r\r") || rest.starts_with(b"\n\n") {
            Some((at, at + 2))
        } else {
            None
        }
    })
}

/// Werkzeug: CR, LF and CRLF all end a line.
fn read_werkzeug(body: &[u8], dash: &[u8], out: &mut Vec<Head>) {
    let finder = memmem::Finder::new(dash);
    let find = |from: usize| finder.find(&body[from..]).map(|n| from + n);
    let mut from = 0;
    let (mut closing, mut at) = loop {
        let Some(n) = find(from) else {
            return;
        };
        match werkzeug_suffix(body, n + dash.len()) {
            Some(found) => break found,
            None => from = n + 1,
        }
    };
    while !closing && out.len() <= PART_LIMIT {
        let Some((blank, blank_end)) = blank_line(body, at) else {
            return;
        };
        let headers_end = (blank + blank_end) / 2;
        let value = headers_end + line_break(body, headers_end);
        let mut from = headers_end;
        let next = loop {
            let Some(n) = find(from) else {
                break None;
            };
            let before = match body[..n] {
                [.., b'\r', b'\n'] => 2,
                [.., b'\r' | b'\n'] => 1,
                _ => 0,
            };
            if before > 0
                && n - before >= headers_end
                && let Some(found) = werkzeug_suffix(body, n + dash.len())
            {
                break Some((n - before, found));
            }
            from = n + 1;
        };
        let stop = next.map_or(body.len(), |(stop, _)| stop.max(value));
        let head = head_of_block(&body[at..blank], value..stop);
        if !head.dispositions.is_empty() {
            out.push(head);
        }
        match next {
            Some((_, found)) => (closing, at) = found,
            None => return,
        }
    }
}

/// Quoted-printable with what is not an escape kept as it is.
fn decode_quoted_printable_lenient(data: &[u8]) -> Vec<u8> {
    let hex = |c: u8| (c as char).to_digit(16);
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if data[i] == b'=' {
            if let Some(p) = data.get(i + 1..i + 3)
                && let (Some(h), Some(l)) = (hex(p[0]), hex(p[1]))
            {
                out.push((h * 16 + l) as u8);
                i += 3;
                continue;
            }
            // A soft line break.
            let padding = data[i + 1..]
                .iter()
                .take_while(|&&c| c == b' ' || c == b'\t')
                .count();
            let n = line_break(data, i + 1 + padding);
            if n > 0 {
                i += 1 + padding + n;
                continue;
            }
        }
        out.push(data[i]);
        i += 1;
    }
    out
}

/// Base64 with every byte outside the alphabet passed over.
fn decode_base64_lenient(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() / 4 * 3 + 3);
    let (mut bits, mut n) = (0u32, 0);
    for &c in data {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => continue,
        };
        bits = bits << 6 | u32::from(v);
        n += 6;
        if n >= 8 {
            n -= 8;
            out.push((bits >> n) as u8);
        }
    }
    out
}

#[cfg(test)]
mod tests;
