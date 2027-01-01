//! Builds what the WAF inspects of an HTTP request body: Content-Encoding decoding under
//! per-request and process-wide memory limits, Content-Type sniffing of declared-binary bodies,
//! and the other ways an application may read the same bytes. The bytes a backend receives are
//! never modified.

#![forbid(unsafe_code)]

use std::borrow::Cow;

use wafio_bytetext::base64::{STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use wafio_domain::charset::body_declares_utf7;
use wafio_domain::request::{
    ANALYZE_METHOD_SEMANTIC, AnalysisResult, BodyReading, Headers, IncomingRequest,
};
use wafio_domain::text_helpers::{
    REPLACEMENT_CODE_POINT, decode_code_point, eq_ignore_case, to_lowercase, trim_whitespace,
};

mod budget;
mod decode;
mod encoding;

pub use budget::{
    DEFAULT_INFLIGHT_DECODE_BYTES, INFLIGHT_DECODE_BYTES_ENV, Room, inflight_decode_bytes_limit,
    inflight_decode_bytes_used, room_for, set_inflight_decode_bytes, skipped_decode_count,
    waiting_for_room,
};
pub use decode::{
    CODING_LAYER_LIMIT, DECODED_BODY_LIMIT_BYTES, EXPANSION_RATIO_LIMIT, RATIO_CHECK_MIN_OUTPUT,
    SKIP_REASON_DECOMPRESS_BUDGET, SKIP_REASON_DECOMPRESS_ERROR, SKIP_REASON_DECOMPRESS_LIMIT,
    SKIP_REASON_ENCODING_PREFIX, declared_codings, decode, decode_what_unpacks, decoded_size_cap,
    gunzip_to_vec, sanitize_coding_label,
};
use decode::{can_decode, decode_in, plan};

/// Bytes examined by the text sniffer; the head decides.
pub const SNIFF_WINDOW_BYTES: usize = 64 << 10;
/// Share of printable bytes in the head below which the sniffer takes a body for something other than text.
const SNIFF_MIN_PRINTABLE_RATIO: f64 = 0.85;
/// Declared-type label length in the mismatch note.
const LABEL_MAX_LEN: usize = 64;

/// Genuine binary upload: the text engines never see it.
pub const BODY_KIND_BINARY: &str = "binary";
/// Raw multipart: the WAF parses parts per field.
pub const BODY_KIND_MULTIPART: &str = "multipart";
/// Everything else: scanned as a text body.
pub const BODY_KIND_TEXT: &str = "text";

/// Tunes `inspect` for one entry path. The default is valid.
#[derive(Default)]
pub struct Options<'f> {
    /// Caps decoded output; <= 0 means DECODED_BODY_LIMIT_BYTES.
    pub output_limit: i64,
    /// Applied to a decoded copy before sniffing (the agent's decrypt field
    /// rules). Only ever receives the decoded copy.
    pub transform: Option<&'f dyn Fn(Vec<u8>) -> Vec<u8>>,
    /// Memory budget already waited for with [`room_for`].
    pub room: Option<&'f Room>,
}

/// The WAF's view of one request body.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct InspectResult<'a> {
    /// One of BODY_KIND_*.
    pub kind: &'static str,
    /// Bytes the WAF inspects; None for BODY_KIND_BINARY.
    pub scan: Option<Cow<'a, [u8]>>,
    /// The inspected bytes are a decoded copy, not the input.
    pub decoded: bool,
    /// "json" / "form" when a declared-binary body sniffed as text.
    pub sniffed: &'static str,
    /// `IncomingRequest.body_scan_skipped`.
    pub skipped: String,
    /// `IncomingRequest.past_unpack_limit`.
    pub past_limit: bool,
    /// Match-detail notes for body-driven verdicts.
    pub notes: Vec<String>,
    /// The unpacked copy of a compressed body that `scan` leaves out as binary, when it unpacked in full.
    pub unpacked: Option<Vec<u8>>,
    /// See `IncomingRequest::several_members`.
    pub several_members: bool,
    /// Other ways an application may read the body, each to be judged beside `scan`.
    pub others: Vec<BodyReading>,
}

/// An XML document in a code page that is not read, by the name it gives.
pub const SKIP_REASON_XML_PREFIX: &str = "xml_encoding:";

/// Decides what the WAF inspects for a request body. `body`
/// is what the backend receives and is never modified.
pub fn inspect<'a>(
    body: &'a [u8],
    content_type: &[u8],
    headers: &Headers,
    opt: &Options<'_>,
) -> InspectResult<'a> {
    let mut res = InspectResult::default();
    let ct = to_lowercase(content_type);

    let mut inspect: Cow<'a, [u8]> = Cow::Borrowed(body);
    // What a stream that ends badly unpacks to.
    let mut start = None;
    let codings = declared_codings(headers);
    if !codings.is_empty() {
        let limit = decode_limit(opt.output_limit);
        let decoded = decode_in(body, &codings, limit, opt.room.map_or(0, Room::held));
        res.skipped = decoded.skipped;
        res.past_limit = decoded.past_limit;
        res.several_members = decoded.several_members;
        let transformed = |b: Vec<u8>| match opt.transform {
            Some(t) => t(b),
            None => b,
        };
        start = decoded.start.map(transformed);
        if let Some(bytes) = decoded.bytes {
            inspect = Cow::Owned(transformed(bytes.into_owned()));
            res.decoded = true;
            res.notes.push(format!(
                "body_decoded:{}",
                sanitize_coding_label(&codings.join(&b'+'))
            ));
        }
    }

    // Asked before the skip reason of a binary body is set aside below.
    let unpacked_in_full = res.decoded && res.skipped.is_empty();

    let declared_binary = declares_binary_content(&ct);
    if declared_binary {
        res.sniffed = detect_text_payload(&inspect);
        if res.sniffed.is_empty() && res.decoded {
            // Known binary decoded content: an incomplete decode costs no text coverage.
            res.skipped.clear();
            res.past_limit = false;
        }
    }
    let binary = declared_binary && res.sniffed.is_empty();

    let mut others = Readings {
        ct: &ct,
        coding: sanitize_coding_label(&codings.join(&b'+')),
        list: Vec::new(),
    };
    if binary {
        others.add(&inspect, Source::Body);
    }
    if res.decoded {
        others.add(body, Source::Sent);
    }
    if let Some(start) = &start {
        others.add(start, Source::Start);
    }
    // A parser follows the charset the request names, and the encoding a document starts with or
    // names, whatever the media type says. The bytes stay a reading of their own.
    let form = ct.starts_with(b"application/x-www-form-urlencoded");
    let utf7 = body_declares_utf7(content_type, &inspect);
    let sent = res.decoded.then_some(body);
    for (bytes, from) in [
        (Some(&*inspect), Source::Text),
        (start.as_deref(), Source::Start),
        (sent, Source::Sent),
    ] {
        let Some(bytes) = bytes else { continue };
        if utf7 && bytes.contains(&b'+') {
            others.add(&encoding::utf7(bytes), from);
        }
        match encoding::read(bytes, form) {
            Some(encoding::Reading::Text(text)) => others.add(&text, from),
            Some(encoding::Reading::Unknown(name))
                if from == Source::Text && res.skipped.is_empty() =>
            {
                let label = sanitize_coding_label(name.as_bytes());
                res.skipped = format!("{SKIP_REASON_XML_PREFIX}{label}");
            }
            _ => {}
        }
    }
    res.others = others.list;

    if binary {
        res.kind = BODY_KIND_BINARY;
        if unpacked_in_full && let Cow::Owned(copy) = inspect {
            res.unpacked = Some(copy);
        }
    } else if ct.starts_with(b"multipart/") {
        res.kind = BODY_KIND_MULTIPART;
        res.scan = Some(inspect);
    } else {
        res.kind = BODY_KIND_TEXT;
        res.scan = Some(inspect);
        if !res.sniffed.is_empty() {
            res.notes.push(format!(
                "body_ct_mismatch:{}->{}",
                content_type_label(&ct),
                res.sniffed
            ));
        }
    }
    if !res.skipped.is_empty() {
        res.notes
            .push(format!("body_scan_incomplete:{}", res.skipped));
    }
    if let Some(room) = opt.room {
        // What outlives this call: the copy, and each reading beside a copy of the bytes it
        // came from.
        let copy = match &res.scan {
            Some(Cow::Owned(copy)) => copy.len(),
            _ => res.unpacked.as_ref().map_or(0, Vec::len),
        };
        let readings: usize = res.others.iter().map(|r| r.body.len() + body.len()).sum();
        room.keep(i64::try_from(copy + readings).unwrap_or(i64::MAX));
    }
    res
}

/// What a further reading is made of.
#[derive(Clone, Copy, PartialEq)]
enum Source {
    /// The body itself, as bytes.
    Body,
    /// The body as text in another charset.
    Text,
    /// The bytes of a compressed request.
    Sent,
    /// What a stream that ends badly unpacks to.
    Start,
}

/// The further readings of one body.
struct Readings<'c> {
    ct: &'c [u8],
    /// The content codings of the request, for the note of a reading.
    coding: String,
    list: Vec<BodyReading>,
}

impl Readings<'_> {
    fn add(&mut self, body: &[u8], from: Source) {
        let in_file = declares_binary_content(self.ct) && detect_text_payload(body).is_empty();
        // The bytes of a file are read only when they begin as a document does, and not when they
        // are the image that the type says.
        let is_image =
            self.ct.starts_with(b"image/svg+xml") && skip_bom_and_space(body).starts_with(b"<");
        if in_file && (is_image || !begins_as_document(body)) {
            return;
        }
        if body.is_empty() || self.list.iter().any(|r| r.body == body) {
            return;
        }
        let as_sent = from == Source::Sent;
        let body = if as_sent {
            text_runs(body)
        } else {
            body.to_vec()
        };
        if body.is_empty() {
            return;
        }
        let note = match from {
            Source::Body => String::new(),
            Source::Text => "body_read_as_text".into(),
            Source::Sent => format!("body_as_sent:{}", self.coding),
            Source::Start => format!("body_unpacked_start:{}", self.coding),
        };
        self.list.push(BodyReading {
            body,
            as_sent,
            in_file,
            note,
        });
    }
}

/// The shortest stretch of text that makes a piece of a compressed body of up to 32 KiB worth reading.
const MIN_TEXT_RUN: usize = 12;
/// Stands for the bytes left out, a control byte and one that is no text, so that the engines
/// still read the body as binary.
const LEFT_OUT: &[u8] = b"\x01\xff";

/// The text in the bytes of a compressed body. An application that does not unpack it can read
/// only that, and the rest of the stream is noise that would match patterns by chance.
fn text_runs(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut left_out = false;
    // Noise holds runs of text by chance, so a longer body is asked for one more per doubling.
    let shortest = MIN_TEXT_RUN + (b.len() >> 15).checked_ilog2().unwrap_or(0) as usize;
    for piece in blanked(b).utf8_chunks() {
        let text = piece.valid();
        let mut stretches =
            text.split(|c: char| c.is_control() && !matches!(c, '\t' | '\n' | '\r'));
        if stretches.any(|s| s.chars().count() >= shortest) {
            if left_out {
                out.extend_from_slice(LEFT_OUT);
            }
            out.extend_from_slice(text.as_bytes());
            left_out = false;
        } else {
            left_out |= !text.is_empty();
        }
        left_out |= !piece.invalid().is_empty();
    }
    if left_out && !out.is_empty() {
        out.extend_from_slice(LEFT_OUT);
    }
    out
}

/// `b` with a space for NUL, vertical tab, form feed and the no-break space, in UTF-8 or alone as
/// Latin-1 has it: some readers take each of them for a blank.
fn blanked(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    for chunk in b.utf8_chunks() {
        for c in chunk.valid().chars() {
            let c = match c {
                '\0' | '\x0b' | '\x0c' | '\u{a0}' => ' ',
                c => c,
            };
            out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
        }
        match chunk.invalid() {
            [0xa0] => out.push(b' '),
            other => out.extend_from_slice(other),
        }
    }
    out
}

fn decode_limit(output_limit: i64) -> i64 {
    if output_limit <= 0 {
        DECODED_BODY_LIMIT_BYTES
    } else {
        output_limit
    }
}

/// The memory budget that reading `body` takes beside the request itself.
pub(crate) fn room_needed(headers: &Headers, body: &[u8], output_limit: i64) -> i64 {
    let codings = declared_codings(headers);
    let len = body.len() as i64;
    if !codings.is_empty() && can_decode(&codings) {
        let capacity = inflight_decode_bytes_limit();
        let reserve = plan(body.len(), &codings, decode_limit(output_limit), capacity)
            .map_or(0, |(_, reserve)| reserve);
        // The bytes as sent are read too; a reservation never passes the whole budget.
        let need = reserve.saturating_add(len);
        return if capacity > 0 {
            need.min(capacity)
        } else {
            need
        };
    }
    // Text in another encoding, and the bytes it came from.
    let content_type = first_header_value(headers, b"Content-Type");
    if codings.is_empty() && (encoding::may_apply(body) || body_declares_utf7(content_type, b"")) {
        let need = len.saturating_mul(3);
        let capacity = inflight_decode_bytes_limit();
        return if capacity > 0 {
            need.min(capacity)
        } else {
            need
        };
    }
    0
}

/// Applies `inspect` to a request whose body is the body as the client sent
/// it and stores the scan view on the request. Returns the inspect notes.
pub fn prepare_body_for_engines(req: &mut IncomingRequest) -> Vec<String> {
    if req.content_type.is_empty() {
        req.content_type = first_header_value(&req.headers, b"Content-Type").to_vec();
    }
    if req.body.is_empty() {
        return Vec::new();
    }
    let body = std::mem::take(&mut req.body);
    let res = inspect(&body, &req.content_type, &req.headers, &Options::default());
    if !res.skipped.is_empty() {
        req.body_scan_skipped = res.skipped.clone();
    }
    req.past_unpack_limit = res.past_limit;
    let notes = res.notes;
    req.other_readings = res.others;
    req.unpacked_upload = res.unpacked;
    req.several_members = res.several_members;
    if res.decoded || res.scan.is_none() {
        let new_body = res.scan.map(Cow::into_owned).unwrap_or_default();
        if req.body_size == 0 {
            req.body_size = body.len() as i64;
        }
        if req.content_scan_body.is_none() {
            req.content_scan_body = Some(body);
        }
        req.body = new_body;
    } else {
        req.body = body;
    }
    notes
}

/// Reports whether inspect notes belong on a verdict's match detail:
/// block/log verdicts from the engines that read body content.
pub fn should_attach_notes(action: &str, analyze_method: &str) -> bool {
    if action != "block" && action != "log" {
        return false;
    }
    analyze_method == ANALYZE_METHOD_SEMANTIC
}

/// Appends note to a match detail using the "; " separator.
pub fn join_note(detail: &[u8], note: &[u8]) -> Vec<u8> {
    if note.is_empty() {
        return detail.to_vec();
    }
    if detail.is_empty() {
        return note.to_vec();
    }
    [detail, b"; ", note].concat()
}

/// Appends inspect notes to a verdict the way the inline proxy records it.
pub fn attach_notes(result: &mut AnalysisResult, notes: &[String]) {
    if !notes.is_empty() && should_attach_notes(&result.action, &result.analyze_method) {
        result.match_detail = join_note(&result.match_detail, notes.join("; ").as_bytes());
    }
}

/// Reports whether the (lowercased) Content-Type is one not handed to the
/// text engines as-is. multipart/* is not in this set.
pub fn declares_binary_content(ct: &[u8]) -> bool {
    [
        "image/",
        "video/",
        "audio/",
        "font/",
        "application/octet-stream",
        "application/zip",
        "application/pdf",
        "application/x-tar",
        "application/x-gzip",
    ]
    .iter()
    .any(|p| ct.starts_with(p.as_bytes()))
}

/// Reports whether a body declared as binary is really a text payload a
/// lenient backend would parse: "json", "xml", "form", or "" (binary).
pub fn detect_text_payload(b: &[u8]) -> &'static str {
    let head = &b[..b.len().min(SNIFF_WINDOW_BYTES)];
    let trimmed = skip_bom_and_space(head);
    if trimmed.is_empty() || printable_fraction(head) < SNIFF_MIN_PRINTABLE_RATIO {
        return "";
    }
    if trimmed[0] == b'{' || trimmed[0] == b'[' {
        return "json";
    }
    if trimmed[0] == b'<' && opens_xml_data(trimmed) {
        return "xml";
    }
    if contains_form_pair(trimmed) {
        return "form";
    }
    ""
}

/// Whether `b` begins as a JSON, XML or multipart document does, blanks aside, or is text in base64.
fn begins_as_document(b: &[u8]) -> bool {
    let b = skip_bom_and_space(b);
    match b {
        [b'{' | b'[', ..] | [b'-', b'-', ..] => true,
        [b'<', c, ..] => c.is_ascii_alphabetic() || matches!(c, b'?' | b'!'),
        _ => {
            let is_break = |c: &u8| b"=\r\n".contains(c);
            let head = b.iter().copied().filter(|c| !is_break(c));
            let head: Vec<u8> = head.take(64).collect();
            let head = &head[..head.len() / 4 * 4];
            // The last character may be cut.
            let is_text = |b: Vec<u8>| {
                let whole = std::str::from_utf8(&b).map_or_else(|e| e.valid_up_to(), str::len);
                whole + 3 >= b.len()
                    && b.iter()
                        .all(|c| !c.is_ascii_control() || c.is_ascii_whitespace())
            };
            let texts = [&STANDARD_NO_PAD, &URL_SAFE_NO_PAD].map(|b| b.decode(head));
            head.len() >= 8 && texts.into_iter().flatten().any(is_text)
        }
    }
}

/// Past a `<!DOCTYPE ... >` and the declarations in its brackets. What stands in quotes and comments ends nothing.
fn declaration_end(b: &[u8]) -> Option<usize> {
    let (mut at, mut depth) = (2, 0usize);
    loop {
        let rest = b.get(at..)?;
        let past = |end: &[u8]| rest.windows(end.len()).position(|w| w == end);
        at += match rest {
            [b'<', b'!', b'-', b'-', ..] => {
                4 + b.get(at + 4..)?.windows(3).position(|w| w == b"-->")? + 3
            }
            [b'<', b'?', ..] => past(b"?>")? + 2,
            [quote @ (b'"' | b'\''), rest @ ..] => rest.iter().position(|c| c == quote)? + 2,
            [b'>', ..] if depth == 0 => return Some(at + 1),
            [c, ..] => {
                match c {
                    b'[' => depth += 1,
                    b']' => depth = depth.saturating_sub(1),
                    _ => {}
                }
                1
            }
            [] => return None,
        };
    }
}

/// Whether a declaration has an entity that is loaded from elsewhere, or one that adds declarations, or is itself
/// loaded from elsewhere. The declarations of pages and images are at the W3C, and `about:legacy-compat` is nowhere.
fn loads_an_entity(declaration: &[u8]) -> bool {
    let head = declaration.split(|&c| c == b'[').next().unwrap_or_default();
    let known = [
        "http://www.w3.org/",
        "https://www.w3.org/",
        "about:legacy-compat",
    ];
    let is_address = |text: &[u8]| {
        !text.starts_with(b"-//") && !known.iter().any(|k| text.starts_with(k.as_bytes()))
    };
    let mut rest = head;
    let mut last = None;
    while let Some(at) = rest.iter().position(|c| matches!(c, b'"' | b'\'')) {
        let quote = rest[at];
        rest = &rest[at + 1..];
        let end = rest.iter().position(|&c| c == quote).unwrap_or(rest.len());
        last = Some(&rest[..end]);
        rest = rest.get(end + 1..).unwrap_or_default();
    }
    if declaration.starts_with(b"<!DOCTYPE") && last.is_some_and(is_address) {
        return true;
    }
    let has = |text: &[u8], word: &[u8]| text.windows(word.len()).any(|w| w == word);
    let mut entities = declaration
        .windows(8)
        .enumerate()
        .filter(|(_, w)| w == b"<!ENTITY")
        .map(|(at, _)| &declaration[at..]);
    let first = entities.next();
    first.is_some_and(|rest| has(rest, b"SYSTEM") || has(rest, b"PUBLIC") || has(rest, b"%"))
}

/// Whether the first element of a document is one of data, not that of an image or a page. A document that
/// loads an entity from elsewhere is one of data, and so is one whose prolog goes on behind the bytes at hand.
fn opens_xml_data(b: &[u8]) -> bool {
    let mut rest = skip_bom_and_space(b);
    loop {
        let past = |end: &[u8]| {
            let at = rest.windows(end.len()).position(|w| w == end);
            at.map(|at| at + end.len())
        };
        let end = match rest {
            [b'<', b'?', ..] => past(b"?>"),
            [b'<', b'!', b'-', b'-', ..] => past(b"-->"),
            [b'<', b'!', ..] => declaration_end(rest),
            _ => break,
        };
        let Some(end) = end else {
            return true;
        };
        if loads_an_entity(&rest[..end]) {
            return true;
        }
        rest = skip_bom_and_space(&rest[end..]);
    }
    let name = rest.get(1..).unwrap_or_default();
    let name = name
        .split(|c| !(c.is_ascii_alphanumeric() || b"_-.:".contains(c)))
        .next();
    let local = name
        .and_then(|n| n.rsplit(|&c| c == b':').next())
        .unwrap_or_default();
    let is_file = [&b"svg"[..], b"html"]
        .iter()
        .any(|n| local.eq_ignore_ascii_case(n));
    rest.starts_with(b"<") && !local.is_empty() && !is_file
}

fn skip_bom_and_space(b: &[u8]) -> &[u8] {
    let b = b.strip_prefix(b"\xef\xbb\xbf").unwrap_or(b);
    let start = b
        .iter()
        .position(|c| !matches!(c, b' ' | b'\t' | b'\r' | b'\n'))
        .unwrap_or(b.len());
    &b[start..]
}

/// Reports whether b holds at least one urlencoded key=value pair whose key
/// is a token (pairs split on '&' and ';').
fn contains_form_pair(mut b: &[u8]) -> bool {
    while !b.is_empty() {
        let seg;
        match b.iter().position(|&c| c == b'&' || c == b';') {
            Some(i) => {
                seg = &b[..i];
                b = &b[i + 1..];
            }
            None => {
                seg = b;
                b = &[];
            }
        }
        let Some(eq) = seg.iter().position(|&c| c == b'=') else {
            continue;
        };
        let key = trim_whitespace(&seg[..eq]);
        if key.is_empty() {
            continue;
        }
        if key.iter().all(|&c| c > b' ' && c != 0x7f) {
            return true;
        }
    }
    false
}

/// Share of bytes that are printable ASCII, tab/CR/LF, or part of a valid
/// multi-byte UTF-8 sequence.
pub fn printable_fraction(b: &[u8]) -> f64 {
    if b.is_empty() {
        return 0.0;
    }
    let mut n = 0usize;
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c < 0x80 {
            if c == b'\t' || c == b'\n' || c == b'\r' || (0x20..=0x7e).contains(&c) {
                n += 1;
            }
            i += 1;
            continue;
        }
        let (r, size) = decode_code_point(&b[i..]);
        if r != REPLACEMENT_CODE_POINT || size > 1 {
            n += size;
        }
        i += size;
    }
    n as f64 / b.len() as f64
}

/// Names a declared-binary Content-Type in the mismatch note: "binary" for
/// application/octet-stream, else the media type limited to [a-z0-9.+_/-].
fn content_type_label(ct: &[u8]) -> String {
    let ct = match ct.iter().position(|&c| c == b';') {
        Some(i) => &ct[..i],
        None => ct,
    };
    let ct = trim_whitespace(ct);
    if ct == b"application/octet-stream" {
        return "binary".into();
    }
    let mut b = String::new();
    for &c in ct {
        if b.len() >= LABEL_MAX_LEN {
            break;
        }
        if c.is_ascii_lowercase() || c.is_ascii_digit() || b".+_/-".contains(&c) {
            b.push(char::from(c));
        }
    }
    if b.is_empty() {
        return "unknown".into();
    }
    b
}

/// The first value of the named header, matched case-insensitively.
fn first_header_value<'h>(headers: &'h Headers, name: &[u8]) -> &'h [u8] {
    for (k, vals) in headers {
        if eq_ignore_case(k, name)
            && let Some(v) = vals.first()
        {
            return v;
        }
    }
    b""
}

#[cfg(test)]
mod tests;
