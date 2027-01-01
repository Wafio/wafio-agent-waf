//! The named text transformations of custom rule conditions.

use crate::base64::{STANDARD, STANDARD_NO_PAD, URL_SAFE_NO_PAD};
use crate::html_entities::LONGEST_UNTERMINATED_ENTITY;
use crate::{CodePoint, earlier, hex, html, literal, strings, unicode, utf8};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::borrow::Cow;

pub type Transform = fn(&[u8]) -> Vec<u8>;

fn transform_lowercase(s: &[u8]) -> Vec<u8> {
    strings::to_lowercase(s)
}
fn transform_uppercase(s: &[u8]) -> Vec<u8> {
    strings::to_uppercase(s)
}
fn transform_trim(s: &[u8]) -> Vec<u8> {
    strings::trim_whitespace(s).to_vec()
}
fn transform_trim_left(s: &[u8]) -> Vec<u8> {
    strings::trim_start_by(s, unicode::is_space).to_vec()
}
fn transform_trim_right(s: &[u8]) -> Vec<u8> {
    strings::trim_end_by(s, unicode::is_space).to_vec()
}
fn transform_normalize_path(s: &[u8]) -> Vec<u8> {
    resolve_path_segments(s, false)
}
fn transform_normalize_path_windows(s: &[u8]) -> Vec<u8> {
    resolve_path_segments(s, true)
}
fn transform_length(s: &[u8]) -> Vec<u8> {
    literal::format_decimal(s.len() as i64)
}

/// The valid transform names with their functions, in name order.
pub const ALLOWED_TRANSFORMS: &[(&str, Transform)] = &[
    ("base64_decode", base64_decode_whole),
    ("cmd_line", normalize_command_line),
    ("compress_whitespace", compress_whitespace),
    ("css_decode", css_decode),
    ("escape_seq_decode", decode_c_escapes),
    ("hex_decode", hex_decode),
    ("html_entity_decode", html_entity_decode),
    ("js_decode", js_decode),
    ("length", transform_length),
    ("lowercase", transform_lowercase),
    ("md5", md5_hex),
    ("normalize_path", transform_normalize_path),
    ("normalize_path_win", transform_normalize_path_windows),
    ("remove_comments_char", strip_comment_markers),
    ("remove_nulls", remove_nulls),
    ("remove_whitespace", remove_whitespace),
    ("replace_comments", replace_comments),
    ("replace_nulls", replace_nulls),
    ("sha1", sha1_hex),
    ("sha256", sha256_hex),
    ("sql_hex_decode", sql_hex_decode),
    ("trim", transform_trim),
    ("trim_left", transform_trim_left),
    ("trim_right", transform_trim_right),
    ("uppercase", transform_uppercase),
    ("url_decode", url_decode),
    ("url_decode_uni", decode_percent_escapes_with_unicode),
];

/// Looks a transform up by name (`ValidTransforms[name]`).
pub fn transform_by_name(name: &str) -> Option<Transform> {
    ALLOWED_TRANSFORMS
        .binary_search_by(|(n, _)| (*n).cmp(name))
        .ok()
        .map(|i| ALLOWED_TRANSFORMS[i].1)
}

/// Whether `name` is one of the four decoders that decode more now than in earlier releases.
pub fn has_two_readings(name: &str) -> bool {
    matches!(
        name,
        "base64_decode" | "html_entity_decode" | "js_decode" | "url_decode_uni"
    )
}

/// What the named transform makes of `s`, and what it made in earlier releases where that is another text. An unknown
/// name changes nothing. A decoder that finds nothing to decode gives `s` itself, without a copy.
pub fn transform_readings<'a>(s: &'a [u8], name: &str) -> (Cow<'a, [u8]>, Option<Cow<'a, [u8]>>) {
    let (now, before) = match name {
        "base64_decode" => match base64_strict(s) {
            Some(out) => return (Cow::Owned(out), None),
            None => (
                base64_broken(s).map_or(Cow::Borrowed(s), Cow::Owned),
                Cow::Borrowed(s),
            ),
        },
        "html_entity_decode" => (html_entities(s), earlier::html_entity_decode(s)),
        "js_decode" => match decode_js(s, true) {
            (now, true) => (now, decode_js(s, false).0),
            (now, false) => return (now, None),
        },
        "url_decode_uni" => match decode_uni(s, true) {
            (now, true) => (now, decode_uni(s, false).0),
            (now, false) => return (now, None),
        },
        "url_decode" => return (percent_decode(s), None),
        _ => {
            let made = transform_by_name(name).map(|transform| Cow::Owned(transform(s)));
            return (made.unwrap_or(Cow::Borrowed(s)), None);
        }
    };
    // Where neither decoded anything, both are `s`.
    let same = matches!((&now, &before), (Cow::Borrowed(_), Cow::Borrowed(_))) || now == before;
    (now, (!same).then_some(before))
}

/// Applies the named transforms in order; an unknown name aborts with `unknown transform "<name>"`.
pub fn apply_transform_chain<S: AsRef<str>>(input: &[u8], names: &[S]) -> Result<Vec<u8>, String> {
    let mut cur = input.to_vec();
    for name in names {
        let name = name.as_ref();
        let Some(t) = transform_by_name(name) else {
            return Err(format!(
                "unknown transform {}",
                String::from_utf8_lossy(&literal::quote(name.as_bytes()))
            ));
        };
        cur = t(&cur);
    }
    Ok(cur)
}

/// Applies the named transforms in order and skips unknown names.
pub fn apply_known_transforms<S: AsRef<str>>(input: &[u8], names: &[S]) -> Vec<u8> {
    let mut cur = input.to_vec();
    for name in names {
        if let Some(t) = transform_by_name(name.as_ref()) {
            cur = t(&cur);
        }
    }
    cur
}

pub fn parse_hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Whether `c` is a space, tab, line feed, carriage return, form feed or vertical tab.
pub fn is_whitespace_byte(c: u8) -> bool {
    matches!(c, b' ' | b'\t' | b'\n' | b'\r' | 0x0C | 0x0B)
}

pub fn is_word_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// Parses exactly `n` hex digits at the start of `s`.
pub fn parse_fixed_hex_digits(s: &[u8], n: usize) -> Option<i64> {
    if s.len() < n {
        return None;
    }
    let mut v: i64 = 0;
    for &c in &s[..n] {
        v = (v << 4) | parse_hex_digit(c)? as i64;
    }
    Some(v)
}

/// Whether `v` is in 0..=0x10FFFF and not a surrogate.
pub fn is_valid_code_point(v: i64) -> bool {
    if !(0..=0x10FFFF).contains(&v) {
        return false;
    }
    !(0xD800..=0xDFFF).contains(&v)
}

/// Decodes %XX; '+' is kept and invalid escapes stay verbatim.
pub fn url_decode(s: &[u8]) -> Vec<u8> {
    percent_decode(s).into_owned()
}

/// The places of '%' in `s`. Where they stand close, a look at the next byte costs less than a search.
fn percents(s: &[u8]) -> impl Iterator<Item = usize> {
    let mut from = 0;
    std::iter::from_fn(move || {
        if s.get(from) != Some(&b'%') {
            from += memchr::memchr(b'%', s.get(from..)?)?;
        }
        from += 1;
        Some(from - 1)
    })
}

fn percent_decode(s: &[u8]) -> Cow<'_, [u8]> {
    let mut out = Decoded::new(s);
    for at in percents(s) {
        if let [_, h1, h2, ..] = s[at..]
            && let (Some(h1), Some(h2)) = (parse_hex_digit(h1), parse_hex_digit(h2))
        {
            out.replace(at, 3).push(h1 << 4 | h2);
        }
    }
    out.finish()
}

/// The text a decoder makes, which stays the text it reads until something in it decodes.
pub(crate) struct Decoded<'a> {
    read: &'a [u8],
    made: Vec<u8>,
    /// Where the bytes of `read` begin that are not in `made` yet; 0 while nothing has decoded.
    from: usize,
}

impl<'a> Decoded<'a> {
    pub(crate) fn new(read: &'a [u8]) -> Self {
        Decoded {
            read,
            made: Vec::new(),
            from: 0,
        }
    }

    /// Takes the `len` bytes at `at` for an escape, and returns the text to push what they stand for to. `len` is
    /// positive, and `at` is not before the end of the escape taken last.
    pub(crate) fn replace(&mut self, at: usize, len: usize) -> &mut Vec<u8> {
        if self.from == 0 {
            self.made.reserve(self.read.len());
        }
        self.made.extend_from_slice(&self.read[self.from..at]);
        self.from = at + len;
        &mut self.made
    }

    /// Whether the byte at `at` lies in an escape that is taken.
    pub(crate) fn has_taken(&self, at: usize) -> bool {
        at < self.from
    }

    pub(crate) fn finish(mut self) -> Cow<'a, [u8]> {
        if self.from == 0 {
            return Cow::Borrowed(self.read);
        }
        self.made.extend_from_slice(&self.read[self.from..]);
        Cow::Owned(self.made)
    }
}

/// Decodes `%uHHHH` escapes, then `%XX` escapes. The full width forms, `%uFF01` to `%uFF5E`, give the ASCII character, as
/// classic ASP reads them.
pub fn decode_percent_escapes_with_unicode(s: &[u8]) -> Vec<u8> {
    decode_uni(s, true).0.into_owned()
}

/// The text, and whether a full width form in it gave the ASCII character.
fn decode_uni(s: &[u8], full_width_as_ascii: bool) -> (Cow<'_, [u8]>, bool) {
    let mut out = Decoded::new(s);
    let mut folded = false;
    for at in percents(s) {
        let [_, b'u' | b'U', ref digits @ ..] = s[at..] else {
            continue;
        };
        let Some(mut v) = parse_fixed_hex_digits(digits, 4).filter(|&v| is_valid_code_point(v))
        else {
            continue;
        };
        if full_width_as_ascii && (0xFF01..=0xFF5E).contains(&v) {
            v -= 0xFEE0;
            folded = true;
        }
        utf8::push_code_point(out.replace(at, 6), v as CodePoint);
    }
    let unicode = out.finish();
    let decoded = match percent_decode(&unicode) {
        Cow::Owned(decoded) => Some(decoded),
        Cow::Borrowed(_) => None,
    };
    (decoded.map_or(unicode, Cow::Owned), folded)
}

/// Decodes the character references of HTML, named or numeric, with or without ';'. A name without ';' stays where
/// the text after it can go on as a parameter name (a letter, a digit, `=`, `_`, `-`, `.`, `[`, `%` or `+`), so
/// `&notify_url=` in a query string is left alone. A number that is no code point stays as written.
pub fn html_entity_decode(s: &[u8]) -> Vec<u8> {
    html_entities(s).into_owned()
}

fn html_entities(s: &[u8]) -> Cow<'_, [u8]> {
    let mut out = Decoded::new(s);
    // A reference holds no second '&', so none of these lies inside the one before.
    for at in memchr::memchr_iter(b'&', s) {
        if let Some((first, second, len)) = character_reference(&s[at + 1..]) {
            let made = out.replace(at, 1 + len);
            utf8::push_code_point(made, first);
            if second != 0 {
                utf8::push_code_point(made, second);
            }
        }
    }
    out.finish()
}

/// The longest name of the HTML table, without ';'.
const LONGEST_ENTITY_NAME: usize = 31;

/// The reference that `s`, the bytes after '&', starts with: its one or two code points (the second 0 when there is one)
/// and its length.
fn character_reference(s: &[u8]) -> Option<(CodePoint, CodePoint, usize)> {
    if let [b'#', number @ ..] = s {
        let (value, len) = numeric_reference(number)?;
        return Some((value, 0, len + 1));
    }
    // Most '&' stop here: no name begins with the two bytes that follow.
    let names = html::names_beginning(s);
    if names.is_empty() {
        return None;
    }
    let n = s
        .iter()
        .take(LONGEST_ENTITY_NAME + 1)
        .take_while(|c| c.is_ascii_alphanumeric())
        .count();
    let next = s.get(n).copied();
    if next == Some(b';')
        && let Some((first, second)) = html::find_entity(names, &s[..=n])
    {
        return Some((first, second, n + 1));
    }
    if n > LONGEST_UNTERMINATED_ENTITY
        || matches!(next, Some(b'=' | b'_' | b'-' | b'.' | b'[' | b'%' | b'+'))
    {
        return None;
    }
    html::find_entity(html::short_names_beginning(s), &s[..n])
        .map(|(first, second)| (first, second, n))
}

/// A numeric reference, `s` being what follows "&#": its code point and its length.
fn numeric_reference(s: &[u8]) -> Option<(CodePoint, usize)> {
    let hex = matches!(s.first(), Some(b'x' | b'X'));
    let radix = if hex { 16 } else { 10 };
    // A decimal number may have a sign where ';' ends it.
    let sign = s.first().copied().filter(|c| matches!(c, b'+' | b'-'));
    let start = usize::from(hex || sign.is_some());
    let digits = s[start..]
        .iter()
        .take_while(|&&c| char::from(c).is_digit(radix))
        .count();
    let end = start + digits;
    let terminated = s.get(end) == Some(&b';');
    // Without digits only "&#x;" is a number, and it is 0.
    if (!terminated && (sign.is_some() || digits == 0)) || (digits == 0 && !hex) {
        return None;
    }
    let value = s[start..end].iter().try_fold(0u32, |value, &c| {
        let value = value * radix + char::from(c).to_digit(radix)?;
        (value <= 0x10FFFF).then_some(value)
    })?;
    if (sign == Some(b'-') && value != 0) || !is_valid_code_point(i64::from(value)) {
        return None;
    }
    Some((value as CodePoint, end + usize::from(terminated)))
}

/// Decodes \xHH, \uHHHH, \u{…} and the single-char escapes; unknown escapes drop the backslash.
pub fn js_decode(s: &[u8]) -> Vec<u8> {
    decode_js(s, true).0.into_owned()
}

/// The text, and whether an escape in braces was read in it.
fn decode_js(s: &[u8], braces: bool) -> (Cow<'_, [u8]>, bool) {
    let mut out = Decoded::new(s);
    let mut braced = false;
    for at in memchr::memchr_iter(b'\\', s) {
        // The second backslash of an escaped one belongs to the first.
        if out.has_taken(at) {
            continue;
        }
        let Some(&c) = s.get(at + 1) else {
            break;
        };
        match c {
            b'x' => {
                if let Some(&[h1, h2]) = s.get(at + 2..at + 4)
                    && let (Some(h1), Some(h2)) = (parse_hex_digit(h1), parse_hex_digit(h2))
                {
                    out.replace(at, 4).push(h1 << 4 | h2);
                }
            }
            b'u' => {
                if let Some((v, n)) = js_unicode_escape(&s[at + 2..], braces) {
                    braced |= s[at + 2] == b'{';
                    utf8::push_code_point(out.replace(at, 2 + n), v);
                }
            }
            _ => out.replace(at, 2).push(match c {
                b'n' => b'\n',
                b't' => b'\t',
                b'r' => b'\r',
                b'b' => 0x08,
                b'f' => 0x0C,
                b'v' => 0x0B,
                b'0' => 0,
                c => c,
            }),
        }
    }
    (out.finish(), braced)
}

/// Reads what follows "\u": four hex digits, or, with `braces`, `{…}` with any number of them. The code point and the
/// bytes read.
fn js_unicode_escape(s: &[u8], braces: bool) -> Option<(CodePoint, usize)> {
    let (v, n) = match s {
        [b'{', rest @ ..] if braces => {
            let len = rest.iter().take_while(|c| c.is_ascii_hexdigit()).count();
            if len == 0 || rest.get(len) != Some(&b'}') {
                return None;
            }
            let v = rest[..len].iter().try_fold(0, |v, &c| {
                Some(v << 4 | i64::from(parse_hex_digit(c)?)).filter(|&v| v <= 0x10FFFF)
            })?;
            (v, len + 2)
        }
        _ => (parse_fixed_hex_digits(s, 4)?, 4),
    };
    is_valid_code_point(v).then_some((v as CodePoint, n))
}

/// Decodes \HHHHHH (1–6 hex digits, one following whitespace consumed) and \<char>.
pub fn css_decode(s: &[u8]) -> Vec<u8> {
    if !s.contains(&b'\\') {
        return s.to_vec();
    }
    let mut b = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] != b'\\' {
            b.push(s[i]);
            i += 1;
            continue;
        }
        let mut j = i + 1;
        let mut v: i64 = 0;
        let mut digits = 0;
        while j < s.len() && digits < 6 {
            let Some(h) = parse_hex_digit(s[j]) else {
                break;
            };
            v = (v << 4) | h as i64;
            digits += 1;
            j += 1;
        }
        if digits > 0 {
            if j < s.len() && is_whitespace_byte(s[j]) {
                j += 1;
            }
            if is_valid_code_point(v) {
                utf8::push_code_point(&mut b, v as CodePoint);
            }
            i = j;
            continue;
        }
        if j < s.len() {
            b.push(s[j]);
            i += 2;
            continue;
        }
        b.push(b'\\');
        i += 1;
    }
    b
}

/// Decodes standard base64, padded or raw, of the trimmed input; returns s on failure.
pub fn base64_decode(s: &[u8]) -> Vec<u8> {
    base64_strict(s).unwrap_or_else(|| s.to_vec())
}

fn base64_strict(s: &[u8]) -> Option<Vec<u8>> {
    let trimmed = strings::trim_whitespace(s);
    if trimmed.is_empty() {
        return None;
    }
    STANDARD
        .decode(trimmed)
        .or_else(|_| STANDARD_NO_PAD.decode(trimmed))
        .ok()
}

/// The `base64_decode` transform. It decodes only where the whole value is base64: the standard or the URL alphabet, with
/// or without padding, and with white space or line breaks between groups of four. Anything else stays as it is.
fn base64_decode_whole(s: &[u8]) -> Vec<u8> {
    base64_strict(s)
        .or_else(|| base64_broken(s))
        .unwrap_or_else(|| s.to_vec())
}

/// The forms `base64_strict` does not take: the URL alphabet, and white space or line breaks inside.
fn base64_broken(s: &[u8]) -> Option<Vec<u8>> {
    // These forms count only where they give text, so that a phrase of plain words does not turn into noise.
    let mut pieces = s
        .split(|&c| is_whitespace_byte(c))
        .filter(|piece| !piece.is_empty())
        .peekable();
    let mut digits = Vec::new();
    while let Some(piece) = pieces.next() {
        // Words are not base64: only the last piece may hold part of a group of four.
        if !piece.len().is_multiple_of(4) && pieces.peek().is_some() {
            return None;
        }
        digits.extend_from_slice(piece);
    }
    let padding = digits.iter().rev().take_while(|&&c| c == b'=').count();
    if padding > 2 || (padding > 0 && !digits.len().is_multiple_of(4)) {
        return None;
    }
    digits.truncate(digits.len() - padding);
    let variant = if digits.iter().any(|&c| matches!(c, b'-' | b'_')) {
        &URL_SAFE_NO_PAD
    } else {
        &STANDARD_NO_PAD
    };
    let is_text = |t: &str| {
        !t.chars()
            .any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
    };
    match variant.decode(&digits) {
        Ok(out) if !out.is_empty() && std::str::from_utf8(&out).is_ok_and(is_text) => Some(out),
        _ => None,
    }
}

/// Decodes an even-length hex string; anything else is returned unchanged.
pub fn hex_decode(s: &[u8]) -> Vec<u8> {
    if s.is_empty() || !s.len().is_multiple_of(2) {
        return s.to_vec();
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for p in s.chunks(2) {
        match (parse_hex_digit(p[0]), parse_hex_digit(p[1])) {
            (Some(h1), Some(h2)) => out.push(h1 << 4 | h2),
            _ => return s.to_vec(),
        }
    }
    out
}

/// Decodes "0x4142" to "AB"; anything else is returned unchanged.
pub fn sql_hex_decode(s: &[u8]) -> Vec<u8> {
    if s.len() < 4 || s[0] != b'0' || (s[1] != b'x' && s[1] != b'X') {
        return s.to_vec();
    }
    let payload = &s[2..];
    if !payload.len().is_multiple_of(2) {
        return s.to_vec();
    }
    let mut out = Vec::with_capacity(payload.len() / 2);
    for p in payload.chunks(2) {
        match (parse_hex_digit(p[0]), parse_hex_digit(p[1])) {
            (Some(h1), Some(h2)) => out.push(h1 << 4 | h2),
            _ => return s.to_vec(),
        }
    }
    out
}

/// Collapses duplicate slashes and resolves "." / ".." (the win variant
/// converts backslashes first).
pub fn resolve_path_segments(s: &[u8], win: bool) -> Vec<u8> {
    // Byte by byte: a search for each '\\' costs several times as much where they stand close.
    let src: Vec<u8> = match win {
        true => s
            .iter()
            .map(|&c| if c == b'\\' { b'/' } else { c })
            .collect(),
        false => s.to_vec(),
    };
    if src.is_empty() || !src.contains(&b'/') {
        return src;
    }
    let abs = src.starts_with(b"/");
    let trailing = src.len() > 1 && src.ends_with(b"/");
    let mut out: Vec<&[u8]> = Vec::new();
    for seg in src.split(|&c| c == b'/') {
        match seg {
            b"" | b"." => continue,
            b".." => {
                if !out.is_empty() && *out.last().expect("non-empty") != b".." {
                    out.pop();
                } else if !abs {
                    out.push(b"..");
                }
            }
            _ => out.push(seg),
        }
    }
    let mut res = strings::join(&out, b"/");
    if abs {
        res.insert(0, b'/');
    }
    if trailing && res != b"/" && !res.is_empty() {
        res.push(b'/');
    }
    res
}

pub fn compress_whitespace(s: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(s.len());
    let mut space = false;
    for &c in s {
        if is_whitespace_byte(c) {
            space = true;
            continue;
        }
        if space {
            b.push(b' ');
            space = false;
        }
        b.push(c);
    }
    if space {
        b.push(b' ');
    }
    b
}

pub fn remove_whitespace(s: &[u8]) -> Vec<u8> {
    s.iter()
        .copied()
        .filter(|&c| !is_whitespace_byte(c))
        .collect()
}

pub fn remove_nulls(s: &[u8]) -> Vec<u8> {
    s.iter().copied().filter(|&c| c != 0).collect()
}

pub fn replace_nulls(s: &[u8]) -> Vec<u8> {
    s.iter().map(|&c| if c == 0 { b' ' } else { c }).collect()
}

// Both comment transforms go over the bytes once. A search set up for each place of a marker costs several times as
// much where they stand close.

/// Removes the comment markers `/*`, `*/`, `--` and `#` and keeps the content.
pub fn strip_comment_markers(s: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        match s[i..] {
            [b'#', ..] => i += 1,
            [b'/', b'*', ..] | [b'*', b'/', ..] | [b'-', b'-', ..] => i += 2,
            _ => {
                b.push(s[i]);
                i += 1;
            }
        }
    }
    b
}

/// Replaces whole C-style comments with one space; unterminated ones are kept.
pub fn replace_comments(s: &[u8]) -> Vec<u8> {
    let find = |from: usize, pair: &[u8]| {
        let at = s[from..].windows(2).position(|w| w == pair)?;
        Some(from + at)
    };
    let mut b = Vec::with_capacity(s.len());
    let mut done = 0;
    while let Some(start) = find(done, b"/*") {
        let Some(end) = find(start + 2, b"*/") else {
            break;
        };
        b.extend_from_slice(&s[done..start]);
        b.push(b' ');
        done = end + 2;
    }
    b.extend_from_slice(&s[done..]);
    b
}

/// Removes backslashes and quotes and compresses whitespace.
pub fn normalize_command_line(s: &[u8]) -> Vec<u8> {
    let mut b = Vec::with_capacity(s.len());
    let mut space = false;
    for &c in s {
        if c == b'\\' || c == b'"' || c == b'\'' {
            continue;
        }
        if is_whitespace_byte(c) {
            space = true;
        } else {
            if space {
                b.push(b' ');
                space = false;
            }
            b.push(c);
        }
    }
    if space {
        b.push(b' ');
    }
    b
}

/// Decodes C escapes, `\xHH`, `\uHHHH` and 1-3 digit octal; unknown escapes drop the backslash.
pub fn decode_c_escapes(s: &[u8]) -> Vec<u8> {
    if !s.contains(&b'\\') {
        return s.to_vec();
    }
    let mut b = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] != b'\\' {
            b.push(s[i]);
            i += 1;
            continue;
        }
        if i + 1 >= s.len() {
            b.push(b'\\');
            i += 1;
            continue;
        }
        let c = s[i + 1];
        match c {
            b'a' => b.push(0x07),
            b'b' => b.push(0x08),
            b'f' => b.push(0x0C),
            b'n' => b.push(b'\n'),
            b'r' => b.push(b'\r'),
            b't' => b.push(b'\t'),
            b'v' => b.push(0x0B),
            b'\\' | b'\'' | b'"' | b'?' => b.push(c),
            b'x' => {
                if i + 4 <= s.len() {
                    if let (Some(h1), Some(h2)) =
                        (parse_hex_digit(s[i + 2]), parse_hex_digit(s[i + 3]))
                    {
                        b.push(h1 << 4 | h2);
                        i += 4;
                        continue;
                    }
                }
                b.push(b'\\');
                i += 1;
                continue;
            }
            b'u' => {
                if let Some(v) = parse_fixed_hex_digits(&s[i + 2..], 4) {
                    if is_valid_code_point(v) {
                        utf8::push_code_point(&mut b, v as CodePoint);
                        i += 6;
                        continue;
                    }
                }
                b.push(b'\\');
                i += 1;
                continue;
            }
            b'0'..=b'7' => {
                let mut v = (c - b'0') as CodePoint;
                let mut j = i + 2;
                while j < s.len() && j < i + 4 && (b'0'..=b'7').contains(&s[j]) {
                    v = (v << 3) | (s[j] - b'0') as CodePoint;
                    j += 1;
                }
                utf8::push_code_point(&mut b, v);
                i = j;
                continue;
            }
            _ => b.push(c),
        }
        i += 2;
    }
    b
}

pub fn md5_hex(s: &[u8]) -> Vec<u8> {
    hex::encode(&crate::digest::md5(s))
}
pub fn sha1_hex(s: &[u8]) -> Vec<u8> {
    hex::encode(&Sha1::digest(s))
}
pub fn sha256_hex(s: &[u8]) -> Vec<u8> {
    hex::encode(&Sha256::digest(s))
}
