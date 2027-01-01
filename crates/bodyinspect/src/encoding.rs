//! What a parser reads where the bytes do not spell it. A document names its own encoding, by its
//! first bytes or an XML declaration, and parsers follow that whatever the media type says. UTF-8
//! and the encodings that keep ASCII in place are read as they are. UTF-7 is decoded when the
//! request names it.

/// What a parser reads in such a document.
#[derive(Debug, PartialEq)]
pub(crate) enum Reading {
    /// The document in UTF-8.
    Text(Vec<u8>),
    /// The document is in a code page there is no table for.
    Unknown(String),
}

/// What a JSON or XML document, or the blanks before one, starts with.
const OPENING: &[u8] = b"<{[ \t\r\n";

/// `<?xm` in EBCDIC, which is how a parser tells that it is.
const EBCDIC_START: &[u8] = b"\x4c\x6f\xa7\x94";

/// IBM code page 037: the Latin-1 character of each byte.
pub(crate) const CP037: [u8; 256] = *b"\
\x00\x01\x02\x03\x9c\x09\x86\x7f\x97\x8d\x8e\x0b\x0c\x0d\x0e\x0f\
\x10\x11\x12\x13\x9d\x85\x08\x87\x18\x19\x92\x8f\x1c\x1d\x1e\x1f\
\x80\x81\x82\x83\x84\x0a\x17\x1b\x88\x89\x8a\x8b\x8c\x05\x06\x07\
\x90\x91\x16\x93\x94\x95\x96\x04\x98\x99\x9a\x9b\x14\x15\x9e\x1a\
\x20\xa0\xe2\xe4\xe0\xe1\xe3\xe5\xe7\xf1\xa2\x2e\x3c\x28\x2b\x7c\
\x26\xe9\xea\xeb\xe8\xed\xee\xef\xec\xdf\x21\x24\x2a\x29\x3b\xac\
\x2d\x2f\xc2\xc4\xc0\xc1\xc3\xc5\xc7\xd1\xa6\x2c\x25\x5f\x3e\x3f\
\xf8\xc9\xca\xcb\xc8\xcd\xce\xcf\xcc\x60\x3a\x23\x40\x27\x3d\x22\
\xd8\x61\x62\x63\x64\x65\x66\x67\x68\x69\xab\xbb\xf0\xfd\xfe\xb1\
\xb0\x6a\x6b\x6c\x6d\x6e\x6f\x70\x71\x72\xaa\xba\xe6\xb8\xc6\xa4\
\xb5\x7e\x73\x74\x75\x76\x77\x78\x79\x7a\xa1\xbf\xd0\xdd\xde\xae\
\x5e\xa3\xa5\xb7\xa9\xa7\xb6\xbc\xbd\xbe\x5b\x5d\xaf\xa8\xb4\xd7\
\x7b\x41\x42\x43\x44\x45\x46\x47\x48\x49\xad\xf4\xf6\xf2\xf3\xf5\
\x7d\x4a\x4b\x4c\x4d\x4e\x4f\x50\x51\x52\xb9\xfb\xfc\xf9\xfa\xff\
\x5c\xf7\x53\x54\x55\x56\x57\x58\x59\x5a\xb2\xd4\xd6\xd2\xd3\xd5\
\x30\x31\x32\x33\x34\x35\x36\x37\x38\x39\xb3\xdb\xdc\xd9\xda\x9f";

/// Where code pages 500 and 1047 differ from 037.
const CP500: &[(u8, u8)] = &[
    (0x4a, b'['),
    (0x4f, b'!'),
    (0x5a, b']'),
    (0x5f, b'^'),
    (0xb0, 0xa2),
    (0xba, 0xac),
    (0xbb, b'|'),
];
const CP1047: &[(u8, u8)] = &[
    (0x5f, b'^'),
    (0xad, b'['),
    (0xb0, 0xac),
    (0xba, 0xdd),
    (0xbb, 0xa8),
    (0xbd, b']'),
];

/// Whether `read` can have anything to say about `b`, by its first bytes.
pub(crate) fn may_apply(b: &[u8]) -> bool {
    wide(b, true).is_some() || b.starts_with(EBCDIC_START) || b.starts_with(b"<?xml")
}

/// The reading of `b` when it is a document, or with `form` a form, whose bytes a parser turns
/// into other text.
pub(crate) fn read(b: &[u8], form: bool) -> Option<Reading> {
    if let Some((decode, rest)) = wide(b, form) {
        let text = decode(rest);
        return (form || text.trim_start().starts_with(['<', '{', '[']))
            .then(|| Reading::Text(text.into_bytes()));
    }
    if b.starts_with(EBCDIC_START) {
        let (name, _) = declaration(ebcdic(b, &[]).as_bytes()).unwrap_or_default();
        return Some(match page(&name) {
            Some(table) => Reading::Text(ebcdic(b, table).into_bytes()),
            None => Reading::Unknown(name),
        });
    }
    // A declaration in ASCII after which the document goes on in the encoding it names.
    let (name, end) = declaration(b)?;
    let blank = |c: &u8| b" \t\r\n\x05\x15\x25\x40".contains(c);
    let at = end + b[end..].iter().position(|c| !blank(c))?;
    let rest = &b[at..];
    let decoded = |text: String| Reading::Text([&b[..end], text.as_bytes()].concat());
    if rest[0] == EBCDIC_START[0] {
        return Some(match page(&name) {
            Some(table) => decoded(ebcdic(rest, table)),
            None => Reading::Unknown(name),
        });
    }
    if let Some((decode, rest)) = wide(rest, false) {
        return Some(decoded(decode(rest)));
    }
    let iso2022_named = name.contains("2022") || name.starts_with("jis") || name == "csjisencoding";
    iso2022_named.then(|| Reading::Text(iso2022(b)))
}

type Decode = fn(&[u8]) -> String;

/// The decoder of UTF-16 or UTF-32, by a byte order mark or by how the first character is
/// spelled, and the bytes it is for.
fn wide(b: &[u8], form: bool) -> Option<(Decode, &[u8])> {
    // A form begins with a field name where a document begins with its opening.
    let opens = |c: &u8| OPENING.contains(c) || form && c.is_ascii_graphic();
    let utf32be: Decode = |b| utf32(b, u32::from_be_bytes);
    let utf32le: Decode = |b| utf32(b, u32::from_le_bytes);
    let utf16be: Decode = |b| utf16(b, u16::from_be_bytes);
    let utf16le: Decode = |b| utf16(b, u16::from_le_bytes);
    Some(match b {
        [0, 0, 0xfe, 0xff, rest @ ..] => (utf32be, rest),
        [0xff, 0xfe, 0, 0, rest @ ..] => (utf32le, rest),
        [0, 0, 0, c, 0, 0, ..] if opens(c) => (utf32be, b),
        [c, 0, 0, 0, _, _, 0, 0, ..] if opens(c) => (utf32le, b),
        [0xff, 0xfe, rest @ ..] => (utf16le, rest),
        [0xfe, 0xff, rest @ ..] => (utf16be, rest),
        [c, 0, _, 0, ..] if opens(c) => (utf16le, b),
        [0, c, 0, _, ..] if opens(c) => (utf16be, b),
        _ => return None,
    })
}

/// UTF-7 in UTF-8: `+` opens base64 of UTF-16, which `-` may close, and `+-` is a plus.
pub(crate) fn utf7(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let mut rest = b;
    while let Some(at) = rest.iter().position(|&c| c == b'+') {
        out.extend_from_slice(&rest[..at]);
        rest = &rest[at + 1..];
        let (mut bits, mut held, mut units) = (0u32, 0, Vec::new());
        while let Some(&c) = rest.first() {
            let value = match c {
                b'A'..=b'Z' => c - b'A',
                b'a'..=b'z' => c - b'a' + 26,
                b'0'..=b'9' => c - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => break,
            };
            rest = &rest[1..];
            bits = (bits << 6 | u32::from(value)) & 0x3f_ffff;
            held += 6;
            if held >= 16 {
                held -= 16;
                units.push((bits >> held) as u16);
            }
        }
        if units.is_empty() {
            out.push(b'+');
        }
        rest = rest.strip_prefix(b"-").unwrap_or(rest);
        out.extend_from_slice(String::from_utf16_lossy(&units).as_bytes());
    }
    out.extend_from_slice(rest);
    out
}

fn utf16(b: &[u8], unit: fn([u8; 2]) -> u16) -> String {
    char::decode_utf16(b.as_chunks().0.iter().map(|&c| unit(c)))
        .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

fn utf32(b: &[u8], unit: fn([u8; 4]) -> u32) -> String {
    b.as_chunks()
        .0
        .iter()
        .map(|&c| char::from_u32(unit(c)).unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect()
}

fn ebcdic(b: &[u8], changes: &[(u8, u8)]) -> String {
    let mut table = CP037;
    for &(byte, to) in changes {
        table[usize::from(byte)] = to;
    }
    b.iter()
        .map(|&c| char::from(table[usize::from(c)]))
        .collect()
}

/// What the code page of this name changes in 037.
fn page(name: &str) -> Option<&'static [(u8, u8)]> {
    match name {
        "" | "ebcdiccpus" | "ebcdiccpca" | "ebcdiccpwt" | "ebcdiccpnl" => Some(&[]),
        "ebcdiccpbe" | "ebcdiccpch" => Some(CP500),
        _ => match name
            .trim_start_matches(|c: char| c.is_ascii_alphabetic())
            .trim_start_matches('0')
        {
            "37" | "1140" => Some(&[]),
            "500" | "1148" => Some(CP500),
            "1047" => Some(CP1047),
            _ => None,
        },
    }
}

/// The encoding named by an XML declaration at the start of `b`, reduced to lowercase letters and
/// digits and empty when it names none, and where the declaration ends.
fn declaration(b: &[u8]) -> Option<(String, usize)> {
    let start = b.strip_prefix(b"\xef\xbb\xbf").unwrap_or(b);
    if !start.starts_with(b"<?xml") {
        return None;
    }
    let close = start.windows(2).position(|w| w == b"?>")?;
    let inner = &start[..close];
    let value = inner
        .windows(8)
        .position(|w| w == b"encoding")
        .and_then(|at| inner[at + 8..].trim_ascii_start().strip_prefix(b"="))
        .and_then(|rest| {
            let (&quote, rest) = rest.trim_ascii_start().split_first()?;
            rest.split(|&c| c == quote).next()
        })
        .unwrap_or_default();
    let name = value
        .iter()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| char::from(c.to_ascii_lowercase()))
        .collect();
    Some((name, b.len() - start.len() + close + 2))
}

/// ISO-2022 text without its escape sequences and without what they shift into another set, which
/// leaves the ASCII a parser reads.
fn iso2022(b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(b.len());
    let (mut double, mut shifted) = (false, false);
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            0x0e => shifted = true,
            0x0f => shifted = false,
            0x1b => {
                let from = i + 1;
                let mut at = from;
                while b.get(at).is_some_and(|c| b"$().*+".contains(c)) {
                    at += 1;
                }
                match (&b[from..at], b.get(at)) {
                    ([b'('], Some(&set)) => double = !matches!(set, b'B' | b'J' | b'H'),
                    ([b'$'] | [b'$', b'('], Some(_)) => double = true,
                    // Designations of another set and single shifts change no ASCII.
                    ([_, ..], Some(_)) | ([], Some(b'N' | b'O')) => {}
                    _ => at = i,
                }
                i = at;
            }
            c if !double && !shifted => out.push(c),
            _ => {}
        }
        i += 1;
    }
    out
}
