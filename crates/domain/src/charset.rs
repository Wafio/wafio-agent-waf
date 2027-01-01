//! Charsets that make an application read other text in a body than its bytes say.
//!
//! EBCDIC code pages, `unicode_escape`, `raw_unicode_escape`, `punycode` and HZ give ASCII bytes another
//! meaning. UTF-7, UTF-16 and UTF-32 are not listed: the engines read them. The ISO 2022 charsets are what
//! honest clients send: their escape sequences are taken out of the text the checks read. A charset
//! that is in neither group and is no known one leaves a body marked as not inspected.

use std::borrow::Cow;

use crate::multipart::{decode_extended, read_form};

/// The numbers EBCDIC code pages are named by.
const EBCDIC: &[u16] = &[
    37, 39, 273, 277, 278, 280, 284, 285, 290, 297, 420, 423, 424, 500, 833, 834, 835, 836, 837,
    838, 870, 871, 875, 880, 905, 918, 924, 930, 931, 933, 935, 937, 939, 1025, 1026, 1047, 1097,
    1112, 1122, 1123, 1140, 1141, 1142, 1143, 1144, 1145, 1146, 1147, 1148, 1149, 1153, 1154, 1155,
    1156, 1157, 1158, 1160, 1164, 1166, 1364, 1371, 1388, 1390, 1399,
];

/// Whether `name`, reduced to lowercase letters and digits, is one of those charsets.
fn rewrites_ascii(name: &str) -> bool {
    if name.contains("ebcdic")
        || matches!(
            name,
            "unicodeescape"
                | "rawunicodeescape"
                | "punycode"
                | "hz"
                | "hzgb"
                | "hzgb2312"
                | "ibmthai"
                | "csibmthai"
                // Classic Mac OS Arabic and Farsi give bytes past 0x7f as quotes, brackets and angle brackets.
                | "macarabic"
                | "xmacarabic"
                | "macfarsi"
        )
    {
        return true;
    }
    let mut number = name;
    while let Some(rest) = ["x", "cs", "cp", "ibm", "ccsid"]
        .iter()
        .find_map(|prefix| number.strip_prefix(prefix))
    {
        number = rest;
    }
    number.parse().is_ok_and(|n: u16| EBCDIC.contains(&n))
}

/// The names of the ISO 2022 family, reduced the same way.
fn is_iso2022(name: &str) -> bool {
    name.contains("iso2022")
        || matches!(
            name,
            "jis"
                | "jisencoding"
                | "csjisencoding"
                | "cp50220"
                | "cp50221"
                | "cp50222"
                | "xwindows50220"
                | "xwindows50221"
        )
}

/// Whether the checks read a body in this charset: it leaves ASCII as it is, or it is decoded for
/// them. The charsets of `rewrites_ascii` are refused before this is asked.
fn is_read(name: &str) -> bool {
    // `csUTF8` and `x-sjis` are other names of the same.
    let name = name
        .strip_prefix("cs")
        .or_else(|| name.strip_prefix('x'))
        .unwrap_or(name);
    matches!(
        name,
        "" | "646" | "binary" | "u7" | "uhc" | "us" | "userdefined" | "unknown8bit"
    ) || [
        "8859", "ansi", "arabic", "ascii", "big5", "cp", "cyrillic", "euc", "gb", "greek",
        "hebrew", "ibm", "iso", "jis", "koi8", "ks", "kz", "latin", "mac", "ms", "ptcp",
        "shiftjis", "sjis", "tis620", "ucs", "unicode", "usascii", "utf", "windows",
    ]
    .iter()
    .any(|family| name.starts_with(family))
        || name
            .strip_prefix('l')
            .is_some_and(|n| n.bytes().all(|c| c.is_ascii_digit()))
}

fn is_utf7(name: &str) -> bool {
    name.ends_with("utf7") || name == "u7"
}

/// Whether the request or a part of its multipart body names UTF-7.
pub fn body_declares_utf7(content_type: &[u8], body: &[u8]) -> bool {
    body_charset(content_type, body, is_utf7).is_some()
}

/// The first charset of the request, or of a part of its multipart body, that is not a known one.
pub fn body_unread_charset(content_type: &[u8], body: &[u8]) -> Option<String> {
    body_charset(content_type, body, |name| !is_read(name))
}

/// The first charset that rewrites ASCII that `content_type` names.
pub fn rewriting_charset(content_type: &[u8]) -> Option<String> {
    find_charset(content_type, rewrites_ascii)
}

/// Whether `content_type` names a charset of the ISO 2022 family.
pub(crate) fn names_iso2022(content_type: &[u8]) -> bool {
    find_charset(content_type, is_iso2022).is_some()
}

/// The first `wanted` charset that `content_type` names in any `charset` or `charset*` parameter, compared as
/// Python and Java compare names: without case, quotes and punctuation.
fn find_charset(content_type: &[u8], wanted: fn(&str) -> bool) -> Option<String> {
    let lower = content_type.to_ascii_lowercase();
    memchr::memmem::find_iter(&lower, b"charset").find_map(|at| {
        let mut rest = lower[at + b"charset".len()..].trim_ascii_start();
        let extended = rest.starts_with(b"*");
        if extended {
            rest = &rest[1..];
            while let [b'0'..=b'9' | b'*', tail @ ..] = rest {
                rest = tail;
            }
        }
        let rest = rest
            .trim_ascii_start()
            .strip_prefix(b"=")?
            .trim_ascii_start();
        let value = match rest.first() {
            Some(b'"') => rest[1..].split(|&c| c == b'"').next(),
            Some(b'\'') if !extended => rest[1..].split(|&c| c == b'\'').next(),
            _ => rest
                .split(|&c| matches!(c, b';' | b',' | b' ' | b'\t'))
                .next(),
        }?;
        let value = if extended {
            decode_extended(value, true)
        } else {
            value.to_vec()
        };
        let name: String = value
            .iter()
            .filter(|c| c.is_ascii_alphanumeric())
            .map(|c| c.to_ascii_lowercase() as char)
            .collect();
        wanted(&name).then_some(name)
    })
}

/// `rewriting_charset` for the request and, in a multipart body, for each part.
pub fn body_rewriting_charset(content_type: &[u8], body: &[u8]) -> Option<String> {
    body_charset(content_type, body, rewrites_ascii)
}

/// Whether the request or a part of its multipart body names a charset of the ISO 2022 family.
pub fn body_declares_iso2022(content_type: &[u8], body: &[u8]) -> bool {
    body_charset(content_type, body, is_iso2022).is_some()
}

/// `text` without the designations (`ESC ( B`, `ESC $ ) C` and the like) and shift codes of ISO 2022, which
/// a decoder of that family takes out.
pub fn strip_designations(text: &[u8]) -> Cow<'_, [u8]> {
    if memchr::memchr3(0x1b, 0x0e, 0x0f, text).is_none() {
        return Cow::Borrowed(text);
    }
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        match text[i] {
            0x0e | 0x0f => i += 1,
            0x1b => {
                let between = text[i + 1..]
                    .iter()
                    .take(2)
                    .take_while(|c| b"$&()*+-./".contains(c))
                    .count();
                if between > 0 && matches!(text.get(i + 1 + between), Some(0x40..=0x7e)) {
                    i += between + 2;
                } else {
                    out.push(0x1b);
                    i += 1;
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    Cow::Owned(out)
}

fn body_charset(content_type: &[u8], body: &[u8], wanted: fn(&str) -> bool) -> Option<String> {
    find_charset(content_type, wanted).or_else(|| {
        let multipart = content_type
            .trim_ascii_start()
            .get(..10)
            .is_some_and(|p| p.eq_ignore_ascii_case(b"multipart/"));
        // Most bodies name no charset at all: look before the parts are read.
        let named = multipart && body.windows(7).any(|w| w.eq_ignore_ascii_case(b"charset"));
        if !named {
            return None;
        }
        read_form(content_type, body)?
            .parts
            .iter()
            .flat_map(|part| &part.content_types)
            .find_map(|value| find_charset(value, wanted))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn charsets_that_rewrite_ascii_are_named_however_they_are_written() {
        for value in [
            "mac-arabic",
            "mac_farsi",
            "x-MacArabic",
            "ibm037",
            "IBM037",
            "Ibm-037",
            "ibm_037",
            "037",
            "cp037",
            "CP-037",
            "csIBM037",
            "cpibm37",
            "ibm039",
            "ebcdic-cp-us",
            "ebcdic_cp_he",
            "IBM500",
            "cp500",
            "500",
            "cp1026",
            "1026",
            "ibm1047",
            "x-IBM930",
            "ibm01140",
            "cp1140",
            "cp273",
            "csibm424",
            "cp875",
            "IBM-Thai",
            "unicode_escape",
            "Unicode-Escape",
            "raw_unicode_escape",
            "punycode",
            "hz",
            "HZ-GB-2312",
        ] {
            for content_type in [
                format!("application/json; charset={value}"),
                format!("text/xml;CHARSET=\"{value}\""),
                format!("multipart/form-data; boundary=b; charset = '{value}'"),
                format!("application/x-www-form-urlencoded; charset=utf-8; charset={value}"),
                format!("text/plain; charset*=UTF-8''{value}"),
                format!("text/plain charset={value}"),
            ] {
                assert!(
                    rewriting_charset(content_type.as_bytes()).is_some(),
                    "{content_type}"
                );
            }
        }
        assert_eq!(
            rewriting_charset(b"a/b; charset*=utf-8''%69bm037").as_deref(),
            Some("ibm037")
        );
    }

    #[test]
    fn a_charset_nobody_knows_is_named_and_the_known_ones_are_not() {
        for name in [
            "UTF-8",
            "utf8mb4",
            "\"Utf_8\"",
            "US-ASCII",
            "ascii",
            "ANSI_X3.4-1968",
            "ISO-8859-1",
            "8859",
            "latin1",
            "L1",
            "csISOLatin1",
            "windows-1252",
            "cp1252",
            "cp65001",
            "x-sjis",
            "Shift_JIS",
            "EUC-KR",
            "GBK",
            "gb18030",
            "Big5-HKSCS",
            "KS_C_5601-1987",
            "TIS-620",
            "KOI8-R",
            "utf-16le",
            "UTF-32",
            "utf-7",
            "iso-2022-jp",
            "macintosh",
            "binary",
            "x-user-defined",
            "",
        ] {
            let ct = format!("text/plain; charset={name}");
            assert_eq!(body_unread_charset(ct.as_bytes(), b""), None, "{name}");
        }
        for name in ["klingon", "uft-8", "rot13", "base64", "idna", "undefined"] {
            let ct = format!("text/plain; charset={name}");
            assert!(body_unread_charset(ct.as_bytes(), b"").is_some(), "{name}");
        }
        let part = b"--b\r\nContent-Disposition: form-data; name=\"q\"\r\n\
            Content-Type: text/plain; charset=klingon\r\n\r\nv\r\n--b--\r\n";
        assert_eq!(
            body_unread_charset(b"multipart/form-data; boundary=b", part).as_deref(),
            Some("klingon")
        );
    }

    #[test]
    fn charsets_that_clients_send_are_left_alone() {
        for value in [
            "utf-8",
            "UTF8",
            "us-ascii",
            "iso-8859-1",
            "ISO-8859-15",
            "latin1",
            "windows-1251",
            "cp1252",
            "windows-874",
            "tis-620",
            "koi8-r",
            "koi8-u",
            "Shift_JIS",
            "x-sjis",
            "cp932",
            "windows-31j",
            "euc-jp",
            "euc-kr",
            "euc-cn",
            "gbk",
            "cp936",
            "gb2312",
            "gb18030",
            "big5",
            "cp950",
            "cp949",
            "iso-2022-jp",
            "macintosh",
            "ibm866",
            "cp850",
            "utf-7",
            "utf-16",
            "utf-16le",
            "utf-16be",
            "utf-32",
            "utf-32le",
            "cp65001",
            "x-user-defined",
            "binary",
            "",
        ] {
            let content_type = format!("text/plain; charset={value}");
            assert_eq!(rewriting_charset(content_type.as_bytes()), None, "{value}");
        }
        assert_eq!(
            rewriting_charset(b"multipart/form-data; boundary=----ibm037"),
            None
        );
    }

    #[test]
    fn a_part_names_its_charset_too() {
        let ct = b"multipart/form-data; boundary=b";
        let part = |head: &str| {
            format!(
                "--b\r\nContent-Disposition: form-data; name=\"q\"\r\n{head}\r\n\r\n1\r\n--b--\r\n"
            )
        };
        for head in [
            "Content-Type: text/plain; charset=ibm037",
            "Content-Type: text/plain\r\nContent-Type: text/plain; charset=ibm037",
            "Content-Type: text/plain;\r\n charset=ibm037",
        ] {
            assert_eq!(
                body_rewriting_charset(ct, part(head).as_bytes()).as_deref(),
                Some("ibm037"),
                "{head}"
            );
        }
        // Text that only mentions a charset is not a part header.
        let body = part("Content-Type: text/plain; charset=utf-8").replace("1", "charset=ibm037");
        assert_eq!(body_rewriting_charset(ct, body.as_bytes()), None);
    }

    #[test]
    fn escape_sequences_of_a_declared_iso_2022_charset_are_taken_out() {
        for (text, plain) in [
            (&b"<scr\x1b(Bipt>"[..], &b"<script>"[..]),
            (b"UN\x1b$BION\x1b$@ SEL\x1b$(DECT\x1b.A", b"UNION SELECT"),
            (b"a\x1b$)Cb\x0ec\x0fd", b"abcd"),
            // Not a designation: the bytes stay.
            (b"'\x1b('\x1b[1m", b"'\x1b('\x1b[1m"),
        ] {
            assert_eq!(strip_designations(text), plain, "{text:?}");
        }
        for value in [
            "iso-2022-jp",
            "ISO2022_JP_2004",
            "csISO2022KR",
            "x-windows-50221",
            "iso-2022-cn",
        ] {
            let content_type = format!("text/plain; charset={value}");
            assert!(
                body_declares_iso2022(content_type.as_bytes(), b""),
                "{value}"
            );
        }
        let part = b"--b\r\nContent-Disposition: form-data; name=\"q\"\r\nContent-Type: text/plain; charset=iso-2022-jp\r\n\r\n1\r\n--b--\r\n";
        assert!(body_declares_iso2022(
            b"multipart/form-data; boundary=b",
            part
        ));
        assert!(!body_declares_iso2022(
            b"text/plain; charset=utf-8",
            b"\x1b(B"
        ));
    }
}
