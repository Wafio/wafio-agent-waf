//! `html_entity_decode` as earlier releases had it. A rule condition also reads a text as they did, see
//! [`crate::transforms::transform_readings`].

use crate::transforms::{Decoded, is_valid_code_point, parse_fixed_hex_digits};
use crate::{CodePoint, literal, utf8};
use std::borrow::Cow;

fn html_named_entity(name: &[u8]) -> Option<CodePoint> {
    Some(match name {
        b"amp" => '&' as CodePoint,
        b"lt" => '<' as CodePoint,
        b"gt" => '>' as CodePoint,
        b"quot" => '"' as CodePoint,
        b"apos" => '\'' as CodePoint,
        b"nbsp" => 0x00A0,
        b"copy" => 0x00A9,
        b"reg" => 0x00AE,
        b"trade" => 0x2122,
        b"hellip" => 0x2026,
        b"mdash" => 0x2014,
        b"ndash" => 0x2013,
        b"laquo" => 0x00AB,
        b"raquo" => 0x00BB,
        b"euro" => 0x20AC,
        b"pound" => 0x00A3,
        b"yen" => 0x00A5,
        b"cent" => 0x00A2,
        b"sect" => 0x00A7,
        b"para" => 0x00B6,
        b"middot" => 0x00B7,
        b"bull" => 0x2022,
        b"dagger" => 0x2020,
        b"deg" => 0x00B0,
        b"plusmn" => 0x00B1,
        b"frac12" => 0x00BD,
        b"times" => 0x00D7,
        b"divide" => 0x00F7,
        _ => return None,
    })
}

/// Common named entities and numeric references, each with ';' and in ten bytes.
pub(crate) fn html_entity_decode(s: &[u8]) -> Cow<'_, [u8]> {
    let mut out = Decoded::new(s);
    // Without a ';' there is none. A reference holds no second '&'.
    if memchr::memchr(b';', s).is_some() {
        for at in memchr::memchr_iter(b'&', s) {
            if let Some((r, len)) = reference(&s[at + 1..]) {
                utf8::push_code_point(out.replace(at, 1 + len), r);
            }
        }
    }
    out.finish()
}

/// The reference `s` begins with, and its bytes with the ';'.
fn reference(s: &[u8]) -> Option<(CodePoint, usize)> {
    let end = s
        .iter()
        .take(10)
        .position(|&c| matches!(c, b';' | b'&'))
        .filter(|&end| s[end] == b';')?;
    let name = &s[..end];
    if let Some(r) = html_named_entity(name) {
        return Some((r, end + 1));
    }
    if name.len() <= 1 || name[0] != b'#' {
        return None;
    }
    let v = if name[1] == b'x' || name[1] == b'X' {
        parse_fixed_hex_digits(&name[2..], name.len() - 2)
    } else {
        literal::parse_int(&name[1..], 10, 32)
            .ok()
            .filter(|&v| v >= 0)
    };
    v.filter(|&v| is_valid_code_point(v))
        .map(|v| (v as CodePoint, end + 1))
}
