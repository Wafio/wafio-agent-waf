//! How apps read form, multipart and JSON field names.

use crate::parsed_body::Members;
use wafio_domain::json_text::Value;
use wafio_domain::text_helpers::eq_ignore_case;

/// '+' is a space, valid %XX escapes decoded, invalid kept.
pub fn unescape_form_leniently(s: &[u8]) -> Vec<u8> {
    wafio_bytetext::url::decode_query_component(s).into_owned()
}

/// FormKeyMatcher: whether a form key names a field, the way apps bind it.
#[derive(Clone, Debug)]
pub struct FormKeyMatcher {
    field: Vec<u8>,
    php: Vec<u8>,
    bracket: Option<Vec<u8>>,
    min_len: usize,
    max_len: usize,
}

impl FormKeyMatcher {
    pub fn new(field: &str) -> FormKeyMatcher {
        let f = field.as_bytes().to_vec();
        let php = push_php_form_key(&f);
        let segs: Vec<&str> = field.split('.').collect();
        let bracket = if segs.len() > 1 {
            Some(format!("{}[{}]", segs[0], segs[1..].join("][")).into_bytes())
        } else {
            None
        };
        let min_len = wafio_bytetext::utf8::count_code_points(&f);
        let max_len = 3 * f.len().max(bracket.as_ref().map_or(0, Vec::len)) + 256;
        FormKeyMatcher {
            field: f,
            php,
            bracket,
            min_len,
            max_len,
        }
    }
    pub fn min_len(&self) -> usize {
        self.min_len
    }
    /// `k` is a raw (urlencoded) or decoded key. A name of any length is read; what is compared
    /// is what an application binds it to, and only that has a length limit.
    pub fn matches(&self, k: &[u8], urlencoded: bool) -> bool {
        if k.len() < self.min_len {
            return false;
        }
        let name = BoundName::read(k, urlencoded, self.max_len);
        let part = |end: usize| {
            (1..=name.head.len()).contains(&end) && self.matches_name(&name.head[..end])
        };
        (name.len <= self.max_len && self.matches_name(&name.head))
            // `cmd[x]`, and what follows the `]` does not count: the array `cmd`.
            || name.open.is_some_and(|i| name.closed && part(i))
            // `user[email][0]`: the field `user.email`.
            || name.ends_closed && name.last_open.is_some_and(part)
    }
    fn matches_name(&self, k: &[u8]) -> bool {
        if eq_ignore_case(k, &self.field)
            || self.bracket.as_ref().is_some_and(|b| eq_ignore_case(k, b))
        {
            return true;
        }
        eq_ignore_case(&push_php_form_key(k), &self.php)
    }
}

/// PHP's mangling of a form key: leading spaces are dropped, and '.' and ' ' before the first '['
/// become '_'. A '[' that no ']' follows opens no array: it becomes '_', as do the '.', ' ' and
/// '[' after it.
fn push_php_form_key(k: &[u8]) -> Vec<u8> {
    let start = k.iter().position(|&c| c != b' ').unwrap_or(k.len());
    let k = &k[start..];
    let end = match k.iter().position(|&c| c == b'[') {
        Some(i) if k[i..].contains(&b']') => i,
        _ => k.len(),
    };
    k.iter()
        .enumerate()
        .map(|(i, &c)| {
            if i < end && matches!(c, b' ' | b'.' | b'[') {
                b'_'
            } else {
                c
            }
        })
        .collect()
}

/// A form key without its leading spaces and cut at NUL, as applications read it: its start, and
/// where its brackets are. Whatever the length of the key, no more than `cap` bytes are kept.
struct BoundName {
    head: Vec<u8>,
    len: usize,
    open: Option<usize>,
    /// A ']' follows the first '['.
    closed: bool,
    last_open: Option<usize>,
    ends_closed: bool,
}

impl BoundName {
    fn read(k: &[u8], urlencoded: bool, cap: usize) -> BoundName {
        let mut name = BoundName {
            head: Vec::with_capacity(k.len().min(cap)),
            len: 0,
            open: None,
            closed: false,
            last_open: None,
            ends_closed: false,
        };
        let mut at = 0;
        let bytes = std::iter::from_fn(|| {
            let mut c = *k.get(at)?;
            at += 1;
            if urlencoded && c == b'+' {
                c = b' ';
            } else if urlencoded
                && c == b'%'
                && let Some(&[a, b]) = k.get(at..at + 2)
                && let (Some(a), Some(b)) = (hex(a), hex(b))
            {
                c = a << 4 | b;
                at += 2;
            }
            Some(c)
        });
        for c in bytes.skip_while(|&c| c == b' ').take_while(|&c| c != 0) {
            match c {
                b'[' => {
                    name.open.get_or_insert(name.len);
                    name.last_open = Some(name.len);
                }
                b']' => name.closed |= name.open.is_some(),
                _ => {}
            }
            if name.head.len() < cap {
                name.head.push(c);
            }
            name.ends_closed = c == b']';
            name.len += 1;
        }
        name
    }
}

fn hex(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

/// FormField: a configured field name matched against form and multipart names.
#[derive(Clone, Debug)]
pub struct FormField {
    lenient: FormKeyMatcher,
    segments: Vec<Vec<u8>>,
}

impl FormField {
    pub fn new(field: &str) -> FormField {
        FormField {
            lenient: FormKeyMatcher::new(field),
            segments: split_form_name(field.as_bytes()),
        }
    }
    pub fn matches(&self, name: &[u8], name_segs: &[Vec<u8>]) -> bool {
        if self.lenient.matches(name, false) {
            return true;
        }
        if self.segments.len() < 2
            || name_segs.len() < self.segments.len()
            || !eq_ignore_case(&name_segs[0], &self.segments[0])
        {
            return false;
        }
        let mut next = 1;
        for s in &name_segs[1..] {
            if next < self.segments.len() && eq_ignore_case(s, &self.segments[next]) {
                next += 1;
            }
        }
        next == self.segments.len()
    }
}

/// The segments of a bracket/dot name ("" for a plain name).
pub fn split_form_name(name: &[u8]) -> Vec<Vec<u8>> {
    let mut name = name;
    if let Some(i) = name.iter().position(|&c| c == 0) {
        name = &name[..i];
    }
    let start = name.iter().position(|&c| c != b' ').unwrap_or(name.len());
    let name = &name[start..];
    if !name.iter().any(|&c| c == b'[' || c == b'.') {
        return Vec::new();
    }
    // Split on '[', ']' and '.', dropping empty pieces (ASCII separators: byte split is equivalent).
    name.split(|&c| c == b'[' || c == b']' || c == b'.')
        .filter(|s| !s.is_empty())
        .map(<[u8]>::to_vec)
        .collect()
}

fn field_step<'a>(k: &[u8], field: &'a str) -> Option<&'a str> {
    let f = field.as_bytes();
    if f.len() > k.len() && f[k.len()] == b'.' && eq_ignore_case(&f[..k.len()], k) {
        field.get(k.len() + 1..)
    } else {
        None
    }
}

/// Visits every node a dot path names (keys case-insensitive, arrays walked; members in
/// sorted order, every value of a repeated name).
pub fn follow_json_path<'a>(
    node: &'a Value,
    field: &str,
    members: Members,
    visit: &mut dyn FnMut(&'a Value),
) {
    match node {
        Value::Object(m) => {
            for (key, child) in members.of(m) {
                if eq_ignore_case(key, field.as_bytes()) {
                    visit(child);
                } else if let Some(rest) = field_step(key, field) {
                    follow_json_path(child, rest, members, visit);
                }
            }
        }
        Value::Array(a) => {
            for e in a {
                follow_json_path(e, field, members, visit);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn form_names_match_reference() {
        let m = FormKeyMatcher::new("user.email");
        assert!(m.matches(b"user[email]", false));
        assert!(m.matches(b"user_email", false));
        assert!(m.matches(b"USER.EMAIL", false));
        assert!(m.matches(b"user%5Bemail%5D", true));
        assert!(!m.matches(b"user", false));
        let f = FormField::new("a.b");
        assert!(f.matches(b"a[x][b]", &split_form_name(b"a[x][b]")));
        assert_eq!(unescape_form_leniently(b"a+b%2"), b"a b%2");
    }

    /// The name a long spelling binds to is the one that is compared.
    #[test]
    fn a_field_name_is_found_in_the_spellings_an_application_binds_to_it() {
        let pad = "A".repeat(300);
        let (plus, pct, spaces) = ("+".repeat(300), "%20".repeat(300), " ".repeat(300));
        let cmd = FormKeyMatcher::new("cmd");
        for (key, urlencoded, want) in [
            (format!("cmd%00{pad}"), true, true),
            (format!("{plus}cmd"), true, true),
            (format!("{pct}cmd"), true, true),
            (format!("cmd[{pad}]"), true, true),
            (format!("cmd%5B{pad}%5D"), true, true),
            ("cmd[x]".into(), true, true),
            ("cmd[x]junk".into(), true, true),
            (format!("cmd[x]{pad}"), true, true),
            ("cmd%00A".into(), true, true),
            (format!("{spaces}cmd"), false, true),
            (format!("cmd[{pad}]"), false, true),
            (format!("cmd\0{pad}"), false, true),
            (format!("cmd{pad}"), true, false),
            (format!("x{plus}cmd"), true, false),
            (format!("cmd[{pad}"), true, false),
            ("cmd[x".into(), true, false),
            ("cm%00d".into(), true, false),
            (pct.clone(), true, false),
        ] {
            assert_eq!(cmd.matches(key.as_bytes(), urlencoded), want, "{key}");
        }
        let under = FormKeyMatcher::new("user_name");
        for (key, want) in [
            ("user[name", true),
            ("user.name", true),
            ("user[name]", false),
        ] {
            assert_eq!(under.matches(key.as_bytes(), false), want, "{key}");
        }
        let dotted = FormKeyMatcher::new("user.email");
        for (key, want) in [
            ("user[email][0]", true),
            ("++user.email", true),
            ("user%00[email]", false),
        ] {
            assert_eq!(dotted.matches(key.as_bytes(), true), want, "{key}");
        }
    }

    /// The work for a name is one pass over it, and what is kept of it has a fixed limit.
    #[test]
    fn a_long_name_keeps_no_more_than_the_limit() {
        let cmd = FormKeyMatcher::new("cmd");
        let long = format!("cmd[{}]", "a".repeat(1 << 20));
        let name = BoundName::read(long.as_bytes(), true, cmd.max_len);
        assert_eq!((name.len, name.head.len()), (long.len(), cmd.max_len));
        let other = format!("{}x", "+".repeat(10_000));
        assert!((0..1000).all(|_| !cmd.matches(other.as_bytes(), true)));
    }
}
