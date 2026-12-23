//! The operators of a rule condition. What a condition's value has to be turned into (the words of a
//! list, a number, a network) is made once and kept with the condition.

use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::{Arc, OnceLock};

use crate::custom_rules::RuleCondition;
use crate::ip_network::{self, IpNetwork};
use crate::rule_regex::cached_rule_regex;
use wafio_bytetext::strings;
use wafio_bytetext::strings::{eq_ignore_case, fold_key};

/// What a condition's value was read into, by its first use.
#[derive(Clone, Debug, Default)]
pub struct Prepared(Arc<OnceLock<Operand>>);

/// Always equal: it follows from the other fields of a condition.
impl PartialEq for Prepared {
    fn eq(&self, _: &Prepared) -> bool {
        true
    }
}

/// The operator and value of a condition, ready to be held against any number of values.
#[derive(Debug)]
pub struct Operand {
    operator: String,
    value: String,
    case_sensitive: bool,
    /// A value shorter than this cannot match the wildcard.
    shortest: usize,
    /// What a wildcard may cost for each byte of a value beyond one pass over it.
    work_per_byte: usize,
    check: Check,
}

#[derive(Debug)]
enum Check {
    /// `contains`, `starts_with`, `ends_with`, `wildcard`, `contains_word`: the value as it is
    /// compared, lower-cased unless the condition is case sensitive.
    Text(Vec<u8>),
    Equals,
    Matches,
    Cidr(Option<IpNetwork>),
    /// The words of the list, as `fold_key` unless the condition is case sensitive.
    List(HashSet<Vec<u8>>),
    Exists,
    Length(Option<i64>),
    Number(Option<f64>),
    Never,
}

fn number(s: &[u8]) -> Option<f64> {
    crate::custom_rules_validate::parse_finite_number(&String::from_utf8_lossy(
        strings::trim_whitespace(s),
    ))
}

impl Operand {
    pub fn new(operator: &str, value: &str, case_sensitive: bool) -> Operand {
        let raw = value.as_bytes();
        let check = match operator {
            "contains" | "not_contains" | "starts_with" | "ends_with" | "wildcard"
            | "contains_word" => Check::Text(if case_sensitive {
                raw.to_vec()
            } else {
                strings::to_lowercase(raw)
            }),
            "equals" | "not_equals" => Check::Equals,
            "matches" | "regex" => Check::Matches,
            "cidr" | "not_cidr" => {
                Check::Cidr(ip_network::parse_network_prefix(value).map(|(_, network)| network))
            }
            "in" | "not_in" => Check::List(
                raw.split(|&b| b == b',')
                    .map(|x| {
                        let x = strings::trim_whitespace(x);
                        if case_sensitive {
                            x.to_vec()
                        } else {
                            fold_key(x).into_owned()
                        }
                    })
                    .collect(),
            ),
            "exists" => Check::Exists,
            "len_eq" | "len_gt" | "len_lt" => Check::Length(
                wafio_bytetext::literal::parse_decimal(strings::trim_whitespace(raw)).ok(),
            ),
            "num_gt" | "num_ge" | "num_lt" | "num_le" => Check::Number(number(raw)),
            _ => Check::Never,
        };
        // Each byte of a pattern without a class or an escape takes a byte or more of the value.
        let shortest = match &check {
            Check::Text(text)
                if operator == "wildcard" && !text.iter().any(|b| b"[\\".contains(b)) =>
            {
                text.iter().filter(|&&b| b != b'*').count()
            }
            _ => 0,
        };
        let work_per_byte = match &check {
            Check::Text(text) if operator == "wildcard" => glob_work_per_byte(text),
            _ => 0,
        };
        Operand {
            operator: operator.to_string(),
            value: value.to_string(),
            case_sensitive,
            shortest,
            work_per_byte,
            check,
        }
    }

    /// What a wildcard may cost for each byte of a value on top of reading it, 0 for every other
    /// operator and for a wildcard that reads a value once.
    pub(crate) fn work_per_byte(&self) -> usize {
        self.work_per_byte
    }

    fn is_of(&self, c: &RuleCondition) -> bool {
        self.operator == c.operator
            && self.value == c.value
            && self.case_sensitive == c.case_sensitive
    }

    /// Whether the operator holds for `value`, before a condition's negation.
    pub fn holds(&self, value: &[u8]) -> bool {
        let folded = || {
            if self.case_sensitive {
                Cow::Borrowed(value)
            } else {
                strings::to_lowercase_cow(value)
            }
        };
        let op = self.operator.as_str();
        match &self.check {
            Check::Text(text) => match op {
                "contains" => strings::contains(&folded(), text),
                "not_contains" => !strings::contains(&folded(), text),
                "starts_with" => folded().starts_with(text),
                "ends_with" => folded().ends_with(text),
                "wildcard" => {
                    let value = folded();
                    value.len() >= self.shortest && glob_match(text, &value).unwrap_or(false)
                }
                _ => contains_whole_word(&folded(), text),
            },
            Check::Equals => {
                let same = if self.case_sensitive {
                    value == self.value.as_bytes()
                } else {
                    eq_ignore_case(value, self.value.as_bytes())
                };
                same != (op == "not_equals")
            }
            Check::Matches => cached_rule_regex(&self.value)
                .regex
                .is_some_and(|re| re.is_match(value)),
            Check::Cidr(network) => {
                let within = network.as_ref().is_some_and(|n| {
                    ip_network::parse_ip(&String::from_utf8_lossy(value))
                        .is_some_and(|ip| n.contains(&ip))
                });
                within != (op == "not_cidr")
            }
            Check::List(words) => {
                let hit = if self.case_sensitive {
                    words.contains(value)
                } else {
                    words.contains(fold_key(value).as_ref())
                };
                hit != (op == "not_in")
            }
            Check::Exists => !value.is_empty(),
            Check::Length(n) => n.is_some_and(|n| {
                let length = wafio_bytetext::utf8::count_code_points(value) as i64;
                match op {
                    "len_eq" => length == n,
                    "len_gt" => length > n,
                    _ => length < n,
                }
            }),
            Check::Number(n) => n.is_some_and(|r| {
                number(value).is_some_and(|l| match op {
                    "num_gt" => l > r,
                    "num_ge" => l >= r,
                    "num_lt" => l < r,
                    _ => l <= r,
                })
            }),
            Check::Never => false,
        }
    }
}

impl RuleCondition {
    /// The condition's operand, made on first use. A condition changed after that gets a fresh one.
    pub(crate) fn operand(&self) -> Cow<'_, Operand> {
        let new = || Operand::new(&self.operator, &self.value, self.case_sensitive);
        let kept = self.prepared.0.get_or_init(new);
        if kept.is_of(self) {
            Cow::Borrowed(kept)
        } else {
            Cow::Owned(new())
        }
    }
}

impl Clone for Operand {
    fn clone(&self) -> Operand {
        Operand::new(&self.operator, &self.value, self.case_sensitive)
    }
}

pub fn evaluate_operator(op: &str, rule_val: &[u8], value: &[u8], case_sensitive: bool) -> bool {
    Operand::new(op, &String::from_utf8_lossy(rule_val), case_sensitive).holds(value)
}

fn is_word_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

pub fn contains_whole_word(hay: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty()
        || !wafio_bytetext::utf8::to_code_points(needle)
            .iter()
            .all(|&r| r < 0x80 && is_word_byte(r as u8))
    {
        return false;
    }
    let mut i = 0;
    while i + needle.len() <= hay.len() {
        let Some(idx) = strings::find(&hay[i..], needle) else {
            return false;
        };
        let pos = i + idx;
        let end = pos + needle.len();
        if (pos == 0 || !is_word_byte(hay[pos - 1]))
            && (end == hay.len() || !is_word_byte(hay[end]))
        {
            return true;
        }
        // No word starts after a word byte.
        i = pos + 1;
        while i < hay.len() && is_word_byte(hay[i - 1]) {
            i += 1;
        }
    }
    false
}

/// What matching a wildcard may cost for each byte of a value. A part after a star that is plain text
/// is found in one pass: 0. One with `?`, a class or an escape is tried at place after place, its
/// length each time.
fn glob_work_per_byte(mut pattern: &[u8]) -> usize {
    let mut most = 0;
    while !pattern.is_empty() {
        let (star, chunk, rest) = split_glob_chunk(pattern);
        if star && chunk.iter().any(|b| b"?[\\".contains(b)) {
            most = most.max(chunk.len());
        }
        pattern = rest;
    }
    most
}

/// Glob match (Unix, '/' separator): Some(matched), None for a bad pattern.
pub fn glob_match(mut pattern: &[u8], mut name: &[u8]) -> Option<bool> {
    'pattern: while !pattern.is_empty() {
        let (star, chunk, rest) = split_glob_chunk(pattern);
        pattern = rest;
        if star && chunk.is_empty() {
            return Some(!name.contains(&b'/'));
        }
        let t = match_glob_chunk(chunk, name);
        if let Ok(Some(t)) = t
            && (t.is_empty() || !pattern.is_empty())
        {
            name = t;
            continue;
        }
        t.ok()?;
        if star {
            // The star takes one byte or more and never a '/', so the chunk starts in 1..=last.
            let last = memchr::memchr(b'/', name).unwrap_or(name.len());
            let special = |b: &u8| matches!(b, b'[' | b'?' | b'\\');
            let plain = &chunk[..chunk.iter().position(special).unwrap_or(chunk.len())];
            // A plain chunk at the end of the pattern is the end of the name.
            if pattern.is_empty() && plain.len() == chunk.len() {
                let at = name.len().saturating_sub(chunk.len());
                return Some((1..=last).contains(&at) && name.ends_with(chunk));
            }
            // A chunk that starts with plain bytes matches only where they are.
            // shortcut: what follows them is tried at each of those places; a long run before a `?`
            // or `[` in a body full of it costs length times run.
            let places = memchr::memmem::Finder::new(plain);
            let mut from = 1;
            while from <= last && from < name.len() {
                let end = name.len().min(last + plain.len());
                let Some(found) = name.get(from..end).and_then(|n| places.find(n)) else {
                    break;
                };
                let at = from + found;
                match match_glob_chunk(chunk, &name[at..]) {
                    Ok(Some(t)) if !pattern.is_empty() || t.is_empty() => {
                        name = t;
                        continue 'pattern;
                    }
                    Ok(_) => {}
                    Err(()) => return None,
                }
                from = at + 1;
            }
        }
        return Some(false);
    }
    Some(name.is_empty())
}

/// Splits off the next chunk: (leading star, chunk up to the next unbracketed star, rest).
fn split_glob_chunk(mut pattern: &[u8]) -> (bool, &[u8], &[u8]) {
    let mut star = false;
    while pattern.first() == Some(&b'*') {
        pattern = &pattern[1..];
        star = true;
    }
    let mut inrange = false;
    let mut i = 0;
    while i < pattern.len() {
        match pattern[i] {
            b'\\' if i + 1 < pattern.len() => i += 1,
            b'[' => inrange = true,
            b']' => inrange = false,
            b'*' if !inrange => return (star, &pattern[..i], &pattern[i..]),
            _ => {}
        }
        i += 1;
    }
    (star, pattern, &[])
}

/// Ok(Some(rest)) on a match, Ok(None) on a mismatch, Err on a bad pattern (the chunk is read to
/// its end even after a mismatch).
fn match_glob_chunk<'a>(mut chunk: &[u8], mut s: &'a [u8]) -> Result<Option<&'a [u8]>, ()> {
    use wafio_bytetext::utf8::decode_code_point;
    let mut failed = false;
    while !chunk.is_empty() {
        failed = failed || s.is_empty();
        match chunk[0] {
            b'[' => {
                let mut r = 0;
                if !failed {
                    let (rr, n) = decode_code_point(s);
                    r = rr;
                    s = &s[n..];
                }
                chunk = &chunk[1..];
                let mut negated = false;
                if chunk.first() == Some(&b'^') {
                    negated = true;
                    chunk = &chunk[1..];
                }
                let mut matched = false;
                let mut nrange = 0;
                loop {
                    if chunk.first() == Some(&b']') && nrange > 0 {
                        chunk = &chunk[1..];
                        break;
                    }
                    let (lo, rest) = read_glob_escape(chunk)?;
                    chunk = rest;
                    let mut hi = lo;
                    if chunk[0] == b'-' {
                        (hi, chunk) = read_glob_escape(&chunk[1..])?;
                    }
                    matched = matched || lo <= r && r <= hi;
                    nrange += 1;
                }
                failed = failed || matched == negated;
            }
            b'?' => {
                if !failed {
                    failed = s[0] == b'/';
                    s = &s[decode_code_point(s).1..];
                }
                chunk = &chunk[1..];
            }
            c => {
                let c = if c == b'\\' {
                    chunk = &chunk[1..];
                    *chunk.first().ok_or(())?
                } else {
                    c
                };
                if !failed {
                    failed = c != s[0];
                    s = &s[1..];
                }
                chunk = &chunk[1..];
            }
        }
    }
    Ok((!failed).then_some(s))
}

/// One possibly escaped code point of a bracket expression.
fn read_glob_escape(mut chunk: &[u8]) -> Result<(wafio_bytetext::CodePoint, &[u8]), ()> {
    if chunk.is_empty() || chunk[0] == b'-' || chunk[0] == b']' {
        return Err(());
    }
    if chunk[0] == b'\\' {
        chunk = &chunk[1..];
        if chunk.is_empty() {
            return Err(());
        }
    }
    let (r, n) = wafio_bytetext::utf8::decode_code_point(chunk);
    let rest = &chunk[n..];
    if r == wafio_bytetext::utf8::REPLACEMENT_CODE_POINT && n == 1 || rest.is_empty() {
        return Err(());
    }
    Ok((r, rest))
}
