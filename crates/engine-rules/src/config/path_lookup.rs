//! Finding the exception that governs a request path: the readings of the path and the walk over
//! the exceptions.

use super::path_exception::{PathExceptionConfig, exception_matches_path};
use crate::forwarded_path::{
    RequestPathReadings, readings_for_proxy_request, readings_for_raw_target,
};

/// The exception governing a raw request-target (no proxy).
pub fn find_exception_for_raw_target<'a>(
    uri: &[u8],
    exceptions: &'a [PathExceptionConfig],
) -> Option<&'a PathExceptionConfig> {
    if exceptions.is_empty() {
        return None;
    }
    first_exception_over_readings(&readings_for_raw_target(uri), exceptions, false)
}

/// The exception for an inline-proxy request's forwarded path.
pub fn find_exception_for_forwarded_path<'a>(
    forwarded_path: &[u8],
    exceptions: &'a [PathExceptionConfig],
) -> Option<&'a PathExceptionConfig> {
    first_exception_over_readings(
        &readings_for_proxy_request(forwarded_path),
        exceptions,
        false,
    )
}

pub fn find_exception_for_raw_target_with_field_rules<'a>(
    uri: &[u8],
    exceptions: &'a [PathExceptionConfig],
) -> Option<&'a PathExceptionConfig> {
    if exceptions.is_empty() {
        return None;
    }
    first_exception_over_readings(&readings_for_raw_target(uri), exceptions, true)
}

pub fn find_exception_for_forwarded_path_with_field_rules<'a>(
    forwarded_path: &[u8],
    exceptions: &'a [PathExceptionConfig],
) -> Option<&'a PathExceptionConfig> {
    first_exception_over_readings(
        &readings_for_proxy_request(forwarded_path),
        exceptions,
        true,
    )
}

fn first_exception_over_readings<'a>(
    rp: &RequestPathReadings,
    exceptions: &'a [PathExceptionConfig],
    require_field_rules: bool,
) -> Option<&'a PathExceptionConfig> {
    if exceptions.is_empty() {
        return None;
    }
    first_exception_on_reading(
        rp,
        &request_path_readings(rp),
        exceptions,
        require_field_rules,
    )
    .map(|i| &exceptions[i])
}

/// The index of the first matching exception.
pub(crate) fn first_exception_on_reading(
    rp: &RequestPathReadings,
    readings: &[PathReading],
    exceptions: &[PathExceptionConfig],
    require_field_rules: bool,
) -> Option<usize> {
    for (i, exc) in exceptions.iter().enumerate() {
        if exc.disabled || (require_field_rules && exc.field_rules.is_empty()) {
            continue;
        }
        let restricts = exc.limits_access();
        if !restricts && rp.no_exemption {
            continue;
        }
        let mut matched = !restricts;
        for r in readings {
            let hit = exception_matches_path(&r.path, &r.folded, exc);
            if restricts && hit {
                matched = true;
                break;
            }
            if !restricts && !hit {
                matched = false;
                break;
            }
        }
        if matched && (restricts || script_matches(rp, exc)) {
            return Some(i);
        }
    }
    None
}

/// With `match_script`, an exemption by file ending on a FastCGI application also has to match the
/// script that runs. It does not hold when that script cannot be told.
fn script_matches(rp: &RequestPathReadings, exc: &PathExceptionConfig) -> bool {
    let Some(script) = &rp.runs else {
        return true;
    };
    if !exc.match_script || !exc.matches_a_file_ending() {
        return true;
    }
    let script = PathReading::new(script.clone());
    !script.path.is_empty() && exception_matches_path(&script.path, &script.folded, exc)
}

/// One reading of the request path, cleaned for matching, with its lower-cased form.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PathReading {
    pub path: Vec<u8>,
    pub folded: Vec<u8>,
}

impl PathReading {
    fn new(path: Vec<u8>) -> PathReading {
        let folded = wafio_bytetext::strings::to_lowercase(&path);
        PathReading { path, folded }
    }
}

pub fn request_path_readings(rp: &RequestPathReadings) -> Vec<PathReading> {
    let (servlet, literal) = forwarded_path_readings(&rp.forwarded);
    let mut readings: Vec<PathReading> = Vec::with_capacity(3);
    let mut add = |p: Vec<u8>| {
        if !readings.iter().any(|r| r.path == p) {
            readings.push(PathReading::new(p));
        }
    };
    add(servlet);
    add(literal);
    if !rp.unresolved.is_empty() {
        add(unresolved_path_reading(&rp.unresolved));
    }
    readings
}

/// The reading of the script that runs, which only rules that limit access look at.
pub(crate) fn script_path_reading(rp: &RequestPathReadings) -> Option<PathReading> {
    (!rp.script.is_empty()).then(|| PathReading::new(rp.script.clone()))
}

fn unresolved_path_reading(p: &[u8]) -> Vec<u8> {
    let mut p = p.to_vec();
    while wafio_bytetext::strings::contains(&p, b"//") {
        p = wafio_bytetext::strings::replace_all(&p, b"//", b"/");
    }
    p = strip_path_parameters(&p);
    if p.len() > 1 {
        while p.last() == Some(&b'/') {
            p.pop();
        }
        if p.is_empty() {
            p = b"/".to_vec();
        }
    }
    if !p.starts_with(b"/") {
        p.insert(0, b'/');
    }
    p
}

/// The (servlet, literal) readings of the forwarded path.
pub fn forwarded_path_readings(forwarded: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let servlet = normalize_rooted_path(&strip_path_parameters(forwarded));
    if !forwarded.contains(&b';') {
        return (servlet.clone(), servlet);
    }
    let literal = strip_path_parameters(&normalize_rooted_path(forwarded));
    (servlet, literal)
}

fn normalize_rooted_path(p: &[u8]) -> Vec<u8> {
    if p.starts_with(b"/") {
        normalize_path(p)
    } else {
        normalize_path(&[&b"/"[..], p].concat())
    }
}

pub fn normalize_path(p: &[u8]) -> Vec<u8> {
    if p.is_empty() {
        return b".".to_vec();
    }
    let rooted = p[0] == b'/';
    let n = p.len();
    let mut out: Vec<u8> = Vec::with_capacity(n);
    let (mut r, mut dotdot) = (0, 0);
    if rooted {
        out.push(b'/');
        r = 1;
        dotdot = 1;
    }
    while r < n {
        if p[r] == b'/' || p[r] == b'.' && (r + 1 == n || p[r + 1] == b'/') {
            r += 1;
        } else if p[r] == b'.' && p[r + 1] == b'.' && (r + 2 == n || p[r + 2] == b'/') {
            r += 2;
            if out.len() > dotdot {
                let mut w = out.len() - 1;
                while w > dotdot && out[w] != b'/' {
                    w -= 1;
                }
                out.truncate(w);
            } else if !rooted {
                if !out.is_empty() {
                    out.push(b'/');
                }
                out.extend_from_slice(b"..");
                dotdot = out.len();
            }
        } else {
            if (rooted && out.len() != 1) || (!rooted && !out.is_empty()) {
                out.push(b'/');
            }
            while r < n && p[r] != b'/' {
                out.push(p[r]);
                r += 1;
            }
        }
    }
    if out.is_empty() {
        return b".".to_vec();
    }
    out
}

/// Each ';' drops the rest of its segment.
pub fn strip_path_parameters(p: &[u8]) -> Vec<u8> {
    if !p.contains(&b';') {
        return p.to_vec();
    }
    let mut b = Vec::with_capacity(p.len());
    let mut i = 0;
    while i < p.len() {
        if p[i] != b';' {
            b.push(p[i]);
            i += 1;
            continue;
        }
        match p[i..].iter().position(|&c| c == b'/') {
            Some(next) => i += next,
            None => break,
        }
    }
    b
}
