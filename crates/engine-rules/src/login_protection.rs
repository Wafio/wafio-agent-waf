//! Login scopes and per-path limit resolution.

use crate::config::{
    PathExceptionConfig, PathReading, exception_matches_path, exception_matches_path_folded,
    first_exception_on_reading, request_path_readings, script_path_reading,
};
use crate::forwarded_path::RequestPathReadings;

pub fn login_scope_key(project_id: &str, pattern: &str) -> String {
    format!("login:{project_id}:{pattern}")
}

/// PathLimits: indices into the exceptions slice.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PathLimits {
    pub body_size: Option<usize>,
    pub rate_limit: Vec<usize>,
    pub login: Vec<usize>,
    /// The exception that governs a request for the script itself, when the path runs a script it
    /// does not name (`RequestPathReadings::script`). Its block and its IP rules hold here too.
    pub script: Option<usize>,
    /// Exceptions above the governing one whose block (`access_below`) holds here too.
    pub block: Vec<usize>,
    /// The same for the IP rules.
    pub ip_rules: Vec<usize>,
}

/// Returns (governing exception, per-path limits), as indices.
pub fn find_path_rules_for_request(
    rp: &RequestPathReadings,
    exceptions: &[PathExceptionConfig],
) -> (Option<usize>, PathLimits) {
    if exceptions.is_empty() {
        return (None, PathLimits::default());
    }
    let mut readings = request_path_readings(rp);
    let matched = first_exception_on_reading(rp, &readings, exceptions, false);
    let mut limits = PathLimits::default();
    let of_the_path = readings.len();
    if let Some(script) = script_path_reading(rp) {
        let script = [script];
        limits.script = first_exception_on_reading(rp, &script, exceptions, false);
        readings.extend(script);
    }
    if exceptions.iter().any(|e| e.access_below && !e.disabled) {
        for (n, r) in readings.iter().enumerate() {
            let governing = if n < of_the_path {
                matched
            } else {
                limits.script
            };
            let open = !rp.no_exemption;
            let found = holds_below(r, open, governing, exceptions, |e| e.block.is_some());
            push_new(&mut limits.block, found);
            let found = holds_below(r, open, governing, exceptions, |e| {
                e.ip_rules.as_ref().is_some_and(|r| !r.ips.is_empty())
            });
            push_new(&mut limits.ip_rules, found);
        }
    }
    for r in &readings {
        let (mut rl, mut bs): (Option<usize>, Option<usize>) = (None, None);
        for (i, exc) in exceptions.iter().enumerate() {
            let want_rl = rl.is_none() && exc.rate_limit.is_some();
            let want_bs = bs.is_none() && exc.body_size_limit > 0;
            if exc.disabled
                || (!want_rl && !want_bs)
                || !exception_matches_path_folded(
                    &r.path,
                    &r.folded,
                    exc,
                    exc.limit_matches_case_insensitively(),
                )
            {
                continue;
            }
            if want_rl {
                rl = Some(i);
            }
            if want_bs {
                bs = Some(i);
            }
        }
        if let Some(rl) = rl
            && !limits.rate_limit.contains(&rl)
        {
            limits.rate_limit.push(rl);
        }
        if let Some(bs) = bs
            && limits
                .body_size
                .is_none_or(|cur| exceptions[bs].body_size_limit < exceptions[cur].body_size_limit)
        {
            limits.body_size = Some(bs);
        }
    }
    for (i, exc) in exceptions.iter().enumerate() {
        if !exc.disabled
            && exc.login_protection.as_ref().is_some_and(|l| l.enabled)
            && limit_matches_reading(exc, &readings)
        {
            limits.login.push(i);
        }
    }
    (matched, limits)
}

fn push_new(to: &mut Vec<usize>, index: Option<usize>) {
    if let Some(i) = index
        && !to.contains(&i)
    {
        to.push(i);
    }
}

/// The exception whose block, or IP rules (`has`), hold for one reading of the path: the first
/// matching one that has them and either governs or has `access_below`. An `access_open` one
/// ends the search.
fn holds_below(
    r: &PathReading,
    open: bool,
    governing: Option<usize>,
    exceptions: &[PathExceptionConfig],
    has: impl Fn(&PathExceptionConfig) -> bool,
) -> Option<usize> {
    for (i, exc) in exceptions.iter().enumerate() {
        if exc.disabled || !exception_matches_path(&r.path, &r.folded, exc) {
            continue;
        }
        if has(exc) && (exc.access_below || governing == Some(i)) {
            return Some(i);
        }
        if open && exc.access_open {
            return None;
        }
    }
    None
}

fn limit_matches_reading(e: &PathExceptionConfig, readings: &[PathReading]) -> bool {
    let fold = e.limit_matches_case_insensitively();
    readings
        .iter()
        .any(|r| exception_matches_path_folded(&r.path, &r.folded, e, fold))
}
