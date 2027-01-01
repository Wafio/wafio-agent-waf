//! The browser check as the proxy sees it: what the gate decides, what a verified answer says, the
//! cookie a request carries, and the worker of the check's script. The script and its judge belong
//! to the engine ([`BrowserCheck`]).

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError};
use std::time::{Duration, Instant};

use wafio_bytetext::strings::{eq_ignore_case, to_lowercase};
use wafio_engine_api::{
    BrowserCheck, ButtonAsk, CHECK_WORKER_PATH, CheckFacts, CheckVerdict, Engine, Judgement,
    NoEngine, Press, engine,
};

use crate::challenge::{
    CHALLENGE_TYPE_HCAPTCHA, CHALLENGE_TYPE_TURNSTILE, ChallengeSettings, Client, Cookie,
    decode_challenge_cookie,
};
use crate::challenge_handler::{ChallengeRequest, NON_PAGE_EXTENSIONS, PageResponse};
use crate::challenge_replay::{
    LOWER_SECONDS, cookie_network_open, lower_page_left, second_network, second_network_open,
};

/// What [`crate::challenge_handler::check_gate`] decides for a request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Gate {
    /// No check.
    Pass,
    /// Send this page in place of the application's answer.
    Page(PageResponse),
    /// Ask the application first. If it answers with an HTML document, ask the gate again with
    /// `ChallengeRequest::html_answer` set.
    IfHtml,
    /// The score asks for the check and the request cannot show it: it passes, and is recorded as
    /// `check.not_shown`.
    NotShown,
}

/// What a `POST /_wafio/challenge/verify` showed, in `PageResponse::check`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CheckReport {
    /// What the check saw, as `check.<name>` items of `bot_signs`.
    pub signs: Vec<&'static str>,
    /// The check refused the answer: no cookie.
    pub refused: bool,
    /// The answer passed and would have been refused: by the signs that only record, or, on an
    /// application without `bot_block`, by those that count.
    pub would_refuse: bool,
    /// The cookie the answer set. None when the visitor was refused or has to answer again, and
    /// while the application only simulates.
    pub cookie: Option<IssuedCookie>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IssuedCookie {
    pub id: String,
    /// A new ID, to be counted with `BotModel::new_cookie`; false for one renewed under its ID.
    pub new: bool,
    /// Of lower worth: the browser was in doubt. Good for 100 pages or 15 minutes.
    pub lower: bool,
}

/// The challenge cookie a request carries: signed by us for this application and not expired.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldCookie {
    /// `BotFacts::cookie_id`.
    pub id: String,
    pub lower: bool,
    /// It passes from this network and with this User-Agent (`ok.challenge`). When false, a page
    /// that is to be checked runs the check again under the same ID.
    pub passes: bool,
}

/// Whether the cookie rules of the check apply: the application has the bot score, and the type
/// is our own check. Else a cookie counts as before, from any User-Agent and up to 8 networks.
pub(crate) fn has_cookie_rules(req: &ChallengeRequest, cfg: &ChallengeSettings) -> bool {
    req.bot_block.is_some()
        && !matches!(
            cfg.type_.as_str(),
            CHALLENGE_TYPE_TURNSTILE | CHALLENGE_TYPE_HCAPTCHA
        )
}

/// Whether the cookie was made for this User-Agent and network.
pub(crate) fn cookie_fits(cookie: &Cookie, client: &Client) -> bool {
    fits(cookie, client, second_network)
}

/// [`cookie_fits`] with `second` to answer for a network the cookie does not name.
fn fits(cookie: &Cookie, client: &Client, second: fn(&[u8], i64, &[u8]) -> bool) -> bool {
    let named = if client.ipv6 {
        &cookie.net6
    } else {
        &cookie.net4
    };
    cookie.ua == client.ua
        && (*named == client.net || second(&cookie.id, cookie.issued, &client.net))
}

/// The challenge cookie of a request, if it is one of ours, and whether it would let the request
/// through. Nothing about the cookie changes: [`crate::challenge_handler::check_gate`] counts its
/// networks and pages where it lets a request through by it.
pub fn look_at_cookie(
    req: &ChallengeRequest,
    cfg: &ChallengeSettings,
    client_ip: &[u8],
    now: i64,
) -> Option<HeldCookie> {
    let c = decode_challenge_cookie(
        &cfg.secret_key,
        req.scope,
        req.challenge_cookie,
        cfg.cookie_lifetime_secs(),
        now,
    )?;
    let passes = if has_cookie_rules(req, cfg) && check_can_show(req, Some(cfg)) {
        let client = Client::new(&cfg.secret_key, req.user_agent, client_ip);
        fits(&c, &client, second_network_open)
            && (!c.lower || now < c.issued + LOWER_SECONDS && lower_page_left(&c.id, c.issued))
    } else {
        cookie_network_open(&c.id, client_ip)
    };
    Some(HeldCookie {
        passes,
        id: String::from_utf8_lossy(&c.id).into_owned(),
        lower: c.lower,
    })
}

/// Whether the check can reach this client, on this request or in place of its HTML answer:
/// `BotFacts::check_can_show`. A path that ends like a file can, once it is answered with HTML.
pub fn check_can_show(req: &ChallengeRequest, cfg: Option<&ChallengeSettings>) -> bool {
    cfg.is_some_and(|c| c.enabled) && takes_a_page(req) && (req.html_answer || !is_file(req.path))
}

/// A request a browser would show a page for: not one of a script or for a part of a page.
pub(crate) fn takes_a_page(req: &ChallengeRequest) -> bool {
    !req.websocket
        && req.method == b"GET"
        && !req.path.starts_with(b"/_wafio/")
        && !is_from_script(req)
}

/// A path with the ending of a file that is no page.
pub(crate) fn is_file(path: &[u8]) -> bool {
    path.iter()
        .rposition(|&c| c == b'.')
        .is_some_and(|i| NON_PAGE_EXTENSIONS.contains(&to_lowercase(&path[i..]).as_slice()))
}

/// A request a script of a page made, or one for a part of a page.
pub(crate) fn is_from_script(req: &ChallengeRequest) -> bool {
    eq_ignore_case(req.x_requested_with, b"XMLHttpRequest")
        || !matches!(req.sec_fetch_dest, b"" | b"document" | b"iframe" | b"frame")
}

/// What a judged answer leads to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Cookie {
        lower: bool,
    },
    /// The wait, then the cookie.
    Slow {
        lower: bool,
    },
    /// The page once more, with the button.
    Ask,
    /// Refused: a program drives the browser, or there is none.
    Program,
    /// Refused: the browser is in doubt and a program pressed.
    TryAgain,
    /// Not an answer the page sends.
    Wrong,
}

/// `records_only`: the application is one without the bot score, where every answer of the page
/// passes and the button only stands where the puzzle did.
pub(crate) fn decide(j: &Judgement, asked: ButtonAsk, records_only: bool) -> Outcome {
    use CheckVerdict::{Clean, Doubtful, Driven, MaybeDriven, NoBrowser};
    if records_only {
        return match (asked, j.press) {
            (ButtonAsk::Always, None) => Outcome::Wrong,
            (ButtonAsk::Always, Some(_)) => Outcome::Cookie { lower: false },
            _ if j.verdict == Driven => Outcome::Ask,
            _ => Outcome::Cookie { lower: false },
        };
    }
    match (j.verdict, j.press) {
        (Driven | NoBrowser, _) => Outcome::Program,
        (verdict, None) if asked != ButtonAsk::Always && (verdict != Clean || j.ask_again) => {
            Outcome::Ask
        }
        (MaybeDriven, Some(Press::Program)) => Outcome::TryAgain,
        (MaybeDriven | Doubtful, Some(Press::Person)) => Outcome::Cookie { lower: true },
        (MaybeDriven | Doubtful, _) => Outcome::Slow { lower: true },
        (Clean, Some(Press::Program | Press::Unclear)) => Outcome::Slow { lower: false },
        (Clean, _) => Outcome::Cookie { lower: false },
    }
}

/// The check of the installed engine.
pub(crate) fn installed_check() -> &'static dyn BrowserCheck {
    static CHECK: OnceLock<Arc<dyn BrowserCheck>> = OnceLock::new();
    CHECK.get_or_init(|| engine().new_browser_check()).as_ref()
}

/// The check of an agent without an engine, for when the installed one panics.
pub(crate) fn plain_check() -> Arc<dyn BrowserCheck> {
    NoEngine.new_browser_check()
}

static CHECK_PANICS: AtomicU64 = AtomicU64::new(0);

/// Panics of the installed check since the process started.
pub fn check_panics() -> u64 {
    CHECK_PANICS.load(Ordering::Relaxed)
}

/// Counts a panic of the installed check and logs it, one line a minute at most.
fn check_panicked(doing: &str) {
    static LOGGED: Mutex<Option<Instant>> = Mutex::new(None);
    let count = CHECK_PANICS.fetch_add(1, Ordering::Relaxed) + 1;
    let mut logged = LOGGED.lock().unwrap_or_else(PoisonError::into_inner);
    if logged.is_none_or(|at| at.elapsed() >= Duration::from_secs(60)) {
        *logged = Some(Instant::now());
        tracing::warn!(
            "[challenge] the browser check panicked while {doing}, {count} times since the start"
        );
    }
}

/// The script of one visit and the version of the check that made it; no version when the
/// installed check panicked and the plain one made it.
pub(crate) fn script_of(
    seed: &[u8; 16],
    button: ButtonAsk,
    own_page: bool,
) -> (String, Option<u32>) {
    let check = installed_check();
    catch_unwind(AssertUnwindSafe(|| {
        (check.script(seed, button, own_page), Some(check.version()))
    }))
    .unwrap_or_else(|_| {
        check_panicked("making its script");
        (plain_check().script(seed, button, own_page), None)
    })
}

pub(crate) fn installed_version() -> u32 {
    installed_check().version()
}

/// Judges an answer. `version` is that of [`script_of`]: without one the plain check judges.
pub(crate) fn judge(
    version: Option<u32>,
    seed: &[u8; 16],
    facts: &CheckFacts<'_>,
    answer: &[u8],
) -> Judgement {
    if version.is_none() {
        return plain_check().judge(seed, facts, answer);
    }
    catch_unwind(AssertUnwindSafe(|| {
        installed_check().judge(seed, facts, answer)
    }))
    .unwrap_or_else(|_| {
        check_panicked("judging an answer");
        unjudged(facts.button)
    })
}

/// What stands for an answer the check could not judge: a browser in doubt, and, where the button
/// was asked for, a press that says nothing. So the visitor presses the button and waits.
fn unjudged(button: ButtonAsk) -> Judgement {
    Judgement {
        verdict: CheckVerdict::Doubtful,
        press: (button == ButtonAsk::Always).then_some(Press::Unclear),
        signs: Vec::new(),
        would_refuse: false,
        ask_again: false,
    }
}

/// A cache may keep the worker script only under the address of the version that made it.
fn worker_cache(version: Option<u32>, query: &[u8]) -> &'static [u8] {
    match version {
        Some(v) if query.is_empty() || query == format!("v={v}").as_bytes() => {
            b"public, max-age=3600"
        }
        _ => b"no-store",
    }
}

/// The answer to `GET /_wafio/challenge/worker.js` on a route whose check is on; None for every
/// other request. Answer it before the gate and before anything that refuses the page.
pub fn worker_response(
    method: &[u8],
    path: &[u8],
    query: &[u8],
    cfg: Option<&ChallengeSettings>,
) -> Option<PageResponse> {
    if method != b"GET" || path != CHECK_WORKER_PATH.as_bytes() || !cfg?.enabled {
        return None;
    }
    let (script, version) = script_of(&[0; 16], ButtonAsk::Never, false);
    let cache = worker_cache(version, query);
    Some(PageResponse {
        content_type: Some("text/javascript; charset=utf-8"),
        headers: vec![
            ("Cache-Control", cache.to_vec()),
            ("X-Content-Type-Options", b"nosniff".to_vec()),
            ("X-Robots-Tag", b"noindex".to_vec()),
        ],
        body: script.into_bytes(),
        ..Default::default()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use CheckVerdict::{Clean, Doubtful, Driven, MaybeDriven, NoBrowser};
    use Press::{Person, Program, Unclear};

    fn judged(verdict: CheckVerdict, press: Option<Press>) -> Judgement {
        Judgement {
            verdict,
            press,
            signs: Vec::new(),
            would_refuse: false,
            ask_again: false,
        }
    }

    #[test]
    fn verdict_table() {
        let cookie = |lower| Outcome::Cookie { lower };
        let slow = |lower| Outcome::Slow { lower };
        let ask = Outcome::Ask;
        let (never, doubt, always) = (ButtonAsk::Never, ButtonAsk::InDoubt, ButtonAsk::Always);
        for (verdict, press, asked, want) in [
            (Driven, None, never, Outcome::Program),
            (Driven, None, doubt, Outcome::Program),
            (Driven, Some(Person), always, Outcome::Program),
            (NoBrowser, None, never, Outcome::Program),
            (NoBrowser, Some(Person), always, Outcome::Program),
            (MaybeDriven, None, never, ask),
            (MaybeDriven, None, doubt, ask),
            (MaybeDriven, None, always, slow(true)),
            (MaybeDriven, Some(Person), doubt, cookie(true)),
            (MaybeDriven, Some(Unclear), always, slow(true)),
            (MaybeDriven, Some(Program), doubt, Outcome::TryAgain),
            (Doubtful, None, never, ask),
            (Doubtful, None, doubt, ask),
            (Doubtful, None, always, slow(true)),
            (Doubtful, Some(Person), doubt, cookie(true)),
            (Doubtful, Some(Unclear), doubt, slow(true)),
            (Doubtful, Some(Program), always, slow(true)),
            (Clean, None, never, cookie(false)),
            (Clean, None, doubt, cookie(false)),
            (Clean, Some(Person), always, cookie(false)),
            (Clean, Some(Unclear), always, slow(false)),
            (Clean, Some(Program), always, slow(false)),
        ] {
            assert_eq!(
                decide(&judged(verdict, press), asked, false),
                want,
                "{verdict:?} {press:?} {asked:?}"
            );
        }
        // A clean verdict that asks for the button once more.
        for (press, asked, want) in [
            (None, never, ask),
            (None, doubt, ask),
            (None, always, cookie(false)),
            (Some(Person), always, cookie(false)),
            (Some(Unclear), always, slow(false)),
        ] {
            let mut again = judged(Clean, press);
            again.ask_again = true;
            assert_eq!(decide(&again, asked, false), want, "{press:?} {asked:?}");
            assert_ne!(decide(&again, asked, true), ask, "{press:?} {asked:?}");
        }
    }

    #[test]
    fn a_script_without_a_version_is_kept_by_no_cache() {
        for query in [&b""[..], b"v=7"] {
            assert_eq!(worker_cache(None, query), b"no-store");
        }
    }

    #[test]
    fn without_the_bot_score_only_a_driven_browser_gets_the_button() {
        let pass = Outcome::Cookie { lower: false };
        for verdict in [Driven, NoBrowser, MaybeDriven, Doubtful, Clean] {
            let want = if verdict == Driven {
                Outcome::Ask
            } else {
                pass
            };
            assert_eq!(
                decide(&judged(verdict, None), ButtonAsk::Never, true),
                want,
                "{verdict:?}"
            );
            for press in [Person, Program, Unclear] {
                assert_eq!(
                    decide(&judged(verdict, Some(press)), ButtonAsk::Always, true),
                    pass,
                    "{verdict:?} {press:?}"
                );
            }
            assert_eq!(
                decide(&judged(verdict, None), ButtonAsk::Always, true),
                Outcome::Wrong
            );
        }
    }
}
