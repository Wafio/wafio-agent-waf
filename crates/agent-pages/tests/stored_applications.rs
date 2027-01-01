//! An application without the bot score asks the same requests for the check as before it came,
//! whatever the method and headers of the request.

mod common;

use common::*;
use wafio_agent_pages::challenge::*;
use wafio_agent_pages::challenge_handler::*;

const BOT: ChallengeReason = ChallengeReason::BotGate;
const RULE: ChallengeReason = ChallengeReason::CustomRule;
const REPUTATION: ChallengeReason = ChallengeReason::IpReputation;

struct Ask {
    method: &'static [u8],
    path: &'static [u8],
    accept: &'static [u8],
    user_agent: &'static [u8],
    x_requested_with: &'static [u8],
    sec_fetch_dest: &'static [u8],
    local: bool,
    cookie_of: Option<&'static [u8]>,
}

const PAGE: Ask = Ask {
    method: b"GET",
    path: b"/page",
    accept: b"text/html",
    user_agent: b"Mozilla/5.0 (X11; Linux x86_64) Chrome/159.0",
    x_requested_with: b"",
    sec_fetch_dest: b"document",
    local: false,
    cookie_of: None,
};

/// Whether `ask` is answered with a challenge page.
fn challenged(cfg: &ChallengeSettings, ask: &Ask, reason: ChallengeReason) -> bool {
    let cookie = ask
        .cookie_of
        .map(|app| issue_challenge_cookie(SECRET, app, NOW))
        .unwrap_or_default();
    let req = ChallengeRequest {
        method: ask.method,
        sec_fetch_dest: ask.sec_fetch_dest,
        path: ask.path,
        request_target: ask.path,
        accept: ask.accept,
        user_agent: ask.user_agent,
        x_requested_with: ask.x_requested_with,
        accept_language: b"en",
        sec_fetch_mode: b"navigate",
        local_socket_client: ask.local,
        challenge_cookie: &cookie,
        ..Default::default()
    };
    challenge_if_required(&req, Some(cfg), b"8.8.8.8", reason, None, NOW).is_some()
}

#[test]
fn an_application_without_the_bot_score_is_asked_as_before() {
    let settings = |trigger: &str| {
        let mut c = ChallengeSettings {
            trigger: trigger.into(),
            ..challenge_settings(CHALLENGE_TYPE_JS)
        };
        finalize_challenge_settings(&mut c);
        c
    };
    let (always, on_bot) = (settings("always"), settings("on_bot_detect"));
    let simulation = ChallengeSettings {
        simulation: true,
        ..always.clone()
    };
    let googlebot = Ask {
        user_agent: b"Mozilla/5.0 (compatible; Googlebot/2.1)",
        ..PAGE
    };
    let curl = Ask {
        user_agent: b"curl/8.5.0",
        ..PAGE
    };
    #[rustfmt::skip]
    let rows: &[(&str, &ChallengeSettings, Ask, ChallengeReason, bool)] = &[
        ("a page", &always, PAGE, BOT, true),
        ("a head request", &always, Ask { method: b"HEAD", ..PAGE }, BOT, true),
        ("a form post", &always, Ask { method: b"POST", ..PAGE }, BOT, true),
        ("a post that takes anything", &always, Ask { method: b"POST", accept: b"*/*", ..PAGE }, BOT, false),
        ("any answer accepted", &always, Ask { accept: b"*/*", ..PAGE }, BOT, false),
        ("json", &always, Ask { accept: b"application/json", ..PAGE }, BOT, false),
        ("no accept header", &always, Ask { accept: b"", ..PAGE }, BOT, true),
        ("a websocket", &always, Ask { accept: b"", sec_fetch_dest: b"websocket", ..PAGE }, BOT, true),
        ("a fetch for html", &always, Ask { sec_fetch_dest: b"empty", ..PAGE }, BOT, true),
        ("xhr", &always, Ask { x_requested_with: b"XMLHttpRequest", ..PAGE }, BOT, false),
        ("a file", &always, Ask { path: b"/app.js", ..PAGE }, BOT, false),
        ("our own path", &always, Ask { path: b"/_wafio/x", ..PAGE }, BOT, false),
        ("a local client", &always, Ask { local: true, ..PAGE }, BOT, false),
        ("its cookie", &always, Ask { cookie_of: Some(b""), ..PAGE }, BOT, false),
        ("its cookie on a post", &always, Ask { method: b"POST", cookie_of: Some(b""), ..PAGE }, BOT, false),
        ("another app's cookie", &always, Ask { cookie_of: Some(b"other"), ..PAGE }, BOT, true),
        ("its cookie while simulating", &simulation, Ask { cookie_of: Some(b""), ..PAGE }, BOT, true),
        ("a browser on detection", &on_bot, PAGE, BOT, false),
        ("curl on detection", &on_bot, curl, BOT, true),
        ("a rule", &on_bot, PAGE, RULE, true),
        ("reputation", &on_bot, PAGE, REPUTATION, true),
        ("a search engine", &always, googlebot, BOT, false),
        ("a search engine, a rule", &always, Ask { user_agent: b"Googlebot/2.1", ..PAGE }, RULE, false),
        ("a search engine, reputation", &always, Ask { user_agent: b"Googlebot/2.1", ..PAGE }, REPUTATION, true),
    ];
    for (name, cfg, ask, reason, want) in rows {
        assert_eq!(challenged(cfg, ask, *reason), *want, "{name}");
    }
}
