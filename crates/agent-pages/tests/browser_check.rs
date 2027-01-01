//! The check with an engine that judges: what each verdict gets the visitor, the cookie of lower
//! worth and what the gate asks of each request. The engine is process-wide, so this is a test
//! binary of its own, and the agent counts by address, so each test comes from its own.

mod common;

use common::*;
use std::sync::atomic::AtomicBool;
use wafio_agent_pages::browser_check::{
    CheckReport, Gate, IssuedCookie, check_panics, look_at_cookie, worker_response,
};
use wafio_agent_pages::challenge::*;
use wafio_agent_pages::challenge_handler::*;
use wafio_agent_pages::good_bots::{GoodBotMatch, Skip};
use wafio_engine_api::{BotLevel, BotScore};

fn settings(t: &str) -> ChallengeSettings {
    wafio_engine_fake::install();
    challenge_settings(t)
}

/// A browser on an application with the bot score.
fn scored() -> ChallengeRequest<'static> {
    ChallengeRequest {
        bot_block: Some(true),
        ..browser()
    }
}

/// The page served to `req` from `ip`, then its answer `word` from the same.
fn pass(
    c: &ChallengeSettings,
    req: &ChallengeRequest,
    ip: &[u8],
    word: &str,
) -> (PageResponse, CheckReport) {
    let page = served_to(c, req, ip);
    let r = answer_from(c, &page, word, req, ip);
    let report = r.check.clone().expect("a report");
    (r, report)
}

/// What the script of the page was made with, as the fake one says.
fn asked(page: &str) -> &str {
    let at = page.find(" button=").expect("the fake script") + 8;
    page[at..].split(' ').next().unwrap()
}

fn gate(c: &ChallengeSettings, req: &ChallengeRequest, ip: &[u8], now: i64) -> Gate {
    check_gate(req, Some(c), ip, ChallengeReason::BotGate, None, now)
}

fn page_in(g: Gate) -> String {
    match g {
        Gate::Page(p) => body(&p),
        other => panic!("want a page, got {other:?}"),
    }
}

#[test]
fn a_certain_verdict_or_a_program_in_doubt_gets_no_cookie() {
    let c = settings(CHALLENGE_TYPE_JS);
    let ip = b"198.51.100.1";
    for (word, says) in [
        ("driven", "controlled by a program"),
        ("nobrowser", "controlled by a program"),
        (
            "maybedriven.program",
            "with a mouse, a finger or a keyboard",
        ),
    ] {
        let (r, report) = pass(&c, &scored(), ip, word);
        assert!(!has_cookie(&r) && !is_check_page(&r), "{word}");
        assert!(body(&r).contains(says), "{word}");
        assert!(body(&r).contains(r#"<a href="/next" data-wafio="retry">"#));
        assert!(report.refused && !report.would_refuse && report.cookie.is_none());
        assert!(!report.signs.is_empty(), "{word}");
    }
}

#[test]
fn a_person_in_doubt_gets_a_cookie_of_lower_worth() {
    let c = settings(CHALLENGE_TYPE_JS);
    for word in ["maybedriven", "doubtful"] {
        let (r, report) = pass(&c, &scored(), b"198.51.100.2", word);
        assert!(r.status == 302 && has_cookie(&r), "{word}");
        let issued = report.cookie.unwrap();
        assert!(issued.lower && issued.new && !report.refused, "{word}");
    }
    let (_, report) = pass(&c, &scored(), b"198.51.100.2", "wouldrefuse");
    assert!(report.would_refuse && !report.cookie.unwrap().lower);
}

#[test]
fn a_press_without_a_trace_waits_ten_seconds() {
    let ip = b"198.51.100.3";
    for (t, word, lower) in [
        (CHALLENGE_TYPE_JS, "maybedriven.unclear", true),
        (CHALLENGE_TYPE_JS, "doubtful.program", true),
        (CHALLENGE_TYPE_CLICK_PUZZLE, "unclear", false),
        (CHALLENGE_TYPE_CLICK_PUZZLE, "program", false),
    ] {
        let c = settings(t);
        let (r, report) = pass(&c, &scored(), ip, word);
        assert!(body(&r).contains("about 10 seconds"), "{word}");
        assert!(!has_cookie(&r) && report.cookie.is_none() && !report.refused);
        let slow = page_field(&body(&r), "token").unwrap();
        let raw = form(&[("token", &slow), ("redirect", "/next")]);
        let at = |now| verify(&c, &scored(), raw.as_bytes(), ip, now);
        let early = at(NOW + 9);
        assert!(!has_cookie(&early) && is_check_page(&early), "{word}");
        let r = at(NOW + 10);
        assert!(has_cookie(&r), "{word}");
        let issued = r.check.unwrap().cookie.unwrap();
        assert_eq!((issued.lower, issued.new), (lower, true), "{word}");
        assert!(!has_cookie(&at(NOW + 11)), "{word}: once");
    }
}

#[test]
fn a_doubt_only_the_judge_finds_asks_once_with_the_button() {
    let c = settings(CHALLENGE_TYPE_JS);
    let ip = b"198.51.100.4";
    let (first, report) = pass(&c, &scored(), ip, "clean");
    let id = report.cookie.unwrap().id;
    let cookie = cookie_value(&first);
    // Another User-Agent with the cookie: the check runs again, unseen, under the same ID.
    let other = ChallengeRequest {
        user_agent: b"Mozilla/5.0 Firefox/150.0",
        challenge_cookie: cookie.as_bytes(),
        ..scored()
    };
    let page = served_to(&c, &other, ip);
    assert_eq!(asked(&page), "Never");
    assert!(!has_button(&page));
    let r = answer_from(&c, &page, "maybedriven", &other, ip);
    let again = body(&r);
    assert_eq!(asked(&again), "Always");
    assert!(has_button(&again) && !again.contains("data-round=") && !has_cookie(&r));
    for (word, waits) in [("maybedriven", false), ("doubtful.unclear", true)] {
        // A page of its own for each answer: a token is spent once.
        let again = body(&answer_from(
            &c,
            &served_to(&c, &other, ip),
            "maybedriven",
            &other,
            ip,
        ));
        let r = answer_from(&c, &again, word, &other, ip);
        assert_eq!(body(&r).contains("about 10 seconds"), waits, "{word}");
        if !waits {
            let issued = r.check.unwrap().cookie.unwrap();
            assert_eq!(
                issued,
                IssuedCookie {
                    id: id.clone(),
                    new: false,
                    lower: true
                }
            );
        }
    }
}

#[test]
fn an_answer_the_check_wants_again_is_asked_once() {
    let c = settings(CHALLENGE_TYPE_JS);
    let ip = b"198.51.100.15";
    let page = served_to(&c, &scored(), ip);
    assert_eq!(asked(&page), "InDoubt");
    let r = answer_from(&c, &page, "again.wouldrefuse", &scored(), ip);
    let again = body(&r);
    assert_eq!(asked(&again), "Always");
    assert!(!has_cookie(&r));
    let r = answer_from(&c, &again, "again.wouldrefuse", &scored(), ip);
    assert!(has_cookie(&r), "asked once, never again");
    let report = r.check.unwrap();
    assert!(report.would_refuse && !report.refused && !report.cookie.unwrap().lower);
    // Without the bot score nobody is asked.
    let (r, report) = pass(&c, &browser(), ip, "again.wouldrefuse");
    assert!(has_cookie(&r) && report.would_refuse);
}

#[test]
fn an_application_without_the_bot_score_only_records() {
    let c = settings(CHALLENGE_TYPE_JS);
    let ip = b"198.51.100.5";
    for (word, would_refuse) in [
        ("clean", false),
        ("nobrowser", true),
        ("maybedriven", false),
        ("doubtful", false),
        ("wouldrefuse", true),
    ] {
        let page = served_to(&c, &browser(), ip);
        assert_eq!(asked(&page), "Never", "{word}");
        let r = answer_from(&c, &page, word, &browser(), ip);
        assert!(has_cookie(&r), "{word}");
        let report = r.check.unwrap();
        assert!(!report.refused && !report.cookie.unwrap().lower, "{word}");
        assert_eq!(report.would_refuse, would_refuse, "{word}");
    }
    // The button stands where the puzzle did, for a browser that says it is driven. Any press
    // passes.
    let (r, report) = pass(&c, &browser(), ip, "driven");
    assert!(!has_cookie(&r) && !report.would_refuse && !report.refused);
    assert_eq!(asked(&body(&r)), "Always");
    let r = answer(&c, &body(&r), "driven");
    assert!(has_cookie(&r));
    assert!(r.check.unwrap().would_refuse);
    // And for every visitor where the puzzle was for every visitor.
    let c = settings(CHALLENGE_TYPE_CLICK_PUZZLE);
    let (r, report) = pass(&c, &browser(), ip, "maybedriven.program");
    assert!(has_cookie(&r) && report.would_refuse && !report.refused);
}

#[test]
fn an_answer_the_check_cannot_judge_waits_after_the_button() {
    let c = settings(CHALLENGE_TYPE_JS);
    let ip = b"198.51.100.6";
    let before = check_panics();
    let (r, report) = pass(&c, &scored(), ip, "panic");
    assert!(!has_cookie(&r) && !report.refused && report.cookie.is_none());
    let again = body(&r);
    assert_eq!(asked(&again), "Always");
    let r = answer_from(&c, &again, "panic", &scored(), ip);
    assert!(body(&r).contains("about 10 seconds") && !has_cookie(&r));
    assert!(check_panics() >= before + 2);
}

#[test]
fn a_page_holds_for_its_user_agent() {
    let c = settings(CHALLENGE_TYPE_JS);
    let ip = b"198.51.100.7";
    let other_agent = ChallengeRequest {
        user_agent: b"curl/8",
        ..scored()
    };
    let page = served_to(&c, &scored(), ip);
    let r = answer_from(&c, &page, "clean", &other_agent, ip);
    assert!(!has_cookie(&r) && is_check_page(&r) && r.check.is_none());
    assert!(
        has_cookie(&answer_from(&c, &page, "clean", &scored(), ip)),
        "not spent"
    );
    // Without the bot score nothing binds them.
    let page = served_to(&c, &browser(), ip);
    let elsewhere = ChallengeRequest {
        user_agent: b"curl/8",
        ..browser()
    };
    assert!(has_cookie(&answer_from(
        &c,
        &page,
        "clean",
        &elsewhere,
        b"203.0.113.7"
    )));
}

/// A visitor with a cookie of lower worth and the browser that carries it.
fn lower(c: &ChallengeSettings, ip: &[u8]) -> (String, String) {
    let (r, report) = pass(c, &scored(), ip, "maybedriven");
    (cookie_value(&r), report.cookie.unwrap().id)
}

fn with(cookie: &str) -> ChallengeRequest<'_> {
    ChallengeRequest {
        challenge_cookie: cookie.as_bytes(),
        ..scored()
    }
}

fn post_of(req: ChallengeRequest<'_>) -> ChallengeRequest<'_> {
    ChallengeRequest {
        method: b"POST",
        sec_fetch_dest: b"empty",
        ..req
    }
}

#[test]
fn a_cookie_of_lower_worth_is_good_for_100_pages() {
    let c = settings(CHALLENGE_TYPE_JS);
    let ip = b"198.51.100.8";
    let (cookie, id) = lower(&c, ip);
    for n in 0..50 {
        let (ids, counted) = (
            [format!("r{n}a"), format!("r{n}b")],
            [AtomicBool::new(false), AtomicBool::new(false)],
        );
        let request = |i: usize| ChallengeRequest {
            request_id: ids[i].as_bytes(),
            page_counted: Some(&counted[i]),
            ..with(&cookie)
        };
        // A route with a rule asks again for the same request, and others run beside it.
        for i in [0, 1, 0, 1] {
            assert_eq!(gate(&c, &request(i), ip, NOW), Gate::Pass, "{n} {i}");
        }
    }
    let visit = with(&cookie);
    let held = look_at_cookie(&visit, &c, ip, NOW).unwrap();
    assert!(held.lower && !held.passes && held.id == id);
    // Only pages use it up.
    assert_eq!(gate(&c, &post_of(visit), ip, NOW), Gate::Pass);
    let page = page_in(gate(&c, &visit, ip, NOW));
    assert_eq!(asked(&page), "InDoubt");
    // The new check keeps the ID, and its pages start again.
    let r = answer_from(&c, &page, "maybedriven", &visit, ip);
    let issued = r.check.clone().unwrap().cookie.unwrap();
    assert_eq!((issued.id.as_str(), issued.new), (id.as_str(), false));
}

#[test]
fn a_cookie_of_lower_worth_is_good_for_15_minutes() {
    let c = settings(CHALLENGE_TYPE_JS);
    let ip = b"198.51.100.9";
    let (cookie, _) = lower(&c, ip);
    let visit = with(&cookie);
    assert_eq!(gate(&c, &visit, ip, NOW + 899), Gate::Pass);
    page_in(gate(&c, &visit, ip, NOW + 900));
    assert_eq!(gate(&c, &post_of(visit), ip, NOW + 900), Gate::Pass);
}

#[test]
fn an_answer_that_may_be_no_page_is_counted_when_it_is_one() {
    let c = settings(CHALLENGE_TYPE_JS);
    let ip = b"198.51.100.10";
    let (cookie, _) = lower(&c, ip);
    let any = ChallengeRequest {
        accept: b"*/*",
        ..with(&cookie)
    };
    let html = ChallengeRequest {
        html_answer: true,
        ..any
    };
    for _ in 0..200 {
        assert_eq!(gate(&c, &any, ip, NOW), Gate::IfHtml, "nothing used yet");
    }
    for n in 1..=100 {
        assert_eq!(gate(&c, &html, ip, NOW), Gate::Pass, "page {n}");
    }
    page_in(gate(&c, &html, ip, NOW));
}

#[test]
fn a_clean_cookie_is_renewed_when_name_or_network_change() {
    let c = settings(CHALLENGE_TYPE_JS);
    let ip = b"198.51.100.11";
    let (r, report) = pass(&c, &scored(), ip, "clean");
    let cookie = cookie_value(&r);
    let id = report.cookie.unwrap().id;
    let visit = with(&cookie);
    // The first other network is the visitor's second, of either family; a third is not.
    for from in [&ip[..], b"2001:db8:5:1::1", ip, b"2001:db8:5:ffff::9"] {
        assert_eq!(gate(&c, &visit, from, NOW), Gate::Pass);
    }
    for from in [&b"2001:db8:6::1"[..], b"203.0.113.11"] {
        assert!(!look_at_cookie(&visit, &c, from, NOW).unwrap().passes);
        let page = page_in(gate(&c, &visit, from, NOW));
        assert_eq!(asked(&page), "Never");
        let renewed = answer_from(&c, &page, "clean", &visit, from);
        let issued = renewed.check.unwrap().cookie.unwrap();
        assert_eq!((issued.id.as_str(), issued.new), (id.as_str(), false));
        // A post from there loses nothing.
        assert_eq!(gate(&c, &post_of(visit), from, NOW), Gate::Pass);
    }
}

#[test]
fn the_eleventh_cookie_of_lower_worth_in_an_hour_waits() {
    let c = settings(CHALLENGE_TYPE_JS);
    let ip = |n: u8| format!("2001:db8:aa:12{n:02x}::1").into_bytes();
    let (first, id) = lower(&c, &ip(0));
    for n in 1..10 {
        let (r, _) = pass(&c, &scored(), &ip(n), "maybedriven");
        assert!(has_cookie(&r), "cookie {}", n + 1);
    }
    // A renewal keeps its ID and does not count.
    let visit = with(&first);
    let later = NOW + 900;
    let page = page_in(gate(&c, &visit, &ip(0), later));
    let r = verify(&c, &visit, &filled(&page, "maybedriven"), &ip(0), later);
    assert_eq!(r.check.unwrap().cookie.unwrap().id, id);
    let (r, report) = pass(&c, &scored(), &ip(10), "maybedriven");
    assert!(body(&r).contains("about 10 seconds"));
    assert!(report.cookie.is_none() && !report.refused);
    // A clean one does not count, and neither does another /56.
    assert!(has_cookie(&pass(&c, &scored(), &ip(11), "clean").0));
    assert!(has_cookie(
        &pass(&c, &scored(), b"2001:db8:aa:1300::1", "maybedriven").0
    ));
    // An hour later the address starts again.
    let later = NOW + 3600;
    let page = page_in(gate(&c, &scored(), &ip(12), later));
    let r = verify(&c, &scored(), &filled(&page, "maybedriven"), &ip(12), later);
    assert!(has_cookie(&r));
}

#[test]
fn the_check_is_told_of_a_page_of_the_customer() {
    let mut c = settings(CHALLENGE_TYPE_CLICK_PUZZLE);
    assert!(served(&c).contains("own_page=false"));
    c.custom_click_puzzle_html = "<body><h1>Ours</h1>{{WAFIO_INJECT}}</body>".into();
    let page = served(&c);
    assert!(page.starts_with("<body><h1>Ours</h1>") && page.contains("own_page=true"));
    // The puzzle page is for the type with a button only.
    c.type_ = CHALLENGE_TYPE_JS.into();
    assert!(served(&c).contains("own_page=false"));
}

#[test]
fn a_page_of_the_customer_shows_the_request_id_where_it_says_so() {
    let mut c = settings(CHALLENGE_TYPE_JS);
    c.custom_js_challenge_html =
        "<body>{{WAFIO_INJECT}}<footer>Ref {{WAFIO_REQUEST_ID}}</footer></body>".into();
    let req = ChallengeRequest {
        request_id: b"Ab3xK9mQ2z",
        ..browser()
    };
    assert!(served_to(&c, &req, IP).contains("<footer>Ref Ab3xK9mQ2z</footer>"));
    assert!(served(&c).contains("<footer>Ref "));
    assert!(!served(&c).contains("{{WAFIO_REQUEST_ID}}"));
}

fn score(level: BotLevel, button: bool) -> BotScore {
    BotScore {
        level,
        button,
        ..Default::default()
    }
}

#[test]
fn only_on_bot_detection_goes_by_the_score() {
    let c = ChallengeSettings {
        trigger: "on_bot_detect".into(),
        ..settings(CHALLENGE_TYPE_JS)
    };
    let ip = b"198.51.100.12";
    let (clear, check, press) = (
        score(BotLevel::Clear, false),
        score(BotLevel::Check, false),
        score(BotLevel::Bot, true),
    );
    let with = |s| ChallengeRequest {
        score: Some(s),
        ..scored()
    };
    assert_eq!(gate(&c, &with(&clear), ip, NOW), Gate::Pass);
    assert_eq!(asked(&page_in(gate(&c, &with(&check), ip, NOW))), "InDoubt");
    assert_eq!(asked(&page_in(gate(&c, &with(&press), ip, NOW))), "Always");
    let asks = with(&check);
    for (name, req) in [
        (
            "post",
            ChallengeRequest {
                method: b"POST",
                ..asks
            },
        ),
        (
            "websocket",
            ChallengeRequest {
                websocket: true,
                accept: b"",
                ..asks
            },
        ),
        (
            "fetch",
            ChallengeRequest {
                sec_fetch_dest: b"empty",
                accept: b"*/*",
                ..asks
            },
        ),
        (
            "xhr",
            ChallengeRequest {
                x_requested_with: b"XMLHttpRequest",
                ..asks
            },
        ),
    ] {
        assert_eq!(gate(&c, &req, ip, NOW), Gate::NotShown, "{name}");
    }
    let part = ChallengeRequest {
        path: b"/app.js",
        sec_fetch_dest: b"script",
        ..asks
    };
    assert_eq!(gate(&c, &part, ip, NOW), Gate::Pass);
    // The page follows the application's answer, whatever the request says it accepts.
    let json = ChallengeRequest {
        accept: b"application/json",
        ..asks
    };
    assert_eq!(gate(&c, &json, ip, NOW), Gate::IfHtml);
    let html = ChallengeRequest {
        html_answer: true,
        ..json
    };
    page_in(gate(&c, &html, ip, NOW));
    // Without the bot score a browser is told by its headers, whatever the score.
    let stored = ChallengeRequest {
        score: Some(&check),
        ..browser()
    };
    assert_eq!(gate(&c, &stored, ip, NOW), Gate::Pass);
}

#[test]
fn a_check_of_every_visitor_follows_the_answer_of_the_application() {
    let c = settings(CHALLENGE_TYPE_JS);
    let ip = b"198.51.100.13";
    for accept in [&b""[..], b"*/*", b"application/json"] {
        let req = ChallengeRequest { accept, ..scored() };
        assert_eq!(gate(&c, &req, ip, NOW), Gate::IfHtml);
        let html = ChallengeRequest {
            html_answer: true,
            ..req
        };
        page_in(gate(&c, &html, ip, NOW));
    }
    // What cannot show the check is treated as before.
    let form_post = ChallengeRequest {
        method: b"POST",
        ..scored()
    };
    page_in(gate(&c, &form_post, ip, NOW));
    let fetch = ChallengeRequest {
        sec_fetch_dest: b"empty",
        accept: b"*/*",
        ..scored()
    };
    assert_eq!(gate(&c, &fetch, ip, NOW), Gate::Pass);
}

#[test]
fn a_good_bot_skips_as_far_as_its_entry_is_proved() {
    let c = settings(CHALLENGE_TYPE_JS);
    let on_bot = ChallengeSettings {
        trigger: "on_bot_detect".into(),
        ..c.clone()
    };
    let ip = b"198.51.100.14";
    let (clear, check) = (
        BotScore::default(),
        BotScore {
            level: BotLevel::Check,
            ..Default::default()
        },
    );
    let bot = |skip_challenge, score| ChallengeRequest {
        user_agent: b"curl/8",
        score,
        good_bot: Some(GoodBotMatch {
            name: "monitor",
            skip_challenge,
            ..Default::default()
        }),
        ..scored()
    };
    use ChallengeReason::{BotGate, CustomRule, IpReputation};
    for (cfg, skip, reason, score, passes) in [
        (&c, Skip::Proven, BotGate, Some(&check), true),
        (&c, Skip::Proven, CustomRule, Some(&check), true),
        (&c, Skip::Proven, IpReputation, Some(&check), false),
        (&on_bot, Skip::Proven, BotGate, Some(&check), true),
        (&c, Skip::Named, BotGate, Some(&clear), true),
        (&c, Skip::Named, BotGate, Some(&check), false),
        (&c, Skip::Named, CustomRule, Some(&clear), false),
        (&c, Skip::Named, IpReputation, Some(&clear), false),
        (&on_bot, Skip::Named, BotGate, Some(&clear), true),
        (&on_bot, Skip::Named, BotGate, Some(&check), false),
        (&c, Skip::Named, BotGate, None, true),
        (&on_bot, Skip::Named, BotGate, None, false),
        (&c, Skip::No, BotGate, None, false),
        (&c, Skip::No, BotGate, Some(&clear), false),
    ] {
        let got = check_gate(&bot(skip, score), Some(cfg), ip, reason, None, NOW);
        assert_eq!(
            got == Gate::Pass,
            passes,
            "{skip:?} {reason:?} {:?}",
            score.map(|s| s.level)
        );
    }
}

/// The check run again by the cookie of `req` from `ip`, and the cookie it then has.
fn moved(c: &ChallengeSettings, cookie: &str, ip: &[u8], now: i64) -> String {
    let page = page_in(gate(c, &with(cookie), ip, now));
    let r = verify(c, &with(cookie), &filled(&page, "clean"), ip, now);
    cookie_value(&r)
}

#[test]
fn a_phone_is_checked_once_in_each_place() {
    let c = settings(CHALLENGE_TYPE_JS);
    let home: [&[u8]; 2] = [b"198.51.100.20", b"2001:db8:20::1"];
    let mobile: [&[u8]; 2] = [b"203.0.113.20", b"2001:db8:21::1"];
    let mut cookie = cookie_value(&pass(&c, &scored(), home[0], "clean").0);
    // Each move runs the check once; the flips between IPv4 and IPv6 in one place run none.
    for (n, place) in [home, mobile, home].into_iter().enumerate() {
        let now = NOW + n as i64;
        if n > 0 {
            cookie = moved(&c, &cookie, place[0], now);
        }
        for flip in 1..=7 {
            let got = gate(&c, &with(&cookie), place[flip % 2], now);
            assert_eq!(got, Gate::Pass, "place {n}, flip {flip}");
        }
    }
    page_in(gate(&c, &with(&cookie), mobile[0], NOW + 3));
}

#[test]
fn a_way_out_with_two_networks_passes() {
    let c = settings(CHALLENGE_TYPE_JS);
    let (a, b): (&[u8], &[u8]) = (b"198.51.100.21", b"203.0.113.21");
    let third: &[u8] = b"192.0.2.21";
    // The page goes out one way and its answer the other.
    let page = served_to(&c, &scored(), a);
    let cookie = cookie_value(&answer_from(&c, &page, "clean", &scored(), b));
    // Both are the cookie's from the start, so a third cannot take the second place first.
    page_in(gate(&c, &with(&cookie), third, NOW));
    for (n, from) in [a, b].into_iter().cycle().take(19).enumerate() {
        assert_eq!(gate(&c, &with(&cookie), from, NOW), Gate::Pass, "{n}");
    }
}

/// The token of the slow way for a page served at `page_from` and answered from `from`.
fn slow_token(c: &ChallengeSettings, page_from: &[u8], from: &[u8]) -> String {
    let page = served_to(c, &scored(), page_from);
    let r = answer_from(c, &page, "maybedriven.unclear", &scored(), from);
    let slow = page_field(&body(&r), "token").expect("the slow way");
    form(&[("token", &slow), ("redirect", "/next")])
}

#[test]
fn the_slow_way_ends_for_the_same_visitor_in_time() {
    let c = settings(CHALLENGE_TYPE_JS);
    let (a, b): (&[u8], &[u8]) = (b"198.51.100.22", b"203.0.113.22");
    let other_agent = ChallengeRequest {
        user_agent: b"curl/8",
        ..scored()
    };
    let at = NOW + 10;
    for (req, from, now) in [
        (&other_agent, a, at),
        (&scored(), &b"192.0.2.22"[..], at),
        (&scored(), a, NOW + NONCE_LIFETIME + 1),
    ] {
        let r = verify(&c, req, slow_token(&c, a, b).as_bytes(), from, now);
        assert!(!has_cookie(&r) && is_check_page(&r));
    }
    // One of the two networks the page and its answer used, and the cookie then has both.
    for end in [a, b] {
        let r = verify(&c, &scored(), slow_token(&c, a, b).as_bytes(), end, at);
        let cookie = cookie_value(&r);
        for from in [a, b] {
            assert_eq!(gate(&c, &with(&cookie), from, at), Gate::Pass);
        }
    }
}

#[test]
fn a_cookie_renewed_the_slow_way_keeps_its_id() {
    let c = settings(CHALLENGE_TYPE_JS);
    let (ip, elsewhere): (&[u8], &[u8]) = (b"198.51.100.23", b"2001:db8:23::1");
    let (first, report) = pass(&c, &scored(), ip, "clean");
    let cookie = cookie_value(&first);
    let id = report.cookie.unwrap().id;
    let visit = ChallengeRequest {
        user_agent: b"Mozilla/5.0 Firefox/150.0",
        ..with(&cookie)
    };
    let page = page_in(gate(&c, &visit, elsewhere, NOW));
    let r = answer_from(&c, &page, "maybedriven", &visit, elsewhere);
    let r = answer_from(&c, &body(&r), "maybedriven.unclear", &visit, elsewhere);
    let slow = page_field(&body(&r), "token").expect("the slow way");
    let raw = form(&[("token", &slow), ("redirect", "/next")]);
    let r = verify(&c, &visit, raw.as_bytes(), elsewhere, NOW + 10);
    let issued = r.check.unwrap().cookie.unwrap();
    assert_eq!((issued.id, issued.new, issued.lower), (id, false, true));
}

#[test]
fn the_judge_is_told_how_the_answer_came() {
    let ip = b"198.51.100.24";
    let c = settings(CHALLENGE_TYPE_JS);
    let (_, report) = pass(&c, &scored(), ip, "facts");
    assert!(report.signs.is_empty(), "{:?}", report.signs);
    let mut own = settings(CHALLENGE_TYPE_CLICK_PUZZLE);
    own.custom_click_puzzle_html = "<body>{{WAFIO_INJECT}}</body>".into();
    let headers = [(b"Accept".to_vec(), vec![b"text/html".to_vec()])].into();
    let secure = ChallengeRequest {
        over_tls: true,
        headers: Some(&headers),
        ..scored()
    };
    let (_, report) = pass(&own, &secure, ip, "facts");
    assert_eq!(
        report.signs,
        [
            "check.told_https",
            "check.told_own_page",
            "check.told_headers"
        ]
    );
}

#[test]
fn the_stored_difficulty_counts_without_the_bot_score_only() {
    let c = settings(CHALLENGE_TYPE_JS);
    let ip = b"198.51.100.25";
    let bits = |req: &ChallengeRequest| {
        let token = page_field(&served_to(&c, req, ip), "token").unwrap();
        check_pow_token(SECRET, b"", token.as_bytes(), NOW)
            .unwrap()
            .1
    };
    assert_eq!(bits(&browser()), c.pow_difficulty);
    assert_eq!(bits(&scored()), STANDARD_POW_DIFFICULTY);
}

#[test]
fn an_application_that_has_the_bot_score_and_does_not_block_is_checked_in_full() {
    let c = settings(CHALLENGE_TYPE_JS);
    let off = ChallengeRequest {
        bot_block: Some(false),
        ..browser()
    };
    let (r, report) = pass(&c, &off, b"198.51.100.26", "driven");
    assert!(!has_cookie(&r) && report.refused);
}

#[test]
fn no_answer_of_the_check_is_kept_by_a_cache() {
    let c = settings(CHALLENGE_TYPE_JS);
    let ip = b"198.51.100.27";
    let not_kept = |r: &PageResponse| {
        r.headers
            .iter()
            .any(|(n, v)| *n == "Cache-Control" && v.starts_with(b"no-store"))
    };
    let Gate::Page(page) = gate(&c, &scored(), ip, NOW) else {
        panic!("a page");
    };
    assert!(not_kept(&page), "the check");
    for (name, value) in [
        ("X-Content-Type-Options", &b"nosniff"[..]),
        ("X-Frame-Options", b"SAMEORIGIN"),
    ] {
        let sent = page.headers.iter().any(|(n, v)| *n == name && v == value);
        assert!(sent, "{name}");
    }
    for word in ["maybedriven.unclear", "driven"] {
        let (r, _) = pass(&c, &scored(), ip, "maybedriven");
        assert!(has_cookie(&r) && not_kept(&r), "the cookie");
        let (r, _) = pass(&c, &browser(), ip, word);
        assert!(not_kept(&r), "{word}");
        let (r, _) = pass(&c, &scored(), ip, word);
        assert!(not_kept(&r), "{word}");
    }
}

#[test]
fn a_page_after_a_wrong_answer_counts_as_a_round() {
    let c = settings(CHALLENGE_TYPE_JS);
    let ip = b"198.51.100.28";
    let page = served_to(&c, &scored(), ip);
    let token = page_field(&page, "token").unwrap();
    let wrong = wrong_solution(&page);
    let raw = form(&[("token", &token), ("solution", &wrong), ("redirect", "/")]);
    let r = verify(&c, &scored(), raw.as_bytes(), ip, NOW);
    assert!(is_check_page(&r) && body(&r).contains(r#"data-round="1""#));
}

#[test]
fn the_link_of_a_refusal_is_escaped() {
    let c = settings(CHALLENGE_TYPE_JS);
    let ip = b"198.51.100.29";
    let page = served_to(&c, &scored(), ip);
    let raw = String::from_utf8(filled(&page, "driven")).unwrap();
    let raw = raw.replace("redirect=%2Fnext", "redirect=%2Fa%22%3E%3Cb%3E");
    let r = body(&verify(&c, &scored(), raw.as_bytes(), ip, NOW));
    assert!(r.contains(r#"data-wafio="retry""#) && !r.contains(r#""><b>"#));
}

#[test]
fn the_worker_script_has_no_button_and_is_kept_under_its_own_version_only() {
    let c = settings(CHALLENGE_TYPE_JS);
    let worker = |query: &str| {
        let path = b"/_wafio/challenge/worker.js";
        worker_response(b"GET", path, query.as_bytes(), Some(&c)).unwrap()
    };
    let cache = |r: &PageResponse| {
        let kept = r.headers.iter().find(|(n, _)| *n == "Cache-Control");
        String::from_utf8(kept.unwrap().1.clone()).unwrap()
    };
    let ours = format!("v={}", wafio_engine_fake::FAKE_CHECK_VERSION);
    for query in ["", &ours] {
        let r = worker(query);
        assert!(body(&r).contains("button=Never"));
        assert_eq!(cache(&r), "public, max-age=3600", "{query}");
    }
    for query in ["v=8", "v=", "v=7&x=1"] {
        assert_eq!(cache(&worker(query)), "no-store", "{query}");
    }
}

#[test]
fn a_file_path_answered_with_a_page_is_a_page() {
    let c = settings(CHALLENGE_TYPE_JS);
    let ip = b"198.51.100.30";
    let file = ChallengeRequest {
        path: b"/x/page.css",
        request_target: b"/x/page.css",
        accept: b"*/*",
        sec_fetch_dest: b"",
        ..scored()
    };
    let answered = ChallengeRequest {
        html_answer: true,
        ..file
    };
    assert_eq!(gate(&c, &file, ip, NOW), Gate::IfHtml);
    page_in(gate(&c, &answered, ip, NOW));
    // It uses up a page of a cookie of lower worth like any other.
    let (cookie, _) = lower(&c, ip);
    let visit = ChallengeRequest {
        challenge_cookie: cookie.as_bytes(),
        ..file
    };
    let html = ChallengeRequest {
        html_answer: true,
        ..visit
    };
    for n in 1..=100 {
        assert_eq!(gate(&c, &visit, ip, NOW), Gate::IfHtml, "{n}");
        assert_eq!(gate(&c, &html, ip, NOW), Gate::Pass, "page {n}");
    }
    page_in(gate(&c, &html, ip, NOW));
    // A page's own request for a file, and an application without the bot score, pass.
    let style = ChallengeRequest {
        sec_fetch_dest: b"style",
        ..file
    };
    assert_eq!(gate(&c, &style, ip, NOW), Gate::Pass);
    let stored = ChallengeRequest {
        path: b"/x/page.css",
        ..browser()
    };
    assert_eq!(gate(&c, &stored, ip, NOW), Gate::Pass);
}

#[test]
fn a_refusal_has_its_own_heading_on_the_built_in_page() {
    let ip = b"198.51.100.31";
    let c = settings(CHALLENGE_TYPE_JS);
    let r = body(&pass(&c, &scored(), ip, "driven").0);
    assert!(r.contains("<h1>The Check Did Not Pass</h1>"));
    assert!(!r.contains("Checking Your Browser") && !r.contains("before the page opens"));
    let mut own = settings(CHALLENGE_TYPE_JS);
    own.custom_js_challenge_html = "<body><h1>Ours</h1>{{WAFIO_INJECT}}</body>".into();
    assert!(body(&pass(&own, &scored(), ip, "driven").0).contains("<h1>Ours</h1>"));
}
