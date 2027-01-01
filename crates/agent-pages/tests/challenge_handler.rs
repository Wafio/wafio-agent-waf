//! The verify endpoint and the gate of an agent without an engine: its check asks for the
//! proof of work, and any press passes.

mod common;

use common::*;
use wafio_agent_pages::browser_check::worker_response;
use wafio_agent_pages::challenge::*;
use wafio_agent_pages::challenge_handler::*;
use wafio_agent_pages::goodbot::VerifiedBotChecker;

struct OkCaptcha;
impl CaptchaVerifier for OkCaptcha {
    fn submit_form(&self, url: &str, body: &[u8]) -> Option<Vec<u8>> {
        assert_eq!(url, TURNSTILE_VERIFY_URL);
        assert_eq!(body, b"remoteip=1.2.3.4&response=tok+1&secret=s%26k");
        Some(br#"{"Success":true}"#.to_vec())
    }
}

fn post_body(body: &str) -> ChallengeRequest<'_> {
    ChallengeRequest {
        submitted_body: body.as_bytes(),
        path: b"/_wafio/challenge/verify",
        ..Default::default()
    }
}

#[test]
fn a_solved_page_gets_a_cookie_and_goes_back() {
    for t in [CHALLENGE_TYPE_JS, CHALLENGE_TYPE_ADAPTIVE] {
        let c = challenge_settings(t);
        let page = served(&c);
        assert!(!has_button(&page), "{t}: no button");
        assert_eq!(page_field(&page, "redirect").as_deref(), Some("/page?x=1"));
        // Behind two proxies the first item of the header is the visitor's own scheme.
        let https = ChallengeRequest {
            x_forwarded_proto: b"HTTPS, http",
            ..browser()
        };
        let r = answer_from(&c, &page, "", &https, IP);
        assert_eq!(r.status, 302, "{t}");
        assert_eq!(
            r.headers,
            vec![
                ("X-Robots-Tag", b"noindex".to_vec()),
                ("X-WAFio-Mitigated", b"challenge".to_vec()),
                ("Location", b"/next".to_vec()),
                ("Cache-Control", b"no-store".to_vec())
            ]
        );
        let cookie = String::from_utf8(r.set_cookie.clone().unwrap()).unwrap();
        assert!(
            cookie.starts_with("_wafio_ch2=")
                && cookie.ends_with("; path=/; HttpOnly; secure; SameSite=Lax"),
            "{cookie}"
        );
        let report = r.check.clone().unwrap();
        let issued = report.cookie.unwrap();
        assert!(issued.new && !issued.lower && !report.refused && !report.would_refuse);
        // The cookie passes the gate.
        let val = cookie_value(&r);
        let next = ChallengeRequest {
            challenge_cookie: val.as_bytes(),
            ..browser()
        };
        assert!(
            challenge_if_required(&next, Some(&c), IP, ChallengeReason::BotGate, None, NOW)
                .is_none()
        );
    }
}

#[test]
fn the_type_with_a_button_shows_it_in_place_of_the_puzzle() {
    let c = challenge_settings(CHALLENGE_TYPE_CLICK_PUZZLE);
    let page = served(&c);
    assert!(has_button(&page) && !page.contains(r#"name="clicked""#));
    assert!(has_cookie(&answer(&c, &page, "")));
}

/// Every answer without the work of a served page gets a new page and no cookie.
#[test]
fn workless_and_forged_tokens_do_not_pass() {
    let c = challenge_settings(CHALLENGE_TYPE_JS);
    let page = served(&c);
    let (token, solution) = solve(&page);
    let nonce = String::from_utf8(issue_challenge_nonce(SECRET, NOW).unwrap()).unwrap();
    let cookie = String::from_utf8(issue_challenge_cookie(SECRET, b"", NOW)).unwrap();
    let suffixed = format!("{token}|x");
    for (name, token, solution) in [
        ("no solution", token.as_str(), ""),
        ("wrong solution", &token, &wrong_solution(&page)),
        ("token|x", &suffixed, &solution),
        ("a nonce", &nonce, &solution),
        ("a cookie", &cookie, &solution),
        ("junk on the slow way", "s1:junk", ""),
        ("nothing", "", ""),
    ] {
        let r = post(
            &c,
            &[("token", token), ("solution", solution), ("redirect", "/")],
        );
        assert!(!has_cookie(&r) && r.check.is_none(), "{name}");
        assert!(r.status == 200 && is_check_page(&r), "{name}: a new page");
    }
    // Once taken, the token is spent.
    assert!(has_cookie(&answer(&c, &page, "")));
    assert!(!has_cookie(&answer(&c, &page, "")), "replayed");
}

#[test]
fn verify_disabled_bad_body_turnstile_and_simulation() {
    let r = process_verify_request(&post_body(""), None, b"", &NoCaptcha, NOW);
    assert_eq!((r.status, body(&r).as_str()), (404, "not found"));
    let r = process_verify_request(
        &post_body("a=%zz"),
        Some(&challenge_settings(CHALLENGE_TYPE_JS)),
        b"",
        &NoCaptcha,
        NOW,
    );
    assert_eq!((r.status, body(&r).as_str()), (400, "bad request"));
    let mut t = challenge_settings(CHALLENGE_TYPE_TURNSTILE);
    t.secret_key = "s&k".into();
    let b = form(&[("token", "tok 1"), ("redirect", "//evil")]);
    let r = process_verify_request(&post_body(&b), Some(&t), b"1.2.3.4", &OkCaptcha, NOW);
    assert_eq!(r.status, 302);
    assert!(r.headers.contains(&("Location", b"/".to_vec())));
    t.simulation = true;
    let r = process_verify_request(&post_body(&b), Some(&t), b"1.2.3.4", &OkCaptcha, NOW);
    assert!(r.status == 200 && body(&r).contains("Simulation Mode") && r.set_cookie.is_none());
    let r = process_verify_request(&post_body(&b), Some(&t), b"1.2.3.4", &NoCaptcha, NOW);
    assert!(body(&r).contains("cf-turnstile"));
}

#[test]
fn the_answer_has_room_up_to_its_limit() {
    let c = challenge_settings(CHALLENGE_TYPE_JS);
    let long = "a".repeat(24 << 10);
    assert!(has_cookie(&answer(&c, &served(&c), &long)));
    let r = answer(&c, &served(&c), &(long + "a"));
    assert_eq!((r.status, body(&r).as_str()), (413, "payload too large"));
}

#[test]
fn gate_skips_and_serves() {
    let mut c = challenge_settings(CHALLENGE_TYPE_JS);
    finalize_challenge_settings(&mut c);
    let browser = ChallengeRequest {
        path: b"/page",
        request_target: b"/page?x=1",
        user_agent: b"Mozilla/5.0 Chrome/120",
        accept: b"text/html",
        accept_language: b"en",
        sec_fetch_mode: b"navigate",
        ..Default::default()
    };
    let r = challenge_if_required(
        &browser,
        Some(&c),
        b"8.8.8.8",
        ChallengeReason::BotGate,
        None,
        NOW,
    )
    .expect("challenge");
    assert_eq!(
        r.headers.last().unwrap(),
        &("X-WAFio-Mitigated", b"challenge".to_vec())
    );
    assert!(body(&r).contains("/page?x=1"));
    for skip in [
        ChallengeRequest {
            path: b"/app.js",
            ..browser
        },
        ChallengeRequest {
            path: b"/_wafio/x",
            ..browser
        },
        ChallengeRequest {
            accept: b"application/json",
            ..browser
        },
        ChallengeRequest {
            x_requested_with: b"xmlhttprequest",
            ..browser
        },
        ChallengeRequest {
            local_socket_client: true,
            ..browser
        },
        ChallengeRequest {
            user_agent: b"Googlebot/2.1",
            ..browser
        },
    ] {
        assert!(
            challenge_if_required(
                &skip,
                Some(&c),
                b"8.8.8.8",
                ChallengeReason::BotGate,
                None,
                NOW
            )
            .is_none()
        );
    }
    let local_off = ChallengeSettings {
        allow_local_ips: Some(false),
        ..c.clone()
    };
    assert!(
        challenge_if_required(
            &ChallengeRequest {
                local_socket_client: true,
                ..browser
            },
            Some(&local_off),
            b"",
            ChallengeReason::BotGate,
            None,
            NOW
        )
        .is_some()
    );
    let cookie = issue_challenge_cookie(SECRET, b"", NOW);
    let with_cookie = ChallengeRequest {
        challenge_cookie: &cookie,
        ..browser
    };
    assert!(
        challenge_if_required(
            &with_cookie,
            Some(&c),
            b"8.8.8.8",
            ChallengeReason::BotGate,
            None,
            NOW
        )
        .is_none()
    );
    // A forced challenge lets the same valid cookie pass too (tests/challenge_force.rs).
    assert!(
        challenge_if_required(
            &with_cookie,
            Some(&c),
            b"8.8.8.8",
            ChallengeReason::IpReputation,
            None,
            NOW
        )
        .is_none()
    );
    let gb = VerifiedBotChecker::new();
    gb.load_ranges_from_cidrs(&["8.8.8.0/24"]);
    assert!(
        challenge_if_required(
            &browser,
            Some(&c),
            b"8.8.8.8",
            ChallengeReason::BotGate,
            Some(&gb),
            NOW
        )
        .is_none()
    );
    let on_bot = ChallengeSettings {
        trigger: "on_bot_detect".into(),
        ..c.clone()
    };
    assert!(
        challenge_if_required(
            &browser,
            Some(&on_bot),
            b"8.8.8.8",
            ChallengeReason::BotGate,
            None,
            NOW
        )
        .is_none()
    );
    assert!(looks_automated(&ChallengeRequest {
        sec_fetch_mode: b"",
        ..browser
    }));
    assert!(looks_automated(&ChallengeRequest {
        user_agent: b"curl/8",
        ..browser
    }));
}

/// A challenge a custom rule asks for skips only the on_bot_detect trigger; every other exemption
/// of the bot gate still holds.
#[test]
fn rule_challenge_skips_only_the_trigger() {
    let browser = ChallengeRequest {
        path: b"/page",
        request_target: b"/page",
        user_agent: b"Mozilla/5.0 Chrome/120",
        accept: b"text/html",
        accept_language: b"en",
        sec_fetch_mode: b"navigate",
        ..Default::default()
    };
    let settings = |trigger: &str| {
        let mut c = ChallengeSettings {
            trigger: trigger.into(),
            ..challenge_settings(CHALLENGE_TYPE_JS)
        };
        finalize_challenge_settings(&mut c);
        c
    };
    let ask = |req: &ChallengeRequest,
               cfg: &ChallengeSettings,
               reason: ChallengeReason,
               good_bots: Option<&VerifiedBotChecker>| {
        challenge_if_required(req, Some(cfg), b"8.8.8.8", reason, good_bots, NOW).is_some()
    };
    let (gate, rule, iprep) = (
        ChallengeReason::BotGate,
        ChallengeReason::CustomRule,
        ChallengeReason::IpReputation,
    );

    // on_bot_detect: a real browser is challenged by a rule, and only by a rule or a reputation hit.
    let on_bot = settings("on_bot_detect");
    assert!(!looks_automated(&browser));
    assert!(!ask(&browser, &on_bot, gate, None));
    assert!(ask(&browser, &on_bot, rule, None));
    assert!(ask(&browser, &on_bot, iprep, None));

    // trigger always: the gate and a rule behave the same.
    let always = settings("always");
    assert!(ask(&browser, &always, gate, None));
    assert!(ask(&browser, &always, rule, None));

    // Challenge off for the app: nothing to serve, whatever the reason.
    let off = ChallengeSettings {
        enabled: false,
        ..on_bot.clone()
    };
    assert!(!ask(&browser, &off, rule, None));
    assert!(challenge_if_required(&browser, None, b"8.8.8.8", rule, None, NOW).is_none());

    // Clients that cannot solve the page.
    for skip in [
        ChallengeRequest {
            accept: b"application/json",
            ..browser
        },
        ChallengeRequest {
            x_requested_with: b"xmlhttprequest",
            ..browser
        },
        ChallengeRequest {
            path: b"/app.js",
            ..browser
        },
        ChallengeRequest {
            path: b"/_wafio/x",
            ..browser
        },
    ] {
        assert!(!ask(&skip, &on_bot, rule, None));
    }

    // Local clients: exempt by default, challenged when allow_local_ips is off.
    let local = ChallengeRequest {
        local_socket_client: true,
        ..browser
    };
    assert!(!ask(&local, &on_bot, rule, None));
    let local_off = ChallengeSettings {
        allow_local_ips: Some(false),
        ..on_bot.clone()
    };
    assert!(ask(&local, &local_off, rule, None));

    // Good bots stay exempt for a rule, by user agent and by verified address; not for a reputation hit.
    let googlebot = ChallengeRequest {
        user_agent: b"Googlebot/2.1",
        ..browser
    };
    assert!(!ask(&googlebot, &always, rule, None));
    assert!(ask(&googlebot, &always, iprep, None));
    let verified = VerifiedBotChecker::new();
    verified.load_ranges_from_cidrs(&["8.8.8.0/24"]);
    assert!(!ask(&browser, &on_bot, rule, Some(&verified)));
    assert!(ask(&browser, &on_bot, iprep, Some(&verified)));

    // A valid cookie passes; simulation mode ignores it and always shows the page.
    let cookie = issue_challenge_cookie(SECRET, b"", NOW);
    let solved = ChallengeRequest {
        challenge_cookie: &cookie,
        ..browser
    };
    assert!(!ask(&solved, &on_bot, rule, None));
    let simulation = ChallengeSettings {
        simulation: true,
        ..on_bot
    };
    assert!(ask(&solved, &simulation, rule, None));
}

#[test]
fn ip_rep_block_page_formats() {
    let r = respond_ip_reputation_block(None, b"1.2.3.4");
    assert!(r.status == 403 && body(&r).contains("FireHOL"));
    let c = ChallengeSettings {
        ip_rep_block_format: "json".into(),
        ..Default::default()
    };
    assert!(
        body(&respond_ip_reputation_block(Some(&c), b"<ip>")).contains(r#""ip": "\u003cip\u003e""#)
    );
    let c = ChallengeSettings {
        custom_ip_rep_block_html: "IP {{WAFIO_IP}}".into(),
        ..Default::default()
    };
    assert_eq!(
        body(&respond_ip_reputation_block(Some(&c), b"<ip>")),
        "IP <ip>"
    );
}

#[test]
fn set_cookie_layout() {
    assert_eq!(
        challenge_set_cookie(b"v", 3600, true),
        b"_wafio_ch2=v; max-age=3600; path=/; HttpOnly; secure; SameSite=Lax"
    );
    assert_eq!(
        challenge_set_cookie(b"v", 0, false),
        b"_wafio_ch2=v; path=/; HttpOnly; SameSite=Lax"
    );
    assert_eq!(
        challenge_set_cookie(b"v", -5, false),
        b"_wafio_ch2=v; max-age=0; path=/; HttpOnly; SameSite=Lax"
    );
    assert!(captcha_success(br#"{"success":true}"#));
    assert!(!captcha_success(br#"{"success":"true"}"#));
    assert!(!captcha_success(b"[]"));
}

fn marked(r: &PageResponse) -> bool {
    [
        ("X-Robots-Tag", "noindex"),
        ("X-WAFio-Mitigated", "challenge"),
    ]
    .iter()
    .all(|&(name, value)| r.headers.contains(&(name, value.as_bytes().to_vec())))
}

/// The page the gate serves a browser for a challenge of type `t`.
fn page_of(t: &str) -> PageResponse {
    let mut c = challenge_settings(t);
    c.apply_defaults();
    challenge_if_required(
        &browser(),
        Some(&c),
        b"8.8.8.8",
        ChallengeReason::BotGate,
        None,
        NOW,
    )
    .expect("challenge")
}

const TYPES: [&str; 5] = [
    CHALLENGE_TYPE_JS,
    CHALLENGE_TYPE_ADAPTIVE,
    CHALLENGE_TYPE_CLICK_PUZZLE,
    CHALLENGE_TYPE_TURNSTILE,
    CHALLENGE_TYPE_HCAPTCHA,
];

#[test]
fn every_challenge_answer_is_noindex_and_mitigated() {
    for t in TYPES {
        assert!(marked(&page_of(t)), "{t}: page");
        let c = challenge_settings(t);
        assert!(marked(&post(&c, &[("redirect", "/")])), "{t}: wrong answer");
    }
    let c = challenge_settings(CHALLENGE_TYPE_JS);
    let cookie = answer(&c, &served(&c), "");
    assert!(cookie.status == 302 && marked(&cookie));
    let simulation = ChallengeSettings {
        simulation: true,
        ..c.clone()
    };
    let page = served(&simulation);
    let passed = answer(&simulation, &page, "");
    assert!(passed.status == 200 && marked(&passed) && passed.set_cookie.is_none());
    assert!(body(&passed).contains("Simulation Mode"));
    assert!(
        !has_cookie(&answer(&c, &page, "")),
        "spent while simulating"
    );
    let bad = post_raw(&c, "", b"a=%zz");
    assert!(bad.status == 400 && marked(&bad));
    let large = post_raw(&c, "", &[b'a'; MAX_VERIFY_BODY_BYTES + 1]);
    assert!(large.status == 413 && marked(&large));
}

#[test]
fn the_way_back_is_escaped_once_and_the_footer_can_be_read() {
    let c = challenge_settings(CHALLENGE_TYPE_JS);
    let req = ChallengeRequest {
        request_target: b"/page?a=1&b=\"2\"",
        ..browser()
    };
    let page = served_to(&c, &req, IP);
    assert!(
        page.contains(r#"name="redirect" value="/page?a=1&amp;b=&#34;2&#34;""#),
        "{page}"
    );
    for t in TYPES {
        assert!(
            !body(&page_of(t)).contains("#2a2a4a"),
            "{t}: dark text on the dark page"
        );
    }
}

#[test]
fn the_pages_have_the_status_the_project_chose() {
    for (stored, want) in [(0, 200), (200, 200), (403, 403)] {
        for t in TYPES {
            let mut c = ChallengeSettings {
                page_status: stored,
                ..challenge_settings(t)
            };
            c.apply_defaults();
            let page = challenge_if_required(
                &browser(),
                Some(&c),
                IP,
                ChallengeReason::BotGate,
                None,
                NOW,
            )
            .unwrap();
            assert_eq!(page.status, want, "{t} {stored}: page");
            assert_eq!(post(&c, &[]).status, want, "{t} {stored}: the next one");
        }
    }
}

#[test]
fn the_worker_script_is_served_on_its_own() {
    let c = challenge_settings(CHALLENGE_TYPE_JS);
    let r = worker_response(b"GET", b"/_wafio/challenge/worker.js", b"", Some(&c)).unwrap();
    assert_eq!(r.content_type, Some("text/javascript; charset=utf-8"));
    assert!(body(&r).starts_with("function wafioCheck("));
    let off = ChallengeSettings {
        enabled: false,
        ..c.clone()
    };
    for (method, path, cfg) in [
        (&b"POST"[..], &b"/_wafio/challenge/worker.js"[..], Some(&c)),
        (b"GET", b"/_wafio/challenge/worker.js.map", Some(&c)),
        (b"GET", b"/_wafio/challenge/worker.js", Some(&off)),
        (b"GET", b"/_wafio/challenge/worker.js", None),
    ] {
        assert!(worker_response(method, path, b"", cfg).is_none());
    }
}

#[test]
fn the_page_names_its_request() {
    let c = challenge_settings(CHALLENGE_TYPE_JS);
    let req = ChallengeRequest {
        request_id: b"r-<1>",
        ..browser()
    };
    let page = served_to(&c, &req, IP);
    assert!(page.contains("Request ID</span>: r-&lt;1&gt;</p>"));
    assert!(!served(&c).contains("Request ID"), "none without one");
}

#[test]
fn no_page_loads_anything_from_wafio_cloud() {
    let pages = include_str!("../src/templates.rs");
    let loaded = pages.replace(r#"href="https://wafio.cloud""#, "");
    assert!(!loaded.contains("wafio.cloud"));
}

/// Without JavaScript or cookies no challenge can be passed: every page says so, and the pages that
/// send their answer by themselves stop after three rounds in a minute. What the script then does is
/// a browser's to show.
#[test]
fn every_challenge_page_says_what_is_missing() {
    let says = |page: &str, name: &str| {
        assert!(page.contains("<noscript>"), "{name}: no JavaScript");
        assert!(page.contains("wafioCookies()"), "{name}: no cookies");
        assert!(page.contains(r#"id="wafio-stop""#), "{name}: the message");
    };
    for t in TYPES {
        let page = body(&page_of(t));
        says(&page, t);
        // A page of the customer's own may show every `div`.
        assert!(
            page.contains("#wafio-stop[hidden]{display:none!important}"),
            "{t}"
        );
        assert!(page.contains(r#"id="wafio-late""#), "{t}: scripts blocked");
        // A provider's page counts its rounds when the widget answers.
        if [CHALLENGE_TYPE_TURNSTILE, CHALLENGE_TYPE_HCAPTCHA].contains(&t) {
            assert!(page.contains("wafioRound()"), "{t}");
            continue;
        }
        let script = page
            .find("window.wafioRan=true")
            .expect("the script says it ran");
        let after = page
            .find("if(!window.wafioRan")
            .expect("and is asked after it");
        assert!(
            page[script..after].contains("</script>"),
            "{t}: in a script of its own"
        );
    }
    // A page that sends itself counts its rounds, the first one with a button too.
    for t in [CHALLENGE_TYPE_JS, CHALLENGE_TYPE_CLICK_PUZZLE] {
        assert!(body(&page_of(t)).contains(r#"data-round="1""#), "{t}");
    }
    // A page of the customer's own keeps what it holds and gets the same with the widget.
    let mut own = challenge_settings(CHALLENGE_TYPE_JS);
    own.custom_js_challenge_html = "<html><body><h1>Ours</h1>{{WAFIO_INJECT}}</body></html>".into();
    let page = served(&own);
    assert!(page.starts_with("<html><body><h1>Ours</h1>"));
    says(&page, "own page");
}

/// Browsers send Client Hints and fetch metadata over HTTPS only, so on a visit known to be plain
/// HTTP their absence says nothing.
#[test]
fn a_browser_over_plain_http_is_not_taken_for_a_program() {
    let browser = ChallengeRequest {
        user_agent: b"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36",
        accept_language: b"en-US",
        ..Default::default()
    };
    assert!(looks_automated(&browser), "the scheme is not known");
    let plain = ChallengeRequest {
        plain_http: true,
        ..browser
    };
    assert!(!looks_automated(&plain));
    // The other signs hold over plain HTTP too.
    assert!(looks_automated(&ChallengeRequest {
        user_agent: b"curl/8",
        ..plain
    }));
    assert!(looks_automated(&ChallengeRequest {
        accept_language: b"",
        ..plain
    }));
}
