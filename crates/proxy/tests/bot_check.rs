//! The bot score and the browser check together: the check in place of a page, the request that
//! cannot show it, and what its verdict leads to. The engine that judges is process-wide, so this
//! is a test binary of its own.

mod common;

use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use wafio_agent_io::ip_jail::JailTracker;
use wafio_agent_io::ip_jail_guard::{JAIL_EXEMPT_FORWARDED, jail_exemption_count};
use wafio_agent_pages::challenge::check_pow_solution;
use wafio_engine_fake::{BOT_CHECK_MARKER, BOT_PAGE_MARKER, BOT_SURE_MARKER, FakeBotModel};
use wafio_engine_rules::{CustomGuiRule, RuleCondition};
use wafio_proxy::{AppAnalysisSetup, DecisionEvent, SiemEvent, SiemEventSender};

const VISITOR: &str = "203.0.113.9";
const UA: &str = "Mozilla/5.0 (X11; Linux x86_64) Chrome/159.0";
const BLOCKS: &str = r#","bot_block":true"#;
const ON_DETECT: &str = r#"{"challenge":{"enabled":true,"type":"js_challenge","trigger":"on_bot_detect","secret_key":"0123456789abcdef0123456789abcdef"}}"#;

/// An app that refuses by the score and challenges on detection, in front of an application that
/// answers `/json` with JSON and every other path with a page.
async fn checked() -> (Harness, SocketAddr, Arc<FakeBotModel>, TestUpstream) {
    served(analysis_setup(ON_DETECT)).await
}

/// [`checked`] with the rules `analysis`.
async fn served(
    analysis: Arc<AppAnalysisSetup>,
) -> (Harness, SocketAddr, Arc<FakeBotModel>, TestUpstream) {
    served_as(analysis, "block", BLOCKS).await
}

/// [`served`] for an app of the mode `mode`, with `switches` in its proxy settings.
async fn served_as(
    analysis: Arc<AppAnalysisSetup>,
    mode: &str,
    switches: &str,
) -> (Harness, SocketAddr, Arc<FakeBotModel>, TestUpstream) {
    wafio_engine_fake::install();
    let up = raw_upstream(|seen| {
        let (kind, body): (&str, &str) = if seen.line.contains("/json") {
            ("application/json", "{}")
        } else {
            ("text/html", "<p>secret</p>")
        };
        let reply = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        (reply.into_bytes(), false)
    })
    .await;
    let mut a = app("bot", free_port(), &format!("http://{}", up.addr));
    a.mode = mode.into();
    a.proxy_config =
        format!(r#"{{"trust_forwarded":true,"trusted_proxies":["127.0.0.1"]{switches}}}"#)
            .into_bytes();
    a.analysis = analysis;
    let model = Arc::new(FakeBotModel::default());
    let injected = model.clone();
    let (harness, addr) = Harness::serve_with(vec![a], |o| o.bot_model = Some(injected));
    (harness, addr, model, up)
}

fn request(method: &str, path: &str, headers: &str, body: &str) -> Vec<u8> {
    format!(
        "{method} {path} HTTP/1.1\r\nHost: app.test\r\nX-Forwarded-For: {VISITOR}\r\nUser-Agent: {UA}\r\n{headers}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn get(path: &str, accept: &str, marker: &str) -> Vec<u8> {
    let headers = format!("Accept: {accept}\r\nX-Test: {marker}\r\n");
    request("GET", path, &headers, "")
}

async fn event_of(harness: &Harness) -> DecisionEvent {
    settle().await;
    harness.last_event()
}

fn is_check(reply: &ReplyParts) -> bool {
    reply.text().contains("/_wafio/challenge/verify")
}

/// The value of `name="..."` that follows `after` on the page.
fn value<'a>(page: &'a str, after: &str, name: &str) -> &'a str {
    let rest = &page[page.find(after).expect(after)..];
    let rest = &rest[rest.find(name).expect(name) + name.len()..];
    &rest[..rest.find('"').unwrap()]
}

/// The answer of the check page `page`, with the proof of work it asks for.
fn solved(page: &str, answer: &str) -> Vec<u8> {
    let token = value(page, r#"name="token""#, r#"value=""#);
    let salt = value(page, "data-salt", "=\"");
    let bits = value(page, "data-bits", "=\"").parse().unwrap();
    let solution = (0..)
        .find(|&n| check_pow_solution(salt.as_bytes(), n, bits))
        .unwrap();
    let form = format!("token={token}&solution={solution}&answer={answer}&redirect=%2F");
    let headers = "Content-Type: application/x-www-form-urlencoded\r\n";
    request("POST", "/_wafio/challenge/verify", headers, &form)
}

fn signs(e: &DecisionEvent) -> Vec<String> {
    s(&e.bot_signs).split(',').map(str::to_string).collect()
}

#[tokio::test]
async fn the_check_takes_the_place_of_a_page_the_request_did_not_name() {
    let (harness, addr, model, up) = checked().await;
    // The score asks for the check at once, or only once the application has answered with a page.
    for marker in [BOT_CHECK_MARKER, BOT_PAGE_MARKER] {
        let before = up.seen.lock().unwrap().len();
        let reply = one(addr, &get("/page", "*/*", marker)).await;
        assert!(is_check(&reply), "{marker}: {}", reply.text());
        assert!(!reply.text().contains("secret"), "{marker}");
        assert_eq!(up.seen.lock().unwrap().len(), before + 1, "{marker}");
        let e = event_of(&harness).await;
        assert_eq!((s(&e.action), e.bot_score), ("challenge", 50), "{marker}");
        assert_eq!(s(&e.analyze_method), "challenge_gate", "{marker}");
        assert_eq!(
            s(&e.request_id),
            reply.header("X-WAFio-Request-Id").unwrap()
        );
        let last = model.calls().pop().unwrap();
        assert_eq!(last.answer.unwrap().status, Some(200), "{marker}");
    }
    // An answer that is no page goes through.
    let reply = one(addr, &get("/json", "*/*", BOT_CHECK_MARKER)).await;
    assert_eq!((reply.status, reply.text().as_str()), (200, "{}"));
    assert_eq!(s(&event_of(&harness).await.action), "allow");
}

#[tokio::test]
async fn a_request_that_cannot_show_the_check_passes_and_is_recorded() {
    let (harness, addr, _, _up) = checked().await;
    let marked = format!("X-Test: {BOT_CHECK_MARKER}\r\n");
    let script = format!("{marked}X-Requested-With: XMLHttpRequest\r\n");
    let form = format!("{marked}Content-Type: application/x-www-form-urlencoded\r\n");
    for raw in [
        request("GET", "/page", &script, ""),
        request("POST", "/page", &form, "q=1"),
    ] {
        assert_eq!(one(addr, &raw).await.status, 200);
        let e = event_of(&harness).await;
        assert_eq!((s(&e.action), e.bot_score), ("allow", 50));
        assert!(signs(&e).contains(&"check.not_shown".to_string()), "{e:?}");
    }
}

#[tokio::test]
async fn the_verdict_of_the_check_is_recorded_and_a_cookie_counted() {
    let (harness, addr, model, _up) = checked().await;
    let page = get("/page", "text/html", BOT_CHECK_MARKER);

    let shown = one(addr, &page).await;
    let refused = one(addr, &solved(&shown.text(), "driven")).await;
    assert!(refused.header("set-cookie").is_none());
    let e = event_of(&harness).await;
    assert_eq!((s(&e.action), s(&e.analyze_method)), ("block", "bot"));
    assert_eq!(signs(&e), ["check.driven", "check.refused"]);
    assert_eq!(e.categories, [b"Bot".to_vec()]);
    let id = refused.header("X-WAFio-Request-Id").unwrap();
    assert_eq!(s(&e.request_id), id);
    assert!(refused.text().contains(id), "{}", refused.text());
    assert!(model.new_cookies().is_empty());

    let shown = one(addr, &page).await;
    let passed = one(addr, &solved(&shown.text(), "clean")).await;
    let cookie = passed.header("set-cookie").expect("a cookie");
    let cookie = cookie.split(';').next().unwrap();
    let visitor: IpAddr = VISITOR.parse().unwrap();
    assert_eq!(model.new_cookies(), [("bot".to_string(), visitor)]);

    let headers =
        format!("Accept: text/html\r\nX-Test: {BOT_CHECK_MARKER}\r\nCookie: {cookie}\r\n");
    let reply = one(addr, &request("GET", "/page", &headers, "")).await;
    assert!(reply.text().contains("secret"), "{}", reply.text());
    let e = event_of(&harness).await;
    assert!(signs(&e).contains(&"ok.challenge".to_string()), "{e:?}");
    assert!(model.calls().pop().unwrap().cookie_id.is_some());
}

/// The gate and then a rule of the path both ask the check about the same request.
#[tokio::test]
async fn a_request_asked_about_twice_uses_one_page_of_a_cookie_of_lower_worth() {
    let always = ON_DETECT.replace("on_bot_detect", "always");
    let mut setup = wafio_proxy::testing::analysis_setup(always.as_bytes());
    setup.analyze.custom_gui_rules = vec![CustomGuiRule {
        id: "r1".into(),
        enabled: true,
        action: "challenge".into(),
        conditions: vec![RuleCondition {
            field: "path".into(),
            operator: "starts_with".into(),
            value: "/rule".into(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    let (_harness, addr, _, _up) = served(Arc::new(setup)).await;
    let shown = one(addr, &get("/page", "text/html", "none")).await;
    let passed = one(addr, &solved(&shown.text(), "maybedriven")).await;
    let cookie = passed.header("set-cookie").expect("a cookie");
    let cookie = cookie.split(';').next().unwrap();
    let headers = format!("Accept: text/html\r\nCookie: {cookie}\r\n");
    // Good for 100 pages: more than half of them on a path the check is asked twice about.
    for page in 1..=60 {
        let reply = one(addr, &request("GET", "/rule", &headers, "")).await;
        assert!(!is_check(&reply), "page {page}");
    }
}

const EXEMPT: &str =
    r#","bot_exempt":[{"network":"203.0.113.0/24","until":"2099-01-01T00:00:00Z"}]"#;

/// While the app only monitors, and for an exempted address, the check goes by what it went by
/// without the score, and only records its verdict.
#[tokio::test]
async fn the_score_only_records_for_a_monitoring_app_and_an_exempted_address() {
    for (mode, trigger, switches) in [
        ("monitor", "on_bot_detect", ""),
        ("monitor", "on_bot_detect", EXEMPT),
        ("block", "every_visitor", EXEMPT),
    ] {
        let switches = format!("{BLOCKS}{switches}");
        let rules = analysis_setup(&ON_DETECT.replace("on_bot_detect", trigger));
        let (harness, addr, _, _up) = served_as(rules, mode, &switches).await;
        if trigger == "on_bot_detect" {
            // A browser by its headers: the score alone would ask for the check.
            let headers = format!(
                "Accept: text/html\r\nAccept-Language: en\r\nX-Forwarded-Proto: http\r\nX-Test: {BOT_CHECK_MARKER}\r\n"
            );
            let reply = one(addr, &request("GET", "/page", &headers, "")).await;
            assert!(reply.text().contains("secret"), "{}", reply.text());
        }
        // A client the headers give away is shown the check, and no answer to it is refused.
        let shown = one(addr, &get("/page", "text/html", "none")).await;
        assert!(is_check(&shown), "{mode}: {}", shown.text());
        one(addr, &solved(&shown.text(), "driven")).await;
        let e = event_of(&harness).await;
        assert_eq!(s(&e.action), "allow", "{mode} {trigger}");
        assert_eq!(signs(&e), ["check.driven"], "{mode} {trigger}");
    }
}

/// A good bot proven by its header, whose entry skips the check, passes the check of every
/// visitor.
#[tokio::test]
async fn a_proven_good_bot_that_skips_the_check_is_not_shown_it() {
    let mut rules = ON_DETECT.replace("on_bot_detect", "every_visitor");
    rules.pop();
    rules += &format!(
        r#","bot_protection":{{"good_bots":[{}]}}}}"#,
        UNSCORED_PROBE.replace(r#"["score"]"#, r#"["challenge"]"#)
    );
    let (_harness, addr, _, _up) = served(analysis_setup(&rules)).await;
    for (token, passes) in [(UNSCORED_SECRET, true), ("other", false)] {
        let headers =
            format!("Accept: text/html\r\nX-Forwarded-Proto: https\r\nX-Probe-Token: {token}\r\n");
        let reply = one(addr, &request("GET", "/page", &headers, "")).await;
        assert_eq!(!is_check(&reply), passes, "{token}");
    }
}

const UNSCORED_SECRET: &str = "test-secret-0123456789";
/// A good bot entry proven by the header `X-Probe-Token` that takes the score off.
const UNSCORED_PROBE: &str = r#"{"id":"p","name":"Probe","header":{"name":"X-Probe-Token","sha256":"b6ed1c46b1404bc04ff1427af659c69c8c7c6b1f0f77dc0bee2a1c890f42e195"},"skip":["score"]}"#;

/// An exempted address and a good bot proven free of the score pass "only on bot detection" in an
/// app that blocks. The check of every visitor, and an app without `bot_block`, ask them as
/// anybody.
#[tokio::test]
async fn on_bot_detection_an_exempted_address_and_a_proven_good_bot_pass() {
    let proven = format!(
        "Accept: text/html\r\nX-Forwarded-Proto: https\r\nX-Probe-Token: {UNSCORED_SECRET}\r\nX-Test: {BOT_CHECK_MARKER}\r\n"
    );
    let proven = proven.as_str();
    let plain = format!("Accept: text/html\r\nX-Test: {BOT_CHECK_MARKER}\r\n");
    let plain = plain.as_str();
    let exempt_blocks = format!("{BLOCKS}{EXEMPT}");
    let only_records = format!(r#","bot_block":false{EXEMPT}"#);
    for (trigger, switches, headers, passes) in [
        ("on_bot_detect", exempt_blocks.as_str(), plain, true),
        ("on_bot_detect", only_records.as_str(), plain, true),
        ("on_bot_detect", BLOCKS, proven, true),
        ("on_bot_detect", BLOCKS, plain, false),
        ("every_visitor", exempt_blocks.as_str(), plain, false),
        ("on_bot_detect", EXEMPT, plain, false),
        ("on_bot_detect", "", proven, false),
    ] {
        let mut rules = ON_DETECT.replace("on_bot_detect", trigger);
        rules.pop();
        rules += &format!(r#","bot_protection":{{"good_bots":[{UNSCORED_PROBE}]}}}}"#);
        let (_harness, addr, _, _up) = served_as(analysis_setup(&rules), "block", switches).await;
        // No browser by its headers, and marked for the score to ask.
        let reply = one(addr, &request("GET", "/page", headers, "")).await;
        let case = format!("{trigger} {switches} {headers}");
        assert_eq!(!is_check(&reply), passes, "{case}");
        assert_eq!(reply.text().contains("secret"), passes, "{case}");
    }
}

#[tokio::test]
async fn a_cookie_renewed_for_another_browser_is_not_counted_as_new() {
    let (_harness, addr, model, _up) = checked().await;
    let shown = one(addr, &get("/page", "text/html", BOT_CHECK_MARKER)).await;
    let passed = one(addr, &solved(&shown.text(), "clean")).await;
    let cookie = passed.header("set-cookie").expect("a cookie");
    let cookie = cookie.split(';').next().unwrap();
    let other = |raw: Vec<u8>| {
        String::from_utf8(raw)
            .unwrap()
            .replace(UA, "Mozilla/5.0 (X11; Linux x86_64) Chrome/160.0")
            .into_bytes()
    };
    let headers =
        format!("Accept: text/html\r\nX-Test: {BOT_CHECK_MARKER}\r\nCookie: {cookie}\r\n");
    let shown = one(addr, &other(request("GET", "/page", &headers, ""))).await;
    assert!(is_check(&shown), "{}", shown.text());
    let renewed = one(addr, &other(solved(&shown.text(), "clean"))).await;
    assert!(renewed.header("set-cookie").is_some());
    assert_eq!(model.new_cookies().len(), 1);
}

/// A good bot entry proven by the header `X-Probe-Token`, whose value the engine takes for an
/// attack.
const PROBE: &str = r#"{"bot_protection":{"good_bots":[{"id":"p","name":"Probe","header":{"name":"X-Probe-Token","sha256":"126f6b335281cd08ce8af3c3d5e95c6b76e17776ab70e7b3a67e2579705c62a5"},"skip":["rate_limits"]}]}}"#;
const PROBE_SECRET: &str = "wafio-test-xss-secret";

#[tokio::test]
async fn the_secret_header_of_a_good_bot_is_in_no_event() {
    wafio_engine_fake::install();
    let up = http_upstream().await;
    let mut a = app("bot", free_port(), &format!("http://{}", up.addr));
    a.proxy_config = br#"{"max_body_bytes":64}"#.to_vec();
    a.analysis = analysis_setup(PROBE);
    let (harness, addr) = Harness::serve(vec![a]);
    let headers = format!("X-Probe-Token: {PROBE_SECRET}\r\n");
    let long = "x".repeat(65);
    for (raw, status, detail) in [
        (request("GET", "/a", &headers, ""), 403, "a secret header"),
        (
            request("POST", "/a", &headers, &long),
            413,
            "max_body_bytes",
        ),
    ] {
        assert_eq!(one(addr, &raw).await.status, status);
        let e = event_of(&harness).await;
        assert_eq!(s(&e.match_detail), detail);
        assert_eq!(e.match_value, None, "{status}");
        let mut names = e.request_headers.keys();
        assert!(
            !e.request_headers.is_empty()
                && !names.any(|n| n.eq_ignore_ascii_case(b"x-probe-token")),
            "{status}"
        );
    }
}

#[derive(Default)]
struct Reported(Mutex<Vec<String>>);

impl SiemEventSender for Reported {
    fn send(&self, evt: &SiemEvent) -> Result<(), String> {
        self.0.lock().unwrap().push(evt.analyze_method.clone());
        Ok(())
    }
}

/// The jail counts the block of an engine, here as a client it leaves alone because a proxy names
/// it, and never one by the score.
#[tokio::test]
async fn a_refusal_by_the_score_is_reported_and_does_not_reach_the_jail() {
    let sink = Arc::new(Reported::default());
    let mut setup = wafio_proxy::testing::analysis_setup(b"{}");
    setup.siem = Some(sink.clone());
    let minute = Duration::from_secs(60);
    setup.jail = Some(Arc::new(JailTracker::new(1, minute, minute, 16, None)));
    let (_harness, addr, _, _up) = served(Arc::new(setup)).await;
    let jailed = || jail_exemption_count(JAIL_EXEMPT_FORWARDED);

    let marked = format!("X-Test: {BOT_SURE_MARKER}\r\n");
    assert_eq!(
        one(addr, &request("GET", "/a", &marked, "")).await.status,
        403
    );
    settle().await;
    assert_eq!(jailed(), 0);
    let attack = request("GET", "/a?q=wafio-test-sql", "", "");
    assert_eq!(one(addr, &attack).await.status, 403);
    settle().await;
    assert_eq!(jailed(), 1);
    assert_eq!(*sink.0.lock().unwrap(), ["bot", "semantic"]);
}

/// Passes the check as [`VISITOR`] and returns the cookie.
async fn passed(addr: SocketAddr) -> String {
    let shown = one(addr, &get("/page", "text/html", BOT_CHECK_MARKER)).await;
    let reply = one(addr, &solved(&shown.text(), "clean")).await;
    let cookie = reply.header("set-cookie").expect("a cookie");
    cookie.split(';').next().unwrap().to_string()
}

#[tokio::test]
async fn a_cookie_gets_its_second_network_from_the_first_request_the_check_looks_at() {
    let (harness, addr, _, _up) = checked().await;
    let cookie = passed(addr).await;
    for (network, marker, check, ok) in [
        // The score does not ask for the check, so nothing looks at the cookie to let it by.
        ("198.51.100.7", "none", false, true),
        ("192.0.2.5", BOT_CHECK_MARKER, false, true),
        ("198.51.100.7", BOT_CHECK_MARKER, true, false),
        ("192.0.2.5", BOT_CHECK_MARKER, false, true),
    ] {
        let headers = format!("Accept: text/html\r\nX-Test: {marker}\r\nCookie: {cookie}\r\n");
        let visit = String::from_utf8(request("GET", "/page", &headers, ""))
            .unwrap()
            .replace(VISITOR, network);
        let reply = one(addr, visit.as_bytes()).await;
        assert_eq!(is_check(&reply), check, "{network} {marker}");
        let e = event_of(&harness).await;
        let said = signs(&e).contains(&"ok.challenge".to_string());
        assert_eq!(said, ok, "{network} {marker}: {e:?}");
    }
}

/// A path that ends like a file is checked only once the application answers it with a page.
#[tokio::test]
async fn a_request_that_gets_the_check_is_not_recorded_as_holding_a_cookie() {
    let (harness, addr, _, _up) = checked().await;
    let cookie = passed(addr).await;
    let headers = format!("X-Test: {BOT_CHECK_MARKER}\r\nCookie: {cookie}\r\n");
    let other = String::from_utf8(request("GET", "/app.js", &headers, ""))
        .unwrap()
        .replace(UA, "Mozilla/5.0 (X11; Linux x86_64) Chrome/160.0");
    let reply = one(addr, other.as_bytes()).await;
    assert!(is_check(&reply), "{}", reply.text());
    let e = event_of(&harness).await;
    assert!(!signs(&e).contains(&"ok.challenge".to_string()), "{e:?}");
}
