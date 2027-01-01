//! The bot score of a request: what the app's switches make of it, what the model is told of the
//! request and its answer, what a login post came to, and what the event and the page carry.

#[path = "common/cache_site.rs"]
mod cache_site;
mod common;

use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use common::*;
use flate2::Compression;
use flate2::write::GzEncoder;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::mpsc;
use wafio_agent_pages::challenge::{CHALLENGE_COOKIE, issue_challenge_cookie};
use wafio_agent_pages::challenge_replay::DEFAULT_COOKIE_NETWORK_LIMIT;
use wafio_agent_pages::good_bots::{GoodBots, PublishedRanges};
use wafio_agent_pages::goodbot::VerifiedBotChecker;
use wafio_domain::ip_address::parse_ip_prefix;
use wafio_engine_api::{
    AnswerContent, BotAnswer, BotFacts, BotLevel, BotModel, BotScore, LoginResult,
};
use wafio_engine_fake::{
    BOT_CHECK_MARKER, BOT_HIDDEN_MARKER, BOT_PANIC_MARKER, BOT_RECORD_MARKER, BOT_SURE_MARKER,
    BotCall, FakeBotModel,
};
use wafio_engine_rules::GoodBotRanges;
use wafio_proxy::{
    AppSpec, CacheHost, CacheSpec, DecisionEvent, SiemEvent, SiemEventSender, StaticSpec,
};

const VISITOR: &str = "203.0.113.9";
const BLOCKS: &str = r#","bot_block":true"#;
/// The SHA-256 of [`SECRET`].
const SECRET_HASH: &str = "b6ed1c46b1404bc04ff1427af659c69c8c7c6b1f0f77dc0bee2a1c890f42e195";
const SECRET: &str = "test-secret-0123456789";

/// An app behind a trusted local proxy that names the visitor. `switches` is the rest of its
/// proxy settings.
fn scored_app(upstream: &str, switches: &str, mode: &str, rules: &str) -> AppSpec {
    let mut a = app("bot", free_port(), upstream);
    a.mode = mode.into();
    a.proxy_config =
        format!(r#"{{"trust_forwarded":true,"trusted_proxies":["127.0.0.1"]{switches}}}"#)
            .into_bytes();
    a.analysis = analysis_setup(rules);
    a
}

fn serve_scored(a: AppSpec, model: Arc<dyn BotModel>) -> (Harness, SocketAddr) {
    Harness::serve_with(vec![a], |o| o.bot_model = Some(model))
}

fn with_fake(a: AppSpec) -> (Harness, SocketAddr, Arc<FakeBotModel>) {
    let model = Arc::new(FakeBotModel::default());
    let (harness, addr) = serve_scored(a, model.clone());
    (harness, addr, model)
}

fn request(method: &str, path: &str, headers: &str, body: &str) -> Vec<u8> {
    format!(
        "{method} {path} HTTP/1.1\r\nHost: app.test\r\nX-Forwarded-For: {VISITOR}\r\n{headers}Content-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn marked(marker: &str) -> Vec<u8> {
    request("GET", "/a", &format!("X-Test: {marker}\r\n"), "")
}

fn upstream_url(up: &TestUpstream) -> String {
    format!("http://{}", up.addr)
}

async fn event_of(harness: &Harness) -> DecisionEvent {
    settle().await;
    harness.last_event()
}

#[tokio::test]
async fn the_switches_of_the_app_decide_what_a_score_does() {
    let up = http_upstream().await;
    let exempt = format!(
        r#"{BLOCKS},"bot_exempt":[{{"network":"203.0.113.0/24","until":"2099-01-01T00:00:00Z"}}]"#
    );
    for (switches, mode, marker, status, action) in [
        ("", "block", BOT_SURE_MARKER, 200, "allow"),
        (
            r#","bot_block":false"#,
            "block",
            BOT_SURE_MARKER,
            200,
            "allow",
        ),
        (BLOCKS, "block", BOT_SURE_MARKER, 403, "block"),
        (BLOCKS, "block", BOT_CHECK_MARKER, 200, "allow"),
        (BLOCKS, "monitor", BOT_SURE_MARKER, 200, "monitor"),
        (&exempt, "block", BOT_SURE_MARKER, 200, "allow"),
    ] {
        let (harness, addr, _) = with_fake(scored_app(&upstream_url(&up), switches, mode, "{}"));
        let reply = one(addr, &marked(marker)).await;
        let e = event_of(&harness).await;
        let case = format!("{switches} {mode} {marker}");
        assert_eq!((reply.status, s(&e.action)), (status, action), "{case}");
        let points = if marker == BOT_SURE_MARKER { 100 } else { 50 };
        assert_eq!(e.bot_score, points, "{case}");
        assert_eq!(s(&e.bot_signs), format!("test.marker:{points}"), "{case}");

        let id = reply.header("X-WAFio-Request-Id").unwrap_or_default();
        assert_eq!(s(&e.request_id), id, "{case}");
        if status == 403 {
            assert_eq!(
                (s(&e.analyze_method), s(&e.match_detail), e.score),
                ("bot", "bot_score", 100)
            );
            assert_eq!(e.categories, [b"Bot".to_vec()]);
            assert!(
                id.len() == 10 && id.bytes().all(|b| b.is_ascii_alphanumeric()),
                "{id}"
            );
            assert!(reply.text().contains(id), "{}", reply.text());
        } else {
            assert_eq!(id, "", "{case}");
        }
    }
}

#[tokio::test]
async fn a_sign_that_only_records_is_sent_with_no_points() {
    let up = http_upstream().await;
    let (harness, addr, _) = with_fake(scored_app(&upstream_url(&up), BLOCKS, "block", "{}"));
    assert_eq!(one(addr, &marked(BOT_RECORD_MARKER)).await.status, 200);
    let e = event_of(&harness).await;
    assert_eq!((e.bot_score, s(&e.bot_signs)), (0, "test.marker"));
}

const CHECK_SECRET: &str = "0123456789abcdef0123456789abcdef";

/// The check for every visitor.
fn checked() -> String {
    format!(
        r#"{{"challenge":{{"enabled":true,"type":"js_challenge","trigger":"always","allow_local_ips":false,"secret_key":"{CHECK_SECRET}"}}}}"#
    )
}

#[tokio::test]
async fn a_request_the_score_refuses_gets_the_block_page_and_not_the_check() {
    let up = http_upstream().await;
    for (mode, marker, action) in [
        ("block", BOT_SURE_MARKER, "block"),
        ("monitor", BOT_SURE_MARKER, "challenge"),
        ("block", BOT_CHECK_MARKER, "challenge"),
    ] {
        let app = scored_app(&upstream_url(&up), BLOCKS, mode, &checked());
        let (harness, addr, _) = with_fake(app);
        let headers = format!("Accept: text/html\r\nX-Test: {marker}\r\n");
        let reply = one(addr, &request("GET", "/a", &headers, "")).await;
        let e = event_of(&harness).await;
        let case = format!("{mode} {marker}");
        let shown = reply.header("x-wafio-mitigated") == Some("challenge");
        assert_eq!(
            (s(&e.action), shown),
            (action, action == "challenge"),
            "{case}"
        );
        let id = reply.header("X-WAFio-Request-Id").unwrap_or_default();
        assert!(id.len() == 10 && s(&e.request_id) == id, "{case}: {id:?}");
    }
}

#[tokio::test]
async fn a_valid_cookie_of_the_check_is_recorded_and_told_to_the_model() {
    let up = http_upstream().await;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    let cookie = issue_challenge_cookie(CHECK_SECRET, b"bot", now.as_secs() as i64);
    let headers = format!("Cookie: {CHALLENGE_COOKIE}={}\r\n", s(&cookie));
    // This cookie was made for no browser in particular: it holds for an app without the score,
    // and not for one with it, unless that one only monitors.
    for (switches, mode, signs) in [
        ("", "block", "ok.challenge"),
        (BLOCKS, "block", ""),
        (BLOCKS, "monitor", "ok.challenge"),
    ] {
        let app = scored_app(&upstream_url(&up), switches, mode, &checked());
        let (harness, addr, model) = with_fake(app);
        let reply = one(addr, &request("GET", "/a", &headers, "")).await;
        assert_eq!((reply.status, reply.text().as_str()), (200, "ok"));
        let said = event_of(&harness).await.bot_signs;
        assert_eq!(s(&said), signs, "{switches} {mode}");
        let first = &model.calls()[0];
        assert!(
            first.cookie_id.is_some() && first.check_can_show,
            "{first:?}"
        );
    }
}

/// Only the gate counts a network for a cookie: a request it lets by without one uses none.
#[tokio::test]
async fn a_cookie_of_an_app_without_the_score_keeps_all_its_networks() {
    let up = http_upstream().await;
    let limit = DEFAULT_COOKIE_NETWORK_LIMIT as usize;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    for with_model in [true, false] {
        let app = scored_app(&upstream_url(&up), "", "block", &checked());
        let (harness, addr) = if with_model {
            let (harness, addr, _) = with_fake(app);
            (harness, addr)
        } else {
            Harness::serve(vec![app])
        };
        let cookie = issue_challenge_cookie(CHECK_SECRET, b"bot", now.as_secs() as i64);
        let from = |network: usize, accept: &str| {
            format!(
                "GET /a HTTP/1.1\r\nHost: app.test\r\nX-Forwarded-For: 11.{network}.0.1\r\nAccept: {accept}\r\nCookie: {CHALLENGE_COOKIE}={}\r\n\r\n",
                s(&cookie)
            )
            .into_bytes()
        };
        // The check never takes the place of an answer to these.
        for network in 1..=limit {
            let reply = one(addr, &from(network, "application/json")).await;
            assert_eq!(reply.text(), "ok");
        }
        // As many other networks as the limit pass with pages, and the next one is checked.
        for network in limit + 1..=2 * limit + 1 {
            let reply = one(addr, &from(network, "text/html")).await;
            let passes = network <= 2 * limit;
            assert_eq!(reply.text() == "ok", passes, "{with_model} {network}");
            let signs = event_of(&harness).await.bot_signs;
            assert_eq!(
                s(&signs) == "ok.challenge",
                passes,
                "{with_model} {network}"
            );
        }
    }
}

fn sent_and_answered(calls: &[BotCall]) -> Vec<(bool, Option<Option<u16>>)> {
    calls
        .iter()
        .map(|c| (c.sent, c.answer.as_ref().map(|a| a.status)))
        .collect()
}

#[tokio::test]
async fn the_model_hears_of_a_request_as_scored_sent_and_over() {
    let up = http_upstream_with("Content-Type: application/json\r\n", b"{}").await;
    let (harness, addr, model) = with_fake(scored_app(&upstream_url(&up), BLOCKS, "block", "{}"));
    one(addr, &request("GET", "/a?q=1", "", "")).await;
    assert!(!event_of(&harness).await.signed_in);
    let calls = model.calls();
    // Scored, then sent to the application, then over with its answer.
    assert_eq!(
        sent_and_answered(&calls),
        [(false, None), (true, None), (false, Some(Some(200)))]
    );
    let first = &calls[0];
    assert_eq!(
        (
            first.app_id.as_str(),
            s(&first.method),
            s(&first.path),
            first.https
        ),
        ("bot", "GET", "/a", false)
    );
    assert_eq!(first.client, VISITOR.parse::<IpAddr>().unwrap());
    assert!(!first.untrusted_address_header && !first.login_post && !first.websocket);
    assert_eq!(
        calls[2].answer.as_ref().unwrap().content,
        AnswerContent::Json
    );

    // A refused request never reaches the application: no status.
    one(addr, &marked(BOT_SURE_MARKER)).await;
    settle().await;
    assert_eq!(
        sent_and_answered(&model.calls()[3..]),
        [(false, None), (false, Some(None))]
    );

    let ja4 = "t13d1516h2_8daaf6152771_b186095e22b6";
    let headers = format!("Cookie: PHPSESSID=s1\r\nCF-JA4: {ja4}\r\n");
    one(addr, &request("GET", "/a", &headers, "")).await;
    assert!(event_of(&harness).await.signed_in);
    assert_eq!(model.calls().pop().unwrap().ja4, ja4);
}

#[tokio::test]
async fn a_request_the_application_never_answered_is_counted_with_the_502() {
    let down = format!("http://127.0.0.1:{}", free_port());
    let (_harness, addr, model) = with_fake(scored_app(&down, "", "block", "{}"));
    assert_eq!(one(addr, &request("GET", "/a", "", "")).await.status, 502);
    settle().await;
    assert_eq!(
        sent_and_answered(&model.calls()),
        [(false, None), (true, None), (false, Some(Some(502)))]
    );

    let form = "Content-Type: application/x-www-form-urlencoded\r\n";
    let post = request("POST", "/login", form, "username=ana&password=x");
    assert_eq!(one(addr, &post).await.status, 502);
    settle().await;
    let last = model.calls().pop().unwrap().answer.unwrap();
    assert_eq!(last.status, Some(502));
    assert_eq!(last.login.unwrap().1, LoginResult::Unknown);
}

/// Keeps the time of each call.
#[derive(Default)]
struct Clocks(Mutex<Vec<Instant>>);

impl BotModel for Clocks {
    fn score(&self, facts: &BotFacts<'_>) -> BotScore {
        self.0.lock().unwrap().push(facts.now);
        BotScore::default()
    }

    fn sent(&self, facts: &BotFacts<'_>) {
        self.0.lock().unwrap().push(facts.now);
    }

    fn observe(&self, facts: &BotFacts<'_>, _: &BotAnswer<'_>) {
        self.0.lock().unwrap().push(facts.now);
    }

    fn new_cookie(&self, _: &str, _: IpAddr, _: Instant) {}
}

#[tokio::test]
async fn the_model_gets_the_time_of_each_call() {
    let late = Duration::from_millis(100);
    let up = http_upstream_delayed("", b"ok", late).await;
    let model = Arc::new(Clocks::default());
    let app = scored_app(&upstream_url(&up), "", "block", "{}");
    let (_harness, addr) = serve_scored(app, model.clone());
    one(addr, &request("GET", "/", "", "")).await;
    settle().await;
    let at = model.0.lock().unwrap().clone();
    assert!(
        at.len() == 3 && at[0] <= at[1] && at[2] - at[1] >= late,
        "{at:?}"
    );
}

#[tokio::test]
async fn a_visitor_who_leaves_is_counted_once() {
    let up = http_upstream_delayed("", b"ok", Duration::from_millis(300)).await;
    let (_harness, addr, model) = with_fake(scored_app(&upstream_url(&up), "", "block", "{}"));
    let mut client = TcpStream::connect(addr).await.unwrap();
    client
        .write_all(&request("GET", "/slow", "", ""))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    drop(client);
    tokio::time::sleep(Duration::from_millis(600)).await;
    let calls = model.calls();
    assert_eq!(
        calls.iter().filter(|c| c.answer.is_some()).count(),
        1,
        "{calls:?}"
    );
}

#[tokio::test]
async fn a_panic_of_the_model_lets_the_request_go_on() {
    let up = http_upstream().await;
    let (harness, addr, _) = with_fake(scored_app(&upstream_url(&up), BLOCKS, "block", "{}"));
    let reply = one(addr, &marked(BOT_PANIC_MARKER)).await;
    assert_eq!((reply.status, reply.text().as_str()), (200, "ok"));
    let e = event_of(&harness).await;
    assert_eq!(
        (e.bot_score, s(&e.bot_signs), s(&e.action)),
        (0, "", "allow")
    );
}

/// Takes a request for a bot only once it is known to be a page.
struct PageBot(AtomicUsize);

impl BotModel for PageBot {
    fn score(&self, facts: &BotFacts<'_>) -> BotScore {
        if !facts.html_answer {
            return BotScore::default();
        }
        BotScore {
            points: 100,
            level: BotLevel::Bot,
            ..Default::default()
        }
    }

    fn observe(&self, _: &BotFacts<'_>, answer: &BotAnswer<'_>) {
        assert_eq!(answer.status, Some(200));
        self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn new_cookie(&self, _: &str, _: IpAddr, _: Instant) {}
}

#[tokio::test]
async fn a_get_that_got_a_page_it_did_not_name_is_scored_again() {
    let up = http_upstream_with("Content-Type: text/html\r\n", b"<p>secret</p>").await;
    let model = Arc::new(PageBot(AtomicUsize::new(0)));
    let a = scored_app(&upstream_url(&up), BLOCKS, "block", "{}");
    let (harness, addr) = serve_scored(a, model.clone());

    let reply = one(addr, &request("GET", "/p", "Accept: */*\r\n", "")).await;
    assert_eq!(reply.status, 403);
    assert!(!reply.text().contains("secret"), "{}", reply.text());
    let e = event_of(&harness).await;
    assert_eq!((s(&e.action), e.bot_score, e.status), ("block", 100, 403));
    assert_eq!(
        s(&e.request_id),
        reply.header("X-WAFio-Request-Id").unwrap()
    );

    // Named by the request, or not a GET: the first score holds.
    for raw in [
        request("GET", "/p", "Accept: text/html\r\n", ""),
        request("POST", "/p", "Accept: */*\r\n", ""),
    ] {
        assert_eq!(one(addr, &raw).await.status, 200);
    }
    settle().await;
    assert_eq!(model.0.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn a_monitoring_app_sends_the_page_the_score_would_refuse() {
    let up = http_upstream_with("Content-Type: text/html\r\n", b"<p>secret</p>").await;
    let a = scored_app(&upstream_url(&up), BLOCKS, "monitor", "{}");
    let (harness, addr) = serve_scored(a, Arc::new(PageBot(AtomicUsize::new(0))));
    let reply = one(addr, &request("GET", "/p", "Accept: */*\r\n", "")).await;
    assert_eq!(
        (reply.status, reply.text().as_str()),
        (200, "<p>secret</p>")
    );
    let e = event_of(&harness).await;
    assert_eq!((s(&e.action), e.bot_score), ("allow", 100));
}

#[tokio::test]
async fn a_page_of_the_folder_is_scored_as_a_page() {
    let up = http_upstream().await;
    let folder = cache_site::Dir::new("bot-page");
    std::fs::write(folder.0.join("p.html"), b"<p>secret</p>").unwrap();
    let mut a = scored_app(&upstream_url(&up), BLOCKS, "block", "{}");
    let root = folder.0.to_str().unwrap();
    a.static_files = Some(StaticSpec::check(root, "app", 0).expect("the folder passes"));
    let (_harness, addr) = serve_scored(a, Arc::new(PageBot(AtomicUsize::new(0))));
    let reply = one(addr, &request("GET", "/p.html", "Accept: */*\r\n", "")).await;
    assert_eq!(reply.status, 403);
    assert!(!reply.text().contains("secret"), "{}", reply.text());
}

#[tokio::test]
async fn a_stored_page_sent_for_a_failing_application_is_scored_as_a_page() {
    let asked = AtomicUsize::new(0);
    let up = raw_upstream(move |seen| {
        let (status, headers) = match asked.fetch_add(1, Ordering::SeqCst) {
            // A long life for the copy that is read fresh, the shortest for the one that is left
            // to run out: neither depends on how fast the test runs.
            0 => (
                "200 OK",
                "Content-Type: text/html\r\nCache-Control: public, max-age=600\r\n",
            ),
            1 => (
                "200 OK",
                "Content-Type: text/html\r\nCache-Control: public, max-age=1\r\n",
            ),
            _ => ("503 Service Unavailable", "Content-Type: text/plain\r\n"),
        };
        (
            cache_site::reply_to(seen, status, headers, b"<p>secret</p>"),
            false,
        )
    })
    .await;
    let kept = cache_site::Dir::new("bot-stale");
    let host = CacheHost::open(&kept.0, cache_site::uid()).unwrap();
    let mut a = scored_app(&upstream_url(&up), BLOCKS, "block", "{}");
    a.cache = Some(CacheSpec {
        stale_if_error_s: 600,
        ..cache_site::spec()
    });
    let (_harness, addr) = Harness::serve_with(vec![a], |o| {
        o.bot_model = Some(Arc::new(PageBot(AtomicUsize::new(0))));
        o.cache = Some(host.clone());
    });
    assert!(host.wait_writable(Duration::from_secs(10)));

    let named = |path| request("GET", path, "Accept: text/html\r\n", "");
    // A copy is written after its answer has gone out.
    let written = || async {
        while host.stores_in_flight() != 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    // A fresh copy is scored like the application's page.
    assert_eq!(one(addr, &named("/fresh")).await.status, 200);
    written().await;
    let hit = one(addr, &request("GET", "/fresh", "Accept: */*\r\n", "")).await;
    assert_eq!(hit.status, 403);
    assert_eq!(up.seen.lock().unwrap().len(), 1);
    // The copy is past its life: the application is asked, fails, and the copy stands in.
    assert_eq!(one(addr, &named("/old")).await.status, 200);
    written().await;
    tokio::time::sleep(Duration::from_millis(2200)).await;
    let reply = one(addr, &request("GET", "/old", "Accept: */*\r\n", "")).await;
    assert_eq!(reply.status, 403);
    assert!(!reply.text().contains("secret"), "{}", reply.text());
    assert_eq!(up.seen.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn a_login_post_and_what_came_of_it_reach_the_model() {
    let up = raw_upstream(|seen| {
        if seen.line.contains("/zip") {
            let mut zip = GzEncoder::new(Vec::new(), Compression::default());
            zip.write_all(b"<input type=password>").unwrap();
            let body = zip.finish().unwrap();
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            return ([head.into_bytes(), body].concat(), false);
        }
        let reply: &[u8] = if seen.line.contains("/form") {
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 27\r\n\r\n<input type=\"password\" id=\"p\">"
        } else if seen.line.contains("/chunked") {
            b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\n\r\n9\r\n<form><in\r\n11\r\nput type=password\r\n0\r\n\r\n"
        } else if seen.line.contains("/back") {
            b"HTTP/1.1 302 Found\r\nLocation: /back?failed=1\r\nSet-Cookie: session=s2\r\nContent-Length: 0\r\n\r\n"
        } else if seen.line.contains("/in") {
            b"HTTP/1.1 302 Found\r\nLocation: https://app.test/home\r\nSet-Cookie: PHPSESSID=s1; Path=/\r\nContent-Length: 0\r\n\r\n"
        } else if seen.line.contains("/referer") {
            b"HTTP/1.1 302 Found\r\nLocation: /signin\r\nSet-Cookie: PHPSESSID=s3\r\nContent-Length: 0\r\n\r\n"
        } else if seen.line.contains("/theme") {
            b"HTTP/1.1 302 Found\r\nLocation: /home\r\nSet-Cookie: theme=dark\r\nContent-Length: 0\r\n\r\n"
        } else if seen.line.contains("/gone") {
            b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n"
        } else if seen.line.contains("/slow-down") {
            b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n"
        } else if seen.line.contains("/refused") {
            b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n"
        } else {
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{}"
        };
        (reply.to_vec(), false)
    })
    .await;
    let (_harness, addr, model) = with_fake(scored_app(&upstream_url(&up), "", "block", "{}"));
    let mut named = Vec::new();
    // Closed after each answer, so that one without a length is read whole.
    let form = "Connection: close\r\nReferer: https://app.test/signin\r\nContent-Type: application/x-www-form-urlencoded\r\n";
    for (path, result, pieces) in [
        (
            "/form",
            LoginResult::Failed,
            &["<input type=\"password\""][..],
        ),
        (
            "/chunked",
            LoginResult::Failed,
            &["<form><in", "put type=password"],
        ),
        ("/back", LoginResult::Failed, &[]),
        ("/in", LoginResult::Worked, &[]),
        ("/refused", LoginResult::Failed, &[]),
        ("/referer", LoginResult::Failed, &[]),
        ("/theme", LoginResult::Unknown, &[]),
        ("/gone", LoginResult::Failed, &[]),
        ("/slow-down", LoginResult::Failed, &[]),
        ("/zip", LoginResult::Failed, &[]),
        ("/api", LoginResult::Unknown, &["{}"]),
    ] {
        let before = model.calls().len();
        let reply = one(
            addr,
            &request("POST", path, form, "username=ana&password=x"),
        )
        .await;
        settle().await;
        // The page read for a password field still goes to the visitor, whole.
        let text = reply.text();
        assert!(pieces.iter().all(|p| text.contains(p)), "{path}: {text}");
        if path == "/chunked" {
            // Every second line of the chunked body is data.
            let body: String = text.split("\r\n").skip(1).step_by(2).collect();
            assert_eq!(body, "<form><input type=password");
        }
        let calls = model.calls().split_off(before);
        let last = calls.last().unwrap();
        assert!(last.login_post, "{path}");
        let (account, got) = last.answer.as_ref().unwrap().login.clone().unwrap();
        assert_eq!(got, result, "{path}");
        named.push(account);
    }
    // One account, whatever came of each login.
    assert!(
        !named[0].is_empty() && named.iter().all(|a| *a == named[0]),
        "{named:?}"
    );

    // The redirect sets the session cookie the visitor already had: nothing says it signed in.
    let had = format!("{form}Cookie: PHPSESSID=s1\r\n");
    one(
        addr,
        &request("POST", "/in", &had, "username=ana&password=x"),
    )
    .await;
    settle().await;
    let last = model.calls().pop().unwrap();
    assert_eq!(last.answer.unwrap().login.unwrap().1, LoginResult::Unknown);

    one(addr, &request("POST", "/form", form, "q=shoes")).await;
    settle().await;
    let last = model.calls().pop().unwrap();
    assert!(!last.login_post && last.answer.unwrap().login.is_none());
}

#[tokio::test]
async fn a_good_bot_by_proof_is_not_scored_and_one_by_name_is() {
    let up = http_upstream().await;
    let rules = format!(
        r#"{{"l7_flood":{{"enabled":true,"max_requests":1,"window_sec":60}},
            "path_exceptions":[{{"path":"/limited","match":"prefix","rate_limit":{{"max_requests":1,"window_sec":60}}}}],
            "bot_protection":{{"good_bots":[
            {{"id":"m","name":"Monitor","user_agent":"UptimeThing","cidrs":["203.0.113.0/24"],"skip":["score","rate_limits"]}},
            {{"id":"s","name":"SEO","user_agent":"SeoThing","skip":["score"]}},
            {{"id":"c","name":"Crawler","user_agent":"PageThing","skip":["score"],"skip_page_limits":true}},
            {{"id":"p","name":"Probe","header":{{"name":"X-Probe-Token","sha256":"{SECRET_HASH}"}},"skip":["score","rate_limits"]}}]}}}}"#
    );
    let (harness, addr, model) = with_fake(scored_app(&upstream_url(&up), BLOCKS, "block", &rules));
    let ua = |name: &str| format!("User-Agent: {name}/1.0\r\nX-Test: {BOT_SURE_MARKER}\r\n");

    // By its address: no score, and no rate limit, the app's or a path's.
    for path in ["/", "/", "/limited", "/limited"] {
        let reply = one(addr, &request("GET", path, &ua("UptimeThing"), "")).await;
        assert_eq!(reply.status, 200, "{path}");
    }
    let e = event_of(&harness).await;
    assert_eq!((s(&e.good_bot), e.bot_score), ("Monitor", 0));
    assert!(model.calls().is_empty());

    // The secret over HTTPS is a proof too.
    let probe = format!(
        "X-Probe-Token: {SECRET}\r\nX-Forwarded-Proto: https\r\n{}",
        ua("any")
    );
    for _ in 0..2 {
        assert_eq!(
            one(addr, &request("GET", "/", &probe, "")).await.status,
            200
        );
    }
    assert_eq!(s(&event_of(&harness).await.good_bot), "Probe");
    assert!(model.calls().is_empty());

    // Over plain HTTP it proves nothing, and no event carries the secret.
    let over_http = format!("x-probe-token: {SECRET}\r\n{}", ua("any"));
    assert_eq!(
        one(addr, &request("GET", "/", &over_http, "")).await.status,
        403
    );
    let e = event_of(&harness).await;
    assert_eq!(s(&e.good_bot), "");
    // Refused by the score alone: the flood limit did not count the proven requests.
    assert_eq!(e.categories, [b"Bot".to_vec()]);
    let mut names = e.request_headers.keys();
    assert!(
        !e.request_headers.is_empty() && !names.any(|n| n.eq_ignore_ascii_case(b"x-probe-token")),
        "{:?}",
        e.request_headers
    );

    // A name is anybody's to send: the request is scored, the flood limit counts it, and the
    // model is told of the entry.
    let seo = request("GET", "/", &ua("SeoThing"), "");
    assert_eq!(one(addr, &seo).await.status, 403);
    let e = event_of(&harness).await;
    assert_eq!(e.categories, [b"L7Flood".to_vec()]);
    assert_eq!((s(&e.good_bot), e.bot_score), ("SEO", 100));
    let last = model.calls().pop().unwrap();
    assert!(last.name_let_through && !last.no_page_limits);

    one(addr, &request("GET", "/", &ua("PageThing"), "")).await;
    settle().await;
    assert!(model.calls().pop().unwrap().no_page_limits);
}

#[tokio::test]
async fn bot_protection_lets_a_good_bot_by_proof_through_and_not_one_by_name() {
    let up = http_upstream().await;
    let rules = r#"{"bot_protection":{"enabled":true,"mode":"block","block_ai_crawlers":true,"good_bots":[
        {"id":"a","name":"Proven","user_agent":"GPTBot","cidrs":["203.0.113.0/24"],"skip":["score"]},
        {"id":"b","name":"Named","user_agent":"ClaudeBot","skip":["score"]},
        {"id":"c","name":"Limits","user_agent":"CCBot","cidrs":["203.0.113.0/24"],"skip":["rate_limits"]}]}}"#;
    let (_harness, addr, _model) = with_fake(scored_app(&upstream_url(&up), "", "block", rules));
    for (name, status) in [("GPTBot", 200), ("ClaudeBot", 403), ("CCBot", 403)] {
        let headers = format!("User-Agent: {name}/1.0\r\n");
        let reply = one(addr, &request("GET", "/", &headers, "")).await;
        assert_eq!(reply.status, status, "{name}");
    }
}

#[tokio::test]
async fn the_apps_own_bot_lists_are_told_to_the_model() {
    let up = http_upstream().await;
    for (mode, ai, refuses) in [
        ("block", false, true),
        ("block", true, true),
        ("log", true, false),
        ("score", false, false),
    ] {
        let rules = format!(
            r#"{{"bot_protection":{{"enabled":true,"mode":"{mode}","block_ai_crawlers":{ai},"ua_allowlist":["GoodThing"],"ua_blocklist":["BadThing"]}}}}"#
        );
        let (_harness, addr, model) =
            with_fake(scored_app(&upstream_url(&up), "", "block", &rules));
        for (name, listed) in [
            ("GoodThing", (true, false)),
            ("BadThing", (false, refuses)),
            // An AI crawler is on the list only while those are blocked.
            ("GPTBot", (false, ai && refuses)),
            // The allowlist wins over the blocklist and over the AI crawlers.
            ("BadThing-GoodThing", (true, false)),
            ("GPTBot-GoodThing", (true, false)),
        ] {
            let headers = format!("User-Agent: {name}/1.0\r\n");
            one(addr, &request("GET", "/", &headers, "")).await;
            settle().await;
            let last = model.calls().pop().unwrap();
            assert_eq!(
                (last.name_let_through, last.own_list),
                listed,
                "{mode} {ai} {name}"
            );
        }
    }
}

#[tokio::test]
async fn a_browser_a_trusted_proxy_saw_over_plain_http_is_let_through() {
    let up = http_upstream().await;
    let rules = r#"{"bot_protection":{"enabled":true,"mode":"block","client_hints_check":true}}"#;
    let (_harness, addr) = Harness::serve(vec![scored_app(&upstream_url(&up), "", "block", rules)]);
    let browser = |scheme: &str| {
        let headers = format!(
            "User-Agent: Mozilla/5.0 (X11; Linux x86_64) Chrome/159.0\r\nAccept: text/html\r\nAccept-Language: en\r\nAccept-Encoding: gzip\r\nX-Forwarded-Proto: {scheme}\r\n"
        );
        request("GET", "/", &headers, "")
    };
    assert_eq!(one(addr, &browser("http")).await.status, 200);
    assert_eq!(one(addr, &browser("https")).await.status, 403);
}

#[tokio::test]
async fn an_answer_of_the_cache_or_of_the_folder_counts_as_sent() {
    let up = http_upstream_with("Cache-Control: public, max-age=600\r\n", b"ok").await;
    let (folder, kept) = (
        cache_site::Dir::new("bot-site"),
        cache_site::Dir::new("bot-cache"),
    );
    std::fs::write(folder.0.join("a.txt"), b"a file").unwrap();
    let host = CacheHost::open(&kept.0, cache_site::uid()).unwrap();
    let mut a = scored_app(&upstream_url(&up), "", "block", "{}");
    a.cache = Some(cache_site::spec());
    let root = folder.0.to_str().unwrap();
    a.static_files = Some(StaticSpec::check(root, "app", 0).expect("the folder passes"));
    let model = Arc::new(FakeBotModel::default());
    let (_harness, addr) = Harness::serve_with(vec![a], |o| {
        o.bot_model = Some(model.clone());
        o.cache = Some(host.clone());
    });
    assert!(host.wait_writable(Duration::from_secs(10)));

    for (path, body) in [("/page", "ok"), ("/page", "ok"), ("/a.txt", "a file")] {
        let before = model.calls().len();
        let reply = one(addr, &request("GET", path, "", "")).await;
        assert_eq!((reply.status, reply.text().as_str()), (200, body), "{path}");
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(
            sent_and_answered(&model.calls()[before..]),
            [(false, None), (true, None), (false, Some(Some(200)))],
            "{path}"
        );
    }
    assert_eq!(
        up.seen.lock().unwrap().len(),
        1,
        "the second came from the cache"
    );
}

/// One request from another local address, which the app does not trust as a proxy.
async fn from_untrusted(addr: SocketAddr, raw: &[u8]) -> ReplyParts {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.2:0".parse().unwrap()).unwrap();
    let stream = socket.connect(addr).await.unwrap();
    Client(BufReader::new(stream)).send(raw).await.unwrap()
}

#[tokio::test]
async fn a_crawler_name_is_called_false_only_with_current_lists_and_a_trusted_address() {
    let up = http_upstream().await;
    let ranges = GoodBotRanges::from([(
        "google".to_string(),
        vec![parse_ip_prefix(b"66.249.64.0/27").unwrap()],
    )]);
    let current = Arc::new(AtomicBool::new(false));
    let mut a = scored_app(
        &upstream_url(&up),
        r#","verify_crawler_addresses":true"#,
        "block",
        "{}",
    );
    let mut setup = wafio_proxy::testing::analysis_setup(b"{}");
    setup.good_bots = GoodBots::new(&[], &PublishedRanges::new(&ranges, &[]));
    a.analysis = Arc::new(setup);
    let model = Arc::new(FakeBotModel::default());
    let (_harness, addr) = Harness::serve_with(vec![a], |o| {
        o.bot_model = Some(model.clone());
        o.crawler_lists_current = current.clone();
        o.good_bots = Some(Arc::new(VerifiedBotChecker::new()));
    });

    let crawler = |from: &str| {
        format!("GET / HTTP/1.1\r\nHost: app.test\r\n{from}User-Agent: Googlebot/2.1\r\n\r\n")
            .into_bytes()
    };
    let named = crawler("X-Forwarded-For: 203.0.113.5\r\n");
    let called_false = || {
        let calls = model.calls();
        calls.last().unwrap().false_crawler
    };
    // The real one has been seen, so its addresses come through.
    one(addr, &crawler("X-Forwarded-For: 66.249.64.5\r\n")).await;
    settle().await;

    one(addr, &named).await;
    settle().await;
    assert!(!called_false(), "the lists may be old");

    current.store(true, Ordering::Relaxed);
    one(addr, &named).await;
    settle().await;
    assert!(called_false());

    // A header the app does not trust names another address: the peer's may be a CDN's.
    from_untrusted(addr, &named).await;
    settle().await;
    assert!(!called_false());
    from_untrusted(addr, &crawler("")).await;
    settle().await;
    assert!(called_false());
}

/// Counts the log lines about hidden addresses.
struct Lines(Arc<AtomicUsize>);

impl tracing::Subscriber for Lines {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        struct Holds(bool);
        impl tracing::field::Visit for Holds {
            fn record_debug(&mut self, _: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0 |= format!("{value:?}").contains("what clients did before is not counted");
            }
        }
        let mut holds = Holds(false);
        event.record(&mut holds);
        if holds.0 {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

#[tokio::test]
async fn hidden_addresses_are_logged_once_for_an_app() {
    let lines = Arc::new(AtomicUsize::new(0));
    tracing::subscriber::set_global_default(Lines(lines.clone())).unwrap();
    let up = http_upstream().await;
    let (_harness, addr, _) = with_fake(scored_app(&upstream_url(&up), "", "block", "{}"));
    for _ in 0..3 {
        assert_eq!(one(addr, &marked(BOT_HIDDEN_MARKER)).await.status, 200);
    }
    assert_eq!(lines.load(Ordering::SeqCst), 1);
}

/// Asks for the check only of a login post.
struct LoginBot;

impl BotModel for LoginBot {
    fn score(&self, facts: &BotFacts<'_>) -> BotScore {
        if !facts.login_post {
            return BotScore::default();
        }
        BotScore {
            points: 50,
            level: BotLevel::Check,
            ..Default::default()
        }
    }

    fn observe(&self, _: &BotFacts<'_>, _: &BotAnswer<'_>) {}

    fn new_cookie(&self, _: &str, _: IpAddr, _: Instant) {}
}

#[tokio::test]
async fn a_login_post_the_score_would_check_is_recorded_as_not_shown() {
    let up = http_upstream().await;
    let rules = checked().replace("always", "on_bot_detect");
    let a = scored_app(&upstream_url(&up), BLOCKS, "block", &rules);
    let (harness, addr) = serve_scored(a, Arc::new(LoginBot));
    let headers = "Content-Type: application/x-www-form-urlencoded\r\nUser-Agent: Mozilla/5.0 Chrome/159.0\r\nAccept-Language: en\r\nSec-Fetch-Mode: navigate\r\n";
    let post = request("POST", "/login", headers, "username=ana&password=x");
    assert_eq!(one(addr, &post).await.status, 200);
    let e = event_of(&harness).await;
    assert_eq!((e.bot_score, s(&e.bot_signs)), (50, "check.not_shown"));
}

/// An application that sends the head and the start of one answer, and then what the test hands
/// it: more of the answer, or `None` to close the connection where it is.
async fn parted_upstream(start: Vec<u8>) -> (String, mpsc::UnboundedSender<Option<Vec<u8>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (more, mut rest) = mpsc::unbounded_channel::<Option<Vec<u8>>>();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = BufReader::new(stream);
        let (_, headers) = read_head(&mut stream).await.unwrap().unwrap();
        let length = header(&headers, "content-length").map_or(0, |v| v.parse().unwrap());
        stream.read_exact(&mut vec![0; length]).await.unwrap();
        stream.get_mut().write_all(&start).await.unwrap();
        while let Some(Some(more)) = rest.recv().await {
            stream.get_mut().write_all(&more).await.unwrap();
        }
    });
    (url, more)
}

fn chunk(data: &str) -> Vec<u8> {
    format!("{:x}\r\n{data}\r\n", data.len()).into_bytes()
}

/// A login post whose answer is `200` of `content_type`, of which `first` has been sent.
async fn parted_login(
    content_type: &str,
    first: &str,
) -> (
    Harness,
    TcpStream,
    Vec<u8>,
    mpsc::UnboundedSender<Option<Vec<u8>>>,
    Arc<FakeBotModel>,
) {
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nTransfer-Encoding: chunked\r\n\r\n"
    );
    let (url, more) = parted_upstream([head.into_bytes(), chunk(first)].concat()).await;
    let (harness, addr, model) = with_fake(scored_app(&url, "", "block", "{}"));
    let mut visitor = TcpStream::connect(addr).await.unwrap();
    let form = "Content-Type: application/x-www-form-urlencoded\r\n";
    visitor
        .write_all(&request("POST", "/login", form, "username=ana&password=x"))
        .await
        .unwrap();
    let mut got = Vec::new();
    read_for(&mut visitor, &mut got, first).await;
    (harness, visitor, got, more, model)
}

/// Reads until `what` has arrived.
async fn read_for(from: &mut TcpStream, got: &mut Vec<u8>, what: &str) {
    let arrived = async {
        while memchr::memmem::find(got, what.as_bytes()).is_none() {
            assert_ne!(from.read_buf(got).await.unwrap(), 0, "closed before {what}");
        }
    };
    tokio::time::timeout(Duration::from_secs(3), arrived)
        .await
        .unwrap_or_else(|_| panic!("{what} did not arrive while the answer was open"));
}

/// What the model was told came of each login.
fn told(model: &FakeBotModel) -> Vec<LoginResult> {
    model
        .calls()
        .into_iter()
        .filter_map(|c| Some(c.answer?.login?.1))
        .collect()
}

#[tokio::test]
async fn a_login_answer_goes_to_the_visitor_as_it_comes() {
    for (content_type, result) in [
        ("text/html", LoginResult::Failed),
        ("application/json", LoginResult::Unknown),
    ] {
        let (_harness, mut visitor, mut got, more, model) =
            parted_login(content_type, "<form>").await;
        // Sent, and nothing yet of what came of it: the login counts as open.
        assert!(model.calls().iter().any(|c| c.sent && c.login_post));
        if content_type == "text/html" {
            assert!(told(&model).is_empty(), "{:?}", told(&model));
        }
        more.send(Some(chunk("<input type=password>"))).unwrap();
        more.send(Some(b"0\r\n\r\n".to_vec())).unwrap();
        read_for(&mut visitor, &mut got, "0\r\n\r\n").await;
        settle().await;
        assert_eq!(told(&model), [result], "{content_type}");
    }
}

#[tokio::test]
async fn a_login_answer_cut_off_reaches_the_visitor_cut_off() {
    let (_harness, mut visitor, mut got, more, model) =
        parted_login("text/html", "<input type=password>").await;
    more.send(None).unwrap();
    let closed = visitor.read_to_end(&mut got);
    tokio::time::timeout(Duration::from_secs(3), closed)
        .await
        .unwrap()
        .unwrap();
    assert!(
        !got.ends_with(b"0\r\n\r\n"),
        "{}",
        String::from_utf8_lossy(&got)
    );
    settle().await;
    assert_eq!(told(&model), [LoginResult::Failed]);
}

/// The visitor closes its connection; the agent notices once it has something to send.
async fn leave(visitor: TcpStream, more: &mpsc::UnboundedSender<Option<Vec<u8>>>) {
    drop(visitor);
    for _ in 0..3 {
        settle().await;
        more.send(Some(chunk("<p>"))).unwrap();
    }
    settle().await;
}

#[tokio::test]
async fn a_login_page_is_read_on_after_its_visitor_left() {
    let (_harness, visitor, _, more, model) = parted_login("text/html", "<form>").await;
    leave(visitor, &more).await;
    // Still open: nothing of the page has said yet what came of the login.
    assert!(told(&model).is_empty(), "{:?}", told(&model));
    more.send(Some(chunk("<input type=password>"))).unwrap();
    more.send(Some(b"0\r\n\r\n".to_vec())).unwrap();
    settle().await;
    assert_eq!(told(&model), [LoginResult::Failed]);
}

#[tokio::test]
async fn the_reading_after_a_visitor_left_stops_at_the_length_and_at_the_time_it_is_given() {
    // A page that does not end is told after some seconds, with what came.
    let (_harness, visitor, _, more, model) = parted_login("text/html", "<form>").await;
    leave(visitor, &more).await;
    more.send(Some(chunk("<input type=password>"))).unwrap();
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(told(&model).is_empty(), "{:?}", told(&model));
    let since = Instant::now();
    while told(&model).is_empty() {
        assert!(since.elapsed() < Duration::from_secs(5), "still reading");
        settle().await;
    }
    assert_eq!(told(&model), [LoginResult::Failed]);

    // One that is longer than what is looked at is told as soon as that much is here.
    let (_harness, visitor, _, more, model) = parted_login("text/html", "<form>").await;
    leave(visitor, &more).await;
    more.send(Some(chunk(&" ".repeat(1 << 20)))).unwrap();
    let since = Instant::now();
    while told(&model).is_empty() {
        assert!(since.elapsed() < Duration::from_secs(3), "still reading");
        settle().await;
    }
    assert_eq!(told(&model), [LoginResult::Unknown]);
}

#[tokio::test]
async fn of_a_long_streamed_login_page_the_start_is_looked_at() {
    let filler = " ".repeat(1 << 20);
    for (page, result) in [
        (
            format!("<input type=password>{filler}"),
            LoginResult::Failed,
        ),
        (
            format!("{filler}<input type=password>"),
            LoginResult::Unknown,
        ),
    ] {
        let (_harness, mut visitor, mut got, more, model) =
            parted_login("text/html", "<form>").await;
        more.send(Some(chunk(&page))).unwrap();
        more.send(Some(b"0\r\n\r\n".to_vec())).unwrap();
        read_for(&mut visitor, &mut got, "\r\n0\r\n\r\n").await;
        settle().await;
        assert_eq!(told(&model), [result]);
    }
}

/// A bot by its path at once, any other request once it got a page.
struct EarlyOrLate;

impl BotModel for EarlyOrLate {
    fn score(&self, facts: &BotFacts<'_>) -> BotScore {
        if !facts.html_answer && facts.path != b"/early" {
            return BotScore::default();
        }
        BotScore {
            points: 100,
            level: BotLevel::Bot,
            ..Default::default()
        }
    }

    fn observe(&self, _: &BotFacts<'_>, _: &BotAnswer<'_>) {}

    fn new_cookie(&self, _: &str, _: IpAddr, _: Instant) {}
}

#[derive(Default)]
struct Webhook(Mutex<Vec<SiemEvent>>);

impl SiemEventSender for Webhook {
    fn send(&self, event: &SiemEvent) -> Result<(), String> {
        self.0.lock().unwrap().push(event.clone());
        Ok(())
    }
}

#[tokio::test]
async fn the_webhook_hears_the_same_of_a_refusal_after_the_answer() {
    let up = http_upstream_with("Content-Type: text/html\r\n", b"<p>secret</p>").await;
    let webhook = Arc::new(Webhook::default());
    let mut setup = wafio_proxy::testing::analysis_setup(b"{}");
    setup.siem = Some(webhook.clone());
    let mut a = scored_app(&upstream_url(&up), BLOCKS, "block", "{}");
    a.analysis = Arc::new(setup);
    let (_harness, addr) = serve_scored(a, Arc::new(EarlyOrLate));

    for path in ["/early", "/late"] {
        let headers = "User-Agent: probe/1.0\r\nAccept: */*\r\n";
        let reply = one(addr, &request("GET", path, headers, "")).await;
        assert_eq!(reply.status, 403, "{path}");
    }
    settle().await;
    let mut heard = webhook.0.lock().unwrap().clone();
    assert_eq!(heard.len(), 2, "one message for each refusal");
    let (late, early) = (heard.pop().unwrap(), heard.pop().unwrap());
    assert_eq!(
        (early.uri.as_slice(), late.uri.as_slice()),
        (&b"/early"[..], &b"/late"[..])
    );
    let alike = |mut e: SiemEvent| {
        (e.uri, e.timestamp) = (Vec::new(), (0, 0));
        format!("{e:?}")
    };
    assert_eq!(alike(late), alike(early));
}

/// Scores a request, and panics when it is asked again about the page that answered.
struct PanicsOnThePage;

impl BotModel for PanicsOnThePage {
    fn score(&self, facts: &BotFacts<'_>) -> BotScore {
        assert!(!facts.html_answer, "a panic of the model");
        BotScore {
            points: 40,
            ..Default::default()
        }
    }

    fn observe(&self, _: &BotFacts<'_>, _: &BotAnswer<'_>) {}

    fn new_cookie(&self, _: &str, _: IpAddr, _: Instant) {}
}

#[tokio::test]
async fn after_a_panic_on_the_page_the_request_has_no_score() {
    let up = http_upstream_with("Content-Type: text/html\r\n", b"<p>secret</p>").await;
    let a = scored_app(&upstream_url(&up), BLOCKS, "block", "{}");
    let (harness, addr) = serve_scored(a, Arc::new(PanicsOnThePage));
    let reply = one(addr, &request("GET", "/p", "Accept: */*\r\n", "")).await;
    assert_eq!(reply.status, 200);
    let e = event_of(&harness).await;
    assert_eq!((e.bot_score, s(&e.bot_signs)), (0, ""));
}
