//! The bot challenge and who the client is: crawlers that are named in the allowlist, and an app
//! whose proxy on a local address is not trusted.

mod common;

use std::sync::{Arc, Mutex};

use common::*;
use wafio_agent_pages::goodbot::{CRAWLER_HOSTS_MAX, Crawler, VerifiedBotChecker};
use wafio_engine_rules::{CustomGuiRule, RuleCondition};
use wafio_proxy::{AppSpec, Proxy, ProxyOptions};

const GOOGLEBOT: &str = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)";
const BINGBOT: &str = "Mozilla/5.0 (compatible; bingbot/2.0; +http://www.bing.com/bingbot.htm)";
const ADIDXBOT: &str = "Mozilla/5.0 (compatible; adidxbot/2.0; +http://www.bing.com/bingbot.htm)";
const AHREFS: &str = "Mozilla/5.0 (compatible; AhrefsBot/7.0; +http://ahrefs.com/robot/)";
const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0 Safari/537.36";

const TRUSTED: &str = r#"{"trust_forwarded":true,"trusted_proxies":["127.0.0.1/32"]}"#;
const CHECKED: &str = r#"{"trust_forwarded":true,"trusted_proxies":["127.0.0.1/32"],"verify_crawler_addresses":true}"#;

fn challenged_app(id: &str, port: u16, upstream: &str, proxy_config: &str, rules: &str) -> AppSpec {
    let mut a = app(id, port, upstream);
    a.proxy_config = proxy_config.as_bytes().to_vec();
    a.analysis = analysis_setup(&format!(
        r#"{{"challenge":{{"enabled":true,"secret_key":"0123456789abcdef0123456789abcdef"{rules}}}}}"#
    ));
    a
}

fn get(headers: &str) -> Vec<u8> {
    format!("GET / HTTP/1.1\r\nHost: app.test\r\nAccept: text/html\r\n{headers}\r\n").into_bytes()
}

fn from(ip: &str, ua: &str) -> Vec<u8> {
    get(&format!("X-Forwarded-For: {ip}\r\nUser-Agent: {ua}\r\n"))
}

async fn challenged(port: u16, request: &[u8]) -> bool {
    let reply = one(format!("127.0.0.1:{port}").parse().unwrap(), request).await;
    reply.header("x-wafio-mitigated") == Some("challenge")
}

/// The app sits behind a trusted local proxy that names the client, and keeps the built-in
/// crawler list.
#[tokio::test]
async fn a_named_crawler_passes_the_challenge_only_from_its_published_addresses() {
    wafio_engine_fake::install();
    let up = http_upstream().await;
    let u = format!("http://{}", up.addr);
    let ranges = Arc::new(VerifiedBotChecker::new());
    let mut opts = ProxyOptions::new(Arc::new(|_| {}));
    opts.good_bots = Some(ranges.clone());
    let proxy = Proxy::new(opts);
    // `stored` is an app from before the key: its crawlers pass by their name.
    let [port, stored] = [(); 2].map(|()| free_port());
    proxy
        .apply(vec![
            challenged_app("a", port, &u, CHECKED, ""),
            challenged_app("stored", stored, &u, TRUSTED, ""),
        ])
        .unwrap();

    // No range is loaded: the address cannot be checked, and the User-Agent decides.
    for (ip, ua) in [
        ("203.0.113.5", GOOGLEBOT),
        ("203.0.113.5", BINGBOT),
        ("2001:db8::5", GOOGLEBOT),
    ] {
        assert!(!challenged(port, &from(ip, ua)).await, "no range {ip} {ua}");
    }

    ranges
        .load_crawler_ranges(
            Crawler::Googlebot,
            &["66.249.64.0/27", "2001:4860:4801::/48"],
        )
        .unwrap();
    ranges
        .load_crawler_ranges(Crawler::Bingbot, &["157.55.39.0/24"])
        .unwrap();
    // The control plane's merged IPv4 list: an address in it passes whatever it says it is.
    ranges.load_ranges_from_cidrs(&["66.249.64.0/27"]).unwrap();
    // A crawler that the agent has not yet had from its own address passes by name from anywhere,
    // and one visit from it starts the check for that operator only.
    for (ua, own, other) in [
        (GOOGLEBOT, "66.249.64.5", BINGBOT),
        (BINGBOT, "157.55.39.1", ""),
    ] {
        assert!(!challenged(port, &from("203.0.113.5", ua)).await, "{ua}");
        assert!(!challenged(port, &from(own, ua)).await, "{ua}");
        assert!(challenged(port, &from("203.0.113.5", ua)).await, "{ua}");
        if !other.is_empty() {
            assert!(
                !challenged(port, &from("203.0.113.5", other)).await,
                "{other}"
            );
        }
    }
    for (ip, ua, want) in [
        ("66.249.64.5", GOOGLEBOT, false),
        ("203.0.113.5", GOOGLEBOT, true),
        ("157.55.39.1", BINGBOT, false),
        ("203.0.113.5", BINGBOT, true),
        // Entries that name no published list stay a User-Agent match.
        ("203.0.113.5", AHREFS, false),
        // Bing's advertising crawler names Bingbot's page, and passes by name.
        ("203.0.113.5", ADIDXBOT, false),
        ("203.0.113.5", CHROME, true),
        ("66.249.64.5", CHROME, false),
        // IPv6: checked where ranges are published, the User-Agent where they are not.
        ("2001:4860:4801::1", GOOGLEBOT, false),
        ("2001:db8::5", GOOGLEBOT, true),
        ("2001:db8::5", BINGBOT, false),
    ] {
        assert_eq!(challenged(port, &from(ip, ua)).await, want, "{ip} {ua}");
        assert_eq!(
            challenged(stored, &from(ip, ua)).await,
            want && ua == CHROME,
            "stored app, {ip} {ua}"
        );
    }
}

/// Every warning about an app nobody is challenged on, as logged.
#[derive(Clone, Default)]
struct Warnings(Arc<Mutex<Vec<String>>>);

impl Warnings {
    fn about(&self, what: &str) -> Vec<String> {
        let lines = self.0.lock().unwrap();
        lines.iter().filter(|l| l.contains(what)).cloned().collect()
    }
}

impl tracing::Subscriber for Warnings {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        struct Text(String);
        impl tracing::field::Visit for Text {
            fn record_debug(&mut self, _: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                self.0.push_str(&format!("{value:?}"));
            }
        }
        let mut text = Text(String::new());
        event.record(&mut text);
        self.0.lock().unwrap().push(text.0);
    }

    fn enter(&self, _: &tracing::span::Id) {}

    fn exit(&self, _: &tracing::span::Id) {}
}

#[tokio::test]
async fn an_untrusted_local_proxy_that_stops_the_challenge_is_logged_once_for_an_app() {
    wafio_engine_fake::install();
    let warnings = Warnings::default();
    let _guard = tracing::subscriber::set_default(warnings.clone());
    let up = http_upstream().await;
    let u = format!("http://{}", up.addr);
    let proxy = Proxy::new(ProxyOptions::new(Arc::new(|_| {})));
    let [behind, direct, trusting, strict] = [(); 4].map(|()| free_port());
    let trusted = r#"{"trust_forwarded":true,"trusted_proxies":["127.0.0.1/32"]}"#;
    let apps = || {
        vec![
            challenged_app("behind", behind, &u, "{}", ""),
            challenged_app("direct", direct, &u, "{}", ""),
            challenged_app("trusting", trusting, &u, trusted, ""),
            challenged_app("strict", strict, &u, "{}", r#","allow_local_ips":false"#),
        ]
    };
    proxy.apply(apps()).unwrap();
    let forwarded = get(&format!(
        "X-Real-IP: 203.0.113.5\r\nX-Forwarded-For: 203.0.113.5\r\nUser-Agent: {CHROME}\r\n"
    ));

    // No forwarded header: a local client, not a proxy.
    assert!(!challenged(direct, &get(&format!("User-Agent: {CHROME}\r\n"))).await);
    // The proxy is trusted, so the client it names is challenged. A request of its own is local.
    assert!(challenged(trusting, &from("203.0.113.5", CHROME)).await);
    assert!(!challenged(trusting, &from("127.0.0.1", CHROME)).await);
    // Local clients are not skipped, so they are challenged.
    assert!(challenged(strict, &forwarded).await);
    assert!(warnings.about("nobody is challenged").is_empty());

    for _ in 0..2 {
        assert!(!challenged(behind, &forwarded).await);
    }
    // A new bundle does not say it again.
    proxy.apply(apps()).unwrap();
    assert!(!challenged(behind, &forwarded).await);
    let lines = warnings.about("nobody is challenged");
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("\"behind\""), "{lines:?}");
}

/// A browser sends no Client Hints and no fetch metadata over plain HTTP. Their absence does not
/// count on a visit known to be plain: the connection says it, or a trusted proxy.
#[tokio::test]
async fn missing_browser_headers_do_not_count_on_a_visit_known_to_be_plain_http() {
    wafio_engine_fake::install();
    let warnings = Warnings::default();
    let _guard = tracing::subscriber::set_default(warnings.clone());
    let up = http_upstream().await;
    let u = format!("http://{}", up.addr);
    let proxy = Proxy::new(ProxyOptions::new(Arc::new(|_| {})));
    let [direct, elsewhere, trusting] = [(); 3].map(|()| free_port());
    let other = r#"{"trust_forwarded":true,"trusted_proxies":["10.0.0.1/32"]}"#;
    let on_bot = r#","trigger":"on_bot_detect","allow_local_ips":false"#;
    let apps = || {
        vec![
            challenged_app("direct", direct, &u, "{}", on_bot),
            challenged_app("elsewhere", elsewhere, &u, other, on_bot),
            challenged_app("trusting", trusting, &u, TRUSTED, on_bot),
        ]
    };
    proxy.apply(apps()).unwrap();
    let browser = |headers: &str| {
        get(&format!(
            "User-Agent: {CHROME}\r\nAccept-Language: en\r\nX-Forwarded-For: 203.0.113.5\r\n{headers}"
        ))
    };

    // The peer is no trusted proxy: the connection says it, and its header counts only for HTTPS.
    for port in [direct, elsewhere] {
        for (headers, want) in [
            ("", false),
            ("X-Forwarded-Proto: http\r\n", false),
            ("X-Forwarded-Proto: https\r\n", true),
        ] {
            assert_eq!(
                challenged(port, &browser(headers)).await,
                want,
                "{headers:?}"
            );
        }
    }
    // A request the trusted proxy makes itself names no client and is not logged.
    one(
        format!("127.0.0.1:{trusting}").parse().unwrap(),
        &get("User-Agent: curl/8\r\n"),
    )
    .await;
    // A trusted proxy says it, with the first value of a list.
    for (headers, want) in [
        ("X-Forwarded-Proto: http\r\n", false),
        ("X-Forwarded-Proto: http, https\r\n", false),
        ("X-Forwarded-Proto: https\r\n", true),
        ("X-Forwarded-Proto: https, http\r\n", true),
    ] {
        assert_eq!(
            challenged(trusting, &browser(headers)).await,
            want,
            "{headers:?}"
        );
    }
    assert!(warnings.about("sends no X-Forwarded-Proto").is_empty());
    // It says nothing about the scheme: the missing headers count.
    for headers in ["", "X-Forwarded-Ssl: off\r\n"] {
        assert!(challenged(trusting, &browser(headers)).await, "{headers:?}");
    }
    proxy.apply(apps()).unwrap();
    assert!(challenged(trusting, &browser("")).await);
    let lines = warnings.about("sends no X-Forwarded-Proto");
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("\"trusting\""), "{lines:?}");
}

#[tokio::test]
async fn an_app_whose_crawlers_all_come_from_outside_the_ranges_is_logged_once() {
    wafio_engine_fake::install();
    let warnings = Warnings::default();
    let _guard = tracing::subscriber::set_default(warnings.clone());
    let up = http_upstream().await;
    let u = format!("http://{}", up.addr);
    let ranges = Arc::new(VerifiedBotChecker::new());
    ranges
        .load_crawler_ranges(Crawler::Googlebot, &["66.249.64.0/27"])
        .unwrap();
    ranges.load_ranges_from_cidrs(&["157.55.39.0/24"]).unwrap();
    let mut opts = ProxyOptions::new(Arc::new(|_| {}));
    opts.good_bots = Some(ranges);
    let proxy = Proxy::new(opts);
    let [hidden, seen, stored] = [(); 3].map(|()| free_port());
    proxy
        .apply(vec![
            challenged_app("hidden", hidden, &u, CHECKED, ""),
            challenged_app("seen", seen, &u, CHECKED, ""),
            challenged_app("stored", stored, &u, TRUSTED, ""),
        ])
        .unwrap();
    let outside = from("203.0.113.5", GOOGLEBOT);

    // One crawler address that the agent can see, and nothing is said.
    assert!(!challenged(seen, &from("66.249.64.5", GOOGLEBOT)).await);
    for times in [9, 3] {
        assert!(warnings.about("may hide").is_empty());
        for _ in 0..times {
            assert!(challenged(seen, &outside).await);
            assert!(!challenged(hidden, &outside).await);
            assert!(!challenged(stored, &outside).await);
        }
    }
    let lines = warnings.about("may hide");
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].contains("\"hidden\""), "{lines:?}");
}

/// Anybody can point a domain name at an app, so a crawler seen from its own address with one Host
/// says nothing about the proxy in front of another.
#[tokio::test]
async fn a_crawler_seen_with_one_host_name_is_not_checked_on_another() {
    wafio_engine_fake::install();
    let up = http_upstream().await;
    let u = format!("http://{}", up.addr);
    let ranges = Arc::new(VerifiedBotChecker::new());
    ranges
        .load_crawler_ranges(Crawler::Googlebot, &["66.249.64.0/27"])
        .unwrap();
    let port = free_port();
    // The bot gate challenges what looks automated, and a custom rule the paths under /rule.
    let mut app = challenged_app("a", port, &u, CHECKED, "");
    let mut setup = wafio_proxy::testing::analysis_setup(
        br#"{"challenge":{"enabled":true,"trigger":"on_bot_detect","secret_key":"0123456789abcdef0123456789abcdef"}}"#,
    );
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
    app.analysis = Arc::new(setup);
    let (h, _) = Harness::serve_with(vec![app], |o| o.good_bots = Some(ranges));
    let ask = |path: &str, host: &str, ip: &str, ua: &str| {
        format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nAccept: text/html\r\nX-Forwarded-For: {ip}\r\nUser-Agent: {ua}\r\n\r\n"
        )
        .into_bytes()
    };
    // The address of a CDN that is not listed: every client it forwards has it.
    let cdn = |host: &str| ask("/", host, "203.0.113.5", GOOGLEBOT);
    let categories = || {
        h.events()
            .iter()
            .filter(|e| e.action == b"challenge")
            .map(|e| {
                e.categories
                    .iter()
                    .map(|c| String::from_utf8_lossy(c).into_owned())
                    .collect::<Vec<_>>()
                    .join(",")
            })
            .collect::<Vec<_>>()
    };

    assert!(!challenged(port, &cdn("app.test")).await);
    // One visit straight to the origin, under somebody else's domain name.
    assert!(!challenged(port, &ask("/", "other.example", "66.249.64.5", GOOGLEBOT)).await);
    assert!(!challenged(port, &cdn("app.test")).await);
    assert!(categories().is_empty(), "{:?}", categories());

    // That name is checked, and the decisions say why the crawler was challenged.
    assert!(challenged(port, &cdn("Other.Example.:443")).await);
    let rule = "203.0.113.5\r\nAccept-Language: en";
    assert!(challenged(port, &ask("/rule", "other.example", rule, GOOGLEBOT)).await);
    assert!(challenged(port, &ask("/", "other.example", "203.0.113.5", CHROME)).await);
    settle().await;
    let seen = categories();
    assert_eq!(seen.len(), 3, "{seen:?}");
    assert_eq!(seen[0], "BotChallenge,CrawlerAddress");
    // The custom rule's challenge says the same.
    assert!(
        seen[1].ends_with(",CrawlerAddress") && !seen[1].starts_with("BotChallenge"),
        "{seen:?}"
    );
    assert_eq!(seen[2], "BotChallenge");

    // The app's own name is checked once the crawler came to it from its own address.
    assert!(!challenged(port, &ask("/", "app.test", "66.249.64.5", GOOGLEBOT)).await);
    assert!(challenged(port, &cdn("app.test")).await);
}

#[test]
fn a_full_table_of_host_names_is_logged_once_for_an_app() {
    let warnings = Warnings::default();
    let _guard = tracing::subscriber::set_default(warnings.clone());
    let ranges = VerifiedBotChecker::new();
    ranges
        .load_crawler_ranges(Crawler::Googlebot, &["66.249.64.0/27"])
        .unwrap();
    let visit = |app: &str, n: usize| {
        let host = format!("h{n}.test");
        ranges.crawler_passes(
            app.as_bytes(),
            host.as_bytes(),
            Crawler::Googlebot,
            b"66.249.64.5",
            0,
        );
    };
    let full = || warnings.about("the most an app keeps");

    // Filling the table and coming back under its names says nothing.
    for n in 0..CRAWLER_HOSTS_MAX {
        visit("a", n);
        visit("a", n);
    }
    assert!(full().is_empty(), "{:?}", full());
    for app in ["a", "b"] {
        for n in 0..CRAWLER_HOSTS_MAX + 2 {
            visit(app, n);
        }
    }
    let lines = full();
    assert_eq!(lines.len(), 2, "{lines:?}");
    let first = format!("h{CRAWLER_HOSTS_MAX}.test");
    assert!(
        lines[0].contains("app \"a\"") && lines[0].contains(&first),
        "{lines:?}"
    );
    assert!(lines[1].contains("app \"b\""), "{lines:?}");
}
