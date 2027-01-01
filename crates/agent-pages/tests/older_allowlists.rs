//! What the allowlists of the challenge and of bot protection let through, whatever `good_bots`
//! says.

use wafio_agent_pages::browser_check::Gate;
use wafio_agent_pages::challenge::ChallengeSettings;
use wafio_agent_pages::challenge_handler::{
    ChallengeReason, ChallengeRequest, challenge_if_required, check_gate,
};
use wafio_agent_pages::goodbot::{Crawler, VerifiedBotChecker};
use wafio_engine_api::{BotLevel, BotScore};
use wafio_engine_rules::bot::{
    BotProtectionConfig, BotRequest, Headers, classify_bot, compile_bot_protection,
};

const NOW: i64 = 1_800_000_000;
const WEEK: i64 = 7 * 24 * 3600;
const GOOGLE: &str = "66.249.64.5";
const ELSEWHERE: &str = "203.0.113.5";
const GOOGLEBOT: &str = "Mozilla/5.0 (compatible; Googlebot/2.1)";

#[test]
fn the_names_of_the_challenge_allowlist_pass_as_before() {
    let settings = |list: &str| {
        let block = format!(
            r#"{{"enabled":true,"type":"js_challenge","trigger":"always","secret_key":"k","good_bot_allowlist":{list}}}"#
        );
        ChallengeSettings::from_rules_json(block.as_bytes()).unwrap()
    };
    // The default list, then the list of a new project.
    let default = settings("[]");
    let new_project = settings(r#"["facebookexternalhit","Twitterbot","LinkedInBot"]"#);
    let checker = VerifiedBotChecker::new();
    checker.load_ranges_from_cidrs(&["66.249.64.0/27"]);
    checker
        .load_crawler_ranges(Crawler::Googlebot, &["66.249.64.0/27"])
        .unwrap();
    checker
        .load_crawler_ranges(Crawler::Bingbot, &["157.55.39.0/24"])
        .unwrap();
    let challenged = |cfg, ua: &str, ip: &str, host: &str, verify, reason, now| {
        let request = ChallengeRequest {
            path: b"/",
            request_target: b"/",
            user_agent: ua.as_bytes(),
            host: host.as_bytes(),
            verify_crawler_addresses: verify,
            ..Default::default()
        };
        let ip = ip.as_bytes();
        challenge_if_required(&request, Some(cfg), ip, reason, Some(&checker), now).is_some()
    };
    use ChallengeReason::{BotGate, CustomRule, IpReputation};
    let (d, p) = (&default, &new_project);
    // In this order: what was seen before counts.
    #[rustfmt::skip]
    let rows = [
        // No real Googlebot was seen: the name passes.
        (d, GOOGLEBOT, ELSEWHERE, "a.test", true, BotGate, NOW, false),
        (d, GOOGLEBOT, GOOGLE, "a.test", true, BotGate, NOW, false),
        (d, GOOGLEBOT, ELSEWHERE, "a.test", true, BotGate, NOW, true),
        (d, GOOGLEBOT, ELSEWHERE, "b.test", true, BotGate, NOW, false),
        (d, GOOGLEBOT, ELSEWHERE, "a.test", false, BotGate, NOW, false),
        (d, GOOGLEBOT, ELSEWHERE, "a.test", true, BotGate, NOW + WEEK, false),
        (d, "bingbot/2.0", ELSEWHERE, "a.test", true, BotGate, NOW, false),
        (d, "curl/8.0", ELSEWHERE, "a.test", true, BotGate, NOW, true),
        // An address of the merged crawler list passes whatever the client calls itself.
        (d, "curl/8.0", GOOGLE, "a.test", true, BotGate, NOW, false),
        (d, "facebookexternalhit/1.1", ELSEWHERE, "a.test", true, BotGate, NOW, false),
        (p, "facebookexternalhit/1.1", ELSEWHERE, "a.test", true, BotGate, NOW, false),
        (p, "Twitterbot/1.0", ELSEWHERE, "a.test", true, BotGate, NOW, false),
        (p, GOOGLEBOT, ELSEWHERE, "c.test", true, BotGate, NOW, true),
        // A rule challenges every browser but not a verified good bot; a reputation hit, everyone.
        (d, "Mozilla/5.0", ELSEWHERE, "a.test", true, CustomRule, NOW, true),
        (d, "curl/8.0", GOOGLE, "a.test", true, CustomRule, NOW, false),
        (d, GOOGLEBOT, GOOGLE, "a.test", true, IpReputation, NOW, true),
    ];
    for (i, (cfg, ua, ip, host, verify, reason, now, want)) in rows.into_iter().enumerate() {
        let got = challenged(cfg, ua, ip, host, verify, reason, now);
        assert_eq!(got, want, "row {i}: {ua} from {ip} on {host}");
    }
}

#[test]
fn every_default_name_passes_and_bings_advertising_crawler_is_not_bingbot() {
    let settings = ChallengeSettings::from_rules_json(
        br#"{"enabled":true,"type":"js_challenge","trigger":"always","secret_key":"k"}"#,
    )
    .unwrap();
    let checker = VerifiedBotChecker::new();
    checker
        .load_crawler_ranges(Crawler::Bingbot, &["157.55.39.0/24"])
        .unwrap();
    let challenged = |ua: &str, ip: &str, verify| {
        let request = ChallengeRequest {
            path: b"/",
            request_target: b"/",
            user_agent: ua.as_bytes(),
            host: b"a.test",
            verify_crawler_addresses: verify,
            ..Default::default()
        };
        let reason = ChallengeReason::BotGate;
        let ip = ip.as_bytes();
        challenge_if_required(&request, Some(&settings), ip, reason, Some(&checker), NOW).is_some()
    };
    #[rustfmt::skip]
    let names = [
        "Googlebot", "Googlebot-Image", "Googlebot-Video", "Google-InspectionTool", "bingbot",
        "BingPreview", "DuckDuckBot", "YandexBot", "Baiduspider", "Slurp", "facebookexternalhit",
        "Twitterbot", "LinkedInBot", "Applebot", "AhrefsBot", "SemrushBot", "MJ12bot",
    ];
    for name in names {
        assert!(!challenged(name, ELSEWHERE, false), "{name}");
    }
    let adidxbot = "Mozilla/5.0 (compatible; adidxbot/2.0; +http://www.bing.com/bingbot.htm)";
    assert!(!challenged("bingbot/2.0", "157.55.39.1", true));
    assert!(challenged("bingbot/2.0", ELSEWHERE, true));
    assert!(!challenged(adidxbot, ELSEWHERE, true));
}

#[test]
fn the_allowed_user_agents_and_fingerprints_of_bot_protection_pass_as_before() {
    let mut cfg = BotProtectionConfig::default();
    (cfg.enabled, cfg.mode, cfg.base_score) = (true, "block".into(), 100);
    cfg.ua_allowlist = vec!["GoodMonitor".into()];
    cfg.ua_blocklist = vec!["curl".into()];
    cfg.ja4_allowlist = vec!["t13d-good".into()];
    cfg.ja3_allowlist = vec!["abc123".into()];
    compile_bot_protection(&mut cfg);
    let headers = Headers::default();
    let reason = |cfg: &BotProtectionConfig, ua: &str, ja4: &str, ja3: &str| {
        let request = BotRequest {
            method: b"GET",
            uri: b"/",
            user_agent: ua.as_bytes(),
            ja3: ja3.as_bytes(),
            ja4: ja4.as_bytes(),
            headers: &headers,
            plain_http: false,
        };
        classify_bot(&request, Some(cfg)).reason
    };
    for (ua, ja4, ja3, want) in [
        ("x goodmonitor/1", "", "", "BOT_UA_ALLOW"),
        ("curl/8.0 GoodMonitor", "", "", "BOT_UA_ALLOW"),
        ("curl/8.0", "t13d-good", "", "BOT_JA4_ALLOW"),
        ("curl/8.0", "", "abc123", "BOT_JA3_ALLOW"),
        ("curl/8.0", "", "", "BOT_UA_BLOCK"),
        // Several values, one a line: the list counts only with all of them on it.
        ("curl/8.0", "t13d-good\nT13D-Good", "", "BOT_JA4_ALLOW"),
        ("curl/8.0", "t13d-good\nother", "", "BOT_UA_BLOCK"),
    ] {
        assert_eq!(reason(&cfg, ua, ja4, ja3), want, "{ua} {ja4} {ja3}");
    }
    cfg.enabled = false;
    assert_eq!(reason(&cfg, "GoodMonitor", "t13d-good", "abc123"), "");
}

#[test]
fn with_the_bot_score_a_name_alone_leaves_out_only_the_check_of_every_visitor() {
    let settings = |trigger: &str| {
        let block = format!(
            r#"{{"enabled":true,"type":"js_challenge","trigger":"{trigger}","secret_key":"k","good_bot_allowlist":["Googlebot","facebookexternalhit"]}}"#
        );
        ChallengeSettings::from_rules_json(block.as_bytes()).unwrap()
    };
    let (every, detected) = (settings("always"), settings("on_bot_detect"));
    let checker = VerifiedBotChecker::new();
    checker
        .load_crawler_ranges(
            Crawler::Googlebot,
            &["66.249.64.0/27", "2001:4860:4801::/48"],
        )
        .unwrap();
    let passes = |level: Option<BotLevel>,
                  cfg,
                  ua: &str,
                  ip: &str,
                  reason,
                  bot_block,
                  verify_crawler_addresses| {
        let score = level.map(|level| BotScore {
            level,
            ..Default::default()
        });
        let request = ChallengeRequest {
            method: b"GET",
            path: b"/",
            request_target: b"/",
            accept: b"text/html",
            user_agent: ua.as_bytes(),
            host: b"a.test",
            verify_crawler_addresses,
            bot_block,
            score: score.as_ref(),
            ..Default::default()
        };
        let ip = ip.as_bytes();
        check_gate(&request, Some(cfg), ip, reason, Some(&checker), NOW) == Gate::Pass
    };
    use ChallengeReason::{BotGate, CustomRule};
    let facebook = "facebookexternalhit/1.1";
    #[rustfmt::skip]
    let rows = [
        (&every, GOOGLEBOT, ELSEWHERE, BotGate, false),
        (&every, facebook, ELSEWHERE, BotGate, false),
        (&every, GOOGLEBOT, ELSEWHERE, CustomRule, false),
        (&every, facebook, ELSEWHERE, CustomRule, false),
        (&detected, GOOGLEBOT, ELSEWHERE, BotGate, false),
        (&detected, facebook, ELSEWHERE, BotGate, false),
        // An address on the crawler's published list proves the name, of either family.
        (&every, GOOGLEBOT, GOOGLE, CustomRule, true),
        (&every, GOOGLEBOT, "2001:4860:4801::5", CustomRule, true),
        (&detected, GOOGLEBOT, GOOGLE, BotGate, true),
        // Not the name of another.
        (&every, facebook, GOOGLE, CustomRule, false),
    ];
    for (i, (cfg, ua, ip, reason, want)) in rows.into_iter().enumerate() {
        for verify in [false, true] {
            let got = passes(
                Some(BotLevel::Check),
                cfg,
                ua,
                ip,
                reason,
                Some(true),
                verify,
            );
            assert_eq!(got, want, "row {i}, verify {verify}: {ua} from {ip}");
            assert!(
                passes(Some(BotLevel::Check), cfg, ua, ip, reason, None, verify),
                "row {i} without the bot score"
            );
            let clear = passes(
                Some(BotLevel::Clear),
                cfg,
                ua,
                ip,
                reason,
                Some(true),
                verify,
            );
            assert_eq!(
                clear,
                want || reason == BotGate,
                "row {i}, nothing against it"
            );
            // An agent without the score: the headers of these programs decide where it would.
            let none = passes(None, cfg, ua, ip, reason, Some(true), verify);
            let every_visitor = reason == BotGate && std::ptr::eq(cfg, &every);
            assert_eq!(none, want || every_visitor, "row {i}, no score");
        }
    }
}
