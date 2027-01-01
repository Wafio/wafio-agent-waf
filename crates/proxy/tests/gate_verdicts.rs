//! What the decision of a request holds when the IP reputation gate, a custom rule's challenge and the mode of
//! the app meet the verdict of the engine: the action, the categories and the detail the event records, and the
//! status the client gets.

mod common;

use std::sync::Arc;

use common::*;
use wafio_agent_pages::iprep::{AddressRange, ReputationChecker, ReputationLists};
use wafio_engine_rules::{CustomGuiRule, RuleCondition};
use wafio_proxy::{AppSpec, Proxy, ProxyOptions};

const LEVEL1: &str = "203.0.113.9";
const LEVEL2: &str = "198.51.100.7";
const SECRET_KEY: &str = "0123456789abcdef0123456789abcdef";
const SQLI: &str = "/item?id=wafio-test-sql";

fn address(ip: &str) -> u32 {
    let p: Vec<u8> = ip.split('.').map(|n| n.parse().unwrap()).collect();
    u32::from_be_bytes([p[0], p[1], p[2], p[3]])
}

/// An app behind a trusted local proxy that names the client in X-Forwarded-For. `challenge` is the rest of the
/// challenge object of the rules; `rule` adds a custom rule that challenges the paths under `/rule`.
fn gated_app(
    id: &str,
    port: u16,
    upstream: &str,
    mode: &str,
    challenge: &str,
    rule: bool,
) -> AppSpec {
    let rules = format!(
        r#"{{"challenge":{{"ip_rep_enabled":true,"ip_rep_block_level1":true,"allow_local_ips":false,"secret_key":"{SECRET_KEY}"{challenge}}}}}"#
    );
    let mut setup = wafio_proxy::testing::analysis_setup(rules.as_bytes());
    if rule {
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
    }
    let mut a = app(id, port, upstream);
    a.mode = mode.into();
    a.proxy_config = br#"{"trust_forwarded":true,"trusted_proxies":["127.0.0.1"]}"#.to_vec();
    a.analysis = Arc::new(setup);
    a
}

/// An app whose custom rules block the path `/closed`.
fn closed_app(id: &str, port: u16, upstream: &str, mode: &str) -> AppSpec {
    let mut setup = wafio_proxy::testing::analysis_setup(b"{}");
    setup.analyze.custom_gui_rules = closed_scripts(&["/closed"]);
    let mut a = app(id, port, upstream);
    a.mode = mode.into();
    a.analysis = Arc::new(setup);
    a
}

fn from(path: &str, ip: &str) -> Vec<u8> {
    format!(
        "GET {path} HTTP/1.1\r\nHost: app.test\r\nAccept: text/html\r\nAccept-Language: en\r\nSec-Fetch-Mode: navigate\r\nUser-Agent: Mozilla/5.0 Chrome/120\r\nX-Forwarded-For: {ip}\r\n\r\n"
    )
    .into_bytes()
}

fn render(name: &str, reply: &ReplyParts, e: &wafio_proxy::DecisionEvent) -> String {
    let cats: Vec<&str> = e.categories.iter().map(|c| s(c)).collect();
    format!(
        "{name}: status={} mitigated={:?} action={} method={} mode={} cats={cats:?} detail={:?} source={:?} event_status={}",
        reply.status,
        reply.header("x-wafio-mitigated"),
        s(&e.action),
        s(&e.analyze_method),
        s(&e.mode),
        s(&e.match_detail),
        s(&e.match_source),
        e.status,
    )
}

#[tokio::test]
async fn the_gate_notes_and_the_engine_verdict_merge_into_one_decision() {
    wafio_engine_fake::install();
    let up = http_upstream().await;
    let events: Events = Arc::default();
    let ev = events.clone();
    let mut opts = ProxyOptions::new(Arc::new(move |e| ev.lock().unwrap().push(e)));
    let checker = ReputationChecker::new();
    checker.store(ReputationLists {
        block: vec![AddressRange {
            start: address(LEVEL1),
            end: address(LEVEL1),
        }],
        challenge: vec![AddressRange {
            start: address(LEVEL2),
            end: address(LEVEL2),
        }],
    });
    opts.ip_rep = Some(Arc::new(checker));
    let proxy = Proxy::new(opts);
    let u = format!("http://{}", up.addr);
    let ports: Vec<u16> = (0..8).map(|_| free_port()).collect();
    let on = r#","enabled":true,"trigger":"on_bot_detect""#;
    proxy
        .apply(vec![
            gated_app("blk", ports[0], &u, "block", "", false),
            gated_app("mon", ports[1], &u, "monitor", "", false),
            gated_app("chl", ports[2], &u, "block", on, false),
            gated_app("rule-blk", ports[3], &u, "block", on, true),
            gated_app("rule-mon", ports[4], &u, "monitor", on, true),
            gated_app("rule-off", ports[5], &u, "block", "", true),
            closed_app("closed-blk", ports[6], &u, "block"),
            closed_app("closed-mon", ports[7], &u, "monitor"),
        ])
        .unwrap();
    let at =
        |i: usize| -> std::net::SocketAddr { format!("127.0.0.1:{}", ports[i]).parse().unwrap() };
    let last = || events.lock().unwrap().last().cloned().expect("an event");

    let mut out: Vec<String> = Vec::new();
    let ask = |name: &str, port: usize, path: &str, ip: &str| {
        let raw = from(path, ip);
        let name = name.to_string();
        let target = at(port);
        async move { (name, one(target, &raw).await) }
    };
    for (name, port, path, ip) in [
        ("block mode, level 1, clean", 0, "/p", LEVEL1),
        ("block mode, level 1, attack", 0, SQLI, LEVEL1),
        ("monitor mode, level 1, clean", 1, "/p", LEVEL1),
        ("monitor mode, level 1, attack", 1, SQLI, LEVEL1),
        ("block mode, level 2, challenge off, clean", 0, "/p", LEVEL2),
        (
            "block mode, level 2, challenge off, attack",
            0,
            SQLI,
            LEVEL2,
        ),
        ("monitor mode, level 2, clean", 1, "/p", LEVEL2),
        ("monitor mode, level 2, attack", 1, SQLI, LEVEL2),
        ("block mode, level 2, challenge on, clean", 2, "/p", LEVEL2),
        ("block mode, level 2, challenge on, attack", 2, SQLI, LEVEL2),
        ("block mode, other client, attack", 0, SQLI, "192.0.2.1"),
        ("monitor mode, other client, attack", 1, SQLI, "192.0.2.1"),
        ("rule challenge, block mode", 3, "/rule/a", "192.0.2.1"),
        ("rule challenge, monitor mode", 4, "/rule/a", "192.0.2.1"),
        (
            "rule challenge, monitor mode, level 2",
            4,
            "/rule/a",
            LEVEL2,
        ),
        ("rule challenge, challenge off", 5, "/rule/a", "192.0.2.1"),
        (
            "rule challenge, challenge off, level 2",
            5,
            "/rule/a",
            LEVEL2,
        ),
        (
            "rule challenge, level 1, monitor mode",
            4,
            "/rule/a",
            LEVEL1,
        ),
        (
            "rule challenge and an attack",
            3,
            "/rule/a?id=wafio-test-sql",
            "192.0.2.1",
        ),
        ("closed path, block mode", 6, "/closed", "192.0.2.1"),
        ("closed path, monitor mode", 7, "/closed", "192.0.2.1"),
        ("closed path, other path", 6, "/open", "192.0.2.1"),
    ] {
        let (name, reply) = ask(name, port, path, ip).await;
        out.push(render(&name, &reply, &last()));
    }
    let got = out.join("\n");
    assert_eq!(got, EXPECTED.trim());
}

const EXPECTED: &str = r####"
block mode, level 1, clean: status=403 mitigated=None action=block method=challenge_gate mode=block cats=["IPReputation"] detail="iprep_level1" source="" event_status=403
block mode, level 1, attack: status=403 mitigated=None action=block method=challenge_gate mode=block cats=["IPReputation"] detail="iprep_level1" source="" event_status=403
monitor mode, level 1, clean: status=200 mitigated=None action=monitor method=challenge_gate mode=monitor cats=["IPReputation"] detail="iprep_level1" source="" event_status=200
monitor mode, level 1, attack: status=200 mitigated=None action=monitor method=semantic mode=monitor cats=["SQLi", "IPReputation"] detail="sql:test_marker; iprep_level1" source="query" event_status=200
block mode, level 2, challenge off, clean: status=200 mitigated=None action=log method=challenge_gate mode=block cats=["IPReputation"] detail="iprep_level2; challenge_off" source="" event_status=200
block mode, level 2, challenge off, attack: status=403 mitigated=None action=block method=semantic mode=block cats=["SQLi", "IPReputation"] detail="sql:test_marker; iprep_level2; challenge_off" source="query" event_status=403
monitor mode, level 2, clean: status=200 mitigated=None action=log method=challenge_gate mode=monitor cats=["IPReputation"] detail="iprep_level2; monitor_mode" source="" event_status=200
monitor mode, level 2, attack: status=200 mitigated=None action=monitor method=semantic mode=monitor cats=["SQLi", "IPReputation"] detail="sql:test_marker; iprep_level2; monitor_mode" source="query" event_status=200
block mode, level 2, challenge on, clean: status=200 mitigated=Some("challenge") action=challenge method=challenge_gate mode=block cats=["BotChallenge", "IPReputation"] detail="iprep_challenge" source="" event_status=200
block mode, level 2, challenge on, attack: status=200 mitigated=Some("challenge") action=challenge method=challenge_gate mode=block cats=["BotChallenge", "IPReputation"] detail="iprep_challenge" source="" event_status=200
block mode, other client, attack: status=403 mitigated=None action=block method=semantic mode=block cats=["SQLi"] detail="sql:test_marker" source="query" event_status=403
monitor mode, other client, attack: status=200 mitigated=None action=monitor method=semantic mode=monitor cats=["SQLi"] detail="sql:test_marker" source="query" event_status=200
rule challenge, block mode: status=200 mitigated=Some("challenge") action=challenge method=custom_rule mode=block cats=["CustomRule"] detail="custom_gui_rule:r1" source="" event_status=200
rule challenge, monitor mode: status=200 mitigated=None action=allow method=custom_rule mode=monitor cats=["CustomRule"] detail="custom_gui_rule:r1" source="" event_status=200
rule challenge, monitor mode, level 2: status=200 mitigated=None action=log method=custom_rule mode=monitor cats=["CustomRule", "IPReputation"] detail="custom_gui_rule:r1; iprep_level2; monitor_mode" source="" event_status=200
rule challenge, challenge off: status=200 mitigated=None action=allow method=custom_rule mode=block cats=["CustomRule"] detail="custom_gui_rule:r1" source="" event_status=200
rule challenge, challenge off, level 2: status=200 mitigated=None action=log method=custom_rule mode=block cats=["CustomRule", "IPReputation"] detail="custom_gui_rule:r1; iprep_level2; challenge_off" source="" event_status=200
rule challenge, level 1, monitor mode: status=200 mitigated=None action=monitor method=challenge_gate mode=monitor cats=["IPReputation"] detail="iprep_level1" source="" event_status=200
rule challenge and an attack: status=403 mitigated=None action=block method=semantic mode=block cats=["SQLi"] detail="sql:test_marker; custom_gui_rule:r1" source="query" event_status=403
closed path, block mode: status=403 mitigated=None action=block method=custom_rule mode=block cats=["CustomRule"] detail="custom_gui_rule:closed /closed" source="" event_status=403
closed path, monitor mode: status=200 mitigated=None action=monitor method=custom_rule mode=monitor cats=["CustomRule"] detail="custom_gui_rule:closed /closed" source="" event_status=200
closed path, other path: status=200 mitigated=None action=allow method=semantic mode=block cats=[] detail="" source="" event_status=200
"####;

#[tokio::test]
async fn an_app_can_keep_detection_details_off_its_block_page() {
    wafio_engine_fake::install();
    let up = http_upstream().await;
    let proxy = Proxy::new(ProxyOptions::new(Arc::new(|_| {})));
    let u = format!("http://{}", up.addr);
    let ports = [free_port(), free_port()];
    let mut off = app("off", ports[1], &u);
    off.proxy_config = br#"{"block_details":false}"#.to_vec();
    proxy.apply(vec![app("on", ports[0], &u), off]).unwrap();
    let mut pages = Vec::new();
    for port in ports {
        let reply = one(format!("127.0.0.1:{port}").parse().unwrap(), &get(SQLI)).await;
        assert_eq!(reply.status, 403);
        pages.push(reply.text());
    }
    assert!(pages[0].contains("class=\"detail\""), "{}", pages[0]);
    assert!(!pages[1].contains("class=\"detail\""), "{}", pages[1]);
    // The page of a path with a broken escape names no category, with the setting on or off.
    for port in ports {
        let reply = one(format!("127.0.0.1:{port}").parse().unwrap(), &get("/a%zzb")).await;
        assert_eq!(reply.status, 400);
        let page = reply.text();
        assert!(!page.contains("ProtocolAttack"), "{page}");
        assert!(!page.contains("invalid_path_encoding"), "{page}");
        assert!(page.contains("Request Blocked"), "{page}");
        assert!(!page.contains("Suspended"), "{page}");
    }
}

#[tokio::test]
async fn a_monitoring_app_can_have_the_browser_check_only_record() {
    let up = http_upstream().await;
    let u = format!("http://{}", up.addr);
    let challenged = |id: &str, port: u16, mode: &str, keys: &str| {
        let mut a = app(id, port, &u);
        a.mode = mode.into();
        a.analysis = analysis_setup(&format!(
            r#"{{"challenge":{{"enabled":true,"allow_local_ips":false,"secret_key":"{SECRET_KEY}"{keys}}}}}"#
        ));
        a
    };
    let ports = [free_port(), free_port(), free_port()];
    wafio_engine_fake::install();
    let (h, _) = Harness::serve(vec![
        challenged("follows", ports[0], "monitor", r#","follow_mode":true"#),
        challenged("unsaid", ports[1], "monitor", ""),
        challenged("blocks", ports[2], "block", r#","follow_mode":true"#),
    ]);
    let request =
        b"GET / HTTP/1.1\r\nHost: app.test\r\nAccept: text/html\r\nUser-Agent: Mozilla/5.0\r\n\r\n";
    let mut got = Vec::new();
    for port in ports {
        let reply = one(format!("127.0.0.1:{port}").parse().unwrap(), request).await;
        got.push(reply.header("x-wafio-mitigated") == Some("challenge"));
    }
    assert_eq!(got, [false, true, true]);
    assert_eq!(up.accepts(), 1);
    let events = h.events();
    let followed = events.iter().find(|e| s(&e.app_id) == "follows").unwrap();
    assert_eq!(
        (s(&followed.action), s(&followed.analyze_method)),
        ("log", "challenge_gate")
    );
    assert_eq!(followed.categories, vec![b"BotChallenge".to_vec()]);
    assert!(s(&followed.match_detail).contains("monitor_mode"));

    // The check's own endpoint answers in both modes.
    let post =
        b"POST /_wafio/challenge/verify HTTP/1.1\r\nHost: app.test\r\nContent-Length: 0\r\n\r\n";
    let reply = one(format!("127.0.0.1:{}", ports[0]).parse().unwrap(), post).await;
    assert_eq!(up.accepts(), 1, "{}", reply.status);
}

#[tokio::test]
async fn the_reason_of_a_blocked_path_is_in_the_decision_record() {
    wafio_engine_fake::install();
    let up = http_upstream().await;
    let port = free_port();
    let mut a = app("closed", port, &format!("http://{}", up.addr));
    a.analysis = analysis_setup(
        r#"{"path_exceptions":[{"path":"/admin","match":"prefix","block":{"message":"closed for the audit"}}]}"#,
    );
    let (h, addr) = Harness::serve(vec![a]);
    let reply = one(addr, &get("/admin")).await;
    assert_eq!(reply.status, 403);
    assert!(reply.text().contains("closed for the audit"));
    let e = h.last_event();
    assert_eq!(
        (s(&e.action), s(&e.match_detail)),
        ("block", "closed for the audit")
    );
}
