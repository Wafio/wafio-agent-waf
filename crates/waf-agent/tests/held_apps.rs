//! An application whose settings in a bundle cannot be used keeps what it ran with, or is not
//! served when it is new. The other applications take the bundle, and the control plane is told.

use std::sync::Arc;
use std::time::SystemTime;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wafio_agent_pages::goodbot::VerifiedBotChecker;
use wafio_control::{BundleError, BundleSink, load_bundle_cache, save_bundle_cache};
use wafio_proto::v1::EdgeFeatureState;
use wafio_waf_agent::agent::{Agent, Sink};
use wafio_waf_agent::executor::{Stores, startup_executor};
use wafio_waf_agent::ready::{Ready, ReadyActions};

mod common;
use common::free_port;

/// An agent with a proxy, fed the way the control link feeds it.
struct Rig {
    rt: tokio::runtime::Runtime,
    agent: Arc<Agent>,
    sink: Sink,
}

impl Rig {
    fn new() -> Rig {
        let rt = wafio_proxy::runtime_builder().build().unwrap();
        let _g = rt.enter();
        let stores = Stores::new();
        let base = startup_executor(&stores, "", None).unwrap();
        let proxy = Arc::new(wafio_proxy::Proxy::new(wafio_proxy::ProxyOptions::new(
            Arc::new(|_| {}),
        )));
        let agent = Arc::new(Agent::new(
            base,
            stores,
            proxy,
            Arc::new(VerifiedBotChecker::new()),
            Arc::new(Ready::new(ReadyActions::default())),
        ));
        drop(_g);
        let sink = Sink(agent.clone());
        Rig { rt, agent, sink }
    }

    fn apply(&self, generation: i64, bundle: &str) {
        self.try_apply(generation, bundle).unwrap();
    }

    fn try_apply(&self, generation: i64, bundle: &str) -> Result<(), BundleError> {
        let _g = self.rt.enter();
        self.sink.apply(bundle.as_bytes(), generation)
    }

    /// An application that answers every request with `tag`.
    fn backend(&self, tag: &'static str) -> String {
        let l = self.rt.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let addr = l.local_addr().unwrap();
        self.rt.spawn(async move {
            while let Ok((mut s, _)) = l.accept().await {
                tokio::spawn(async move {
                    let _ = s.read(&mut [0; 4096]).await;
                    let r = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{tag}",
                        tag.len()
                    );
                    let _ = s.write_all(r.as_bytes()).await;
                });
            }
        });
        format!("http://{addr}")
    }

    /// The body the application on `port` answers with; None when nothing listens there.
    fn served(&self, port: u16) -> Option<String> {
        self.rt.block_on(async {
            let mut s = TcpStream::connect(("127.0.0.1", port)).await.ok()?;
            s.write_all(b"GET / HTTP/1.1\r\nHost: app.test\r\nUser-Agent: Mozilla/5.0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut out = String::new();
            s.read_to_string(&mut out).await.unwrap();
            assert!(out.starts_with("HTTP/1.1 200"), "{out}");
            Some(out.rsplit("\r\n\r\n").next().unwrap().to_string())
        })
    }

    /// What the control plane hears about `app_id` as a whole; None while nothing is wrong.
    fn refused(&self, app_id: &str) -> Option<EdgeFeatureState> {
        self.agent
            .edge_statuses(true)
            .into_iter()
            .filter(|s| s.app_id == app_id)
            .flat_map(|s| s.features)
            .find(|f| f.feature == "app")
    }
}

/// `more` is the rest of the object, starting with a comma.
fn app(id: &str, port: u16, upstream: &str, more: &str) -> String {
    format!(
        r#"{{"app_id":"{id}","listen_host":"127.0.0.1","listen_port":{port},"upstream":"{upstream}","mode":"block"{more}}}"#
    )
}

fn bundle(rules: &str, apps: &[String]) -> String {
    format!(
        r#"{{"agent_id":"a","project_id":"p","rules_json":{rules},"apps":[{}]}}"#,
        apps.join(",")
    )
}

const BAD_TIMEOUT: &str = r#","proxy_config":{"timeouts":{"read_ms":"fast"}}"#;

fn refusal(state: Option<EdgeFeatureState>) -> (String, String, bool, String) {
    let s = state.expect("the app is reported");
    (s.state, s.code, s.running_previous, s.detail)
}

#[test]
fn an_app_that_cannot_take_its_settings_keeps_the_old_ones_and_the_others_change() {
    let rig = Rig::new();
    let (old, new) = (rig.backend("old"), rig.backend("new"));
    let (a, b) = (free_port(), free_port());
    rig.apply(
        1,
        &bundle("{}", &[app("a", a, &old, ""), app("b", b, &old, "")]),
    );

    rig.apply(
        2,
        &bundle(
            "{}",
            &[app("a", a, &new, BAD_TIMEOUT), app("b", b, &new, "")],
        ),
    );
    assert_eq!(rig.served(a).as_deref(), Some("old"));
    assert_eq!(rig.served(b).as_deref(), Some("new"));
    let (state, code, running_previous, detail) = refusal(rig.refused("a"));
    assert_eq!(
        (state.as_str(), code.as_str(), running_previous),
        ("refused", "invalid", true)
    );
    assert!(
        detail.contains("timeouts.read_ms") && !detail.contains("fast"),
        "{detail}"
    );
    assert!(rig.refused("b").is_none());

    rig.apply(
        3,
        &bundle("{}", &[app("a", a, &new, ""), app("b", b, &new, "")]),
    );
    assert_eq!(rig.served(a).as_deref(), Some("new"));
    assert!(rig.refused("a").is_none());
}

#[test]
fn a_new_app_that_fails_is_not_served_and_a_removed_one_goes() {
    let rig = Rig::new();
    let old = rig.backend("old");
    let (a, b, c) = (free_port(), free_port(), free_port());
    rig.apply(
        1,
        &bundle("{}", &[app("a", a, &old, ""), app("b", b, &old, "")]),
    );

    let websocket = r#","rules_json":{"websocket":{"limits":{"max_text_bytes":-1}}}"#;
    rig.apply(
        2,
        &bundle("{}", &[app("b", b, &old, ""), app("c", c, &old, websocket)]),
    );
    assert_eq!(rig.served(a), None);
    assert_eq!(rig.served(b).as_deref(), Some("old"));
    assert_eq!(rig.served(c), None);
    assert!(!refusal(rig.refused("c")).2);
}

#[test]
fn an_address_of_a_held_app_goes_to_the_app_that_takes_it() {
    let rig = Rig::new();
    let (old, new) = (rig.backend("old"), rig.backend("new"));
    let (first, second) = (free_port(), free_port());
    rig.apply(1, &bundle("{}", &[app("a", first, &old, "")]));

    rig.apply(
        2,
        &bundle(
            "{}",
            &[
                app("a", second, &old, BAD_TIMEOUT),
                app("b", first, &new, ""),
            ],
        ),
    );
    assert_eq!(rig.served(first).as_deref(), Some("new"));
    assert_eq!(rig.served(second), None);
    assert!(!refusal(rig.refused("a")).2);
}

#[test]
fn project_rules_that_cannot_be_read_hold_only_the_apps_that_take_them() {
    let rig = Rig::new();
    let (old, new) = (rig.backend("old"), rig.backend("new"));
    let (a, b) = (free_port(), free_port());
    let own = r#","rules_json":{"l7_flood":{"enabled":false}}"#;
    rig.apply(
        1,
        &bundle("{}", &[app("a", a, &old, ""), app("b", b, &old, own)]),
    );

    rig.apply(
        2,
        &bundle(
            r#"{"Thresholds":{"block":100},"thresholds":{"block":110}}"#,
            &[app("a", a, &new, ""), app("b", b, &new, own)],
        ),
    );
    assert_eq!(rig.served(a).as_deref(), Some("old"));
    assert_eq!(rig.served(b).as_deref(), Some("new"));
    let (_, _, running_previous, detail) = refusal(rig.refused("a"));
    assert!(running_previous && detail.contains("project"), "{detail}");
    assert!(rig.refused("b").is_none());
}

#[test]
fn a_restart_keeps_what_is_in_force_and_says_it_again() {
    let host = Rig::new();
    let (old, new) = (host.backend("old"), host.backend("new"));
    let (a, b) = (free_port(), free_port());
    let first = bundle("{}", &[app("a", a, &old, ""), app("b", b, &old, "")]);
    let second = bundle(
        "{}",
        &[app("a", a, &new, BAD_TIMEOUT), app("b", b, &new, "")],
    );
    let cache = common::Scratch::new("held-restart");
    {
        let rig = Rig::new();
        rig.apply(1, &first);
        assert!(rig.sink.to_keep().is_none(), "the bundle as sent is kept");
        rig.apply(2, &second);
        let kept = rig.sink.to_keep().expect("a rewritten bundle");
        save_bundle_cache(&cache, &kept, 2, SystemTime::now()).unwrap();
    }
    let rig = Rig::new();
    let cached = load_bundle_cache(&cache, &|bytes| rig.sink.check(bytes)).unwrap();
    assert_eq!(cached.generation, 2);
    // Start without a control plane.
    rig.apply(2, std::str::from_utf8(&cached.bundle).unwrap());
    assert_eq!(rig.served(a).as_deref(), Some("old"));
    assert_eq!(rig.served(b).as_deref(), Some("new"));
    assert!(refusal(rig.refused("a")).2);
    // A control plane sends the same bundle again.
    rig.apply(2, &second);
    assert_eq!(rig.served(a).as_deref(), Some("old"));
    assert!(refusal(rig.refused("a")).2);
    assert!(rig.sink.to_keep().is_some());
    // And then the corrected one.
    rig.apply(
        3,
        &bundle("{}", &[app("a", a, &new, ""), app("b", b, &new, "")]),
    );
    assert_eq!(rig.served(a).as_deref(), Some("new"));
    assert!(rig.refused("a").is_none() && rig.sink.to_keep().is_none());
}

/// The control plane refuses these on save. The agent takes them as it always has: a negative
/// timeout is none, and the largest numbers are kept.
#[test]
fn limits_out_of_range_are_taken_and_hold_back_nothing() {
    let rig = Rig::new();
    let old = rig.backend("old");
    let (a, b) = (free_port(), free_port());
    let odd = r#","proxy_config":{"timeouts":{"read_ms":-5,"write_ms":9223372036854775807},"read_buf":9223372036854775807}"#;
    rig.apply(
        1,
        &bundle("{}", &[app("a", a, &old, odd), app("b", b, &old, "")]),
    );
    assert_eq!(rig.served(a).as_deref(), Some("old"));
    assert_eq!(rig.served(b).as_deref(), Some("old"));
    assert!(rig.refused("a").is_none());
}

fn another_program() -> (std::net::TcpListener, u16) {
    let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = held.local_addr().unwrap().port();
    (held, port)
}

#[test]
fn a_port_another_program_holds_keeps_only_its_app_on_the_old_one() {
    let rig = Rig::new();
    let (old, new) = (rig.backend("old"), rig.backend("new"));
    let (a, b) = (free_port(), free_port());
    rig.apply(
        1,
        &bundle("{}", &[app("a", a, &old, ""), app("b", b, &old, "")]),
    );

    let (held, taken) = another_program();
    let new_port = free_port();
    let second = bundle(
        "{}",
        &[
            app("a", taken, &new, ""),
            app("b", b, &new, ""),
            app("c", new_port, &new, ""),
        ],
    );
    assert!(matches!(
        rig.try_apply(2, &second),
        Err(BundleError::Bind(_))
    ));
    // It listens where it did, with the upstream of the new bundle.
    assert_eq!(rig.served(a).as_deref(), Some("new"));
    assert_eq!(rig.served(b).as_deref(), Some("new"));
    assert_eq!(rig.served(new_port).as_deref(), Some("new"));
    let (state, code, running_previous, detail) = refusal(rig.refused("a"));
    assert_eq!(
        (state.as_str(), code.as_str(), running_previous),
        ("refused", "listen_refused", true)
    );
    assert_eq!(
        detail,
        format!("listener 127.0.0.1:{taken}: address already in use")
    );
    assert!(rig.refused("b").is_none() && rig.refused("c").is_none());

    // The same bundle again, as the link retries it, once the port is free.
    drop(held);
    rig.apply(2, &second);
    assert_eq!(rig.served(taken).as_deref(), Some("new"));
    assert_eq!(rig.served(a), None);
    assert!(rig.refused("a").is_none());
}

#[test]
fn a_new_app_on_an_address_it_cannot_have_waits_in_the_kept_bundle() {
    let rig = Rig::new();
    let up = rig.backend("up");
    let (a, b) = (free_port(), free_port());
    let elsewhere = app("b", b, &up, "").replace(
        r#""listen_host":"127.0.0.1""#,
        r#""listen_host":"192.0.2.1""#,
    );
    let sent = bundle("{}", &[app("a", a, &up, ""), elsewhere]);
    assert!(matches!(rig.try_apply(1, &sent), Err(BundleError::Bind(_))));
    assert_eq!(rig.served(a).as_deref(), Some("up"));
    let (_, _, running_previous, detail) = refusal(rig.refused("b"));
    assert!(!running_previous);
    assert_eq!(
        detail,
        format!("listener 192.0.2.1:{b}: cannot assign requested address")
    );

    // A start from the kept bundle tries the app again.
    let kept = String::from_utf8(rig.sink.to_keep().unwrap()).unwrap();
    assert!(kept.contains("192.0.2.1"), "{kept}");
    let restarted = Rig::new();
    assert!(matches!(
        restarted.try_apply(1, &kept),
        Err(BundleError::Bind(_))
    ));
}

#[test]
fn a_port_one_app_releases_is_taken_by_another_in_the_same_bundle() {
    let rig = Rig::new();
    let up = rig.backend("up");
    let (other, last) = (rig.backend("other"), rig.backend("last"));
    let (p, q, r) = (free_port(), free_port(), free_port());
    rig.apply(1, &bundle("{}", &[app("a", p, &up, "")]));
    rig.apply(
        2,
        &bundle("{}", &[app("a", q, &up, ""), app("b", p, &other, "")]),
    );
    assert_eq!(rig.served(p).as_deref(), Some("other"));
    assert_eq!(rig.served(q).as_deref(), Some("up"));
    // The other order in the bundle, the other way round.
    rig.apply(
        3,
        &bundle("{}", &[app("a", q, &last, ""), app("b", r, &other, "")]),
    );
    assert_eq!(rig.served(p), None);
    rig.apply(
        4,
        &bundle("{}", &[app("a", r, &last, ""), app("b", q, &other, "")]),
    );
    assert_eq!(rig.served(r).as_deref(), Some("last"));
    assert_eq!(rig.served(q).as_deref(), Some("other"));
}

#[test]
fn later_changes_reach_an_app_that_waits_for_its_address_and_a_restart_keeps_them() {
    let host = Rig::new();
    let (old, new, newer) = (
        host.backend("old"),
        host.backend("new"),
        host.backend("newer"),
    );
    let a = free_port();
    let (held, taken) = another_program();
    let cache = common::Scratch::new("held-address");
    {
        let rig = Rig::new();
        rig.apply(1, &bundle("{}", &[app("a", a, &old, "")]));
        for (generation, upstream) in [(2, &new), (3, &newer)] {
            let sent = bundle("{}", &[app("a", taken, upstream, "")]);
            assert!(matches!(
                rig.try_apply(generation, &sent),
                Err(BundleError::Bind(_))
            ));
        }
        assert_eq!(rig.served(a).as_deref(), Some("newer"));
        let kept = rig.sink.to_keep().expect("a rewritten bundle");
        save_bundle_cache(&cache, &kept, 3, SystemTime::now()).unwrap();
    }
    let rig = Rig::new();
    let cached = load_bundle_cache(&cache, &|bytes| rig.sink.check(bytes)).unwrap();
    // Start without a control plane.
    rig.apply(3, std::str::from_utf8(&cached.bundle).unwrap());
    assert_eq!(rig.served(a).as_deref(), Some("newer"));
    assert_eq!(refusal(rig.refused("a")).1, "listen_refused");
    // The control plane sends the bundle again: the address is tried again.
    assert!(matches!(
        rig.try_apply(3, &bundle("{}", &[app("a", taken, &newer, "")])),
        Err(BundleError::Bind(_))
    ));
    assert_eq!(rig.served(a).as_deref(), Some("newer"));

    drop(held);
    rig.apply(3, &bundle("{}", &[app("a", taken, &newer, "")]));
    assert_eq!(rig.served(taken).as_deref(), Some("newer"));
    assert_eq!(rig.served(a), None);
    assert!(rig.refused("a").is_none());
}

#[test]
fn an_app_that_waits_for_its_address_leaves_the_old_one_to_the_app_that_takes_it() {
    let rig = Rig::new();
    let (old, new) = (rig.backend("old"), rig.backend("new"));
    let first = free_port();
    rig.apply(1, &bundle("{}", &[app("a", first, &old, "")]));

    let (_held, taken) = another_program();
    let second = bundle(
        "{}",
        &[app("a", taken, &old, ""), app("b", first, &new, "")],
    );
    assert!(matches!(
        rig.try_apply(2, &second),
        Err(BundleError::Bind(_))
    ));
    assert_eq!(rig.served(first).as_deref(), Some("new"));
    assert!(!refusal(rig.refused("a")).2);
}

#[test]
fn an_app_with_other_settings_that_cannot_be_used_and_a_taken_address_keeps_its_old_entry() {
    let rig = Rig::new();
    let (old, new) = (rig.backend("old"), rig.backend("new"));
    let a = free_port();
    rig.apply(1, &bundle("{}", &[app("a", a, &old, "")]));

    let (_held, taken) = another_program();
    // Refused before any address is bound, so the whole earlier entry serves.
    rig.apply(2, &bundle("{}", &[app("a", taken, &new, BAD_TIMEOUT)]));
    assert_eq!(rig.served(a).as_deref(), Some("old"));
    let (_, code, running_previous, _) = refusal(rig.refused("a"));
    assert_eq!((code.as_str(), running_previous), ("invalid", true));
}
