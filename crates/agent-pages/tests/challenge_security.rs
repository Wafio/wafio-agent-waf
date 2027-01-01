//! Scope, the body cap and the network limit per cookie, through the framework-free handler.

mod common;

use common::*;
use std::sync::Mutex;
use wafio_agent_pages::browser_check::{Gate, look_at_cookie};
use wafio_agent_pages::challenge::*;
use wafio_agent_pages::challenge_handler::*;
use wafio_agent_pages::challenge_replay::*;

/// Whether the gate lets the request of a browser through by its cookie.
fn passes(c: &ChallengeSettings, req: &ChallengeRequest, ip: &[u8]) -> bool {
    check_gate(req, Some(c), ip, ChallengeReason::BotGate, None, NOW) == Gate::Pass
}

/// A cookie or a page of one app must not open another app of the same agent, even when both have
/// an empty secret_key.
#[test]
fn proofs_are_scoped_to_the_app() {
    let c = ChallengeSettings {
        secret_key: String::new(),
        ..challenge_settings(CHALLENGE_TYPE_JS)
    };
    let on = |scope: &'static [u8]| ChallengeRequest { scope, ..browser() };

    // A page of app-a mints no cookie on app-b, and the try spends nothing.
    let page = served_to(&c, &on(b"app-a"), IP);
    assert!(!has_cookie(&answer_from(&c, &page, "", &on(b"app-b"), IP)));
    let r = answer_from(&c, &page, "", &on(b"app-a"), IP);
    assert!(has_cookie(&r), "the page still works on its own app");

    // The cookie the verify handler sets is bound to the serving app.
    let val = cookie_value(&r);
    assert!(verify_challenge_cookie("", b"app-a", val.as_bytes(), NOW));
    assert!(!verify_challenge_cookie("", b"app-b", val.as_bytes(), NOW));
    let held = |scope| ChallengeRequest {
        challenge_cookie: val.as_bytes(),
        ..on(scope)
    };
    assert!(passes(&c, &held(b"app-a"), IP));
    assert!(!passes(&c, &held(b"app-b"), IP));
}

#[test]
fn verify_refuses_an_oversized_body() {
    let c = challenge_settings(CHALLENGE_TYPE_JS);
    let big = format!("token={}", "a".repeat(MAX_VERIFY_BODY_BYTES));
    let r = post_raw(&c, "", big.as_bytes());
    assert_eq!((r.status, body(&r).as_str()), (413, "payload too large"));
    // Exactly at the cap is parsed.
    let at_cap = format!("token={}", "a".repeat(MAX_VERIFY_BODY_BYTES - 6));
    assert_ne!(post_raw(&c, "", at_cap.as_bytes()).status, 413);
}

/// The limit is process-wide: tests that read or change it take this lock.
static LIMIT: Mutex<()> = Mutex::new(());

struct WithMax {
    prev: i64,
    _guard: std::sync::MutexGuard<'static, ()>,
}
impl WithMax {
    fn new(n: i64) -> WithMax {
        let g = LIMIT
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let prev = current_cookie_network_limit();
        set_cookie_network_limit(n);
        WithMax { prev, _guard: g }
    }
}
impl Drop for WithMax {
    fn drop(&mut self) {
        set_cookie_network_limit(self.prev);
    }
}

#[test]
fn gate_applies_the_network_limit_to_the_resolved_client_ip() {
    let _max = WithMax::new(1);
    let c = ChallengeSettings {
        secret_key: String::new(),
        ..challenge_settings(CHALLENGE_TYPE_JS)
    };
    let cookie = issue_challenge_cookie("", b"app", NOW);
    let req = ChallengeRequest {
        scope: b"app",
        challenge_cookie: &cookie,
        ..browser()
    };
    assert!(passes(&c, &req, b"192.0.2.1"), "first network refused");
    let looked = |ip: &[u8]| look_at_cookie(&req, &c, ip, NOW).unwrap().passes;
    // Looking at the cookie says what the gate would, and takes nothing from it.
    assert!(looked(b"192.0.2.1") && !looked(b"198.51.100.1"));
    assert!(passes(&c, &req, b"192.0.2.1"), "looking changed the cookie");
    assert!(
        !passes(&c, &req, b"198.51.100.1"),
        "second network accepted with max 1"
    );
    assert!(!passes(&c, &req, b"192.0.2.1"), "revoked cookie accepted");
}

#[test]
fn limit_off_and_default() {
    let _max = WithMax::new(0);
    let c = challenge_settings(CHALLENGE_TYPE_JS);
    let cookie = issue_challenge_cookie(SECRET, b"", NOW);
    let req = ChallengeRequest {
        challenge_cookie: &cookie,
        ..browser()
    };
    for i in 1..=30 {
        let ip = format!("11.{i}.0.1");
        assert!(passes(&c, &req, ip.as_bytes()), "{ip}");
    }
    assert_eq!(
        parse_cookie_network_limit("").0,
        DEFAULT_COOKIE_NETWORK_LIMIT
    );
}
