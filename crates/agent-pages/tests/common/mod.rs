//! Helpers shared by the challenge handler tests (not a test binary of its own).
#![allow(dead_code)]

use wafio_agent_pages::challenge::*;
use wafio_agent_pages::challenge_handler::*;

pub const SECRET: &str = "test-secret-key-0123456789abcdef";
pub const NOW: i64 = 1_800_000_000;
pub const IP: &[u8] = b"1.2.3.4";
pub const UA: &[u8] = b"Mozilla/5.0 (X11; Linux x86_64) Chrome/159.0";

pub struct NoCaptcha;
impl CaptchaVerifier for NoCaptcha {
    fn submit_form(&self, _: &str, _: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

pub fn challenge_settings(t: &str) -> ChallengeSettings {
    ChallengeSettings {
        enabled: true,
        type_: t.into(),
        secret_key: SECRET.into(),
        pow_difficulty: 4,
        ..Default::default()
    }
}

/// A browser asking for a page.
pub fn browser() -> ChallengeRequest<'static> {
    ChallengeRequest {
        method: b"GET",
        path: b"/page",
        request_target: b"/page?x=1",
        user_agent: UA,
        accept: b"text/html,application/xhtml+xml",
        accept_language: b"en",
        sec_fetch_mode: b"navigate",
        sec_fetch_dest: b"document",
        ..Default::default()
    }
}

pub fn form(pairs: &[(&str, &str)]) -> String {
    pairs
        .iter()
        .map(|(k, v)| {
            format!(
                "{}={}",
                k,
                String::from_utf8(wafio_bytetext::url::escape_query_component(v.as_bytes()))
                    .unwrap()
            )
        })
        .collect::<Vec<_>>()
        .join("&")
}

pub fn body(r: &PageResponse) -> String {
    String::from_utf8_lossy(&r.body).into_owned()
}

/// The page the gate serves `req` from `ip`.
pub fn served_to(cfg: &ChallengeSettings, req: &ChallengeRequest, ip: &[u8]) -> String {
    let page = challenge_if_required(req, Some(cfg), ip, ChallengeReason::BotGate, None, NOW)
        .expect("a challenge");
    body(&page)
}

pub fn served(cfg: &ChallengeSettings) -> String {
    served_to(cfg, &browser(), IP)
}

/// The verify handler for a POST of `raw` that comes as `req` from `ip` at `now`.
pub fn verify(
    cfg: &ChallengeSettings,
    req: &ChallengeRequest,
    raw: &[u8],
    ip: &[u8],
    now: i64,
) -> PageResponse {
    let req = ChallengeRequest {
        method: b"POST",
        path: b"/_wafio/challenge/verify",
        submitted_body: raw,
        ..*req
    };
    process_verify_request(&req, Some(cfg), ip, &NoCaptcha, now)
}

pub fn post_scope(cfg: &ChallengeSettings, scope: &str, pairs: &[(&str, &str)]) -> PageResponse {
    let req = ChallengeRequest {
        scope: scope.as_bytes(),
        ..browser()
    };
    verify(cfg, &req, form(pairs).as_bytes(), IP, NOW)
}

pub fn post_raw(cfg: &ChallengeSettings, scope: &str, raw: &[u8]) -> PageResponse {
    let req = ChallengeRequest {
        scope: scope.as_bytes(),
        ..browser()
    };
    verify(cfg, &req, raw, IP, NOW)
}

pub fn post(cfg: &ChallengeSettings, pairs: &[(&str, &str)]) -> PageResponse {
    post_scope(cfg, "", pairs)
}

pub fn has_cookie(r: &PageResponse) -> bool {
    r.set_cookie
        .as_deref()
        .is_some_and(|c| c.starts_with(b"_wafio_ch2="))
}

/// The cookie value a response sets.
pub fn cookie_value(r: &PageResponse) -> String {
    let c = String::from_utf8(r.set_cookie.clone().expect("a Set-Cookie")).unwrap();
    c.trim_start_matches("_wafio_ch2=")
        .split(';')
        .next()
        .unwrap()
        .to_string()
}

/// The first `name="<field>"` input of a page that carries a `value="..."`.
pub fn page_field(page: &str, field: &str) -> Option<String> {
    let needle = format!(r#"name="{field}""#);
    page.match_indices(&needle).find_map(|(i, _)| {
        let tag_end = page[i..].find('>')? + i;
        let tag = &page[i..tag_end];
        let v = tag.find(r#"value=""#)? + 7;
        let end = tag[v..].find('"')? + v;
        Some(tag[v..end].to_string())
    })
}

fn attribute<'a>(page: &'a str, name: &str) -> &'a str {
    let start = page.find(&format!(r#"{name}=""#)).expect(name) + name.len() + 2;
    &page[start..start + page[start..].find('"').unwrap()]
}

/// The form of a check page with a proof of work that holds: (token, solution).
pub fn solve(page: &str) -> (String, String) {
    let token = page_field(page, "token").expect("a token");
    let salt = attribute(page, "data-salt").as_bytes();
    let bits = attribute(page, "data-bits").parse().unwrap();
    let n = (0..)
        .find(|&n| check_pow_solution(salt, n, bits))
        .expect("a solution");
    (token, n.to_string())
}

/// The first number that solves nothing on this page.
pub fn wrong_solution(page: &str) -> String {
    let salt = attribute(page, "data-salt").as_bytes();
    let bits = attribute(page, "data-bits").parse().unwrap();
    (0..)
        .find(|&n| !check_pow_solution(salt, n, bits))
        .expect("a failing number")
        .to_string()
}

/// The form a check page sends with `answer`, proof of work included.
pub fn filled(page: &str, answer: &str) -> Vec<u8> {
    let (token, solution) = solve(page);
    form(&[
        ("token", &token),
        ("solution", &solution),
        ("answer", answer),
        ("redirect", "/next"),
    ])
    .into_bytes()
}

/// The answer of `req` from `ip` to `page`.
pub fn answer_from(
    cfg: &ChallengeSettings,
    page: &str,
    answer: &str,
    req: &ChallengeRequest,
    ip: &[u8],
) -> PageResponse {
    verify(cfg, req, &filled(page, answer), ip, NOW)
}

pub fn answer(cfg: &ChallengeSettings, page: &str, answer: &str) -> PageResponse {
    answer_from(cfg, page, answer, &browser(), IP)
}

pub fn has_button(page: &str) -> bool {
    page.contains(r#"<button type="button" id="wafio-go""#)
}

/// Whether the page is a new one of the check.
pub fn is_check_page(r: &PageResponse) -> bool {
    body(r).contains(r#"name="solution""#)
}
