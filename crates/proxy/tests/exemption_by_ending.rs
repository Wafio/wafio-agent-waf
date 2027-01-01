//! Black-box: an exemption by file ending that asks for the script also has to match the script a
//! FastCGI application runs.

mod common;
#[path = "common/fake_engine.rs"]
mod fake_engine;

use common::*;

const ATTACK: &str = "?q=wafio-test-sql";

fn exemption(path: &str, matching: &str, extra: &str) -> String {
    format!(
        r#"{{"path_exceptions":[{{"path":"{path}","match":"{matching}",{extra}}}],"block_policy":{{"enabled":false}}}}"#
    )
}

fn ending(extra: &str) -> String {
    exemption(r"\\.css$", "regex", extra)
}

const OFF: &str = r#""inspection_off":true"#;
const OFF_WITH_SCRIPT: &str = r#""inspection_off":true,"match_script":true"#;

/// The status of each path against a FastCGI application with `rules` in `mode`.
async fn statuses(rules: &str, mode: &str, paths: &[&str]) -> Vec<u16> {
    let (addr, _fake) = fake_fcgi().await;
    let mut a = fcgi_app(free_port(), format!("fcgi://{addr}"), "/var/www", "");
    a.analysis = analysis_setup(rules);
    a.mode = mode.into();
    let (_h, proxy) = Harness::serve_with_fake_engine(vec![a]);
    let mut out = Vec::new();
    for path in paths {
        out.push(one(proxy, &get(&format!("{path}{ATTACK}"))).await.status);
    }
    out
}

/// None of these names a script, so the index runs.
const RUNS_THE_INDEX: [&str; 4] = [
    "/x.css",
    "/index.php/x.css",
    "/any/where/x.css",
    "/a.php/x.css",
];

#[tokio::test]
async fn the_index_that_runs_has_to_match_too() {
    let got = statuses(&ending(OFF_WITH_SCRIPT), "block", &RUNS_THE_INDEX).await;
    assert_eq!(got, [403; 4]);
    let one_engine = ending(r#""semantic_override":{"sql":{"disabled":true}},"match_script":true"#);
    let got = statuses(&one_engine, "block", &RUNS_THE_INDEX).await;
    assert_eq!(got, [403; 4], "one engine off");
}

#[tokio::test]
async fn without_the_key_the_path_alone_decides() {
    let got = statuses(&ending(OFF), "block", &RUNS_THE_INDEX).await;
    assert_eq!(got, [201; 4]);
}

#[tokio::test]
async fn monitor_mode_refuses_nothing() {
    let got = statuses(&ending(OFF_WITH_SCRIPT), "monitor", &RUNS_THE_INDEX).await;
    assert_eq!(got, [201; 4]);
}

#[tokio::test]
async fn other_exemptions_stay_as_they_are() {
    for (path, matching, request) in [
        ("/api/", "prefix", "/api/users"),
        ("/health", "exact", "/health"),
        ("^/api/", "regex", "/api/users"),
        // The script that runs ends like the pattern.
        (r"\\.php$", "regex", "/admin/x.php"),
        (r"\\.php$", "regex", "/index.php"),
    ] {
        let rules = exemption(path, matching, OFF_WITH_SCRIPT);
        let got = statuses(&rules, "block", &[request]).await;
        assert_eq!(got, [201], "{matching} {path}");
    }
}

#[tokio::test]
async fn an_http_application_has_no_script_to_match() {
    let up = http_upstream().await;
    let mut a = app("a1", free_port(), &format!("http://{}", up.addr));
    a.analysis = analysis_setup(&ending(OFF_WITH_SCRIPT));
    let (_h, proxy) = Harness::serve_with_fake_engine(vec![a]);
    let status = one(proxy, &get(&format!("/x.css{ATTACK}"))).await.status;
    assert_eq!(status, 200);
}

#[tokio::test]
async fn a_rule_that_restricts_access_is_not_touched() {
    let rules = ending(r#""block":{},"match_script":true"#);
    assert_eq!(statuses(&rules, "block", &["/x.css"]).await, [403]);
}
