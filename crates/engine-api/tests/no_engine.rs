//! The engine of a process that installs none finds nothing and says so.

use wafio_domain::{Headers, IncomingRequest};
use wafio_engine_api::{
    ButtonAsk, CheckFacts, CheckVerdict, Press, ScanRequest, SemanticConfig, Tier, engine,
};

#[test]
fn a_process_without_an_installed_engine_has_the_one_that_detects_nothing() {
    let e = engine();
    assert!(!e.info().installed);
    assert_eq!(e.info().name, "none");

    let request = IncomingRequest::default();
    let config = SemanticConfig::default();
    let out = e.scan_request(&ScanRequest {
        request: &request,
        config: &config,
        normalized_input: b"/a?b=wafio-test-sql",
        forwarded_path: b"/a",
        project_id: b"p",
        scan_all_headers: true,
        regex_incomplete: false,
        run_scan: true,
        track_params: None,
    });
    assert_eq!((out.tier, out.reason.as_str()), (Tier::Clean, ""));
    assert!(out.held.is_none());
    assert!(out.coverage.engine_absent);
    // Not a gap: it never raises an allow to a log line.
    assert!(out.coverage.complete());

    assert_eq!(e.scan_value(b"anything at all", &config).tier, Tier::Clean);
    assert!(!e.graphql_batch_over_limit(b"[{},{},{}]", 1));
    assert!(!e.new_param_baseline().observe(b"p", b"q"));
    assert_eq!(e.frame_fields(b"{}").0.len(), 0);
}

/// No score, and a check that asks for no more than the proof of work and the press.
#[test]
fn without_an_engine_there_is_no_bot_score_and_every_answer_of_the_check_is_clean() {
    let e = engine();
    assert!(e.new_bot_model().is_none());

    let check = e.new_browser_check();
    assert_eq!(check.version(), 0);
    let headers = Headers::new();
    for button in [ButtonAsk::Never, ButtonAsk::InDoubt, ButtonAsk::Always] {
        // Only a script that must wait for the press listens for one.
        let always = button == ButtonAsk::Always;
        let script = check.script(&[7; 16], button, false);
        assert!(script.starts_with("function wafioCheck(button,done){"));
        assert_eq!(script.contains("'click'"), always, "{button:?}");
        let facts = CheckFacts {
            headers: &headers,
            https: false,
            button,
            own_page: false,
        };
        let judged = check.judge(&[7; 16], &facts, b"anything at all");
        assert_eq!(judged.verdict, CheckVerdict::Clean);
        assert_eq!(judged.press, always.then_some(Press::Person));
        assert!(judged.signs.is_empty() && !judged.would_refuse);
    }
}
