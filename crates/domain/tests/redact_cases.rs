//! The cases of data/redact_cases.json. The control plane keeps the same file, so that both store the same text for a
//! request.

use std::collections::BTreeMap;

use wafio_domain::decision_redact::{MatchEvidence, redact_stored_query};
use wafio_domain::decision_redact_body::redact_stored_body;

#[test]
fn every_case_of_the_shared_table() {
    let table: BTreeMap<String, Vec<Vec<String>>> =
        serde_json::from_str(include_str!("data/redact_cases.json")).unwrap();
    let none = MatchEvidence::default();
    let mut wrong = Vec::new();
    // Every input and every expected output: a second pass changes nothing, because the control plane redacts what an
    // agent already has.
    let mut check = |label: &str, input: &str, want: &str, got: Vec<u8>| {
        if got != want.as_bytes() {
            let got = String::from_utf8_lossy(&got);
            wrong.push(format!("{label} {input:?} = {got:?}, want {want:?}"));
        }
    };
    for case in &table["body"] {
        let [content_type, body, want] = &case[..] else {
            panic!("{case:?}");
        };
        for input in [body, want] {
            let got = redact_stored_body(input.as_bytes(), content_type.as_bytes(), &none);
            check(content_type, input, want, got);
        }
    }
    for case in &table["query"] {
        let [query, want] = &case[..] else {
            panic!("{case:?}");
        };
        for input in [query, want] {
            check(
                "query",
                input,
                want,
                redact_stored_query(input.as_bytes(), &none),
            );
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
