//! The rule cases that the control plane's dry run answers too (`data/rule_cases.json`, the same file
//! as in wafio-cp-backend): which rule a request matches, and what the decision says was not read.

use wafio_application::{AnalyzeConfig, analyze};
use wafio_domain::json_text::{self, Value};
use wafio_domain::{Headers, IncomingRequest};
use wafio_engine_fake::FakeEngine;
use wafio_engine_rules::{CustomGuiRule, TRANSFORMS_HOOK, decode_custom_gui_rule, json_decode};

const CASES: &str = include_str!("data/rule_cases.json");

/// The coverage flags of the rules; the others are about the engines.
const RULE_FLAGS: [&str; 3] = ["regex_budget", "rule_body_unread", "rule_value_limit"];

fn member<'a>(v: &'a Value, name: &str) -> Option<&'a Value> {
    match v {
        Value::Object(members) => members
            .iter()
            .find(|(k, _)| k == name.as_bytes())
            .map(|(_, v)| v),
        _ => None,
    }
}

fn text(v: Option<&Value>) -> Vec<u8> {
    match v {
        Some(Value::String(s)) => s.clone(),
        _ => Vec::new(),
    }
}

/// A body is one text, or pieces with the number of times each stands.
fn body(v: &Value) -> Vec<u8> {
    let Value::Array(pieces) = v else {
        return text(Some(v));
    };
    let mut out = Vec::new();
    for piece in pieces {
        let Value::Array(pair) = piece else {
            panic!("a piece is a text and a count");
        };
        let [Value::String(s), Value::Number(n)] = &pair[..] else {
            panic!("a piece is a text and a count");
        };
        let times: usize = String::from_utf8_lossy(n).parse().expect("a count");
        out.extend_from_slice(&s.repeat(times));
    }
    out
}

/// The values of one header name, or of one cookie name, in the order they arrive.
fn lists(v: Option<&Value>) -> Vec<(Vec<u8>, Vec<Vec<u8>>)> {
    let Some(Value::Object(members)) = v else {
        return Vec::new();
    };
    members
        .iter()
        .map(|(name, values)| {
            let Value::Array(values) = values else {
                panic!("a list of values");
            };
            (name.clone(), values.iter().map(|v| text(Some(v))).collect())
        })
        .collect()
}

fn request(case: &Value) -> IncomingRequest {
    let mut headers = Headers::new();
    for (name, values) in lists(member(case, "headers")) {
        headers.insert(name, values);
    }
    for (name, values) in lists(member(case, "cookies")) {
        // The values of one name are pairs of one line, as a browser sends them.
        let pairs: Vec<Vec<u8>> = (values.iter().map(|v| [&name[..], b"=", v].concat())).collect();
        headers
            .entry(b"Cookie".to_vec())
            .or_default()
            .push(pairs.join(&b"; "[..]));
    }
    let query = text(member(case, "query"));
    let mut uri = b"/p".to_vec();
    if !query.is_empty() {
        uri.push(b'?');
        uri.extend_from_slice(&query);
    }
    IncomingRequest {
        method: b"POST".to_vec(),
        uri,
        headers,
        remote_address: b"203.0.113.4:1234".to_vec(),
        content_type: text(member(case, "content_type")),
        body: body(member(case, "body").expect("a body")),
        ..Default::default()
    }
}

fn rules(case: &Value) -> Vec<CustomGuiRule> {
    let Some(Value::Array(rules)) = member(case, "rules") else {
        panic!("rules");
    };
    rules
        .iter()
        .map(|v| {
            let mut rule = CustomGuiRule::default();
            json_decode::decode_value_into(v, &mut rule, decode_custom_gui_rule).expect("a rule");
            rule
        })
        .collect()
}

#[test]
fn the_cases_of_the_dry_run() {
    let _ = TRANSFORMS_HOOK.set(wafio_bytetext::transforms::apply_known_transforms);
    wafio_engine_api::install(&FakeEngine);
    let Ok(Value::Array(cases)) = json_text::parse(CASES.as_bytes()) else {
        panic!("a list of cases");
    };
    let mut wrong = Vec::new();
    for (i, case) in cases.iter().enumerate() {
        let cfg = AnalyzeConfig {
            custom_gui_rules: rules(case),
            ..Default::default()
        };
        let verdict = analyze(&request(case), &cfg);
        let matched = String::from_utf8_lossy(&verdict.message).starts_with("custom_gui_rule:r");
        let mut coverage: Vec<&str> = (verdict.coverage.split(','))
            .filter(|f| RULE_FLAGS.contains(f))
            .collect();
        coverage.sort_unstable();
        // Printed for the file to be written anew when a case is added.
        println!("WANT\t{i}\t{}\t{}", u8::from(matched), coverage.join(","));
        let want = member(case, "want").expect("want");
        let Some(Value::Array(flags)) = member(want, "coverage") else {
            panic!("coverage");
        };
        let flags: Vec<Vec<u8>> = flags.iter().map(|f| text(Some(f))).collect();
        if member(want, "matched") != Some(&Value::Bool(matched))
            || !flags
                .iter()
                .map(Vec::as_slice)
                .eq(coverage.iter().map(|f| f.as_bytes()))
        {
            let name = String::from_utf8_lossy(&text(member(case, "name"))).into_owned();
            wrong.push(format!(
                "{i} {name}: matched {matched}, coverage {coverage:?}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
