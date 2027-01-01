//! The values `waf_values` lists for the script rules of a request.

use wafio_engine_rules::*;

#[test]
fn every_value_of_a_repeated_header_or_cookie_is_listed() {
    let pair = |k: &str, v: &str| (k.as_bytes().to_vec(), v.as_bytes().to_vec());
    let ctx = RequestRuleContext {
        headers: vec![pair("x-role", "last"), pair("x-empty", "")],
        more_headers: vec![pair("x-role", "first"), pair("x-empty", "set")],
        cookies: vec![pair("role", "last")],
        more_cookies: vec![pair("role", "first")],
        ..Default::default()
    };
    for (field, want) in [
        ("header:X-Role", &["last", "first"][..]),
        ("cookie:role", &["last", "first"]),
        ("header:x-empty", &["set"]),
        ("header:absent", &[]),
        ("cookie:absent", &[]),
    ] {
        let got = all_field_values(field, &ctx);
        let got: Vec<&[u8]> = got.iter().map(Vec::as_slice).collect();
        let want: Vec<&[u8]> = want.iter().map(|w| w.as_bytes()).collect();
        assert_eq!(got, want, "{field}");
    }
}

#[test]
fn a_json_value_is_listed_though_the_last_copy_of_its_name_is_empty() {
    for body in [
        r#"{"cmd":"bad","cmd":""}"#,
        r#"{"cmd":"bad","cmd":null}"#,
        r#"{"cmd":"bad","cmd":[]}"#,
        r#"{"cmd":"","cmd":"bad"}"#,
    ] {
        let ctx = RequestRuleContext {
            parsed: Some(RuleBody::new(b"application/json", body.as_bytes(), false)),
            ..Default::default()
        };
        for field in ["json:/cmd", "param:cmd"] {
            let got = all_field_values(field, &ctx);
            assert!(got.contains(&b"bad".to_vec()), "{field} of {body}: {got:?}");
        }
    }
}

#[test]
fn an_allow_for_a_body_with_trailing_data_needs_both_readings() {
    let reading = |action: &str| ScriptResult {
        action: action.into(),
        rule_id: if action.is_empty() {
            String::new()
        } else {
            format!("{action}-rule")
        },
        ..Default::default()
    };
    for (empty, document, want) in [
        ("allow", "allow", "allow"),
        ("allow", "", ""),
        ("", "allow", ""),
        ("allow", "log", "log"),
        ("allow", "block", "block"),
        ("block", "allow", "block"),
        ("log", "", "log"),
        ("", "challenge", "challenge"),
    ] {
        let got = merge_script_readings(reading(empty), reading(document));
        assert_eq!(got, reading(want), "{empty:?} and {document:?}");
    }
}
