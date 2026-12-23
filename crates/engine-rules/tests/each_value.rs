//! A condition of a restricting rule reads its target as one text. With `each_value` it also holds
//! for any one value behind it.

use wafio_engine_rules::*;

fn context() -> RequestRuleContext {
    let pair = |k: &str, v: &str| (k.as_bytes().to_vec(), v.as_bytes().to_vec());
    let part = |name: &str, value: &str, filename: &str, content_type: &str| MultipartPart {
        names: vec![name.into()],
        value: value.into(),
        filename: filename.into(),
        content_type: content_type.into(),
    };
    let body = ParsedBody {
        content_type: "multipart/form-data".into(),
        form_pairs: read_form_pairs(b"f=user&f=admin"),
        multipart_parts: vec![
            part("m", "user", "a.txt", "text/plain"),
            part("m", "admin", "a.php", "application/x-php"),
        ],
        multipart_filenames: [("m".into(), "a.txt".into())].into(),
        multipart_content_types: [("m".into(), "text/plain".into())].into(),
        ..Default::default()
    };
    RequestRuleContext {
        query: b"q=user&q=admin".to_vec(),
        headers: vec![pair("x-role", "user")],
        more_headers: vec![pair("x-role", "admin")],
        cookies: vec![pair("role", "user")],
        more_cookies: vec![pair("role", "admin")],
        parsed: Some(RuleBody::from(body)),
        ..Default::default()
    }
}

fn holds(action: &str, field: &str, operator: &str, value: &str, each_value: bool) -> bool {
    let rule = CustomGuiRule {
        id: "r".into(),
        enabled: true,
        action: action.into(),
        conditions: vec![RuleCondition {
            field: field.into(),
            operator: operator.into(),
            value: value.into(),
            each_value,
            ..Default::default()
        }],
        ..Default::default()
    };
    gui_rule_matches(&rule, &context())
}

#[test]
fn each_value_reads_every_value_of_every_target() {
    for (field, value) in [
        ("query:q", "admin"),
        ("form:f", "admin"),
        ("param:q", "admin"),
        ("param:f", "admin"),
        ("param:m", "admin"),
        ("multipart:m", "admin"),
        ("multipart:filename", "a.php"),
        ("multipart:filename:m", "a.php"),
        ("multipart:content_type", "application/x-php"),
        ("header:x-role", "admin"),
        ("cookie:role", "admin"),
    ] {
        for action in ["block", "log", "challenge"] {
            assert!(holds(action, field, "equals", value, true), "{field}");
            assert!(!holds(action, field, "equals", value, false), "{field}");
        }
        assert!(!holds("allow", field, "equals", value, true), "{field}");
    }
    // A target that shows one of its values has no other in its text.
    for field in ["header:x-role", "cookie:role"] {
        assert!(holds("block", field, "contains", "admin", true), "{field}");
    }
    assert!(holds(
        "block",
        "multipart:filename",
        "contains",
        "php",
        true
    ));
}

#[test]
fn a_condition_that_says_what_is_missing_reads_no_single_value() {
    for each_value in [false, true] {
        assert!(!holds("block", "query:q", "len_lt", "5", each_value));
        assert!(!holds(
            "block",
            "header:x-role",
            "not_equals",
            "user",
            each_value
        ));
    }
}

#[test]
fn the_flag_is_read_from_a_rule_and_is_off_without_it() {
    for (condition, each_value) in [
        (
            r#"{"field":"json","each_value":true,"body_scope":"key"}"#,
            true,
        ),
        (
            r#"{"field":"json","each_value":false,"body_scope":"key"}"#,
            false,
        ),
        (r#"{"field":"json","body_scope":"key"}"#, false),
    ] {
        let raw = format!(r#"{{"conditions":[{condition}]}}"#);
        let mut rule = CustomGuiRule::default();
        json_decode::decode_into(raw.as_bytes(), &mut rule, decode_custom_gui_rule).unwrap();
        let read = &rule.conditions[0];
        assert_eq!((read.each_value, &read.body_scope[..]), (each_value, "key"));
    }
}
