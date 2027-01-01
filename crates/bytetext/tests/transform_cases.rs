//! The cases of data/transform_cases.json. The control plane keeps the same file, so that its dry run of a rule and the
//! agent give the same output.

use std::borrow::Cow;
use wafio_bytetext::transforms::{transform_by_name, transform_readings};

#[test]
fn every_case_of_the_shared_table() {
    let cases: Vec<[String; 3]> =
        serde_json::from_str(include_str!("data/transform_cases.json")).unwrap();
    assert!(!cases.is_empty());
    let mut wrong = Vec::new();
    for [name, input, want] in cases {
        let got = transform_by_name(&name).expect(&name)(input.as_bytes());
        if got != want.as_bytes() {
            let got = String::from_utf8_lossy(&got);
            wrong.push(format!("{name}({input:?}) = {got:?}, want {want:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// A request is read through each decoder of its rules, so a text with nothing to decode is not copied.
#[test]
fn a_text_with_nothing_to_decode_is_not_copied() {
    for (name, text) in [
        ("html_entity_decode", "a=1&a&b;&#&xyz &lt_"),
        ("js_decode", "a\\x4\\u12\\u{}\\"),
        ("url_decode", "100% %4 %zz"),
        ("url_decode_uni", "100% %u12 %uzzzz %4"),
        ("base64_decode", "select name from users"),
        ("base64_decode", "no base64 here!"),
        ("no_such_transform", "a"),
    ] {
        let (now, before) = transform_readings(text.as_bytes(), name);
        assert!(
            matches!(now, Cow::Borrowed(now) if now.len() == text.len()) && before.is_none(),
            "{name} {text:?}"
        );
    }
}
