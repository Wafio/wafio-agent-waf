//! Redaction tests (secret names, match sources, JSON unescape, depth cap, markers) and the
//! differential that replays every redaction function over a recorded corpus.

use super::*;
use crate::decision_redact_body::{
    BODY_PREVIEW_LIMIT, is_body_copy_complete, redact_stored_body, redact_stored_body_copy,
    unescape_json_string,
};

#[test]
fn is_secret_field_name_lists() {
    let secret = [
        "X-API-Key",
        "x-api-key",
        "X-Auth-Token",
        "X-CSRF-Token",
        "X-XSRF-TOKEN",
        "X-Access-Token",
        "Api-Key",
        "X-Amz-Security-Token",
        "X-Goog-Api-Key",
        "Authorization",
        "Proxy-Authorization",
        "X-Session-Id",
        "X-Refresh-Token",
        "Private-Token",
        "X-Vault-Token",
        "X-Hasura-Admin-Secret",
        "Ocp-Apim-Subscription-Key",
        "X-Functions-Key",
        "X-Hub-Signature-256",
        "Stripe-Signature",
        "X-Shopify-Hmac-Sha256",
        "X-CSRFToken",
        "X-Client-Secret",
        "X-Auth",
        "auth",
        "api_key",
        "apiKey",
        "apikey",
        "token",
        "access_token",
        "accessToken",
        "id_token",
        "refresh_token",
        "password",
        "new_password",
        "passwd",
        "pwd",
        "user_pwd",
        "pass",
        "client_secret",
        "clientSecret",
        "session",
        "sessionId",
        "PHPSESSID",
        "JSESSIONID",
        "connect.sid",
        "sid",
        "otp",
        "totp",
        "key",
        "sig",
        "ticket",
        "jwt",
        "X-Amz-Signature",
        "X-Amz-Credential",
        "X-Goog-Signature",
        "aws_secret_access_key",
        "user[password]",
        "data.token",
        " Token ",
        "code",
        "CODE",
        "SAMLResponse",
        "SAMLRequest",
        "passcode",
        "user_passcode",
        "pin",
        "card_pin",
        "auth_code",
        "authCode",
    ];
    for n in secret {
        assert!(
            is_sensitive_field_name(n.as_bytes()),
            "{n} should be secret"
        );
    }
    let plain = [
        "",
        "Host",
        "User-Agent",
        "Referer",
        "Origin",
        "Accept",
        "Accept-Encoding",
        "Content-Type",
        "Content-Length",
        "X-Forwarded-For",
        "X-Real-IP",
        "X-Request-ID",
        "Cache-Control",
        "Sec-WebSocket-Key",
        "Sec-Fetch-Mode",
        "Keep-Alive",
        "Traceparent",
        "X-Original-URL",
        "If-None-Match",
        "Upgrade-Insecure-Requests",
        "X-Amz-Date",
        "X-Amz-Content-Sha256",
        "X-Auth-Request-Redirect",
        "Author",
        "Authority",
        "id",
        "q",
        "search",
        "page",
        "redirect",
        "url",
        "next",
        "file",
        "cmd",
        "country_code",
        "error_code",
        "zip-code",
        "pinned",
        "spin",
        "shipping",
        "user",
        "username",
        "email",
        "bypass",
        "passenger",
        "keyword",
        "monkey",
        "x-keyboard",
    ];
    for n in plain {
        assert!(
            !is_sensitive_field_name(n.as_bytes()),
            "{n} should not be secret"
        );
    }
}

#[test]
fn parse_match_source_table() {
    use Kind::*;
    for (input, kind, name) in [
        ("header:X-Api-Key", Header, "X-Api-Key"),
        ("HEADER:Cookie", Header, "Cookie"),
        ("REQUEST_HEADERS:x-auth-token", Header, "x-auth-token"),
        ("query:token", Query, "token"),
        ("query:hpp:token", Query, "token"),
        ("query:name:token", QueryName, "token"),
        ("ARGS_GET:api_key", Query, "api_key"),
        ("ARGS:api_key", Query, "api_key"),
        ("cookie:session", Cookie, "session"),
        ("REQUEST_COOKIES:sid", Cookie, "sid"),
        ("query", None, ""),
        ("query:", None, ""),
        ("body", None, ""),
        ("body:password", Body, "password"),
        ("body.json:password", Body, "password"),
        ("body:hpp:pin", Body, "pin"),
        ("body:f:filename", Body, "f"),
        ("body:name:password", None, ""),
        ("body.json", None, ""),
        ("path:/login", None, ""),
        ("ws:handshake", None, ""),
        (":x", None, ""),
        ("", None, ""),
    ] {
        let (k, n, _) = parse_match_source_targets(input.as_bytes());
        assert_eq!((k, n.as_slice()), (kind, name.as_bytes()), "{input}");
    }
}

#[test]
fn is_redacted_value_only_exact_markers() {
    for (v, want) in [
        (DECISION_REDACTED_MARKER, true),
        ("[redacted:len=24]", true),
        ("[redacted:len=]", false),
        ("[redacted:len=1' or '1'='1-- ]", false),
        ("[redacted:len=12x]", false),
        ("[redacted:len=-1]", false),
    ] {
        assert_eq!(is_redaction_marker(v.as_bytes()), want, "{v}");
    }
}

#[test]
fn control_plane_forged_marker_keeps_no_victim_token() {
    let m = decision_evidence(b"body:token", true, &["SQLi"]);
    let body = b"token=[redacted:len=1'+or+'1'='1--+]&token=VICTIMTOKEN0123456789";
    let got = redact_stored_body_copy(body, b"application/x-www-form-urlencoded", &m, true);
    assert!(
        !got.windows(11).any(|w| w == b"VICTIMTOKEN"),
        "{}",
        String::from_utf8_lossy(&got)
    );
}

#[test]
fn body_copy_complete_table() {
    let p = BODY_PREVIEW_LIMIT as i64;
    let x600 = "x".repeat(600);
    let fffd200 = "\u{FFFD}".repeat(200);
    for (copy, size, limit, want) in [
        (&b"a=1"[..], 3, p, true),
        (b"a=1", 4, p, false),
        (x600.as_bytes(), 600, p, false),
        ("a=\u{FFFD}".as_bytes(), 5, p, true),
        (fffd200.as_bytes(), 600, p, false),
        (b"a=\xff", 3, p, false),
        (b"", 0, p, false),
    ] {
        assert_eq!(
            is_body_copy_complete(copy, size, limit),
            want,
            "{:?}",
            String::from_utf8_lossy(copy)
        );
    }
}

#[test]
fn json_unescape_table() {
    for (input, want, ok) in [
        (&br#"a\"b\\c\/d\n"#[..], &b"a\"b\\c/d\n"[..], true),
        (b"token", b"token", true),
        (&b"\\ud83d\\ude00"[..], "\u{1F600}".as_bytes(), true),
        (br"\ud83dx", "\u{FFFD}x".as_bytes(), true),
        (br"\u12", br"\u12", false),
        (br"\q", br"\q", false),
        (br"x\", br"x\", false),
    ] {
        let got = unescape_json_string(input);
        assert_eq!(got.is_some(), ok, "{:?}", String::from_utf8_lossy(input));
        assert_eq!(got.unwrap_or_else(|| input.to_vec()), want);
    }
}

#[test]
fn redact_json_depth_cap() {
    let d = 64;
    let deep = format!(
        "{}{}{}",
        r#"{"a":"#.repeat(d),
        r#"{"note":"hello","n":5,"ok":true}"#,
        "}".repeat(d)
    );
    let got = redact_stored_body(deep.as_bytes(), b"json", &MatchEvidence::default());
    let s = String::from_utf8(got.clone()).unwrap();
    assert!(
        s.contains(r#"{"note":"[redacted]","n":"[redacted]","ok":true}"#),
        "{}",
        &s[s.len() - 120..]
    );
    assert_eq!(
        redact_stored_body(&got, b"json", &MatchEvidence::default()),
        got,
        "not idempotent past the cap"
    );
    let shallow = format!(
        "{}{}{}",
        r#"{"a":"#.repeat(d - 1),
        r#"{"note":"hello","password":"p"}"#,
        "}".repeat(d - 1)
    );
    let got = String::from_utf8(redact_stored_body(
        shallow.as_bytes(),
        b"json",
        &MatchEvidence::default(),
    ))
    .unwrap();
    assert!(got.contains(r#"{"note":"hello","password":"[redacted]"}"#));
    let mixed = format!(
        r#"{{"x":{}"v"{},"note":"hello","pin":"1"}}"#,
        "[".repeat(d + 3),
        "]".repeat(d + 3)
    );
    let want = mixed.replacen(r#""v""#, r#""[redacted]""#, 1).replacen(
        r#""pin":"1""#,
        r#""pin":"[redacted]""#,
        1,
    );
    assert_eq!(
        String::from_utf8(redact_stored_body(
            mixed.as_bytes(),
            b"json",
            &MatchEvidence::default()
        ))
        .unwrap(),
        want
    );
    let bare = "[".repeat(4096);
    assert_eq!(
        redact_stored_body(bare.as_bytes(), b"json", &MatchEvidence::default()),
        bare.as_bytes()
    );
}

fn redact_json(body: &str, m: &MatchEvidence) -> String {
    String::from_utf8(redact_stored_body_copy(body.as_bytes(), b"json", m, true)).unwrap()
}

#[test]
fn json_redaction_covers_secret_names_in_every_shape() {
    let none = MatchEvidence::default();
    for (body, want) in [
        (
            r#"{"user":"bob","password":"hunter2","n":1,"ok":true,"nil":null}"#,
            r#"{"user":"bob","password":"[redacted]","n":1,"ok":true,"nil":null}"#,
        ),
        (
            r#"{"token":{"a":"x","b":["y",2,{"c":"z"}],"d":true},"keep":"v"}"#,
            r#"{"token":{"a":"[redacted]","b":["[redacted]","[redacted]",{"c":"[redacted]"}],"d":true},"keep":"v"}"#,
        ),
        (
            r#"["a",{"password":"x"},"b"]"#,
            r#"["a",{"password":"[redacted]"},"b"]"#,
        ),
        (
            r#"{"pa\u0073sword":"x","%70assword":"y","fine":"z"}"#,
            r#"{"pa\u0073sword":"[redacted]","%70assword":"[redacted]","fine":"z"}"#,
        ),
        (
            "{ \"password\" : \"x\" , \"k\" : \"v\" }",
            "{ \"password\" : \"[redacted]\" , \"k\" : \"v\" }",
        ),
        (
            r#"{"password":"[redacted]","pin":"[redacted:len=4]"}"#,
            r#"{"password":"[redacted]","pin":"[redacted:len=4]"}"#,
        ),
        (
            r#"{"a":"password","password":"x"}"#,
            r#"{"a":"password","password":"[redacted]"}"#,
        ),
        (
            r#"{"pin":1234,"cvv":false,"ssn":null,"x":[1]}"#,
            r#"{"pin":"[redacted]","cvv":false,"ssn":null,"x":[1]}"#,
        ),
        (
            r#"{"list":[{"secret":"a"},{"secret":"b","n":2}],"after":"c"}"#,
            r#"{"list":[{"secret":"[redacted]"},{"secret":"[redacted]","n":2}],"after":"c"}"#,
        ),
        (r#"{"password":"abc"#, r#"{"password":"[redacted]""#),
        (r#"{"password":12"#, r#"{"password":"[redacted]""#),
        (
            r#"{"password":"a"}garbage"#,
            r#"{"password":"[redacted]"}garbage"#,
        ),
        (r#"}]{"password":"a"}"#, r#"}]{"password":"[redacted]"}"#),
        (
            r#"{"password":"a\"b","k":"v"}"#,
            r#"{"password":"[redacted]","k":"v"}"#,
        ),
        ("plain", "plain"),
    ] {
        assert_eq!(redact_json(body, &none), want, "{body}");
    }
}

#[test]
fn json_redaction_of_the_value_an_engine_named() {
    let named = |source: &[u8], exact: bool, cats: &[&str]| decision_evidence(source, exact, cats);
    let source = b"body.json:password";
    let only = r#"{"password":"' or 1=1","other":"x","token":"t"}"#;
    // One named value, exact: kept as it is, every other secret redacted.
    assert_eq!(
        redact_json(only, &named(source, true, &["SQLi"])),
        r#"{"password":"' or 1=1","other":"x","token":"[redacted]"}"#
    );
    // Not an exact match: the named value is redacted too.
    assert_eq!(
        redact_json(only, &named(source, false, &["SQLi"])),
        r#"{"password":"[redacted]","other":"x","token":"[redacted]"}"#
    );
    // A credential check keeps a shortened value.
    let jwt = r#"{"password":"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ4In0.signature"}"#;
    assert_eq!(
        redact_json(jwt, &named(source, true, &["JWT"])),
        r#"{"password":"eyJhbGciOiJIUzI1NiJ9.[redacted]"}"#
    );
    // Several values under the name: each is kept only when it looks like an attack payload.
    let many = r#"{"a":{"password":"' or 1=1 --"},"password":"hunter2","b":[{"password":"x"}]}"#;
    assert_eq!(
        redact_json(many, &named(source, true, &["SQLi"])),
        r#"{"a":{"password":"' or 1=1 --"},"password":"[redacted]","b":[{"password":"[redacted]"}]}"#
    );
    // A cut copy cannot count the values, so it is treated as several.
    assert_eq!(
        String::from_utf8(redact_stored_body_copy(
            br#"{"password":"hunter2"}"#,
            b"json",
            &named(source, true, &["SQLi"]),
            false
        ))
        .unwrap(),
        r#"{"password":"[redacted]"}"#
    );
    // An object under the named key is redacted only when the value is known or a credential.
    let nested = r#"{"password":{"x":"y","z":[1]},"k":"v"}"#;
    assert_eq!(redact_json(nested, &named(source, true, &["SQLi"])), nested);
    assert_eq!(
        redact_json(nested, &named(source, true, &["Anomaly"])),
        r#"{"password":{"x":"[redacted]","z":["[redacted]"]},"k":"v"}"#
    );
    // The flagged value is known: only that value is kept.
    let mut known = named(source, true, &["SQLi"]);
    known.flagged = Some(b"' or 1=1".to_vec());
    assert_eq!(
        redact_json(
            r#"{"password":"' or 1=1","a":{"password":"other"}}"#,
            &known
        ),
        r#"{"password":"' or 1=1","a":{"password":"[redacted]"}}"#
    );
    assert_eq!(
        redact_json(r#"{"password":{"x":"y"},"n":3}"#, &known),
        r#"{"password":{"x":"[redacted]"},"n":3}"#
    );
    assert_eq!(
        redact_json(r#"{"password":5}"#, &known),
        r#"{"password":"[redacted]"}"#
    );
}

/// A secret field is masked wherever a reader of the body finds it.
#[test]
fn a_multipart_secret_is_masked_as_any_reader_finds_it() {
    let ct = b"multipart/form-data; boundary=b";
    let part = |params: &str, value: &str| {
        format!("--b\r\nContent-Disposition: form-data; {params}\r\n\r\n{value}\r\n")
    };
    let mask = |body: &str| {
        let out = redact_stored_body(body.as_bytes(), ct, &MatchEvidence::default());
        String::from_utf8(out).unwrap()
    };
    let secret = part("name=\"password\"", "hunter2");
    let ok = part("name=\"a\"", "1");
    for body in [
        format!("{secret}--b--\r\n"),
        format!("{ok}--b--\r\n{secret}--b--\r\n"),
        format!("preamble\r\n{secret}--b--\r\n"),
        format!("{secret}--b--\r\n").replace("\r\n", "\r"),
        part("name=\"password\"; filename*=UTF-8''a", "hunter2") + "--b--\r\n",
        part("name='password'", "hunter2") + "--b--\r\n",
        part("name=\"a\"; name=\"password\"", "hunter2"),
    ] {
        let got = mask(&body);
        assert!(!got.contains("hunter2"), "{body:?}: {got:?}");
    }
    let honest = part("name=\"f\"; filename=\"password.txt\"", "hunter2") + &ok + "--b--\r\n";
    assert_eq!(mask(&honest), honest);
}

/// Each body and what is stored of it. A second pass changes nothing.
fn check_bodies(content_type: &[u8], cases: &[(&str, &str)]) {
    let none = MatchEvidence::default();
    for (body, want) in cases {
        for input in [body, want] {
            let got = redact_stored_body_copy(input.as_bytes(), content_type, &none, false);
            assert_eq!(String::from_utf8_lossy(&got), *want, "{input}");
        }
    }
}

#[test]
fn a_value_element_below_a_secret_name_is_hidden() {
    check_bodies(
        b"text/xml",
        &[
            (
                "<r><password><value>hunter2</value></password><q>x</q></r>",
                "<r><password><value>[redacted]</value></password><q>x</q></r>",
            ),
            (
                "<password><value><string>hunter2</string></value></password>",
                "<password><value><string>[redacted]</string></value></password>",
            ),
            (
                "<password><list><value>hunter2</value></list></password>",
                "<password><list><value>[redacted]</value></list></password>",
            ),
            (
                "<password><value>a&amp;b&#33;</value></password>",
                "<password><value>[redacted]</value></password>",
            ),
            (
                "<password><value v=\"hunter2\"/></password>",
                "<password><value v=\"[redacted]\"/></password>",
            ),
            (
                "<a:password><a:value>hunter2</a:value></a:password>",
                "<a:password><a:value>[redacted]</a:value></a:password>",
            ),
            (
                "<password><value><![CDATA[hunter2]]></value></password>",
                "<password><value><![CDATA[[redacted]]]></value></password>",
            ),
            (
                "<field name=\"password\"><value>hunter2</value></field>",
                "<field name=\"password\"><value>[redacted]</value></field>",
            ),
            ("<password><value>hunt", "<password><value>[redacted]"),
            (
                "<order><value>10</value><note>password reset</note></order>",
                "<order><value>10</value><note>password reset</note></order>",
            ),
            (
                "<r><password/><value>10</value></r>",
                "<r><password/><value>10</value></r>",
            ),
            (
                "<CreateSessionRequest><userId>7</userId><item><q>x</q></item></CreateSessionRequest>",
                "<CreateSessionRequest><userId>7</userId><item><q>x</q></item></CreateSessionRequest>",
            ),
        ],
    );
}

#[test]
fn a_secret_in_an_encoded_address_inside_a_parameter_is_hidden() {
    let none = MatchEvidence::default();
    for (query, want) in [
        (
            "next=https%3A%2F%2Fa.example%2Flogin%3Fuser%3Dbob%26password%3Dhunter2&q=1",
            "next=https://a.example/login?user%3Dbob%26password%3D[redacted]&q=1",
        ),
        // An address inside that address.
        (
            "next=%2Fa%3Fback%3D%252Fb%253Ftoken%253Dhunter2",
            "next=/a?back%3D/b?token%253D[redacted]",
        ),
        // Cut off in the middle of the value, and in the middle of an escape.
        (
            "next=%2Flogin%3Fpassword%3Dhun",
            "next=/login?password%3D[redacted]",
        ),
        (
            "next=%2Flogin%3Fpassword%3Dhun%2",
            "next=/login?password%3D[redacted]",
        ),
        (
            "next=%2Fsearch%3Fq%3Dshoes%26page%3D2",
            "next=%2Fsearch%3Fq%3Dshoes%26page%3D2",
        ),
        (
            "q=what+is+this%3F+password%3Dreset",
            "q=what+is+this%3F+password%3Dreset",
        ),
        ("q=really%3F&n=1", "q=really%3F&n=1"),
    ] {
        for input in [query, want] {
            let got = redact_stored_query(input.as_bytes(), &none);
            assert_eq!(String::from_utf8_lossy(&got), want, "{input}");
        }
    }
    let got = redact_stored_uri(b"/go?next=%2Fa%3Fsid%3Dhunter2", &none);
    assert_eq!(got, b"/go?next=/a?sid%3D[redacted]");
    check_bodies(
        b"application/x-www-form-urlencoded",
        &[(
            "back=%2Fa%3Fpwd%3Dhunter2&n=1",
            "back=/a?pwd%3D[redacted]&n=1",
        )],
    );
}

#[test]
fn addresses_nested_past_the_limit_are_hidden_whole() {
    let deep = "a=?".repeat(100_000) + "password=hunter2";
    let got = redact_stored_query(deep.as_bytes(), &MatchEvidence::default());
    assert!(got.len() < 100);
    assert!(!got.windows(7).any(|w| w == b"hunter2"));
}
