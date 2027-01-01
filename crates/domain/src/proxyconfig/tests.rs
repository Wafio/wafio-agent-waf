//! Tests of the proxy config, its path encoding and timeouts, and the JSON decoding rules.

use super::*;

#[test]
fn parse_proxy_config_defaults() {
    let pc = parse_proxy_config(b"{}").unwrap();
    assert_eq!(
        (
            pc.timeouts.upstream_ms,
            pc.timeouts.read_ms,
            pc.timeouts.write_ms
        ),
        (30000, 60000, 60000)
    );
    assert_eq!(pc.timeouts.connect_ms, 0);
    assert_eq!(pc.max_body_bytes, 67108864);
    assert_eq!(
        (pc.read_buffer_bytes, pc.write_buffer_bytes),
        (16384, 16384)
    );
    assert_eq!(
        (pc.max_conns, pc.conn_wait_ms, pc.idle_conn_ms),
        (512, 5000, 10000)
    );
    assert_eq!(pc.host_header.mode, "preserve");
    assert!(!pc.trust_forwarded, "absent trust_forwarded is false");
}

#[test]
fn parse_proxy_config_absent_is_defaults() {
    let pc = parse_proxy_config(b"").unwrap();
    assert!(!pc.trust_forwarded && pc.max_conns == 512);
}

#[test]
fn parse_proxy_config_trust_forwarded_explicit_false() {
    assert!(
        !parse_proxy_config(br#"{"trust_forwarded":false}"#)
            .unwrap()
            .trust_forwarded
    );
}

#[test]
fn proxy_config_validate() {
    let cases: &[(&str, &str, bool)] = &[
        (
            "valid full",
            r#"{"timeouts":{"connect_ms":2000,"upstream_ms":30000,"read_ms":60000,"write_ms":60000},"max_body_bytes":1048576,"read_buf":16384,"write_buf":16384,"max_conns":512,"conn_wait_ms":5000,"idle_conn_ms":10000,"host_header":{"mode":"custom","value":"api.example.com"},"req_headers":{"add":{"X-Foo":"bar"},"remove":["X-Bar"]},"resp_headers":{"add":{},"remove":[]},"trust_forwarded":false}"#,
            true,
        ),
        (
            "timeout too big",
            r#"{"timeouts":{"upstream_ms":600001}}"#,
            false,
        ),
        ("buf too small", r#"{"read_buf":1023}"#, false),
        ("body too big", r#"{"max_body_bytes":1073741825}"#, false),
        ("max_conns zero", r#"{"max_conns":0}"#, true),
        ("max_conns over", r#"{"max_conns":65536}"#, false),
        (
            "bad host mode",
            r#"{"host_header":{"mode":"weird"}}"#,
            false,
        ),
        (
            "custom no value",
            r#"{"host_header":{"mode":"custom","value":"  "}}"#,
            false,
        ),
        (
            "host value crlf",
            r#"{"host_header":{"mode":"custom","value":"a\r\nb"}}"#,
            false,
        ),
        (
            "bad header name",
            r#"{"req_headers":{"add":{"X Foo":"bar"}}}"#,
            false,
        ),
        (
            "header value crlf",
            r#"{"req_headers":{"add":{"X-Foo":"a\r\nb"}}}"#,
            false,
        ),
        (
            "host in add",
            r#"{"req_headers":{"add":{"Host":"x"}}}"#,
            false,
        ),
        (
            "too many headers",
            r#"{"req_headers":{"remove":["a","b","c","d","e","f","g","h","i","j","k","l","m","n","o","p","q","r","s","t","u","v","w","x","y","z","a1","b1","c1","d1","e1","f1","g1"]}}"#,
            false,
        ),
    ];
    for (name, json, ok) in cases {
        match parse_proxy_config(json.as_bytes()) {
            Err(e) => assert!(!ok, "{name}: parse failed but expected valid: {e}"),
            Ok(pc) => assert_eq!(pc.validate().is_ok(), *ok, "{name}"),
        }
    }
}

#[test]
fn parse_proxy_config_reject_invalid_path_encoding() {
    for (raw, want) in [
        ("", true),
        ("null", true),
        ("{}", true),
        (r#"{"reject_invalid_path_encoding":null}"#, true),
        (r#"{"reject_invalid_path_encoding":true}"#, true),
        (r#"{"reject_invalid_path_encoding":false}"#, false),
        (r#"{"trust_forwarded":false}"#, true),
    ] {
        let pc = parse_proxy_config(raw.as_bytes()).unwrap();
        assert_eq!(pc.reject_invalid_path_encoding, want, "{raw:?}");
        pc.validate().unwrap();
    }
    for raw in [
        r#"{"reject_invalid_path_encoding":"false"}"#,
        r#"{"reject_invalid_path_encoding":0}"#,
    ] {
        assert!(
            parse_proxy_config(raw.as_bytes()).is_err(),
            "{raw}: non-boolean value accepted"
        );
    }
}

#[test]
fn timeout_or_default_ms_table() {
    for (name, v, def, want, unlt) in [
        ("unset falls back to default", 0, 30000, 30000, false),
        ("explicit value wins", 5000, 30000, 5000, false),
        (
            "unlimited resolves to zero",
            TIMEOUT_UNLIMITED,
            30000,
            0,
            true,
        ),
        (
            "other negatives are treated as unset",
            -7,
            30000,
            30000,
            false,
        ),
    ] {
        assert_eq!(timeout_or_default_ms(v, def), want, "{name}");
        assert_eq!(is_unlimited(v), unlt, "{name}");
    }
}

#[test]
fn parse_proxy_config_preserves_unlimited() {
    let pc = parse_proxy_config(br#"{"timeouts":{"upstream_ms":-1,"read_ms":-1,"write_ms":-1}}"#)
        .unwrap();
    assert_eq!(
        (
            pc.timeouts.upstream_ms,
            pc.timeouts.read_ms,
            pc.timeouts.write_ms
        ),
        (-1, -1, -1)
    );
}

#[test]
fn parse_proxy_config_still_defaults_zero() {
    let pc = parse_proxy_config(br#"{"timeouts":{"upstream_ms":0}}"#).unwrap();
    assert_eq!(pc.timeouts.upstream_ms, DEF_PROXY_UPSTREAM_MS);
}

#[test]
fn validate_accepts_unlimited_and_rejects_other_negatives() {
    let base = || parse_proxy_config(b"").unwrap();
    let mut pc = base();
    pc.timeouts.upstream_ms = TIMEOUT_UNLIMITED;
    pc.validate().unwrap();
    pc = base();
    pc.timeouts.upstream_ms = -2;
    let e = pc.validate().unwrap_err();
    assert_eq!(
        e.0,
        "timeouts.upstream_ms must be between 0 and 600000, or -1 for unlimited"
    );
    pc = base();
    pc.timeouts.upstream_ms = 600001;
    assert!(pc.validate().is_err());
}

#[test]
fn decoder_semantics() {
    // Case-insensitive keys, merge on repeated objects, null keeps the value.
    let pc = parse_proxy_config(
        br#"{"Timeouts":{"connect_ms":1},"timeouts":{"READ_MS":2},"max_conns":7,"max_conns":null,"Trust_Forwarded":true}"#,
    )
    .unwrap();
    assert_eq!((pc.timeouts.connect_ms, pc.timeouts.read_ms), (1, 2));
    assert_eq!(pc.max_conns, 7);
    assert!(pc.trust_forwarded);
    // Only the exact key counts for the reject_invalid_path_encoding probe.
    assert!(
        parse_proxy_config(br#"{"Reject_Invalid_Path_Encoding":false}"#)
            .unwrap()
            .reject_invalid_path_encoding
    );
    for bad in [
        r#"{"max_conns":1.5}"#,
        r#"{"max_conns":"5"}"#,
        r#"[]"#,
        r#"{"timeouts":5}"#,
        r#"{"req_headers":{"add":{"X":1}}}"#,
        "{",
    ] {
        assert!(parse_proxy_config(bad.as_bytes()).is_err(), "{bad}");
    }
    let e = parse_proxy_config(br#"{"timeouts":{"connect_ms":"x"}}"#).unwrap_err();
    assert_eq!(
        e.0,
        "proxy_config: timeouts.connect_ms: expected an integer, got a string"
    );
}

#[test]
fn strip_path_prefix_table() {
    let long_ok = format!("/{}", "a".repeat(255));
    let long_bad = format!("/{}", "a".repeat(256));
    let cases: &[(&str, &str, Option<&str>)] = &[
        ("empty means none", "", None),
        ("one segment", "/shop", None),
        ("two segments", "/a/b", None),
        ("dots and dashes inside a name", "/v1.2/my-app_x", None),
        ("longest", &long_ok, None),
        (
            "over the limit",
            &long_bad,
            Some("is longer than 256 bytes"),
        ),
        ("no leading slash", "shop", Some("must start with /")),
        ("only a slash", "/", Some("must not end with /")),
        ("trailing slash", "/shop/", Some("must not end with /")),
        ("empty segment", "/a//b", Some("has an empty segment")),
        ("dot segment", "/a/./b", Some("has a . or .. segment")),
        ("dot dot segment", "/a/..", Some("has a . or .. segment")),
        ("a name that only starts with dots", "/..a", None),
    ];
    for (name, prefix, want) in cases {
        assert_eq!(strip_path_prefix_fault(prefix), *want, "{name}");
    }
    for bad in [
        "/a b",
        "/a?b",
        "/a#b",
        "/a%2Fb",
        "/a\\b",
        "/a\tb",
        "/caf\u{e9}",
        "/a\u{7f}",
    ] {
        assert!(
            strip_path_prefix_fault(bad).is_some_and(|why| why.starts_with("holds a space")),
            "{bad:?}"
        );
    }
}

#[test]
fn path_upstreams_are_read_and_their_paths_checked() {
    assert!(parse_proxy_config(b"{}").unwrap().path_upstreams.is_empty());
    let pc = parse_proxy_config(
        br#"{"path_upstreams":[
            {"path":"/app","upstream_url":"http://127.0.0.1:8080"},
            {"Path":"/blog","upstream_url":"fcgi:unix:/run/b.sock","strip_path":true,
             "fcgi_doc_root":"/srv/blog","fcgi_index":"index.pl","fcgi_keep_conn":true,"later":1}]}"#,
    )
    .unwrap();
    pc.validate().unwrap();
    assert_eq!(
        pc.path_upstreams,
        [
            PathUpstream {
                path: "/app".into(),
                upstream_url: "http://127.0.0.1:8080".into(),
                ..Default::default()
            },
            PathUpstream {
                path: "/blog".into(),
                upstream_url: "fcgi:unix:/run/b.sock".into(),
                strip_path: true,
                fcgi_doc_root: "/srv/blog".into(),
                fcgi_index: "index.pl".into(),
                fcgi_keep_conn: true,
            },
        ]
    );
    for none in [
        &br#"{"path_upstreams":null}"#[..],
        br#"{"path_upstreams":[]}"#,
    ] {
        assert!(parse_proxy_config(none).unwrap().path_upstreams.is_empty());
    }
    for bad in [
        &br#"{"path_upstreams":{}}"#[..],
        br#"{"path_upstreams":["/app"]}"#,
        br#"{"path_upstreams":[{"path":1}]}"#,
        br#"{"path_upstreams":[{"strip_path":"yes"}]}"#,
    ] {
        assert!(parse_proxy_config(bad).is_err());
    }
    for (path, why) in [
        ("", "path_upstreams[1].path is empty"),
        ("/", "path_upstreams[1].path must not end with /"),
        ("app", "path_upstreams[1].path must start with /"),
        ("/a/../b", "path_upstreams[1].path has a . or .. segment"),
    ] {
        let raw = format!(r#"{{"path_upstreams":[{{"path":"/ok"}},{{"path":"{path}"}}]}}"#);
        let pc = parse_proxy_config(raw.as_bytes()).unwrap();
        assert_eq!(pc.validate().unwrap_err().0, why);
    }
}

#[test]
fn strip_path_prefix_is_read_checked_and_defaults_to_none() {
    assert_eq!(parse_proxy_config(b"{}").unwrap().strip_path_prefix, "");
    let pc = parse_proxy_config(br#"{"Strip_Path_Prefix":"/shop"}"#).unwrap();
    assert_eq!(pc.strip_path_prefix, "/shop");
    pc.validate().unwrap();
    let pc = parse_proxy_config(br#"{"strip_path_prefix":null}"#).unwrap();
    assert_eq!(pc.strip_path_prefix, "");
    assert!(parse_proxy_config(br#"{"strip_path_prefix":7}"#).is_err());
    let pc = parse_proxy_config(br#"{"strip_path_prefix":"/a/../b"}"#).unwrap();
    assert_eq!(
        pc.validate().unwrap_err().0,
        "strip_path_prefix has a . or .. segment"
    );
}

#[test]
fn parse_proxy_config_reads_every_key_into_its_own_field() {
    let pc = parse_proxy_config(
        br#"{"timeouts":{"connect_ms":11,"upstream_ms":12,"read_ms":13,"write_ms":14},
            "max_body_bytes":2048,"read_buf":4096,"write_buf":8192,"max_conns":21,
            "conn_wait_ms":22,"idle_conn_ms":23,
            "host_header":{"mode":"custom","value":"api.example.com"},
            "req_headers":{"add":{"X-A":"1"},"remove":["X-B"]},
            "resp_headers":{"add":{"X-C":"2"},"remove":["X-D","X-E"]},
            "trust_forwarded":true,"trusted_proxies":["10.0.0.0/8","192.0.2.1"],
            "reject_invalid_path_encoding":false,"strip_path_prefix":"/shop",
            "path_upstreams":[{"path":"/api","upstream_url":"http://127.0.0.1:1"}]}"#,
    )
    .unwrap();
    assert_eq!(
        pc.timeouts,
        ProxyTimeouts {
            connect_ms: 11,
            upstream_ms: 12,
            read_ms: 13,
            write_ms: 14
        }
    );
    assert_eq!(
        (
            pc.max_body_bytes,
            pc.read_buffer_bytes,
            pc.write_buffer_bytes
        ),
        (2048, 4096, 8192)
    );
    assert_eq!(
        (pc.max_conns, pc.conn_wait_ms, pc.idle_conn_ms),
        (21, 22, 23)
    );
    assert_eq!(
        pc.host_header,
        ProxyHostHeader {
            mode: "custom".into(),
            value: "api.example.com".into()
        }
    );
    assert_eq!(
        pc.request_headers.add,
        Some(BTreeMap::from([("X-A".to_string(), "1".to_string())]))
    );
    assert_eq!(pc.request_headers.remove, ["X-B"]);
    assert_eq!(
        pc.response_headers.add,
        Some(BTreeMap::from([("X-C".to_string(), "2".to_string())]))
    );
    assert_eq!(pc.response_headers.remove, ["X-D", "X-E"]);
    assert!(pc.trust_forwarded && !pc.reject_invalid_path_encoding);
    assert_eq!(pc.trusted_proxies, ["10.0.0.0/8", "192.0.2.1"]);
    assert_eq!(pc.trusted.as_ref().map(Vec::len), Some(2));
    assert_eq!(pc.strip_path_prefix, "/shop");
    assert_eq!(pc.path_upstreams.len(), 1);
    pc.validate().unwrap();
}

#[test]
fn parse_proxy_config_names_the_key_of_each_type_error() {
    for (raw, want) in [
        (
            r#"{"max_body_bytes":"x"}"#,
            "max_body_bytes: expected an integer, got a string",
        ),
        (
            r#"{"read_buf":true}"#,
            "read_buf: expected an integer, got a boolean",
        ),
        (
            r#"{"write_buf":[]}"#,
            "write_buf: expected an integer, got an array",
        ),
        (
            r#"{"conn_wait_ms":"x"}"#,
            "conn_wait_ms: expected an integer, got a string",
        ),
        (
            r#"{"idle_conn_ms":"x"}"#,
            "idle_conn_ms: expected an integer, got a string",
        ),
        (
            r#"{"host_header":{"mode":1}}"#,
            "host_header.mode: expected a string, got the number 1",
        ),
        (
            r#"{"host_header":[]}"#,
            "host_header: expected an object, got an array",
        ),
        (
            r#"{"req_headers":{"remove":"x"}}"#,
            "req_headers.remove: expected an array of strings, got a string",
        ),
        (
            r#"{"resp_headers":{"add":[]}}"#,
            "resp_headers.add: expected an object, got an array",
        ),
        (
            r#"{"trust_forwarded":"x"}"#,
            "trust_forwarded: expected true or false, got a string",
        ),
        (
            r#"{"trusted_proxies":{}}"#,
            "trusted_proxies: expected an array of strings, got an object",
        ),
        (
            r#"{"strip_path_prefix":[]}"#,
            "strip_path_prefix: expected a string, got an array",
        ),
        (
            r#"{"max_conns":"x","read_buf":"y"}"#,
            "max_conns: expected an integer, got a string",
        ),
    ] {
        assert_eq!(
            parse_proxy_config(raw.as_bytes()).unwrap_err().0,
            format!("proxy_config: {want}"),
            "{raw}"
        );
    }
    assert_eq!(
        parse_proxy_config(b"null ").unwrap(),
        parse_proxy_config(b"").unwrap()
    );
    assert_eq!(
        parse_proxy_config(b"7").unwrap_err().0,
        "proxy_config: expected an object, got a number"
    );
    assert_eq!(
        parse_proxy_config(b"{").unwrap_err().0,
        "proxy_config: invalid JSON"
    );
}

#[test]
fn validate_names_the_first_failing_check() {
    let check = |raw: &str| {
        parse_proxy_config(raw.as_bytes())
            .unwrap()
            .validate()
            .unwrap_err()
            .0
    };
    assert_eq!(
        check(r#"{"timeouts":{"read_ms":-2}}"#),
        "timeouts.read_ms must be between 0 and 600000, or -1 for unlimited"
    );
    assert_eq!(
        check(r#"{"read_buf":10,"max_conns":70000}"#),
        "read_buf must be between 1024 and 1048576"
    );
    assert_eq!(
        check(r#"{"max_conns":70000}"#),
        "max_conns must be between 1 and 65535"
    );
    assert_eq!(
        check(r#"{"host_header":{"mode":"custom","value":" "}}"#),
        "host_header.value is required when mode is custom"
    );
    assert_eq!(
        check(r#"{"host_header":{"mode":"custom","value":"a\nb"}}"#),
        "host_header.value must not contain CR/LF"
    );
    assert_eq!(
        check(r#"{"host_header":{"mode":"other"}}"#),
        "host_header.mode must be preserve, upstream, or custom"
    );
    assert_eq!(
        check(r#"{"req_headers":{"add":{"Bad Name":"x"}}}"#),
        r#"req_headers: invalid header name "Bad Name""#
    );
    assert_eq!(
        check(r#"{"resp_headers":{"add":{"X-A":"a\r\nb"}}}"#),
        r#"resp_headers: header "X-A" value must not contain CR/LF"#
    );
    assert_eq!(
        check(r#"{"req_headers":{"add":{"host":"x"}}}"#),
        "req_headers: set Host via host_header, not headers"
    );
    assert_eq!(
        check(r#"{"resp_headers":{"remove":["a b"]}}"#),
        r#"resp_headers: invalid header name "a b""#
    );
    let many = (0..33)
        .map(|i| format!(r#""X-{i}""#))
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(
        check(&format!(r#"{{"req_headers":{{"remove":[{many}]}}}}"#)),
        "req_headers: too many entries (max 32)"
    );
    let big = "v".repeat(8200);
    assert_eq!(
        check(&format!(
            r#"{{"resp_headers":{{"add":{{"X-A":"{big}"}}}}}}"#
        )),
        "resp_headers: header rules too large (max 8192 bytes)"
    );
    assert_eq!(
        check(r#"{"strip_path_prefix":"shop"}"#),
        "strip_path_prefix must start with /"
    );
    assert_eq!(
        check(r#"{"path_upstreams":[{"path":""}]}"#),
        "path_upstreams[0].path is empty"
    );
    assert!(check(r#"{"trusted_proxies":["nope"]}"#).contains("nope"));
}

#[test]
fn the_block_page_shows_details_unless_an_app_turns_them_off() {
    for raw in [&b"{}"[..], br#"{"block_details":null}"#] {
        assert!(!parse_proxy_config(raw).unwrap().block_details_off);
    }
    let off = br#"{"block_details":false}"#;
    assert!(parse_proxy_config(off).unwrap().block_details_off);
}

#[test]
fn body_files_stay_on_unless_an_app_turns_them_off() {
    for raw in [
        &b"{}"[..],
        br#"{"body_spool":null}"#,
        br#"{"body_spool":true}"#,
    ] {
        assert!(!parse_proxy_config(raw).unwrap().body_spool_off);
    }
    for raw in [
        &br#"{"body_spool":false}"#[..],
        br#"{"Body_Spool":false}"#,
        br#"{"body_spool":false,"body_spool":null}"#,
    ] {
        assert!(parse_proxy_config(raw).unwrap().body_spool_off);
    }
    assert!(parse_proxy_config(br#"{"body_spool":"off"}"#).is_err());
}

#[test]
fn fingerprint_headers_of_any_client_count_unless_an_app_says_otherwise() {
    // A stored bundle has no key.
    for raw in [
        &b"{}"[..],
        br#"{"fingerprint_headers_any_peer":null}"#,
        br#"{"fingerprint_headers_any_peer":true}"#,
    ] {
        assert!(!parse_proxy_config(raw).unwrap().fingerprint_any_peer_off);
    }
    let raw = br#"{"fingerprint_headers_any_peer":false}"#;
    assert!(parse_proxy_config(raw).unwrap().fingerprint_any_peer_off);
    assert!(parse_proxy_config(br#"{"fingerprint_headers_any_peer":"no"}"#).is_err());
}

#[test]
fn crawler_addresses_are_checked_only_for_an_app_that_says_so() {
    // A stored bundle has no key.
    for raw in [
        &b"{}"[..],
        br#"{"verify_crawler_addresses":null}"#,
        br#"{"verify_crawler_addresses":false}"#,
    ] {
        assert!(!parse_proxy_config(raw).unwrap().verify_crawler_addresses);
    }
    let raw = br#"{"verify_crawler_addresses":true}"#;
    assert!(parse_proxy_config(raw).unwrap().verify_crawler_addresses);
    assert!(parse_proxy_config(br#"{"verify_crawler_addresses":"yes"}"#).is_err());
}

#[test]
fn bot_block_is_absent_false_or_true() {
    for (raw, want) in [
        ("{}", None),
        (r#"{"bot_block":null}"#, None),
        (r#"{"bot_block":false}"#, Some(false)),
        (r#"{"bot_block":true}"#, Some(true)),
        // A value this version does not know only records, and the app is served.
        (r#"{"bot_block":"monitor"}"#, None),
    ] {
        let pc = parse_proxy_config(raw.as_bytes()).expect(raw);
        assert_eq!(pc.bot_block, want, "{raw}");
    }
}

#[test]
fn bot_exempt_holds_an_address_until_its_time() {
    let pc = parse_proxy_config(
        br#"{"bot_exempt":[
            {"network":"203.0.113.9","until":"2026-01-02T00:00:00Z"},
            {"network":"2001:db8::/32","until":"2026-01-03T00:00:00Z"},
            {"network":"nowhere","until":"2026-01-03T00:00:00Z"},
            {"network":"0.0.0.0/0","until":"2026-01-03T00:00:00Z"},
            {"network":"10.0.0.0/7","until":"2026-01-03T00:00:00Z"},
            {"network":"2000::/15","until":"2026-01-03T00:00:00Z"},
            {"network":"198.51.100.1","until":"tomorrow"},
            {"network":"198.51.100.2"},
            7
        ]}"#,
    )
    .unwrap();
    assert_eq!(pc.bot_exempt.len(), 2);
    let jan2 = 1_767_312_000;
    assert_eq!(pc.bot_exempt[0].until, jan2);
    let held = |ip: &str, now| {
        let ip = crate::ip_address::parse_ip_address(ip.as_bytes()).unwrap();
        pc.bot_exempts(&ip, now)
    };
    assert!(held("203.0.113.9", jan2 - 1) && held("::ffff:203.0.113.9", jan2 - 1));
    assert!(!held("203.0.113.9", jan2), "past its time");
    assert!(!held("203.0.113.10", jan2 - 1));
    assert!(held("2001:db8:1::1", jan2) && !held("2001:db9::1", jan2));
    for raw in [r#"{"bot_exempt":"all"}"#, r#"{"bot_exempt":null}"#] {
        let pc = parse_proxy_config(raw.as_bytes()).expect(raw);
        assert!(pc.bot_exempt.is_empty(), "{raw}");
    }
}
