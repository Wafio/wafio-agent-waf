//! Tests of analyze.rs that need no engine: the early-return paths and
//! the pure helpers (smuggling, header lookup, path rules, content scan).

use super::*;
use crate::ratelimit::MemoryStore as RateStore;
use wafio_domain::ANALYZE_METHOD_SEMANTIC;

fn request(method: &str, uri: &str, headers: &[(&str, &[&str])]) -> IncomingRequest {
    let mut h = Headers::new();
    for (k, vs) in headers {
        h.insert(
            k.as_bytes().to_vec(),
            vs.iter().map(|v| v.as_bytes().to_vec()).collect(),
        );
    }
    IncomingRequest {
        method: method.into(),
        uri: uri.into(),
        headers: h,
        remote_address: b"203.0.113.4:1234".to_vec(),
        ..Default::default()
    }
}

#[test]
fn smuggling_dual_cl_te_blocks() {
    let r = analyze(
        &request(
            "POST",
            "/api/x",
            &[
                ("Content-Length", &["5"]),
                ("Transfer-Encoding", &["chunked"]),
            ],
        ),
        &AnalyzeConfig::default(),
    );
    assert_eq!(r.action, "block");
    assert_eq!(r.categories, vec!["ProtocolAttack"]);
    assert_eq!(r.match_detail, b"smuggling_cl_te");
    assert_eq!(r.match_source, b"header:fraction");
    assert_eq!(r.status_code, 400);
    assert_eq!(r.analyze_method, "policy");
}

#[test]
fn a_part_header_longer_than_what_is_read_is_refused() {
    let with = |filler: usize| {
        let mut req = request("POST", "/api/x", &[]);
        req.content_type = b"multipart/form-data; boundary=b".to_vec();
        req.body = format!(
            "--b\r\nContent-Disposition: form-data; name=\"f\"; x=\"{}\"\r\n\r\nv\r\n--b--\r\n",
            "a".repeat(filler)
        )
        .into_bytes();
        analyze(&req, &AnalyzeConfig::default())
    };
    let r = with(17 << 10);
    assert_eq!((r.action.as_str(), r.status_code), ("block", 400));
    assert_eq!(r.match_detail, b"multipart_part_header_too_long");
    assert_eq!(with(4 << 10).action, "allow");
}

#[test]
fn a_content_type_with_two_boundaries_is_refused() {
    let with = |content_type: &[u8]| {
        let mut req = request("POST", "/api/x", &[]);
        req.content_type = content_type.to_vec();
        analyze(&req, &AnalyzeConfig::default())
    };
    let r = with(b"multipart/form-data; boundary=a; boundary=b");
    assert_eq!((r.action.as_str(), r.status_code), ("block", 400));
    assert_eq!(r.match_detail, b"multipart_two_boundaries");
    assert_eq!(r.match_source, b"header:content-type");
    for honest in [
        &b"multipart/form-data; boundary=----=_Part_1_16.17"[..],
        b"multipart/form-data; boundary=abc ; charset=utf-8",
        b"multipart/related; type=\"application/xop+xml\"; start=\"<r>\"; boundary=\"uuid:1\"",
        b"application/json; boundary=a; boundary=b",
    ] {
        assert_eq!(with(honest).action, "allow", "{honest:?}");
    }
}

#[test]
fn a_rule_reads_the_query_of_an_iso_2022_request_without_its_escapes() {
    let mut req = request("GET", "/api/x?q=%1B%28B<scr%1B%28Bipt>", &[]);
    let value = |req: &IncomingRequest| {
        let ctx = rule_context_for_request(req, b"/api/x", &AnalyzeConfig::default());
        ctx.query_pairs()[0].value.clone()
    };
    assert_eq!(value(&req), b"\x1b(B<scr\x1b(Bipt>");
    req.content_type = b"text/plain; charset=iso-2022-jp".to_vec();
    assert_eq!(value(&req), b"<script>");
}

#[test]
fn a_body_in_a_charset_that_rewrites_ascii_is_refused() {
    let with = |content_type: &str, body: &[u8], cfg: &AnalyzeConfig| {
        let mut req = request("POST", "/api/x", &[]);
        req.content_type = content_type.as_bytes().to_vec();
        req.body = body.to_vec();
        analyze(&req, cfg)
    };
    let default = AnalyzeConfig::default();
    for content_type in [
        "application/x-www-form-urlencoded; charset=ibm037",
        "multipart/form-data; boundary=b; charset=unicode_escape",
        "application/json; charset=cp500",
        "text/xml; charset=IBM1047",
    ] {
        let r = with(content_type, b"q=1", &default);
        assert_eq!(
            (r.action.as_str(), r.status_code),
            ("block", 400),
            "{content_type}"
        );
        assert!(
            r.match_detail.starts_with(b"unreadable_charset:"),
            "{content_type}"
        );
        assert_eq!(r.match_source, b"header:content-type");
    }
    // Django decodes the query with the charset of the request, so it counts without a body too.
    let r = with("text/plain; charset=ibm037", b"", &default);
    assert_eq!((r.action.as_str(), r.status_code), ("block", 400));
    let part = b"--b\r\nContent-Disposition: form-data; name=\"q\"\r\nContent-Type: text/plain; charset=ibm037\r\n\r\n1\r\n--b--\r\n";
    let r = with("multipart/form-data; boundary=b", part, &default);
    assert_eq!(r.match_detail, b"unreadable_charset:ibm037");
    assert_eq!(r.match_source, b"body:content-type");
    for content_type in [
        "application/x-www-form-urlencoded; charset=UTF-8",
        "text/xml; charset=Shift_JIS",
        "application/json; charset=utf-16",
    ] {
        assert_eq!(
            with(content_type, b"q=1", &default).action,
            "allow",
            "{content_type}"
        );
    }
    let off = AnalyzeConfig {
        inspection_off: true,
        ..Default::default()
    };
    assert_eq!(
        with("text/xml; charset=ibm037", b"q=1", &off).action,
        "allow"
    );
}

#[test]
fn smuggling_duplicate_cl() {
    assert_eq!(
        smuggling_indicator(&request("POST", "/", &[("Content-Length", &["5", "6"])]).headers),
        "smuggling_duplicate_cl"
    );
    assert_eq!(
        smuggling_indicator(&request("POST", "/", &[("Content-Length", &["5", " 5 "])]).headers),
        ""
    );
    assert_eq!(
        smuggling_indicator(&request("POST", "/", &[("transfer-encoding", &["chunked"])]).headers),
        ""
    );
}

#[test]
fn body_limit_blocks_first() {
    let cfg = AnalyzeConfig {
        request_body_limit: 4,
        ..Default::default()
    };
    let mut rq = request("POST", "/", &[]);
    rq.body = b"12345".to_vec();
    let r = analyze(&rq, &cfg);
    assert_eq!(
        (r.action.as_str(), r.analyze_method.as_str()),
        ("block", "body_limit")
    );
    assert_eq!(r.message, b"Request body exceeds configured limit");
    // BodySize (transport-truncated multipart) wins over the delivered length.
    let mut rq = request("POST", "/", &[]);
    rq.body_size = 10;
    assert_eq!(analyze(&rq, &cfg).categories, vec!["BodyLimit"]);
}

#[test]
fn header_lookup_and_policy_key() {
    let mut rq = request(
        "GET",
        "/",
        &[("X-Token", &["abc"]), ("user-agent", &["UA"])],
    );
    rq.user_agent = b"agent".to_vec();
    rq.host = b"h".to_vec();
    assert_eq!(first_header_value(&rq.headers, b"x-token"), b"abc");
    assert_eq!(first_header_value(&rq.headers, b"User-Agent"), b"UA");
    assert_eq!(first_header_value(&rq.headers, b"missing"), b"");
    let fields = vec![
        "remote_addr".into(),
        " user_agent ".into(),
        "".into(),
        "HEADER: X-Token".into(),
        "bogus".into(),
    ];
    assert_eq!(
        composite_block_key(&rq, &fields, false),
        b"203.0.113.4:1234\x00agent\x00abc\x00"
    );
    assert_eq!(composite_block_key(&rq, &[], false), b"203.0.113.4:1234");
    assert_eq!(
        canonical_header_name(b"content-type").as_ref(),
        b"Content-Type"
    );
    assert_eq!(canonical_header_name(b"bad key").as_ref(), b"bad key");
}

#[test]
fn small_helpers() {
    assert_eq!(strip_port(b"1.2.3.4:80"), b"1.2.3.4");
    assert_eq!(strip_port(b"2001:db8::1"), b"2001:db8::1");
    assert_eq!(raw_query_of_uri(b"/a?b=1#f"), b"b=1");
    assert_eq!(exact_match_value(false, b"x".to_vec()), None);
    assert_eq!(raw_query_of_uri(b"/a#f?b=1"), b"");
    assert_eq!(path_extension(b"/a/b.PHP"), b".PHP");
    assert_eq!(path_extension(b"/a.d/b"), b"");
    let mut replaced = Vec::new();
    let c = parse_cookie_pairs(br#"a=1; b="two words"; =x; c ; a=3"#, &mut replaced).unwrap();
    assert_eq!(replaced, vec![(b"a".to_vec(), b"1".to_vec())]);
    assert_eq!(
        c,
        vec![
            (b"a".to_vec(), b"3".to_vec()),
            (b"b".to_vec(), b"two words".to_vec())
        ]
    );
    assert!(parse_cookie_pairs(b"", &mut replaced).is_none());
    assert_eq!(message_for_categories(&[]), "Request blocked by rules.");
    assert_eq!(
        message_for_categories(&["LFI".into(), "RCE".into()]),
        "Request blocked: LFI, RCE."
    );
    assert_eq!(
        block_response_for_semantic_reason("nope").0,
        vec!["Semantic"]
    );
    assert_eq!(
        block_response_for_semantic_reason(REASON_SEMANTIC_SQL).0,
        vec!["SQLi"]
    );
}

/// Names are read in the byte order of their spelling; one name keeps its first place and takes
/// the first value of its last spelling.
#[test]
fn rule_context_headers_keep_one_entry_a_name() {
    let req = request(
        "GET",
        "/",
        &[
            ("A", &["0"]),
            ("X-A", &["1", "2"]),
            ("Y", &[""]),
            ("x-a", &["3", "4"]),
            ("x-none", &[]),
        ],
    );
    let ctx = rule_context_for_request(&req, b"/", &AnalyzeConfig::default());
    assert_eq!(
        ctx.headers,
        vec![
            (b"a".to_vec(), b"0".to_vec()),
            (b"x-a".to_vec(), b"3".to_vec()),
            (b"y".to_vec(), Vec::new())
        ]
    );
}

#[test]
fn every_semantic_reason_has_a_category() {
    for r in [
        REASON_SEMANTIC_SQL,
        REASON_SEMANTIC_XSS,
        REASON_SEMANTIC_CMD,
        REASON_SEMANTIC_PHP,
        REASON_SEMANTIC_PYTHON,
        REASON_SEMANTIC_LFI,
        REASON_SEMANTIC_SSRF,
        REASON_SEMANTIC_JAVA,
        REASON_SEMANTIC_LDAP,
        REASON_SEMANTIC_PROTO_POLLUTION,
        REASON_SEMANTIC_SSTI,
        REASON_SEMANTIC_XXE,
        REASON_SEMANTIC_DESER,
        REASON_SEMANTIC_NOSQL,
        REASON_SEMANTIC_OPEN_REDIRECT,
        REASON_SEMANTIC_HEADER_INJECTION,
        REASON_SEMANTIC_PROMPT_INJECTION,
        REASON_SEMANTIC_ANOMALY,
        REASON_SEMANTIC_GRAPHQL,
        REASON_SEMANTIC_JWT,
    ] {
        assert!(category_for_semantic_reason(r).is_some(), "{r}");
    }
}

#[test]
fn a_request_with_no_key_part_is_counted_by_its_address() {
    let rules = br#"{"block_policy":{"enabled":true,"key_fields":["request_id","header:X-Api-Key"],"block_after_n_blocks":1},"l7_flood":{"enabled":true,"key_fields":["header:X-Api-Key"],"max_requests":1,"window_sec":60},"bot_protection":{"enabled":true,"mode":"block","ua_blocklist":["badbot"]}}"#;
    let loaded = crate::deps::engine::load_rules_json(rules).expect("rules");
    let from = |address: &str, headers: &[(&str, &[&str])], user_agent: &str| {
        let mut rq = request("GET", "/", headers);
        rq.remote_address = address.into();
        rq.user_agent = user_agent.into();
        rq
    };

    let blocks = AnalyzeConfig {
        block_policy: loaded.block_policy,
        bot_protection: loaded
            .bot_protection
            .map(|b| Arc::new(crate::deps::engine::bot_protection_from_rules(&b))),
        block_store: Some(Arc::new(crate::blocklist::MemoryStore::new())),
        ..Default::default()
    };
    let by = |address: &str, user_agent: &str| {
        analyze(&from(address, &[], user_agent), &blocks).categories
    };
    assert_eq!(by("198.51.100.1", "badbot"), vec!["Bot"]);
    assert_eq!(by("198.51.100.1", "Mozilla/5.0"), vec!["Policy"]);
    assert_ne!(by("198.51.100.2", "Mozilla/5.0"), vec!["Policy"]);

    let flood = AnalyzeConfig {
        l7_flood: loaded.l7_flood,
        rate_limit_store: Some(Arc::new(RateStore::new())),
        ..Default::default()
    };
    let flooded = |address: &str, key: &[&str]| {
        let headers: &[(&str, &[&str])] = if key.is_empty() {
            &[]
        } else {
            &[("X-Api-Key", key)]
        };
        analyze(&from(address, headers, "Mozilla/5.0"), &flood).categories == vec!["L7Flood"]
    };
    assert!(!flooded("198.51.100.1", &[]));
    assert!(flooded("198.51.100.1", &[]));
    assert!(!flooded("198.51.100.2", &[]));
    // A header value that reads as an address is a key of its own.
    assert!(!flooded("198.51.100.3", &["198.51.100.4"]));
    assert!(!flooded("198.51.100.4", &[]));
    // A key with a part present is shared by every client that sends it.
    assert!(flooded("198.51.100.5", &["198.51.100.4"]));
}

#[test]
fn rate_store_is_object_safe() {
    let s: Arc<dyn RateLimitStore> = Arc::new(RateStore::new());
    assert!(s.allow(b"x", b"y", 1, 1));
}

#[test]
fn path_ip_rules_v4_mapped_cidr_matches_v4_client() {
    // A v4-mapped network is reduced to IPv4 when matching.
    let cfg_for = |mode: &str| {
        let rules = format!(
            r#"{{"path_exceptions":[{{"path":"/zzblk","ip_rules":{{"mode":"{mode}","ips":["::ffff:192.0.2.0/120"]}}}}]}}"#
        );
        let res = crate::deps::engine::load_rules_json(rules.as_bytes()).expect("rules");
        AnalyzeConfig {
            path_exceptions: res.path_exceptions,
            ..Default::default()
        }
    };
    let mut rq = request("GET", "/zzblk", &[]);
    rq.remote_address = b"192.0.2.50:1234".to_vec();
    let r = analyze(&rq, &cfg_for("blocklist"));
    assert_eq!(
        (
            r.action.as_str(),
            r.message.as_slice(),
            r.analyze_method.as_str()
        ),
        ("block", &b"IP blocked by path rule"[..], "policy")
    );
    assert_eq!(r.categories, vec!["PathIPRule"]);
    assert_ne!(
        analyze(&rq, &cfg_for("allowlist")).message,
        b"IP not in path allowlist"
    );
}

fn upload(data: &[u8]) -> IncomingRequest {
    let mut rq = request("POST", "/upload", &[]);
    rq.content_type = b"multipart/form-data; boundary=xYz".to_vec();
    rq.body = [&b"--xYz\r\nContent-Disposition: form-data; name=\"payload\"; filename=\"malware.exe\"\r\nContent-Type: application/octet-stream\r\n\r\n"[..], data, b"\r\n--xYz--\r\n"].concat();
    rq
}

#[test]
fn content_scan_without_database_is_incomplete_not_fail_open() {
    // A missing database is an incomplete scan, so the answer is the `on_incomplete` setting.
    let mut cs = crate::deps::engine::ContentScanConfig {
        enabled: true,
        mode: "block".into(),
        on_incomplete: "block".into(),
        ..Default::default()
    };
    cs.scan_multipart = true;
    let cfg = AnalyzeConfig {
        content_scan: Some(cs),
        ..Default::default()
    };
    let r = analyze(&upload(b"anything"), &cfg);
    assert_eq!(
        (
            r.action.as_str(),
            r.analyze_method.as_str(),
            r.message.as_slice()
        ),
        ("block", "content_scan", &b"Upload hash scan incomplete"[..])
    );
    assert_eq!(r.categories, vec!["ContentScanIncomplete"]);
    assert_eq!(r.match_detail, br#"content_scan:[{"status":"not_scanned","reason":"database_unavailable","bytes_read":0}]"#);
}

#[test]
fn a_public_address_without_a_country_can_be_refused() {
    use crate::geo::{DisabledGeoLookup, GeoLookup};

    struct NoCountry;
    impl GeoLookup for NoCountry {
        fn country(&self, _ip: &[u8]) -> Result<Vec<u8>, String> {
            Ok(Vec::new())
        }
    }
    // A database of another type, for one.
    struct Broken;
    impl GeoLookup for Broken {
        fn country(&self, _ip: &[u8]) -> Result<Vec<u8>, String> {
            Err("the Country method does not support the database".into())
        }
    }
    let decision = |geo: &str, lookup: Arc<dyn GeoLookup>, from: &str| {
        let rules = format!(r#"{{"geo":{{{geo}}}}}"#);
        let cfg = AnalyzeConfig {
            geo: crate::deps::engine::load_rules_json(rules.as_bytes())
                .expect("rules")
                .geo,
            geo_lookup: Some(lookup),
            ..Default::default()
        };
        let mut rq = request("GET", "/", &[]);
        rq.remote_address = from.as_bytes().to_vec();
        analyze(&rq, &cfg)
    };
    let action = |geo: &str, lookup, from: &str| decision(geo, lookup, from).action;
    let off = r#""allow_countries":["ID"]"#;
    let on = r#""allow_countries":["ID"],"block_unknown_country":true"#;
    // Without a list of allowed countries the key refuses nobody.
    let no_list = r#""block_countries":["RU"],"block_unknown_country":true"#;
    let public = "203.0.113.4:1234";
    let refused = decision(on, Arc::new(NoCountry), public);
    assert_eq!(refused.action, "block");
    assert_eq!(
        refused.match_detail,
        b"No country is known for this address (geo.block_unknown_country)"
    );
    assert_ne!(action(on, Arc::new(Broken), public), "block");
    // A stored policy has no key and lets the address through, as before.
    assert_ne!(action(off, Arc::new(NoCountry), public), "block");
    assert_ne!(action(no_list, Arc::new(NoCountry), public), "block");
    assert_ne!(action(on, Arc::new(DisabledGeoLookup), public), "block");
    for local in ["127.0.0.1:1", "10.1.2.3:1", "100.64.0.9:1", "[fd00::1]:1"] {
        assert_ne!(action(on, Arc::new(NoCountry), local), "block", "{local}");
    }
}

// A body the agent cannot read is refused under `on_uninspected: block`, with content scanning on too.
#[test]
fn on_uninspected_block_holds_with_content_scanning_on() {
    let cfg = |policy: &str| AnalyzeConfig {
        content_scan: Some(crate::deps::engine::ContentScanConfig {
            enabled: true,
            mode: "block".into(),
            scan_multipart: true,
            ..Default::default()
        }),
        semantic_policies: Some(crate::deps::engine::SemanticPoliciesConfig {
            on_uninspected: policy.into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    let mut rq = request("POST", "/api", &[]);
    rq.body_scan_skipped = "content_encoding:zstd".into();
    let r = analyze(&rq, &cfg("block"));
    assert_eq!(
        (r.action.as_str(), r.message.as_slice()),
        (
            "block",
            &b"inspection_incomplete:body_content_encoding:zstd"[..]
        )
    );
    assert_eq!(analyze(&rq, &cfg("log")).action, "log");
}

// Every app gets the default malware engine: its builtin EICAR signature blocks.
#[test]
fn content_scan_default_engine_blocks_eicar() {
    let eicar: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    let cs = crate::deps::engine::ContentScanConfig {
        enabled: true,
        mode: "block".into(),
        scan_multipart: true,
        ..Default::default()
    };
    let cfg = AnalyzeConfig {
        content_scan: Some(cs),
        malware_hash_engine: Some(crate::default_malware_engine()),
        ..Default::default()
    };
    let r = analyze(&upload(eicar), &cfg);
    assert_eq!(
        (r.action.as_str(), r.analyze_method.as_str()),
        ("block", "content_scan")
    );
    assert_eq!(
        r.message,
        b"Known upload hash matched: EICAR.Standard.Antivirus.Test"
    );
    assert!(
        String::from_utf8_lossy(&r.match_detail)
            .contains(r#""signature":"EICAR.Standard.Antivirus.Test""#)
    );
    assert_eq!(analyze(&upload(b"harmless"), &cfg).action, "allow");
}

// TestAnalyze_ContentScanningMaliciousUpload (malicious and log-mode parts)
#[test]
fn content_scan_malicious_upload() {
    use sha2::{Digest, Sha256};
    let eicar: &[u8] = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
    let e = crate::deps::engine::HashMatcher::new(10, 0.01);
    e.insert_hash(Sha256::digest(eicar).into(), b"EICAR.Standard.Test");
    let cs = crate::deps::engine::ContentScanConfig {
        enabled: true,
        mode: "block".into(),
        max_scan_size_bytes: 10 << 20,
        scan_multipart: true,
        ..Default::default()
    };
    let mut cfg = AnalyzeConfig {
        content_scan: Some(cs),
        malware_hash_engine: Some(Arc::new(e)),
        ..Default::default()
    };
    let r = analyze(&upload(eicar), &cfg);
    assert_eq!(
        (r.action.as_str(), r.analyze_method.as_str(), r.cwe.as_str()),
        ("block", "content_scan", "CWE-434")
    );
    assert_eq!(r.categories, vec!["Malware"]);
    assert_eq!(r.message, b"Known upload hash matched: EICAR.Standard.Test");
    assert_eq!(r.match_source, b"body:payload");
    cfg.content_scan.as_mut().unwrap().mode = "log".into();
    let r = analyze(&upload(eicar), &cfg);
    assert!(
        !(r.action == "block" && r.analyze_method == "content_scan"),
        "{r:?}"
    );
}

// No engine is installed in this test process: the request is allowed, nothing counts as a gap, and the verdict says
// that no engine looked at it.
#[test]
fn without_an_engine_a_request_is_allowed_and_marked() {
    let r = analyze(
        &request("GET", "/item?id=1", &[("User-Agent", &["curl/8"])]),
        &AnalyzeConfig::default(),
    );
    assert_eq!(r.action, "allow", "{r:?}");
    assert_eq!(r.analyze_method, ANALYZE_METHOD_SEMANTIC);
    assert!(r.engine_absent, "{r:?}");
    assert_eq!(r.coverage, "");
    assert!(!r.coverage_raised);
}
