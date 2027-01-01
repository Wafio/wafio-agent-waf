//! The settings of the bot score in a rules document and in the bundle.

use wafio_domain::ip_address::parse_ip_address;
use wafio_engine_rules::{
    GoodBot, LoadResult, check_rules_json, json_decode, load_rules_json, read_good_bot_ranges,
};

fn load(doc: &str) -> (LoadResult, Vec<String>) {
    let lines = check_rules_json(doc.as_bytes()).expect("the document is taken");
    (load_rules_json(doc.as_bytes()).unwrap(), lines)
}

fn good_bots(list: &str) -> (Vec<GoodBot>, Vec<String>) {
    let (r, lines) = load(&format!(r#"{{"bot_protection":{{"good_bots":{list}}}}}"#));
    (
        r.bot_protection.expect("the block is read").good_bots,
        lines,
    )
}

fn skips(g: &GoodBot) -> [bool; 4] {
    [
        g.skip_score,
        g.skip_challenge,
        g.skip_rate_limits,
        g.skip_page_limits,
    ]
}

#[test]
fn a_good_bot_is_read_whether_the_block_is_enabled_or_not() {
    let hash = "00".repeat(31) + "ff";
    let (bots, lines) = good_bots(&format!(
        r#"[{{"id":"m","name":"Monitor","user_agent":"UptimeThing","cidrs":["203.0.113.0/24","2001:db8::1"],
            "header":{{"name":"X-Bot-Token","sha256":"{hash}"}},"skip":["score","challenge","rate_limits"]}},
          {{"id":"g","name":"Google","known":"google","skip":["challenge"]}},
          {{"id":"s","name":"SEO","user_agent":"SemrushBot","skip":["score","rate_limits"],"skip_page_limits":true}}]"#
    ));
    assert!(lines.is_empty(), "{lines:?}");
    let [monitor, google, seo] = &bots[..] else {
        panic!("{bots:?}");
    };
    assert_eq!(skips(monitor), [true, true, true, false]);
    assert!(!monitor.name_only());
    let at = |ip: &str| {
        let ip = parse_ip_address(ip.as_bytes()).unwrap();
        monitor.cidrs.iter().any(|c| c.contains(&ip))
    };
    assert!(at("203.0.113.9") && at("2001:db8::1") && !at("203.0.114.9") && !at("2001:db8::2"));
    let header = monitor.header.as_ref().unwrap();
    assert_eq!(
        format!("{header:?}"),
        r#"GoodBotHeader { name: "X-Bot-Token", .. }"#
    );
    assert_eq!(
        (header.name.as_str(), header.sha256[31]),
        ("X-Bot-Token", 0xff)
    );
    assert_eq!(
        (google.known.as_str(), skips(google), google.name_only()),
        ("google", [false, true, false, false], false)
    );
    // Anybody can send a name: it never skips the rate limits.
    assert_eq!(skips(seo), [true, false, false, true]);
    assert!(seo.name_only());
}

#[test]
fn an_entry_with_a_value_this_version_does_not_know_only_records() {
    for (field, part) in [
        (
            "skip",
            r#""cidrs":["203.0.113.9"],"skip":["score","uploads"]"#,
        ),
        ("skip", r#""cidrs":["203.0.113.9"],"skip":"score""#),
        (
            "cidrs",
            r#""cidrs":["203.0.113.9","0.0.0.0/0"],"skip":["score"]"#,
        ),
        (
            "cidrs",
            r#""cidrs":["::/0"],"user_agent":"abc","skip":["score"]"#,
        ),
        (
            "dns",
            r#""user_agent":"abc","dns":"example.org","skip":["score"]"#,
        ),
        (
            "header",
            r#""user_agent":"abc","header":{"name":"X-T","sha256":"AB"},"skip":["score"]"#,
        ),
        ("known", r#""user_agent":"abc","known":7,"skip":["score"]"#),
        (
            "skip_page_limits",
            r#""user_agent":"abc","skip":["score"],"skip_page_limits":"yes""#,
        ),
    ] {
        let (bots, lines) = good_bots(&format!(r#"[{{"id":"a","name":"A",{part}}}]"#));
        assert_eq!(bots.len(), 1, "{part}");
        assert_eq!(skips(&bots[0]), [false; 4], "{part}");
        assert_eq!(lines.len(), 1, "{part}: {lines:?}");
        assert!(
            lines[0].starts_with(&format!(
                "rules_json: bot_protection.good_bots[0].{field} = "
            )),
            "{}",
            lines[0]
        );
    }
}

#[test]
fn an_entry_that_would_match_everybody_is_left_out() {
    let (bots, lines) = good_bots(
        r#"[{"id":"a","name":"A","skip":["score"]},
            {"id":"b","name":"B","cidrs":["0.0.0.0/0"],"skip":["score"]},
            {"id":"c","user_agent":"abc","skip":["score"]},
            7]"#,
    );
    assert!(bots.is_empty(), "{bots:?}");
    assert_eq!(lines.len(), 4, "{lines:?}");
    let (bots, lines) = good_bots(r#""all""#);
    assert!(bots.is_empty());
    assert_eq!(lines.len(), 1);
}

#[test]
fn the_ranges_of_the_ready_list_are_read_by_id() {
    let v = json_decode::parse(
        br#"{"google":["66.249.64.0/27","2001:4860:4801::/48","x"],"bing":[],"apple":7}"#,
    )
    .unwrap();
    let (ranges, unread) = read_good_bot_ranges(&v);
    assert_eq!(unread, 2);
    assert_eq!(ranges.keys().collect::<Vec<_>>(), ["google"]);
    assert_eq!(ranges["google"].len(), 2);
    assert_eq!(
        read_good_bot_ranges(&json_decode::parse(b"null").unwrap()).1,
        0
    );
}

#[test]
fn a_key_of_the_wrong_kind_leaves_the_others_as_written() {
    let (r, lines) = load(
        r#"{"bot_protection":{"enabled":true,"ua_blocklist":"curl","base_score":"high","mode":"block","good_bots":[{"name":"m","user_agent":"monitor","skip":["score"]}]}}"#,
    );
    let b = r.bot_protection.expect("the block is read");
    assert_eq!(
        (b.enabled, b.mode.as_str(), b.base_score),
        (true, "block", 100)
    );
    assert_eq!(b.good_bots.len(), 1);
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(
        lines[0].contains("bot_protection.ua_blocklist"),
        "{lines:?}"
    );
    assert!(lines[1].contains("bot_protection.base_score"), "{lines:?}");
}

#[test]
fn a_network_that_is_too_broad_is_not_read() {
    let (bots, lines) = good_bots(
        r#"[{"name":"wide","cidrs":["0.0.0.0/1","192.0.2.0/24"],"skip":["score"]},{"name":"wide6","user_agent":"w","cidrs":["2000::/15"],"skip":["challenge"]},{"name":"edge","cidrs":["10.0.0.0/8","2001::/16"],"skip":["score"]}]"#,
    );
    let read: Vec<_> = bots
        .iter()
        .map(|g| (g.name.as_str(), g.cidrs.len(), skips(g)))
        .collect();
    assert_eq!(
        read,
        [
            ("wide", 1, [false; 4]),
            ("wide6", 0, [false; 4]),
            ("edge", 2, [true, false, false, false]),
        ]
    );
    assert_eq!(lines.len(), 2, "{lines:?}");

    let v = json_decode::parse(br#"{"x":["0.0.0.0/1","128.0.0.0/1","192.0.2.0/24"]}"#).unwrap();
    let (ranges, unread) = read_good_bot_ranges(&v);
    assert_eq!((ranges["x"].len(), unread), (1, 2));
}

#[test]
fn page_status_and_the_limit_by_address_are_read_and_never_refuse_the_document() {
    let doc = |status: &str, limit: &str| {
        format!(
            r#"{{"challenge":{{"enabled":true{status}}},"l7_flood":{{"enabled":true,"max_requests":5,"window_sec":60{limit}}}}}"#
        )
    };
    let read = |status: &str, limit: &str| {
        let (r, lines) = load(&doc(status, limit));
        let flood = r.l7_flood.unwrap();
        assert!(flood.enabled && r.challenge.as_ref().unwrap().enabled);
        (
            r.challenge.unwrap().page_status,
            flood.max_requests_per_address,
            lines.len(),
        )
    };
    assert_eq!(read("", ""), (200, 0, 0));
    assert_eq!(
        read(
            r#","page_status":403"#,
            r#","max_requests_per_address":10000"#
        ),
        (403, 10000, 0)
    );
    assert_eq!(
        read(
            r#","page_status":null"#,
            r#","max_requests_per_address":null"#
        ),
        (200, 0, 0)
    );
    assert_eq!(
        read(r#","page_status":503"#, r#","max_requests_per_address":-1"#),
        (200, 0, 2)
    );
    assert_eq!(
        read(
            r#","page_status":"403""#,
            r#","max_requests_per_address":"many""#
        ),
        (200, 0, 2)
    );
}
