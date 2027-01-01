//! Custom rule operators: regexp syntax acceptance and program size, glob matching and float parsing.
//! Expected values are what the control plane's regexp engine, glob matching and float parsing give.

use wafio_engine_rules::*;

fn build_path_rule(id: &str, pattern: &str) -> CustomGuiRule {
    CustomGuiRule {
        id: id.into(),
        enabled: true,
        action: "block".into(),
        conditions: vec![RuleCondition {
            field: "path".into(),
            operator: "regex".into(),
            value: pattern.into(),
            ..Default::default()
        }],
        ..Default::default()
    }
}

fn eval(pattern: &str, path: &str) -> (String, String) {
    let ctx = RequestRuleContext {
        path: path.as_bytes().to_vec(),
        ..Default::default()
    };
    evaluate_gui_rules(&[build_path_rule("r", pattern)], &ctx)
}

#[test]
fn gui_regex_rules_follow_reference_parser_and_budget() {
    // Nested repetition is rejected: the rule never matches.
    assert_eq!(eval("^/admin+*$", "/admin"), (String::new(), String::new()));
    // `[` inside a class is a literal: 304 instructions, over the 256 budget.
    let big = format!("[[a]{}]", "x".repeat(300));
    assert_eq!(
        eval(&big, &format!("/a{}]", "x".repeat(300))),
        (String::new(), String::new())
    );
    // (?i) literals fold to one rune before prefix factoring: 134 instructions, accepted.
    let fold = format!("(?i)(?:a{}|A{})", "b".repeat(130), "b".repeat(130));
    assert_eq!(
        eval(&fold, &format!("/a{}", "b".repeat(130))),
        ("block".into(), "r".into())
    );
    // \p{^Greek} is accepted.
    assert_eq!(
        eval("^/\\p{^Greek}+$", "/abc"),
        ("block".into(), "r".into())
    );
}

#[test]
fn path_exception_regex_validation_follows_reference() {
    let bad =
        br#"{"path_exceptions":[{"path":"/admin+*","match":"regex","disable_semantic":true}]}"#;
    let e = check_rules_json(bad).unwrap_err().to_string();
    assert!(e.contains("path_exceptions[0].path invalid regex: error parsing regexp: invalid nested repetition operator: `+*`"), "{e}");
    let ok = br#"{"path_exceptions":[{"path":"^/\\p{^Greek}+$","match":"regex","block":{}}]}"#;
    assert!(check_rules_json(ok).is_ok());
    let lr = load_rules_json(ok).unwrap();
    assert!(find_exception_for_raw_target(b"/abc", &lr.path_exceptions).is_some());
}

#[test]
fn rule_regex_errors_match_reference_texts() {
    assert_eq!(
        unusable_pattern_error("(?x)a b"),
        "error parsing regexp: invalid or unsupported Perl syntax: `(?x`"
    );
    assert_eq!(
        unusable_pattern_error("a{2}{3}"),
        "error parsing regexp: invalid nested repetition operator: `{2}{3}`"
    );
    assert_eq!(unusable_pattern_error("\\p{^Greek}"), "");
}

#[test]
fn wildcard_follows_glob_match() {
    for (p, v, want) in [
        ("[]a]", "a", false),
        ("[]a]", "]", false),
        ("[a-]", "-", false),
        ("[-a]", "-", false),
        ("[x-]", "x", false),
        ("[a-c-e]", "-", false),
        ("[\\]]", "]", true),
        ("[é]", "é", true),
        ("[à-ÿ]", "é", true),
        ("caf?", "café", true),
        ("?", "ß", true),
        ("*.php", "index.php", true),
        ("*.php", "a/index.php", false),
        ("a*b*c", "axxbyyc", true),
        ("\\", "", false),
    ] {
        for cs in [true, false] {
            assert_eq!(
                evaluate_operator("wildcard", p.as_bytes(), v.as_bytes(), cs),
                want,
                "{p:?} {v:?} cs={cs}"
            );
        }
    }
    assert_eq!(glob_match(b"[]a]", b""), None);
    assert_eq!(glob_match(b"*", b""), Some(true));
    // After a `*`, positions that cannot start the next part are skipped.
    assert_eq!(glob_match(b"*needle*", b"a needlx, a needle"), Some(true));
    assert_eq!(glob_match(b"*needle", b"needle, needl"), Some(false));
    // A part with `?` may start at the last place a star reaches.
    assert_eq!(glob_match(b"*/x?", b"a/xy"), Some(true));
    assert_eq!(glob_match(b"a[", b"x"), None); // the whole chunk is read after a mismatch

    // A plain part at the end of the pattern is the end of the name; `*` does not cross a `/`.
    for (pattern, name, want) in [
        ("*ab", "xabab", true),
        ("*ab", "ab/ab", false),
        ("*ab*", "x/ab", false),
        ("x*ab*", "xaab/", false),
        ("*aa?", "aaaab", true),
        ("*ab*ab", "ababab", true),
    ] {
        assert_eq!(
            glob_match(pattern.as_bytes(), name.as_bytes()),
            Some(want),
            "{pattern} {name}"
        );
    }
    // Values shorter than the pattern's plain bytes.
    for (p, v, want) in [
        ("*ab*", "ab", true),
        ("a?c", "abc", true),
        ("*??*", "é", false),
        ("?*", "é", true),
        ("*abc", "bc", false),
        ("[a]", "a", true),
        ("\\*", "*", true),
    ] {
        assert_eq!(
            evaluate_operator("wildcard", p.as_bytes(), v.as_bytes(), false),
            want,
            "{p} {v}"
        );
    }
    // A long run of the byte a part is made of.
    let name = vec![b'p'; 1 << 20];
    let pattern = [b"*".as_slice(), &[b'p'; 100], b"7*"].concat();
    assert_eq!(glob_match(&pattern, &name), Some(false));
}

#[test]
fn whole_words_are_found_past_hits_inside_a_word() {
    assert!(contains_whole_word(b"xab abx ab", b"ab"));
    assert!(contains_whole_word(b"ab_ab.ab", b"ab"));
    assert!(!contains_whole_word(b"ababab_ab", b"ab"));
    assert!(!contains_whole_word(&vec![b'p'; 1 << 20], &[b'p'; 100]));
}

#[test]
fn num_operators_follow_finite_number_parse() {
    for s in [
        "1_000",
        "+1_000",
        "1_0.5",
        "1e1_0",
        "0x_1p0",
        "0x1p4",
        "0X1P-2",
        "0x1.8p1",
        "inf",
        "-Infinity",
        "1.",
        ".5",
    ] {
        assert!(
            evaluate_operator("num_ge", s.as_bytes(), s.as_bytes(), true),
            "num_ge {s}"
        );
    }
    assert!(evaluate_operator("num_gt", b"0", b"1_000", true));
    assert!(evaluate_operator("num_gt", b"0x1p4 ", b"+1_000", true));
    for s in [
        "_1", "1_", "1__0", "0x1", "+nan", "infx", "1e", "1e400", "0x1p2000", "", ".",
    ] {
        assert_eq!(parse_finite_number(s), None, "{s}");
    }
    assert_eq!(parse_finite_number("0x1.8p1"), Some(3.0));
    assert_eq!(parse_finite_number("0X1P-2"), Some(0.25));
    assert_eq!(parse_finite_number("1_000.5"), Some(1000.5));
    assert!(parse_finite_number("nAn").unwrap().is_nan());
}

/// Replays a recorded differential (regexp size, error and matches, glob matching, float
/// parsing); skipped unless WAFIO_RULES_REVIEW_DIFF names the JSONL file. Match divergences are
/// bytetext's and only counted.
#[test]
fn reference_differential_replay() {
    use wafio_engine_rules::pattern_compile::{compile, program_size};
    let Ok(path) = std::env::var("WAFIO_RULES_REVIEW_DIFF") else {
        return;
    };
    let data = std::fs::read_to_string(path).unwrap();
    let (mut n, mut bad, mut match_bad) = (0, Vec::new(), 0);
    for line in data.lines() {
        let rec: serde_json::Value = serde_json::from_str(line).unwrap();
        n += 1;
        match rec["k"].as_str().unwrap() {
            "re" => {
                let p = rec["p"].as_str().unwrap();
                let got = program_size(p);
                let want = rec["n"].as_i64().unwrap();
                let same = match &got {
                    Ok(k) => *k as i64 == want,
                    Err(e) => want == -1 && e == rec["err"].as_str().unwrap(),
                };
                if !same {
                    bad.push(format!(
                        "re {p:?}: go n={want} err={} rust={got:?}",
                        rec["err"]
                    ));
                }
                if let Some(m) = rec.get("m").and_then(|m| m.as_array()) {
                    let probes = [
                        "", "a", "ab", "abc", "A", "k", "\u{212a}", "é", "σ", "x0", "-", "aa", "Σ",
                        "a b", "\n",
                    ];
                    match compile(p) {
                        Ok(re) => {
                            if probes
                                .iter()
                                .zip(m)
                                .any(|(s, w)| re.is_match(s.as_bytes()) != w.as_bool().unwrap())
                            {
                                match_bad += 1;
                                eprintln!("MATCH {p:?}");
                            }
                        }
                        Err(e) => {
                            match_bad += 1;
                            eprintln!("MATCH {p:?}: rust compile error {e}");
                        }
                    }
                }
            }
            "wc" => {
                let (p, s) = (rec["p"].as_str().unwrap(), rec["s"].as_str().unwrap());
                let want = if rec["err"].as_bool().unwrap() {
                    None
                } else {
                    Some(rec["ok"].as_bool().unwrap())
                };
                let got = glob_match(p.as_bytes(), s.as_bytes());
                if got != want {
                    bad.push(format!("wc {p:?} {s:?}: go {want:?} rust {got:?}"));
                }
            }
            _ => {
                let s = rec["s"].as_str().unwrap();
                let want = rec.get("v").and_then(|v| v.as_str()).map(str::to_string);
                let got = parse_finite_number(s).map(|f| {
                    if f.is_nan() {
                        "NaN".to_string()
                    } else {
                        format!("{:x}", f.to_bits())
                    }
                });
                if got != want {
                    bad.push(format!("pf {s:?}: go {want:?} rust {got:?}"));
                }
            }
        }
    }
    for b in bad.iter().take(40) {
        eprintln!("MISMATCH {b}");
    }
    eprintln!(
        "review differential: {n} cases, {} mismatches, {match_bad} regex match divergences (bytetext)",
        bad.len()
    );
    assert!(bad.is_empty());
}

/// A stored rule can spell a name with another case or with spaces around it.
#[test]
fn names_spelled_with_other_case_or_spaces_are_kept_as_written_and_reported() {
    let raw = br#"{"enabled":true,"action":"allow","conditions":[{"field":"path","operator":"CONTAINS","value":"/ok","transforms":[" url_decode","lowercase","nothing"]},{"field":"path","operator":"equals ","value":"/x","negate":true}]}"#;
    let mut rule = CustomGuiRule::default();
    json_decode::decode_into(raw, &mut rule, decode_custom_gui_rule).unwrap();
    assert_eq!(rule.conditions[0].operator, "CONTAINS");
    let ctx = RequestRuleContext {
        path: b"/ok".to_vec(),
        ..Default::default()
    };
    let plain = RuleCondition {
        transforms: Vec::new(),
        ..rule.conditions[0].clone()
    };
    rule.conditions = vec![plain.clone(), rule.conditions[1].clone()];
    rule.logic = "and".into();
    // The allow rule does not apply: its first condition never holds.
    assert_eq!(
        evaluate_gui_rules(std::slice::from_ref(&rule), &ctx),
        (String::new(), String::new())
    );
    let mut spelled = plain;
    spelled.transforms = vec![" url_decode".into(), "lowercase".into(), "nothing".into()];
    assert_eq!(
        misspelled_names(&[spelled, rule.conditions[1].clone()]),
        [
            r#"operator "CONTAINS" is unknown, so the condition never holds: write "contains""#,
            r#"transform " url_decode" is unknown and skipped: write "url_decode""#,
            r#"transform "nothing" is unknown and skipped: change it in the rule"#,
            r#"operator "equals " is unknown, so the negated condition always holds: write "equals""#,
        ]
    );
    assert!(misspelled_names(&[build_path_rule("r", "^/x").conditions.remove(0)]).is_empty());
}

/// A name that no other case or spacing makes a known one. A negated condition with it holds for every request.
#[test]
fn unknown_operators_and_fields_are_reported() {
    let condition = |field: &str, operator: &str, negate| RuleCondition {
        field: field.into(),
        operator: operator.into(),
        value: "/ok".into(),
        negate,
        ..Default::default()
    };
    let ctx = RequestRuleContext {
        path: b"/ok".to_vec(),
        ..Default::default()
    };
    for (c, holds) in [
        (condition("path", "startswith", false), false),
        (condition("path", "startswith", true), true),
        (condition("url", "contains", false), false),
        (condition("url", "contains", true), true),
        (condition(" path", "contains", false), false),
        (condition("header", "contains", true), true),
        (condition("header:", "contains", false), false),
        (condition("query:", "contains", true), true),
        (condition("json:user", "contains", true), true),
    ] {
        assert_eq!(evaluate_condition(&c, &ctx), holds, "{c:?}");
        assert_eq!(misspelled_names(std::slice::from_ref(&c)).len(), 1, "{c:?}");
    }
    assert_eq!(
        misspelled_names(&[condition("url", "startswith", true)]),
        [
            r#"field "url" is unknown and reads as empty, so the condition does not depend on the request: change it in the rule"#,
            r#"operator "startswith" is unknown, so the negated condition always holds: change it in the rule"#,
        ]
    );
    assert_eq!(
        misspelled_names(&[condition("JSON:user", "equals", false)]),
        [
            r#"field "JSON:user" reads as empty, so the condition does not depend on the request: a JSON pointer starts with "/""#
        ]
    );
    let known = wafio_engine_rules::CONDITION_FIELD_SPECS
        .iter()
        .map(|f| {
            condition(
                &f.name
                    .replace("<name>", "a")
                    .replace("<field>", "a")
                    .replace("<pointer>", "/a"),
                "equals",
                false,
            )
        })
        .chain([
            condition("Header:x", "equals", false),
            condition("query", "equals", false),
        ])
        .collect::<Vec<_>>();
    assert_eq!(misspelled_names(&known), Vec::<String>::new());
}
