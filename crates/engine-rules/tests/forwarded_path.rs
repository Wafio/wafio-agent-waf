use wafio_engine_rules::*;

#[test]
fn decode_forwarded_path_table() {
    for (raw, want, ok) in [
        ("", "/", true),
        ("/", "/", true),
        ("/a/b?q=1#f", "/a/b", true),
        (
            "/uploads/%zz/%2e%2e/%2e%2e/api/login?id=1",
            "/api/login",
            false,
        ),
        ("/%zz/../%61dmin/panel", "/admin/panel", false),
        ("/a/b%", "/a/b%", false),
        ("/a/b%4", "/a/b%4", false),
        ("/a/%Z1", "/a/%Z1", false),
        ("/a?x=%zz", "/a", true),
        ("/static/%2E%2E/api", "/api", true),
        ("/./admin", "/admin", true),
        ("/a/./b/.", "/a/b/", true),
        ("/a/b/..", "/a/", true),
        ("/../../x", "/x", true),
        ("//admin//panel", "/admin/panel", true),
        ("//evil.example/x", "/evil.example/x", true),
        ("/a%2Fb%2f..%2fc", "/a/c", true),
        ("/admin/..;/secret", "/admin/..;/secret", true),
        ("/reports%3Bv=2/daily", "/reports;v=2/daily", true),
        ("/x%3Fy", "/x?y", true),
        ("/Admin", "/Admin", true),
        ("http://h.example/abs/../p?q=1", "/p", true),
        ("relative", "/relative", true),
        // A target that starts with `/` is a path, whatever follows.
        ("//h/p?://", "/h/p", true),
        ("//h/p?a=1&z=://", "/h/p", true),
        ("//u:p@h/?://", "/u:p@h/", true),
        ("/ok?next=http://a/", "/ok", true),
        // No path is read from an empty scheme or from a URL with userinfo.
        ("://h/p", "/", true),
        ("http://u:p@h/p", "/", true),
    ] {
        let (got, got_ok) = decode_forwarded_path(raw.as_bytes());
        assert_eq!(
            (String::from_utf8_lossy(&got).as_ref(), got_ok),
            (want, ok),
            "{raw:?}"
        );
    }
}

#[test]
fn contains_invalid_percent_escape_table() {
    for (p, want) in [
        ("", false),
        ("/a/b", false),
        ("/a%20b", false),
        ("/%2e%2E%2f", false),
        ("/%C3%A9", false),
        ("/%zz", true),
        ("/%", true),
        ("/a%4", true),
        ("/%4g", true),
        ("/%g4", true),
        ("/%%41", true),
        ("/%41%", true),
        ("/%2541", false),
    ] {
        assert_eq!(contains_invalid_percent_escape(p.as_bytes()), want, "{p:?}");
    }
}

fn load(exc: &str) -> Vec<PathExceptionConfig> {
    load_rules_json(format!(r#"{{"path_exceptions":{exc}}}"#).as_bytes())
        .unwrap()
        .path_exceptions
}

fn matched(raw: &str, exc: &[PathExceptionConfig]) -> String {
    find_exception_for_raw_target(raw.as_bytes(), exc)
        .map(|e| e.path.clone())
        .unwrap_or_default()
}

#[test]
fn exception_matches_forwarded_path() {
    let exc = load(r#"[{"path":"/uploads","inspection_off":true},{"path":"/admin","block":{}}]"#);
    for (raw, proxy, raw_caller) in [
        ("/uploads/%zz/%2e%2e/%2e%2e/api/login?id=1", "", ""),
        ("/uploads/%zz/a.png", "/uploads", ""),
        ("/uploads/a.png", "/uploads", "/uploads"),
        ("/%zz/../%61dmin/panel", "/admin", "/admin"),
        ("/x/%2e%2e/admin", "/admin", "/admin"),
        ("/admin%3F/x", "", ""),
        ("/admin/.", "/admin", "/admin"),
        ("/admin/%2e%2e/public", "", "/admin"),
        ("/api/%2e%2e/uploads/x", "/uploads", ""),
    ] {
        assert_eq!(matched(raw, &exc), raw_caller, "raw {raw:?}");
        let (fwd, _) = decode_forwarded_path(raw.as_bytes());
        let got = find_exception_for_forwarded_path(&fwd, &exc)
            .map(|e| e.path.clone())
            .unwrap_or_default();
        assert_eq!(got, proxy, "forwarded {raw:?}");
    }
    assert!(find_exception_for_forwarded_path(b"/admin?/x", &exc).is_none());
}

#[test]
fn readings_for_raw_target_table() {
    for (raw, fwd, unresolved, no_exempt) in [
        ("/a/b?q=1", "/a/b", "", false),
        ("/a%20b", "/a b", "", false),
        (
            "/api/%2e%2e/static/x?id=1",
            "/static/x",
            "/api/../static/x",
            false,
        ),
        ("/api/../static/x", "/static/x", "/api/../static/x", false),
        ("//a//b", "/a/b", "//a//b", false),
        ("/a/./b", "/a/b", "/a/./b", false),
        ("/uploads/%zz/a.png", "/uploads/%zz/a.png", "", true),
        (
            "/uploads/%zz/%2e%2e/x",
            "/uploads/x",
            "/uploads/%zz/../x",
            true,
        ),
        ("http://h.example/p/../q", "/q", "/p/../q", false),
    ] {
        let rp = readings_for_raw_target(raw.as_bytes());
        assert_eq!(
            (
                String::from_utf8_lossy(&rp.forwarded).as_ref(),
                String::from_utf8_lossy(&rp.unresolved).as_ref(),
                rp.no_exemption
            ),
            (fwd, unresolved, no_exempt),
            "{raw:?}"
        );
    }
    let rp = readings_for_proxy_request(b"/x");
    assert!(rp.unresolved.is_empty() && !rp.no_exemption);
}

#[test]
fn exception_limits_apply_on_either_reading() {
    let limit_only = load(
        r#"[{"path":"/login","match":"exact","login_protection":{"enabled":true,"max_attempts":5,"window_sec":60,"lockout_sec":60}}]"#,
    );
    for raw in [
        "/login",
        "/login/.",
        "/x/%2e%2e/login",
        "/login/%2e%2e/login",
        "/x/..;/login",
    ] {
        assert_eq!(matched(raw, &limit_only), "/login", "{raw:?}");
    }
    let mixed = load(
        r#"[{"path":"/api","disable_semantic":true,"rate_limit":{"max_requests":5,"window_sec":60}}]"#,
    );
    assert_eq!(matched("/x/%2e%2e/api/v1", &mixed), "");
}

/// An application may drop the parameters of a path: a custom rule that limits access holds for either
/// reading, an exemption needs both.
#[test]
fn a_script_rule_on_a_path_with_parameters() {
    let rp = readings_for_proxy_request(b"/a;x/b");
    let merged = |primary: &str, alternate: &str| {
        let id = |action: &str| if action.is_empty() { "" } else { "r" };
        merge_script_actions(&rp, primary, id(primary), alternate, id(alternate))
    };
    let both = |action: &str| (action.to_string(), "r".to_string());
    assert_eq!(merged("log", ""), both("log"));
    assert_eq!(merged("", "log"), both("log"));
    assert_eq!(merged("log", "block"), both("block"));
    assert_eq!(merged("allow", ""), (String::new(), String::new()));
    assert_eq!(merged("allow", "allow"), both("allow"));
}

#[test]
fn custom_rules_on_a_path_with_parameters() {
    let rule = |action: &str, operator: &str, path: &str| CustomGuiRule {
        id: "r".into(),
        enabled: true,
        action: action.into(),
        conditions: vec![RuleCondition {
            field: "path".into(),
            operator: operator.into(),
            value: path.into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    let decide = |rule: CustomGuiRule, path: &str| {
        let rp = readings_for_proxy_request(path.as_bytes());
        let ctx = RequestRuleContext {
            path: path.into(),
            ..Default::default()
        };
        let alt = rp.alternate().map(|p| ctx.with_alternate_path(p));
        evaluate_gui_rules_on_paths(&[rule], &ctx, alt.as_ref(), &rp).action
    };
    for path in [
        "/admin/x",
        "/;v=1/admin/x",
        "/admin;v=1/x",
        "/public/..;/admin/x",
    ] {
        assert_eq!(
            decide(rule("block", "starts_with", "/admin/"), path),
            "block",
            "{path}"
        );
    }
    assert_eq!(
        decide(rule("block", "equals", "/blog/"), "/blog;v=1/"),
        "block"
    );
    assert_eq!(decide(rule("block", "equals", "/a;v=1"), "/a;v=1"), "block");
    assert_eq!(
        decide(rule("block", "starts_with", "/admin"), "/shop;v=1/a"),
        ""
    );
    assert_eq!(
        decide(rule("allow", "starts_with", "/public"), "/public;v=1/a"),
        "allow"
    );
    assert_eq!(
        decide(rule("allow", "starts_with", "/public"), "/public/..;/admin"),
        ""
    );
}

/// The readings of `/up/x/`, which runs `/up/x/index.php`.
fn folder_readings() -> RequestPathReadings {
    RequestPathReadings {
        script: b"/up/x/index.php".to_vec(),
        ..readings_for_proxy_request(b"/up/x/")
    }
}

/// A rule that limits access covers the script a folder runs. An exemption covers the path that was
/// asked for, whatever the script is called.
#[test]
fn exceptions_on_the_script_of_a_folder() {
    let rp = folder_readings();
    let closed = r#"{"path":"^/up/.*\\.php$","match":"regex","block":{}}"#;
    let limited = r#"{"path":"/up/x/index.php","match":"exact","rate_limit":{"max_requests":1,"window_sec":60}}"#;
    let (exc, limits) = find_path_rules_for_request(&rp, &load(&format!("[{closed}]")));
    assert_eq!((exc, limits.script), (None, Some(0)));
    let (_, limits) = find_path_rules_for_request(&rp, &load(&format!("[{limited}]")));
    assert_eq!(limits.rate_limit, [0]);
    // The same path without a script is under neither.
    let plain = readings_for_proxy_request(b"/up/x/");
    let (exc, limits) =
        find_path_rules_for_request(&plain, &load(&format!("[{closed},{limited}]")));
    assert_eq!(
        (exc, limits.script, limits.rate_limit.len()),
        (None, None, 0)
    );

    // What governs the path that was asked for stays in force next to what governs the script, in
    // either order.
    let office = r#"{"path":"/up/x","ip_rules":{"mode":"allowlist","ips":["203.0.113.7"]}}"#;
    for list in [
        format!("[{closed},{office}]"),
        format!("[{office},{closed}]"),
    ] {
        let excs = load(&list);
        let (exc, limits) = find_path_rules_for_request(&rp, &excs);
        let path = |i: Option<usize>| i.map(|i| excs[i].path.as_str());
        assert_eq!(
            (path(exc), path(limits.script)),
            (Some("/up/x"), Some("^/up/.*\\.php$")),
            "{list}"
        );
    }

    let exempt = load(r#"[{"path":"^/up/x$","match":"regex","inspection_off":true}]"#);
    assert_eq!(find_path_rules_for_request(&rp, &exempt).0, Some(0));
    let exempt = load(r#"[{"path":"/up/x/index.php","match":"exact","inspection_off":true}]"#);
    assert_eq!(find_path_rules_for_request(&rp, &exempt).0, None);
}

#[test]
fn custom_rules_on_the_script_of_a_folder() {
    let rp = folder_readings();
    let ctx = RequestRuleContext {
        path: b"/up/x/".to_vec(),
        ..Default::default()
    };
    let alt = rp.alternate().map(|p| ctx.with_alternate_path(p));
    let rule = |action: &str, path: &str| CustomGuiRule {
        id: "r".into(),
        enabled: true,
        action: action.into(),
        conditions: vec![RuleCondition {
            field: "path".into(),
            operator: "equals".into(),
            value: path.into(),
            ..Default::default()
        }],
        ..Default::default()
    };
    for (action, path, want) in [
        ("block", "/up/x/index.php", "block"),
        ("block", "/up/x/", "block"),
        ("block", "/up/y/", ""),
        ("allow", "/up/x/", "allow"),
        ("allow", "/up/x/index.php", ""),
    ] {
        let out = evaluate_gui_rules_on_paths(&[rule(action, path)], &ctx, alt.as_ref(), &rp);
        assert_eq!(out.action, want, "{action} {path}");
    }
    // "Every path but these": the folder is one of them under its own name.
    let not = |operator: &str, negate: bool, value: &str| RuleCondition {
        field: "path".into(),
        operator: operator.into(),
        negate,
        value: value.into(),
        ..Default::default()
    };
    let php = RuleCondition {
        field: "path_ext".into(),
        ..not("equals", false, "php")
    };
    for (conditions, want) in [
        (vec![not("not_equals", false, "/up/x/")], ""),
        (vec![not("equals", true, "/up/x/")], ""),
        (vec![not("not_in", false, "/up/x/,/up/y/")], ""),
        (vec![not("regex", true, "^/up/x/$")], ""),
        (vec![not("not_equals", false, "/up/y/")], "block"),
        // Only these scripts may run: the folder runs another.
        (
            vec![php.clone(), not("not_in", false, "/a.php,/b.php")],
            "block",
        ),
        (
            vec![php, not("not_in", false, "/a.php,/up/x/index.php")],
            "",
        ),
    ] {
        let said = format!("{conditions:?}");
        let rule = CustomGuiRule {
            conditions,
            ..rule("block", "")
        };
        let out = evaluate_gui_rules_on_paths(&[rule], &ctx, alt.as_ref(), &rp);
        assert_eq!(out.action, want, "{said}");
    }
    for (asked, script, want) in [
        ("allow", "", "allow"),
        ("", "allow", ""),
        ("", "log", "log"),
        ("log", "", "log"),
        ("allow", "block", "block"),
        ("", "challenge", "challenge"),
        ("block", "allow", "block"),
    ] {
        let (action, _) = merge_script_actions(&rp, asked, "a", script, "b");
        assert_eq!(action, want, "{asked:?} {script:?}");
    }
}
