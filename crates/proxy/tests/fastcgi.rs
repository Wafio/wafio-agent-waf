//! FastCGI routes through the public API (the client's own protocol tests are agent-io's):
//! CGI params from the forwarded request-target, client headers, one connection for each
//! request with no FCGI_KEEP_CONN by default, connections kept and reused when the app asks
//! for it, idle connections reaped after `idle_conn_ms`, the pool closed when the route goes,
//! PHP-FPM end to end when `php-fpm8.3` (or $WAFIO_TEST_PHP_FPM) exists.

mod common;

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use wafio_agent_pages::field_paths::{RequestFieldRule, transform_request_body};
use wafio_proxy::{BodySpool, StaticSpec};

#[tokio::test]
async fn route_answers_over_fastcgi_with_cgi_params() {
    let (addr, fake) = fake_fcgi().await;
    let port = free_port();
    let (h, proxy) = Harness::serve(vec![fcgi_app(
        port,
        format!("fcgi://{addr}"),
        "/var/www",
        "",
    )]);
    let mut c = Client::connect(proxy).await.unwrap();
    let body = vec![b'q'; 200_000]; // > one 65535-byte record
    let raw = format!(
        "POST /a//./b%20c.php?x=1 HTTP/1.1\r\nHost: App.Test:8080\r\nX-Forwarded-For: 6.6.6.6\r\nX-Dup: a\r\nX-Dup: b\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let mut req = raw.into_bytes();
    req.extend_from_slice(&body);
    let resp = c.send(&req).await.unwrap();
    assert_eq!(
        (resp.status, resp.header("x-conn"), resp.body.len()),
        (201, Some("1"), body.len())
    );
    assert_eq!(resp.header("server"), Some("wafio-route-proxy"));
    let resp = c.send(&get("/index.php")).await.unwrap();
    assert_eq!(
        (resp.status, resp.header("x-conn")),
        (201, Some("2")),
        "a new connection for the second request"
    );
    assert_eq!(*fake.begin_flags.lock().unwrap(), [0, 0]);
    let p = fake.params.lock().unwrap()[0].clone();
    // PHP routes on the forwarded (decoded, dot-resolved, re-quoted) target.
    assert_eq!(p["REQUEST_URI"], "/a/b%20c.php?x=1");
    assert_eq!(p["SCRIPT_FILENAME"], "/var/www/a/b%20c.php");
    assert_eq!(p["QUERY_STRING"], "x=1");
    assert_eq!(p["HTTP_X_DUP"], "a, b");
    // An untrusted peer's forwarded headers replaced, as for HTTP upstreams.
    assert_eq!(
        (
            p["HTTP_X_FORWARDED_FOR"].as_str(),
            p["HTTP_X_REAL_IP"].as_str()
        ),
        ("127.0.0.1", "127.0.0.1")
    );
    assert_eq!(p["REMOTE_ADDR"], "127.0.0.1");
    assert_eq!(p["CONTENT_LENGTH"], body.len().to_string());
    assert_eq!(s(&h.last_event().action), "allow");
}

/// `X_Forwarded_For` / `X-Real_IP` become the same CGI params as the
/// agent's own client headers and sorted after them (PHP-FPM keeps the last of a repeated
/// param), and `Proxy:` becomes `HTTP_PROXY` (httpoxy). None of them reaches PHP.
#[tokio::test]
async fn client_spelling_of_agent_headers_and_proxy_never_reach_php() {
    let (addr, fake) = fake_fcgi().await;
    let port = free_port();
    let (_h, proxy) = Harness::serve(vec![fcgi_app(
        port,
        format!("fcgi://{addr}"),
        "/var/www",
        "",
    )]);
    let raw = "GET /index.php HTTP/1.1\r\nHost: app.test\r\nX_Forwarded_For: 6.6.6.6\r\nX-Real_IP: 6.6.6.6\r\nx-REAL-ip: 7.7.7.7\r\nProxy: http://evil.example:8080\r\nX-Other: kept\r\n\r\n";
    assert_eq!(one(proxy, raw.as_bytes()).await.status, 201);
    let p = fake.params.lock().unwrap()[0].clone();
    assert_eq!(
        (
            p["HTTP_X_FORWARDED_FOR"].as_str(),
            p["HTTP_X_REAL_IP"].as_str()
        ),
        ("127.0.0.1", "127.0.0.1")
    );
    assert!(!p.contains_key("HTTP_PROXY"), "{p:?}");
    assert_eq!(p["HTTP_X_OTHER"], "kept");
}

/// The forwarding headers are the agent's own, with the cache off as with it on: PHP reads one
/// parameter for every spelling of them.
#[tokio::test]
async fn php_reads_only_the_agents_own_forwarding_headers() {
    let (addr, fake) = fake_fcgi().await;
    let app = fcgi_app(free_port(), format!("fcgi://{addr}"), "/var/www", "");
    let (_h, proxy) = Harness::serve(vec![app]);
    for (i, (sent, param, want)) in [
        (
            "X-Forwarded-Host: e\r\n",
            "HTTP_X_FORWARDED_HOST",
            Some("app.test"),
        ),
        (
            "X_Forwarded_Host: e\r\n",
            "HTTP_X_FORWARDED_HOST",
            Some("app.test"),
        ),
        (
            "X.Forwarded.Host: e\r\n",
            "HTTP_X_FORWARDED_HOST",
            Some("app.test"),
        ),
        ("", "HTTP_X_FORWARDED_HOST", Some("app.test")),
        (
            "X.Forwarded.For: e\r\n",
            "HTTP_X_FORWARDED_FOR",
            Some("127.0.0.1"),
        ),
        ("X.Real_IP: e\r\n", "HTTP_X_REAL_IP", Some("127.0.0.1")),
        // FastCGI is told the scheme only when it is `https`.
        (
            "X.Forwarded_Proto: https\r\n",
            "HTTP_X_FORWARDED_PROTO",
            None,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let raw = format!("GET /index.php HTTP/1.1\r\nHost: app.test\r\n{sent}\r\n");
        assert_eq!(one(proxy, raw.as_bytes()).await.status, 201);
        let p = fake.params.lock().unwrap()[i].clone();
        let got: Vec<&str> = p
            .iter()
            .filter(|(k, _)| k.replace(['.', ' '], "_") == param)
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(got, Vec::from_iter(want), "{sent:?}");
    }
}

/// A `Trailer` header is not sent on, as on the HTTP path.
#[tokio::test]
async fn a_trailer_header_is_not_a_parameter() {
    let (addr, fake) = fake_fcgi().await;
    let app = fcgi_app(free_port(), format!("fcgi://{addr}"), "/var/www", "");
    let (_h, proxy) = Harness::serve(vec![app]);
    let raw = "POST /t.php HTTP/1.1\r\nHost: app.test\r\nContent-Length: 3\r\nTrailer: x-a\r\nX-A: 1\r\n\r\nabc";
    assert_eq!(one(proxy, raw.as_bytes()).await.status, 201);
    let p = fake.params.lock().unwrap()[0].clone();
    assert!(!p.contains_key("HTTP_TRAILER"), "{p:?}");
    assert_eq!(p["HTTP_X_A"], "1");
}

/// The request header rules of an app act on the parameters made from request headers.
#[tokio::test]
async fn header_rules_apply_to_fastcgi_parameters() {
    let (addr, fake) = fake_fcgi().await;
    let rules = r#"{"req_headers":{"add":{"X-Tenant":"agent","Cookie":"s=op","Content-Type":"text/x-op","X-Forwarded-Proto":"https","Script-Filename":"/x"},"remove":["X-Debug"]}}"#;
    let app = fcgi_app(free_port(), format!("fcgi://{addr}"), "/var/www", rules);
    let (_h, proxy) = Harness::serve(vec![app]);
    let raw = "POST /t.php HTTP/1.1\r\nHost: app.test\r\nContent-Length: 3\r\nContent-Type: text/plain\r\nX-Tenant: e1\r\nX_Tenant: e2\r\nX.Tenant: e3\r\nX-Debug: 1\r\nX_Debug: 2\r\nCookie: c=1\r\nCookie: d=2\r\n\r\nabc";
    assert_eq!(one(proxy, raw.as_bytes()).await.status, 201);
    let p = fake.params.lock().unwrap()[0].clone();
    for (param, want) in [
        ("HTTP_X_TENANT", Some("agent")),
        ("HTTP_X_DEBUG", None),
        ("HTTP_COOKIE", Some("c=1; d=2; s=op")),
        ("CONTENT_TYPE", Some("text/x-op")),
        ("HTTPS", Some("on")),
        ("SCRIPT_FILENAME", Some("/var/www/t.php")),
        ("HTTP_SCRIPT_FILENAME", Some("/x")),
    ] {
        let got: Vec<&str> = p
            .iter()
            .filter(|(k, _)| k.replace(['.', ' '], "_") == param)
            .map(|(_, v)| v.as_str())
            .collect();
        assert_eq!(got, Vec::from_iter(want), "{param}: {p:?}");
    }
}

/// "remove Cookie" takes all of the visitor's cookies, also beside a `Cookie` that is set.
#[tokio::test]
async fn a_rule_that_removes_cookie_takes_every_cookie_from_php() {
    for (rules, want) in [
        (r#"{"remove":["cookie"]}"#, None),
        (
            r#"{"remove":["Cookie"],"add":{"Cookie":"s=op"}}"#,
            Some("s=op"),
        ),
    ] {
        let (addr, fake) = fake_fcgi().await;
        let rules = format!(r#"{{"req_headers":{rules}}}"#);
        let app = fcgi_app(free_port(), format!("fcgi://{addr}"), "/var/www", &rules);
        let (_h, proxy) = Harness::serve(vec![app]);
        let raw = b"GET /t.php HTTP/1.1\r\nHost: app.test\r\nCookie: c=1\r\nCookie: d=2\r\n\r\n";
        assert_eq!(one(proxy, raw).await.status, 201);
        let p = fake.params.lock().unwrap()[0].clone();
        assert_eq!(p.get("HTTP_COOKIE").map(String::as_str), want, "{rules}");
    }
}

/// With the cache off, the `X-Forwarded-Host` of a proxy the route trusts is PHP's to read.
#[tokio::test]
async fn a_trusted_proxys_forwarded_host_reaches_php_with_the_cache_off() {
    let trusted = r#"{"trust_forwarded":true,"trusted_proxies":["127.0.0.1"]}"#;
    for (config, sent, want) in [
        (trusted, "X-Forwarded-Host: public.test\r\n", "public.test"),
        (trusted, "x-forwarded-host: public.test\r\n", "public.test"),
        (trusted, "X_Forwarded_Host: e\r\n", "app.test"),
        (trusted, "", "app.test"),
        ("", "X-Forwarded-Host: e\r\n", "app.test"),
    ] {
        let (addr, fake) = fake_fcgi().await;
        let app = fcgi_app(free_port(), format!("fcgi://{addr}"), "/var/www", config);
        let (_h, proxy) = Harness::serve(vec![app]);
        let raw = format!("GET /t.php HTTP/1.1\r\nHost: app.test\r\n{sent}\r\n");
        assert_eq!(one(proxy, raw.as_bytes()).await.status, 201);
        let p = fake.params.lock().unwrap()[0].clone();
        assert_eq!(p["HTTP_X_FORWARDED_HOST"], want, "{config} {sent:?}");
    }
}

#[tokio::test]
async fn no_connection_stays_open_after_a_request() {
    let (addr, fake) = fake_fcgi().await;
    let (_h, proxy) = Harness::serve(vec![fcgi_app(
        free_port(),
        format!("fcgi://{addr}"),
        "/srv",
        "",
    )]);
    for _ in 0..3 {
        assert_eq!(one(proxy, &get("/")).await.status, 201);
    }
    let end = Instant::now() + Duration::from_secs(5);
    while fake.open.load(Ordering::SeqCst) != 0 && Instant::now() < end {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(fake.accepts.load(Ordering::SeqCst), 3);
    assert_eq!(
        fake.open.load(Ordering::SeqCst),
        0,
        "the agent closed each connection (slot released)"
    );
}

#[tokio::test]
async fn an_app_that_keeps_connections_reuses_one_with_keep_conn_set() {
    let (addr, fake) = fake_fcgi().await;
    let (_h, proxy) = Harness::serve(vec![keeping_connections(fcgi_app(
        free_port(),
        format!("fcgi://{addr}"),
        "/srv",
        "",
    ))]);
    let mut c = Client::connect(proxy).await.unwrap();
    for _ in 0..3 {
        let resp = c.send(&get("/")).await.unwrap();
        assert_eq!((resp.status, resp.header("x-conn")), (201, Some("1")));
    }
    assert_eq!(fake.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(*fake.begin_flags.lock().unwrap(), [1, 1, 1]);
    assert_eq!(fake.open.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn idle_connection_is_reaped_and_route_removal_closes_the_pool() {
    let (addr, fake) = fake_fcgi().await;
    let (p1, p2) = (free_port(), free_port());
    let (h, proxy) = Harness::serve(vec![keeping_connections(fcgi_app(
        p1,
        format!("fcgi://{addr}"),
        "/srv",
        r#"{"idle_conn_ms":200}"#,
    ))]);
    assert_eq!(one(proxy, &get("/")).await.status, 201);
    assert_eq!(fake.open.load(Ordering::SeqCst), 1);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        fake.open.load(Ordering::SeqCst),
        0,
        "reaper closed the idle connection (slot released)"
    );

    // A long-lived pool: its kept connection pins a PHP-FPM worker until the route goes.
    h.proxy
        .apply(vec![keeping_connections(fcgi_app(
            p2,
            format!("fcgi://{addr}"),
            "/srv",
            "",
        ))])
        .unwrap();
    let p2: SocketAddr = format!("127.0.0.1:{p2}").parse().unwrap();
    assert_eq!(one(p2, &get("/")).await.status, 201);
    assert_eq!(fake.open.load(Ordering::SeqCst), 1);
    h.proxy.apply(vec![]).unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        fake.open.load(Ordering::SeqCst),
        0,
        "pooled FastCGI connection of the removed route closed"
    );
}

#[tokio::test]
async fn fastcgi_down_is_502() {
    let port = free_port();
    let (h, proxy) = Harness::serve(vec![fcgi_app(
        port,
        format!("fcgi://127.0.0.1:{}", free_port()),
        "/srv",
        "",
    )]);
    assert_eq!(one(proxy, &get("/")).await.status, 502);
    assert_eq!(s(&h.last_event().action), "upstream_error");
}

// ---- real PHP-FPM ----

fn php_fpm() -> Option<String> {
    let p = std::env::var("WAFIO_TEST_PHP_FPM").unwrap_or_else(|_| "/usr/sbin/php-fpm8.3".into());
    std::path::Path::new(&p).exists().then_some(p)
}

struct Fpm {
    child: std::process::Child,
    addr: String,
    root: std::path::PathBuf,
}

impl Drop for Fpm {
    fn drop(&mut self) {
        // SIGTERM: the master stops its workers (SIGKILL would orphan them).
        let _ = std::process::Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status();
        let _ = self.child.wait();
    }
}

fn start_fpm(bin: &str, max_children: usize) -> Fpm {
    let port = free_port();
    // One directory per server: the tests run in parallel, and two servers reading one config
    // would both listen on the same address.
    let dir = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("fpm-{}-{port}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("www")).unwrap();
    std::fs::write(
        dir.join("www/index.php"),
        "<?php http_response_code(201); header('X-Worker: '.getmypid()); echo $_SERVER['REQUEST_METHOD'], ' ', $_SERVER['SCRIPT_FILENAME'], ' ', file_get_contents('php://input');",
    )
    .unwrap();
    let addr = format!("127.0.0.1:{port}");
    let conf = format!(
        "[global]\npid = {d}/fpm.pid\nerror_log = {d}/fpm.log\ndaemonize = no\n[www]\nlisten = {addr}\npm = static\npm.max_children = {max_children}\nclear_env = no\n",
        d = dir.display()
    );
    std::fs::write(dir.join("fpm.conf"), conf).unwrap();
    let child = std::process::Command::new(bin)
        .args(["-n", "-y"])
        .arg(dir.join("fpm.conf"))
        .arg("-F")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let t = Instant::now();
    while std::net::TcpStream::connect(&addr).is_err() {
        assert!(
            t.elapsed() < Duration::from_secs(10),
            "php-fpm did not start"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    Fpm {
        child,
        addr,
        root: dir.join("www"),
    }
}

#[tokio::test]
async fn php_fpm_end_to_end() {
    let Some(bin) = php_fpm() else {
        return eprintln!("skipped: no php-fpm");
    };
    let fpm = start_fpm(&bin, 2);
    let port = free_port();
    let (_h, proxy) = Harness::serve(vec![fcgi_app(
        port,
        format!("fcgi://{}", fpm.addr),
        &fpm.root.display().to_string(),
        "",
    )]);
    let mut c = Client::connect(proxy).await.unwrap();
    let r1 = c
        .send(&post("/app/route", "text/plain", b"hello"))
        .await
        .unwrap();
    assert_eq!(r1.status, 201, "{:?}", r1.text());
    assert_eq!(
        r1.text(),
        format!("POST {}/index.php hello", fpm.root.display())
    );
    for _ in 0..5 {
        let r = c.send(&get("/")).await.unwrap();
        assert_eq!(r.status, 201, "{:?}", r.text());
    }
}

#[tokio::test]
async fn php_fpm_runs_the_index_file_of_a_folder() {
    let Some(bin) = php_fpm() else {
        return eprintln!("skipped: no php-fpm");
    };
    let fpm = start_fpm(&bin, 2);
    std::fs::create_dir(fpm.root.join("wp-admin")).unwrap();
    std::fs::write(
        fpm.root.join("wp-admin/index.php"),
        "<?php echo 'admin ', $_SERVER['PHP_SELF'], ' ', $_SERVER['REQUEST_URI'], ' ', $_GET['a'];",
    )
    .unwrap();
    let (_h, proxy) = Harness::serve(vec![fcgi_app(
        free_port(),
        format!("fcgi://{}", fpm.addr),
        &fpm.root.display().to_string(),
        "",
    )]);
    let mut c = Client::connect(proxy).await.unwrap();
    let r = c.send(&get("/wp-admin/?a=1")).await.unwrap();
    assert_eq!(
        (r.status, r.text().as_str()),
        (200, "admin /wp-admin/index.php /wp-admin/?a=1 1")
    );
    let r = c.send(&get("/wp-admin?a=1")).await.unwrap();
    assert_eq!(
        (r.status, r.header("location")),
        (308, Some("/wp-admin/?a=1"))
    );
    let r = c.send(&get("/about/")).await.unwrap();
    assert_eq!(
        r.text(),
        format!("GET {}/index.php ", fpm.root.display()),
        "a path with no folder is the front controller's"
    );
}

/// The server itself says what a path runs: each of these runs `closed.php` when it runs anything,
/// and a rule on that name must see every one that does.
#[tokio::test]
async fn php_fpm_runs_no_script_that_the_rules_did_not_see() {
    let Some(bin) = php_fpm() else {
        return eprintln!("skipped: no php-fpm");
    };
    let fpm = start_fpm(&bin, 2);
    std::fs::write(fpm.root.join("closed.php"), "<?php echo 'it ran';").unwrap();
    let serve = |closed: &[&str]| {
        let mut a = fcgi_app(
            free_port(),
            format!("fcgi://{}", fpm.addr),
            &fpm.root.display().to_string(),
            "",
        );
        let mut setup = wafio_proxy::testing::analysis_setup(b"{}");
        setup.analyze.custom_gui_rules = closed_scripts(closed);
        a.analysis = std::sync::Arc::new(setup);
        Harness::serve(vec![a])
    };
    let (_open, open) = serve(&[]);
    let (_closed, closed) = serve(&["/closed.php"]);
    let mut ran = Vec::new();
    for path in [
        "/closed.php",
        "/closed.php/",
        "/closed.php/.",
        "/closed.php/x.php",
        "/closed.php/x/y.php/",
        "/closed.php/x",
        "/closed.php%00.php",
        "/closed.php%00.php/",
        "/closed.php%00/x.php",
        "/closed.php%2Fx.php",
        "/%63losed.php",
        "/closed.php;x.php",
        "/./closed.php",
        "//closed.php",
        "/a/../closed.php",
    ] {
        let answer = one(open, &get(path)).await.text();
        let refused = one(closed, &get(path)).await.status == 403;
        if answer.contains("it ran") {
            assert!(refused, "{path} ran past the rule");
            ran.push(path);
        }
    }
    assert!(
        ran.contains(&"/closed.php/x.php") && ran.contains(&"/closed.php/."),
        "{ran:?}"
    );
}

#[tokio::test]
async fn php_fpm_with_keep_conn_serves_every_request_from_one_worker() {
    let Some(bin) = php_fpm() else {
        return eprintln!("skipped: no php-fpm");
    };
    let fpm = start_fpm(&bin, 2);
    let (_h, proxy) = Harness::serve(vec![keeping_connections(fcgi_app(
        free_port(),
        format!("fcgi://{}", fpm.addr),
        &fpm.root.display().to_string(),
        "",
    ))]);
    let mut c = Client::connect(proxy).await.unwrap();
    let r1 = c
        .send(&post("/app/route", "text/plain", b"hello"))
        .await
        .unwrap();
    assert_eq!(r1.status, 201, "{:?}", r1.text());
    assert_eq!(
        r1.text(),
        format!("POST {}/index.php hello", fpm.root.display())
    );
    let worker = r1.header("x-worker").unwrap().to_string();
    for _ in 0..5 {
        let r = c.send(&get("/")).await.unwrap();
        assert_eq!(
            r.header("x-worker"),
            Some(worker.as_str()),
            "the kept connection stays on one worker"
        );
    }
}

/// The rules of the script a request runs can decrypt its body, whatever the request's path says,
/// so the policy limit waits for the plaintext.
#[tokio::test]
async fn a_body_a_script_rule_decrypts_counts_by_its_plaintext() {
    const KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    let (addr, _fake) = fake_fcgi().await;
    let port = free_port();
    let mut a = fcgi_app(port, format!("fcgi://{addr}"), "/var/www", "");
    a.analysis = analysis_setup(&format!(
        r#"{{"request_body_limit":"100K","path_exceptions":[{{"path":"/pay.php","match":"exact",
        "field_rules":[{{"field":"card","action":"decrypt_aes","aes_key":"{KEY}"}}]}}]}}"#
    ));
    let (_h, proxy) = Harness::serve(vec![a]);
    let encrypt = RequestFieldRule {
        field: "card".into(),
        action: "encrypt_aes".into(),
        cipher_key_hex: KEY.into(),
        ..Default::default()
    };
    let plain = format!("card={}", "4".repeat(92_000));
    let form = "application/x-www-form-urlencoded";
    let (sent, _) = transform_request_body(plain.as_bytes(), b"", "form", &[encrypt]);
    assert!(sent.len() > 100 << 10, "{}", sent.len());
    // The path runs /pay.php, as PHP-FPM does for a file below a script; the rule names the script only.
    let resp = one(proxy, &post("/pay.php/card.php", form, &sent)).await;
    assert_eq!((resp.status, resp.body), (201, plain.into_bytes()));
}

/// PHP-FPM goes back along a path that is no file and runs the first file it finds, script or
/// not. Where the agent sees the files, only a script is left to it.
#[tokio::test]
async fn a_script_path_through_a_file_that_is_no_script_is_not_found() {
    let (addr, fake) = fake_fcgi().await;
    let root = std::env::temp_dir().join(format!("wafio-fcgi-through-{}", std::process::id()));
    std::fs::create_dir_all(root.join("docs")).unwrap();
    std::fs::write(root.join("docs/a.txt"), "x").unwrap();
    std::fs::write(root.join("index.php"), "x").unwrap();
    let (_h, proxy) = Harness::serve(vec![fcgi_app(
        free_port(),
        format!("fcgi://{addr}"),
        &root.display().to_string(),
        "",
    )]);
    for path in [
        "/docs/a.txt/x.php",
        "/docs/a.txt/x.php/",
        "/docs/a.txt/x.php//",
        "/docs/a%2Etxt/x.php",
    ] {
        assert_eq!(one(proxy, &get(path)).await.status, 404, "{path}");
    }
    assert!(fake.params.lock().unwrap().is_empty());
    for path in [
        "/index.php/x.php",
        "/docs/none/x.php",
        "/index.php/some/route",
    ] {
        assert_eq!(one(proxy, &get(path)).await.status, 201, "{path}");
    }
    std::fs::remove_dir_all(root).unwrap();
}

// ---- replies longer than the agent holds ----

/// Over the 8 MiB the agent holds.
const LONG: usize = 20 << 20;
const ZIP: &str = "Content-Type: application/zip\r\n\r\n";

fn zip_with_length(len: usize) -> String {
    format!("Content-Type: application/zip\r\nContent-Length: {len}\r\n\r\n")
}

async fn download_app(
    head: String,
    sent: usize,
    proxy_config: &str,
) -> (Harness, SocketAddr, Download) {
    let (addr, fake) = download_fcgi(head, LONG, sent).await;
    let (h, proxy) = Harness::serve(vec![keeping_connections(fcgi_app(
        free_port(),
        format!("fcgi://{addr}"),
        "/srv",
        proxy_config,
    ))]);
    (h, proxy, fake)
}

async fn wait_until(what: &str, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(10);
    while !done() {
        assert!(Instant::now() < end, "{what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// With the length PHP declared, or in chunks without one: every byte arrives, and both the
/// client's connection and the one to the FastCGI server serve the next request.
#[tokio::test]
async fn a_long_reply_is_relayed_and_both_connections_serve_the_next_request() {
    for (head, length) in [(ZIP.to_string(), None), (zip_with_length(LONG), Some(LONG))] {
        let (h, proxy, fake) = download_app(head, LONG, "").await;
        let mut c = Client::connect(proxy).await.unwrap();
        for _ in 0..2 {
            let got = download(&mut c, &get("/dl.php"), Duration::ZERO).await;
            assert_eq!((got.len, got.complete), (LONG, true));
            assert_eq!(
                header(&got.headers, "content-length"),
                length.map(|n: usize| n.to_string()).as_deref()
            );
            assert_eq!(
                header(&got.headers, "content-type"),
                Some("application/zip")
            );
        }
        // HEAD gets the head alone, and the connection stays in step.
        c.0.get_mut()
            .write_all(b"HEAD /dl.php HTTP/1.1\r\nHost: app.test\r\n\r\n")
            .await
            .unwrap();
        let (line, headers) = read_head(&mut c.0).await.unwrap().unwrap();
        assert!(line.starts_with("HTTP/1.1 200"), "{line}");
        assert_eq!(header(&headers, "content-length"), Some(&*LONG.to_string()));
        let got = download(&mut c, &get("/dl.php"), Duration::ZERO).await;
        assert_eq!((got.len, got.complete), (LONG, true));
        assert_eq!(fake.accepts.load(Ordering::SeqCst), 1, "{length:?}");
        assert_eq!(h.last_event().status, 200);
    }
}

/// The head has gone out when the reply breaks off, so the client gets a body that does not end.
#[tokio::test]
async fn a_long_reply_cut_in_the_middle_does_not_look_complete() {
    for head in [ZIP.to_string(), zip_with_length(LONG)] {
        let (_h, proxy, _fake) = download_app(head, LONG / 4 * 3, "").await;
        let mut c = Client::connect(proxy).await.unwrap();
        let got = download(&mut c, &get("/dl.php"), Duration::ZERO).await;
        assert!(!got.complete && got.len <= LONG / 4 * 3, "{got:?}");
        assert!(at_eof(&mut c.0).await, "the connection is closed");
    }
}

/// The FastCGI connection closes with its client, which frees the PHP worker and the pool slot.
#[tokio::test]
async fn a_client_that_leaves_frees_the_worker_and_the_slot() {
    let (_h, proxy, fake) = download_app(ZIP.into(), LONG, r#"{"max_conns":1}"#).await;
    let mut c = Client::connect(proxy).await.unwrap();
    c.0.get_mut().write_all(&get("/dl.php")).await.unwrap();
    c.0.read_exact(&mut vec![0; 1 << 20]).await.unwrap();
    drop(c);
    wait_until("the reply is still being taken", || {
        fake.broken.load(Ordering::SeqCst) == 1
    })
    .await;
    let mut c = Client::connect(proxy).await.unwrap();
    let got = download(&mut c, &get("/dl.php"), Duration::ZERO).await;
    assert_eq!((got.len, got.complete), (LONG, true));
    assert_eq!(fake.accepts.load(Ordering::SeqCst), 2, "a new connection");
}

/// A PHP worker waits while the client does not read, for the app's write timeout and no longer.
#[tokio::test]
async fn a_client_that_stops_reading_is_cut_after_the_write_timeout() {
    let (_h, proxy, fake) =
        download_app(ZIP.into(), LONG, r#"{"timeouts":{"write_ms":500}}"#).await;
    let mut c = Client::connect(proxy).await.unwrap();
    c.0.get_mut().write_all(&get("/dl.php")).await.unwrap();
    wait_until("the PHP worker is still held", || {
        fake.broken.load(Ordering::SeqCst) == 1
    })
    .await;
    let (_, headers) = read_head(&mut c.0).await.unwrap().unwrap();
    let got = download_body(&mut c.0, headers, Duration::ZERO).await;
    assert!(!got.complete && got.len < LONG, "{got:?}");
}

const CARD_KEY: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";

/// An answer with an encrypted `card`, `pad` bytes longer than that.
fn sealed_card(pad: usize) -> &'static [u8] {
    let encrypt = RequestFieldRule {
        field: "card".into(),
        action: "encrypt_aes".into(),
        cipher_key_hex: CARD_KEY.into(),
        ..Default::default()
    };
    let (sealed, _) = transform_request_body(br#"{"card":"4111"}"#, b"", "json", &[encrypt]);
    let sealed = String::from_utf8(sealed).unwrap();
    assert!(!sealed.contains("4111"), "{sealed}");
    let pad = "x".repeat(pad);
    let json = format!(r#"{},"pad":"{pad}"}}"#, sealed.trim_end_matches('}'));
    Box::leak(json.into_bytes().into_boxed_slice())
}

/// `/api.php` has its `card` decrypted for the client.
fn opens_card() -> std::sync::Arc<wafio_proxy::AppAnalysisSetup> {
    analysis_setup(&format!(
        r#"{{"path_exceptions":[{{"path":"/api.php","match":"exact",
        "response_field_rules":[{{"field":"card","action":"decrypt_aes","aes_key":"{CARD_KEY}"}}]}}]}}"#
    ))
}

/// The response rules of a path read the whole body, whatever its length.
#[tokio::test]
async fn response_rules_see_the_whole_of_a_long_reply() {
    let (addr, _fake) = fake_fcgi_with(
        "Content-Type: application/json\r\n\r\n",
        sealed_card(9 << 20),
    )
    .await;
    let mut a = fcgi_app(free_port(), format!("fcgi://{addr}"), "/srv", "");
    a.analysis = opens_card();
    let (_h, proxy) = Harness::serve(vec![a]);
    let resp = one(proxy, &get("/api.php")).await;
    assert_eq!(
        resp.header("content-length"),
        Some(&*resp.body.len().to_string())
    );
    assert!(
        resp.body.starts_with(br#"{"card":"4111","#),
        "{}",
        &resp.text()[..80]
    );
    assert!(resp.body.len() > 9 << 20);
}

/// A directory for reply files, removed with its value.
struct SpoolDir(std::path::PathBuf);

impl SpoolDir {
    fn new(name: &str) -> SpoolDir {
        let path = std::env::temp_dir().join(format!("fcgi-spool-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir(&path).unwrap();
        SpoolDir(path.canonicalize().unwrap())
    }

    /// The files of the directory that this process has open. They have no name.
    fn open_files(&self) -> usize {
        std::fs::read_dir("/proc/self/fd")
            .unwrap()
            .filter_map(|fd| std::fs::read_link(fd.ok()?.path()).ok())
            .filter(|to| to.starts_with(&self.0))
            .count()
    }
}

impl Drop for SpoolDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A download of `LONG` bytes from an app with one PHP worker, on an agent with reply files.
async fn spooling_app(
    head: &str,
    proxy_config: &str,
    dir: &SpoolDir,
    reply_bytes: u64,
) -> (Harness, SocketAddr, Download) {
    let (addr, fake) = download_fcgi(head.into(), LONG, LONG).await;
    let app = fcgi_app(free_port(), format!("fcgi://{addr}"), "/srv", proxy_config);
    let mut spool = BodySpool::new(dir.0.clone());
    spool.reply_bytes = reply_bytes;
    let (h, proxy) = Harness::serve_with(vec![app], |o| o.body_spool = Some(spool));
    (h, proxy, fake)
}

/// An application over HTTP whose answers have no length up front.
async fn chunked_upstream(body: &'static [u8]) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut r = BufReader::new(s);
                while let Ok(Some(_)) = read_head(&mut r).await {
                    let w = r.get_mut();
                    let head = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                                Transfer-Encoding: chunked\r\n\r\n";
                    w.write_all(head.as_bytes()).await.unwrap();
                    for piece in body.chunks(64 << 10) {
                        let size = format!("{:x}\r\n", piece.len());
                        for part in [size.as_bytes(), piece, b"\r\n"] {
                            if w.write_all(part).await.is_err() {
                                return;
                            }
                        }
                    }
                    w.write_all(b"0\r\n\r\n").await.unwrap();
                }
            });
        }
    });
    addr
}

/// Answers of a path with response rules that together need more than the room for them do not
/// wait for one another: each comes whole, and with its rules.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn long_answers_with_response_rules_at_the_same_time_all_come() {
    let json = sealed_card(30 << 20);
    let (php, _fake) = fake_fcgi_with("Content-Type: application/json\r\n\r\n", json).await;
    let http = chunked_upstream(json).await;
    for upstream in [format!("fcgi://{php}"), format!("http://{http}")] {
        let mut a = fcgi_app(free_port(), upstream.clone(), "/srv", "");
        a.analysis = opens_card();
        let (_h, proxy) = Harness::serve(vec![a]);
        let all: Vec<_> = (0..4)
            .map(|_| tokio::spawn(async move { one(proxy, &get("/api.php")).await }))
            .collect();
        for answer in all {
            let resp = tokio::time::timeout(Duration::from_secs(25), answer)
                .await
                .unwrap_or_else(|_| panic!("{upstream}: an answer does not come"))
                .unwrap();
            assert_eq!(resp.status, 200, "{upstream}");
            assert!(resp.body.len() > 30 << 20);
            assert!(resp.body.starts_with(br#"{"card":"4111","#), "{upstream}");
        }
    }
}

/// While clients that do not read have the room for answers, a path with response rules still
/// answers with them, and a file of the site still says its length and keeps the connection.
#[tokio::test]
async fn rules_and_files_are_right_while_the_room_for_answers_is_taken() {
    let dir = SpoolDir::new("site");
    let mut photo = vec![0; 200 << 10];
    pattern_into(&mut photo, 0);
    std::fs::write(dir.0.join("photo.bin"), photo).unwrap();
    let json = sealed_card(300 << 10);
    let (php, _fake) = fake_fcgi_with("Content-Type: application/json\r\n\r\n", json).await;
    let http = http_upstream_with("Content-Type: application/json\r\n", json).await;
    for upstream in [format!("fcgi://{php}"), format!("http://{}", http.addr)] {
        let (long, _) = download_fcgi(ZIP.into(), 7 << 20, 7 << 20).await;
        let mut a = fcgi_app(
            free_port(),
            upstream,
            "/srv",
            &format!(
                r#"{{"body_spool":false,
                "path_upstreams":[{{"path":"/long","upstream_url":"fcgi://{long}","fcgi_doc_root":"/srv"}}]}}"#
            ),
        );
        a.analysis = opens_card();
        a.static_files = Some(StaticSpec::check(dir.0.to_str().unwrap(), "app", 0).unwrap());
        let (_h, proxy) = Harness::serve(vec![a]);
        let mut idlers = Vec::new();
        for _ in 0..12 {
            let mut c = Client::connect(proxy).await.unwrap();
            c.0.get_mut().write_all(&get("/long/a.php")).await.unwrap();
            idlers.push(c);
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
        let resp = one(proxy, &get("/api.php")).await;
        assert_eq!(resp.status, 200);
        assert!(resp.body.len() > 300 << 10);
        assert!(resp.body.starts_with(br#"{"card":"4111","#));
        let mut c = Client::connect(proxy).await.unwrap();
        for _ in 0..2 {
            let request = get("/photo.bin");
            let file = download(&mut c, &request, Duration::ZERO);
            let file = tokio::time::timeout(Duration::from_secs(5), file).await;
            let file = file.expect("the file has an end");
            assert_eq!(header(&file.headers, "content-length"), Some("204800"));
            assert_eq!((file.len, file.complete), (200 << 10, true));
        }
    }
}

/// A client that has asked for the download and reads nothing of it.
async fn slow_client(proxy: SocketAddr) -> Client {
    let mut c = Client::connect(proxy).await.unwrap();
    c.0.get_mut().write_all(&get("/dl.php")).await.unwrap();
    c
}

async fn read_the_rest(c: &mut Client) -> Downloaded {
    let (_, headers) = read_head(&mut c.0).await.unwrap().unwrap();
    download_body(&mut c.0, headers, Duration::ZERO).await
}

/// Another client's download, which needs the one PHP worker.
fn second_download(proxy: SocketAddr) -> tokio::task::JoinHandle<Downloaded> {
    tokio::spawn(async move {
        let mut c = Client::connect(proxy).await.unwrap();
        download(&mut c, &get("/dl.php"), Duration::ZERO).await
    })
}

const ONE_WORKER: &str = r#"{"max_conns":1,"timeouts":{"connect_ms":20000}}"#;

/// What a client has not taken waits in a file, so the one PHP worker serves the next request.
/// The file goes when the client has the reply or leaves.
#[tokio::test]
async fn a_client_that_does_not_read_holds_no_php_worker() {
    let dir = SpoolDir::new("held");
    let (_h, proxy, _fake) = spooling_app(ZIP, ONE_WORKER, &dir, 1 << 30).await;
    let mut slow = slow_client(proxy).await;
    let got = tokio::time::timeout(Duration::from_secs(10), second_download(proxy))
        .await
        .expect("the PHP worker is held")
        .unwrap();
    assert_eq!((got.len, got.complete), (LONG, true));
    wait_until("no file holds the reply", || dir.open_files() == 1).await;
    let got = read_the_rest(&mut slow).await;
    assert_eq!((got.len, got.complete), (LONG, true));
    wait_until("the file is still open", || dir.open_files() == 0).await;

    let leaves = slow_client(proxy).await;
    wait_until("no file holds the reply", || dir.open_files() == 1).await;
    drop(leaves);
    wait_until("the file of a client that left is still open", || {
        dir.open_files() == 0
    })
    .await;
}

/// Past the limit of a reply, and for a reply that is not to be buffered, the application writes
/// at the client's pace. Nothing fails.
#[tokio::test]
async fn a_reply_that_takes_no_file_goes_at_the_clients_pace() {
    let unbuffered = "Content-Type: application/zip\r\nX-Accel-Buffering: no\r\n\r\n";
    let events = "Content-Type: text/event-stream\r\n\r\n";
    let no_files = r#"{"max_conns":1,"timeouts":{"connect_ms":20000},"body_spool":false}"#;
    let mut worker_free = Vec::new();
    for (what, head, config, reply_bytes) in [
        ("past the limit of a reply", ZIP, ONE_WORKER, 1 << 20),
        ("not to be buffered", unbuffered, ONE_WORKER, 1 << 30),
        ("an event stream", events, ONE_WORKER, 1 << 30),
        ("an app without files", ZIP, no_files, 1 << 30),
    ] {
        let dir = SpoolDir::new("pace");
        let (_h, proxy, _fake) = spooling_app(head, config, &dir, reply_bytes).await;
        let mut slow = slow_client(proxy).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
        let second = second_download(proxy);
        tokio::time::sleep(Duration::from_secs(1)).await;
        if second.is_finished() {
            worker_free.push(what);
        }
        let got = read_the_rest(&mut slow).await;
        assert_eq!((got.len, got.complete), (LONG, true), "{what}");
        drop(slow);
        let got = second.await.unwrap();
        assert_eq!((got.len, got.complete), (LONG, true), "{what}");
    }
    assert!(worker_free.is_empty(), "{worker_free:?}");
}
