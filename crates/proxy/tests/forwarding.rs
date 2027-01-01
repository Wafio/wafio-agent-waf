//! Black-box: what the upstream receives and what the client gets back on the allow path,
//! body limits (400), header block limit (431), upstream errors.

mod common;
#[path = "common/fake_engine.rs"]
mod fake_engine;

use common::*;

#[tokio::test]
async fn forwards_the_request_and_the_answer() {
    let up = http_upstream_with(
        "Server: up-srv\r\nX-Drop: 1\r\nConnection: keep-alive\r\n",
        b"hello",
    )
    .await;
    let port = free_port();
    let mut a = app("a1", port, &format!("http://{}", up.addr));
    a.proxy_config = br#"{"req_headers":{"add":{"x-added":"v"},"remove":["X-Secret"]},"resp_headers":{"add":{"x-resp":"r"},"remove":["X-Drop"]}}"#.to_vec();
    let (h, proxy) = Harness::serve_with_fake_engine(vec![a]);
    let raw = b"GET /a//b%20c/./d?q=1&z=%41 HTTP/1.1\r\nHost: App.Test\r\nUser-Agent: ua/1\r\nX-Forwarded-For: 6.6.6.6\r\nX-Real-IP: 6.6.6.6\r\nConnection: keep-alive, X-Hop\r\nX-Hop: gone\r\nUpgrade: h2c\r\nX-Secret: s\r\nCookie: a=1\r\nCookie: b=2\r\n\r\n";
    let resp = one(proxy, raw).await;
    assert_eq!((resp.status, resp.text().as_str()), (200, "hello"));
    assert_eq!(resp.header("server"), Some("up-srv"));
    assert_eq!(resp.header("x-resp"), Some("r"));
    assert_eq!(resp.header("x-drop"), None);
    let seen = up.last();
    // The decoded, dot-resolved path re-quoted, raw query kept.
    assert_eq!(seen.line, "GET /a/b%20c/d?q=1&z=%41 HTTP/1.1");
    // The URI host is lower-cased; preserve mode keeps it.
    assert_eq!(seen.header("host"), Some("app.test"));
    // An untrusted peer's forwarded headers never reach the upstream.
    assert_eq!(seen.all("x-forwarded-for"), vec!["127.0.0.1"]);
    assert_eq!(seen.all("x-real-ip"), vec!["127.0.0.1"]);
    assert_eq!(seen.header("x-forwarded-host"), Some("app.test"));
    assert_eq!(seen.header("x-forwarded-proto"), Some("http"));
    for gone in ["x-hop", "upgrade", "x-secret"] {
        assert_eq!(seen.header(gone), None, "{gone} forwarded");
    }
    assert_eq!(seen.header("x-added"), Some("v"));
    assert_eq!(seen.header("cookie"), Some("a=1; b=2"));
    assert_eq!(seen.header("user-agent"), Some("ua/1"));
    // Clean allows are recorded too (the sink samples nothing).
    let ev = h.last_event();
    assert_eq!(
        (s(&ev.action), s(&ev.remote_addr), s(&ev.uri)),
        ("allow", "127.0.0.1", "/a//b%20c/./d?q=1&z=%41")
    );
}

/// The values of every line an application may read as `name`.
fn spellings<'a>(seen: &'a Seen, name: &str) -> Vec<&'a str> {
    seen.headers
        .iter()
        .filter(|(n, _)| n.to_ascii_lowercase().replace(['_', '.'], "-") == name)
        .map(|(_, v)| v.as_str())
        .collect()
}

/// A header rule covers a name in every spelling an application folds into it.
#[tokio::test]
async fn a_header_rule_covers_every_line_and_spelling_of_its_name() {
    let up = http_upstream().await;
    let mut a = app("a1", free_port(), &format!("http://{}", up.addr));
    a.proxy_config = br#"{"req_headers":{"add":{"X-Tenant":"agent","User-Agent":"op","Cookie":"s=op"},"remove":["X-Debug"]}}"#.to_vec();
    let (_h, proxy) = Harness::serve_with_fake_engine(vec![a]);
    for (sent, name, want) in [
        ("X-Tenant: e\r\n", "x-tenant", &["agent"][..]),
        ("X-Tenant: e1\r\nX-Tenant: e2\r\n", "x-tenant", &["agent"]),
        ("X_Tenant: e\r\n", "x-tenant", &["agent"]),
        ("x-tenant: e1\r\nX_TENANT: e2\r\n", "x-tenant", &["agent"]),
        ("X.Tenant: e\r\n", "x-tenant", &["agent"]),
        ("X-Debug: 1\r\nX-Debug: 2\r\nX_Debug: 3\r\n", "x-debug", &[]),
        ("User_Agent: e\r\n", "user-agent", &["op"]),
        (
            "Cookie: c=1\r\nCookie: d=2\r\n",
            "cookie",
            &["c=1; d=2; s=op"],
        ),
        ("", "cookie", &["s=op"]),
        (
            "X-Other_Name: kept\r\nX-Tenants: kept\r\n",
            "x-other-name",
            &["kept"],
        ),
    ] {
        let raw = format!("GET / HTTP/1.1\r\nHost: app.test\r\n{sent}\r\n");
        assert_eq!(one(proxy, raw.as_bytes()).await.status, 200);
        assert_eq!(spellings(&up.last(), name), want, "{sent:?}");
    }
}

/// "remove Cookie" takes all of the visitor's cookies, also beside a `Cookie` that is set.
#[tokio::test]
async fn a_rule_that_removes_cookie_takes_every_cookie() {
    for (rules, want) in [
        (r#"{"remove":["cookie"]}"#, &[][..]),
        (
            r#"{"remove":["Cookie"],"add":{"Cookie":"s=op"}}"#,
            &["s=op"],
        ),
    ] {
        let up = http_upstream().await;
        let mut a = app("a1", free_port(), &format!("http://{}", up.addr));
        a.proxy_config = format!(r#"{{"req_headers":{rules}}}"#).into_bytes();
        let (_h, proxy) = Harness::serve_with_fake_engine(vec![a]);
        let raw = b"GET / HTTP/1.1\r\nHost: app.test\r\nCookie: c=1\r\nCookie: d=2\r\n\r\n";
        assert_eq!(one(proxy, raw).await.status, 200);
        assert_eq!(spellings(&up.last(), "cookie"), want, "{rules}");
    }
}

/// The forwarding headers the agent writes leave one line of their name.
#[tokio::test]
async fn the_agents_forwarding_headers_leave_one_line_in_any_spelling() {
    let up = http_upstream().await;
    let a = app("a1", free_port(), &format!("http://{}", up.addr));
    let (_h, proxy) = Harness::serve_with_fake_engine(vec![a]);
    for (sent, name, want) in [
        (
            "X-Forwarded-Host: e1\r\nX-Forwarded-Host: e2\r\n",
            "x-forwarded-host",
            "app.test",
        ),
        ("X_Forwarded_Host: e\r\n", "x-forwarded-host", "app.test"),
        ("X.Forwarded.Host: e\r\n", "x-forwarded-host", "app.test"),
        ("X_Forwarded_Proto: e\r\n", "x-forwarded-proto", "http"),
        ("X.Forwarded.For: e\r\n", "x-forwarded-for", "127.0.0.1"),
        ("X.Real_IP: e\r\n", "x-real-ip", "127.0.0.1"),
    ] {
        let raw = format!("GET / HTTP/1.1\r\nHost: app.test\r\n{sent}\r\n");
        assert_eq!(one(proxy, raw.as_bytes()).await.status, 200);
        assert_eq!(spellings(&up.last(), name), [want], "{sent:?}");
    }
}

/// The underscore spellings of the client IP headers and `Proxy` (httpoxy) never reach an HTTP
/// upstream, where a backend that treats `_` like `-` would read the client's own address. The
/// operator's `request_headers` still apply after the agent's values.
#[tokio::test]
async fn underscore_client_ip_headers_and_proxy_never_reach_the_upstream() {
    let up = http_upstream().await;
    let port = free_port();
    let mut a = app("a1", port, &format!("http://{}", up.addr));
    a.proxy_config = br#"{"req_headers":{"add":{"x-op":"1"}}}"#.to_vec();
    let (_h, proxy) = Harness::serve_with_fake_engine(vec![a]);
    let raw = b"GET / HTTP/1.1\r\nHost: app.test\r\nX_Forwarded_For: 6.6.6.6\r\nx_real_ip: 7.7.7.7\r\nX-Real_IP: 8.8.8.8\r\nX_FORWARDED-FOR: 9.9.9.9\r\nX-Forwarded-For: 5.5.5.5\r\nProxy: http://evil.example:8080\r\nproxy: x\r\nX-Proxy: kept\r\nUser-Agent: t\r\n\r\n";
    assert_eq!(one(proxy, raw).await.status, 200);
    let seen = up.last();
    for gone in [
        "x_forwarded_for",
        "x_real_ip",
        "x-real_ip",
        "x_forwarded-for",
        "proxy",
    ] {
        assert!(
            seen.all(gone).is_empty(),
            "{gone} forwarded: {:?}",
            seen.all(gone)
        );
    }
    assert_eq!(seen.all("x-forwarded-for"), vec!["127.0.0.1"]);
    assert_eq!(seen.all("x-real-ip"), vec!["127.0.0.1"]);
    assert_eq!(seen.header("x-proxy"), Some("kept"));
    assert_eq!(seen.header("user-agent"), Some("t"));
    assert_eq!(seen.header("x-op"), Some("1"));
}

#[tokio::test]
async fn trusted_proxy_names_the_client_and_host_modes() {
    let up = http_upstream().await;
    let port = free_port();
    let mut a = app("a1", port, &format!("http://{}", up.addr));
    a.proxy_config = br#"{"trust_forwarded":true,"trusted_proxies":["127.0.0.1"],"host_header":{"mode":"upstream"}}"#.to_vec();
    let (h, proxy) = Harness::serve_with_fake_engine(vec![a]);
    let raw = b"GET / HTTP/1.1\r\nHost: app.test\r\nX-Forwarded-For: 203.0.113.9\r\nX-Forwarded-Proto: https\r\n\r\n";
    assert_eq!(one(proxy, raw).await.status, 200);
    let seen = up.last();
    assert_eq!(seen.all("x-forwarded-for"), vec!["203.0.113.9, 127.0.0.1"]);
    assert_eq!(seen.header("x-real-ip"), Some("203.0.113.9"));
    assert_eq!(seen.header("x-forwarded-proto"), Some("https"));
    assert_eq!(seen.header("host"), Some(up.addr.to_string().as_str()));
    assert_eq!(s(&h.last_event().remote_addr), "203.0.113.9");
}

#[tokio::test]
async fn body_limit_is_413_and_never_forwarded() {
    let up = http_upstream().await;
    let port = free_port();
    let mut a = app("a1", port, &format!("http://{}", up.addr));
    a.proxy_config = br#"{"max_body_bytes":1024}"#.to_vec();
    let (h, proxy) = Harness::serve_with_fake_engine(vec![a]);
    let resp = one(proxy, &post("/x", "text/plain", &[b'a'; 1025])).await;
    assert_eq!(
        (resp.status, resp.text().as_str(), resp.header("connection")),
        (413, "Request body too large", Some("close"))
    );
    // Chunked over the limit too.
    let mut raw = b"POST /x HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    for _ in 0..3 {
        raw.extend_from_slice(b"200\r\n");
        raw.extend_from_slice(&[b'b'; 512]);
        raw.extend_from_slice(b"\r\n");
    }
    raw.extend_from_slice(b"0\r\n\r\n");
    assert_eq!(one(proxy, &raw).await.status, 413);
    settle().await;
    assert_eq!(up.accepts(), 0);
    let sizes: Vec<_> = h.events().iter().map(|e| (e.status, e.body_size)).collect();
    assert_eq!(sizes, [(413, 1025), (413, 1536)]);
    let resp = one(proxy, &post("/x", "text/plain", &[b'a'; 1024])).await;
    assert_eq!(resp.status, 200);
    assert_eq!(up.last().body.len(), 1024);
}

#[tokio::test]
async fn oversized_header_block_is_431() {
    let up = http_upstream().await;
    let port = free_port();
    let (_h, proxy) =
        Harness::serve_with_fake_engine(vec![app("a1", port, &format!("http://{}", up.addr))]);
    let raw = format!(
        "GET / HTTP/1.1\r\nHost: a\r\nCookie: {}\r\n\r\n",
        "c".repeat(17 * 1024)
    );
    let resp = one(proxy, raw.as_bytes()).await;
    assert_eq!(
        (resp.status, resp.text().as_str()),
        (431, "Too big request header")
    );
    assert_eq!(up.accepts(), 0);
}

#[tokio::test]
async fn upstream_down_is_502_and_recorded() {
    let port = free_port();
    let (h, proxy) = Harness::serve_with_fake_engine(vec![app(
        "a1",
        port,
        &format!("http://127.0.0.1:{}", free_port()),
    )]);
    let resp = one(proxy, &get("/")).await;
    assert_eq!(
        (resp.status, resp.text().as_str()),
        (502, r#"{"error":"upstream unavailable"}"#)
    );
    assert_eq!(s(&h.last_event().action), "upstream_error");
}

#[tokio::test]
async fn invalid_path_escape_is_400_in_block_mode_and_recorded_in_monitor() {
    let up = http_upstream().await;
    let (pb, pm) = (free_port(), free_port());
    let mut m = app("mon", pm, &format!("http://{}", up.addr));
    m.mode = "monitor".into();
    let (h, block) =
        Harness::serve_with_fake_engine(vec![app("blk", pb, &format!("http://{}", up.addr)), m]);
    let resp = one(block, &get("/a%zzb")).await;
    assert_eq!(resp.status, 400);
    let ev = h.last_event();
    assert_eq!(
        (s(&ev.action), s(&ev.match_detail), s(&ev.analyze_method)),
        ("block", "invalid_path_encoding", "policy")
    );
    assert_eq!(ev.categories, vec![b"ProtocolAttack".to_vec()]);
    assert_eq!(up.accepts(), 0);
    let mon = format!("127.0.0.1:{pm}").parse().unwrap();
    assert_eq!(one(mon, &get("/a%zzb")).await.status, 200);
    let ev = h.last_event();
    assert_eq!(
        (s(&ev.action), s(&ev.match_detail), s(&ev.match_source)),
        ("monitor", "invalid_path_encoding", "path")
    );
    // An invalid escape is kept literally while the rest is decoded.
    assert_eq!(up.last().line, "GET /a%25zzb HTTP/1.1");
}

#[tokio::test]
async fn keepalive_reuses_one_upstream_connection() {
    let up = http_upstream().await;
    let port = free_port();
    let (_h, proxy) =
        Harness::serve_with_fake_engine(vec![app("a1", port, &format!("http://{}", up.addr))]);
    let mut c = Client::connect(proxy).await.unwrap();
    for _ in 0..5 {
        assert_eq!(
            c.send(&post("/u", "application/json", br#"{"a":1}"#))
                .await
                .unwrap()
                .status,
            200
        );
    }
    assert_eq!(up.accepts(), 1);
    // Content-Type and Content-Length are sent; the body arrives whole.
    let seen = up.last();
    assert_eq!(
        (seen.header("content-type"), seen.body.as_slice()),
        (Some("application/json"), &br#"{"a":1}"#[..])
    );
}

#[tokio::test]
async fn slow_large_body_is_read_whole_before_the_upstream_is_contacted() {
    let up = http_upstream().await;
    let port = free_port();
    let (_h, proxy) =
        Harness::serve_with_fake_engine(vec![app("a1", port, &format!("http://{}", up.addr))]);
    let body: Vec<u8> = (0..(1 << 20)).map(|i| b'a' + (i % 23) as u8).collect();
    let raw = post("/upload", "application/octet-stream", &body);
    let mut c = Client::connect(proxy).await.unwrap();
    use tokio::io::AsyncWriteExt;
    let parts: Vec<_> = raw.chunks(256 * 1024).collect();
    for (i, part) in parts.iter().enumerate() {
        c.0.get_mut().write_all(part).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        if i + 1 < parts.len() {
            assert_eq!(
                up.accepts(),
                0,
                "upstream contacted before the body was complete"
            );
        }
    }
    let resp = read_reply(&mut c.0).await.unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(up.last().body, body);
}

#[tokio::test]
async fn expect_100_continue_is_answered_before_the_body() {
    let up = http_upstream().await;
    let port = free_port();
    let (_h, proxy) =
        Harness::serve_with_fake_engine(vec![app("a1", port, &format!("http://{}", up.addr))]);
    let mut c = Client::connect(proxy).await.unwrap();
    use tokio::io::AsyncWriteExt;
    c.0.get_mut()
        .write_all(
            b"POST /e HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n",
        )
        .await
        .unwrap();
    let cont = read_reply(&mut c.0).await.unwrap();
    assert_eq!(cont.status, 100);
    c.0.get_mut().write_all(b"hello").await.unwrap();
    let r = read_reply(&mut c.0).await.unwrap();
    // The 100 is not the final answer: the connection stays open and carries no Connection line
    // (Pingora closes a connection whose response is written before the body is read).
    assert_eq!((r.status, r.header("connection")), (200, None));
    assert_eq!(c.send(&get("/next")).await.unwrap().status, 200);
    let seen = up.last();
    assert_eq!(seen.line, "GET /next HTTP/1.1");
    // Expect is kept (it is not a hop-by-hop header the proxy strips).
    let post = up.seen.lock().unwrap()[0].clone();
    assert_eq!(
        (post.body.as_slice(), post.header("expect")),
        (&b"hello"[..], Some("100-continue"))
    );
}

/// No `Connection` line is written on a keep-alive HTTP/1.1 answer (Pingora's own writer always
/// adds one), `Connection: close` when the connection ends and `keep-alive` for HTTP/1.0;
/// pipelined requests are all answered.
#[tokio::test]
async fn connection_header_by_answer_kind() {
    let up = http_upstream().await;
    let port = free_port();
    let (_h, proxy) =
        Harness::serve_with_fake_engine(vec![app("a1", port, &format!("http://{}", up.addr))]);
    let mut c = Client::connect(proxy).await.unwrap();
    let r = c.send(&get("/a")).await.unwrap();
    assert_eq!((r.status, r.header("connection")), (200, None));
    assert!(
        r.header("date").is_some_and(|d| d.ends_with(" GMT")),
        "{:?}",
        r.headers
    );
    // A blocked request (policy page) is answered the same way.
    let r = c.send(&get("/search?q=wafio-test-sql")).await.unwrap();
    assert_eq!((r.status, r.header("connection")), (403, None));
    use tokio::io::AsyncWriteExt;
    c.0.get_mut()
        .write_all(&[get("/b"), get("/c")].concat())
        .await
        .unwrap();
    for path in ["/b", "/c"] {
        let r = read_reply(&mut c.0).await.unwrap();
        assert_eq!(r.status, 200, "pipelined {path}");
    }
    assert_eq!(up.accepts(), 1);
    let r = one(
        proxy,
        b"GET /d HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!((r.status, r.header("connection")), (200, Some("close")));
    let r = one(
        proxy,
        b"GET /e HTTP/1.0\r\nHost: a\r\nConnection: keep-alive\r\n\r\n",
    )
    .await;
    assert_eq!(
        (r.status, r.header("connection")),
        (200, Some("keep-alive"))
    );
}

/// Every non-close `Connection` line is kept: the hop-by-hop strip reads `peek` (`close` when
/// the close flag is set, else the first line), the analysed headers carry every line, and
/// `Host` is the header as written (an absolute-form target does not validate it).
#[tokio::test]
async fn connection_lines_and_host_header_are_read_as_written() {
    const SQLI: &str = "wafio-test-sql";
    let up = http_upstream().await;
    let port = free_port();
    let (h, proxy) =
        Harness::serve_with_fake_engine(vec![app("a1", port, &format!("http://{}", up.addr))]);
    // The first line names X-A, the second X-B: only X-A is hop-by-hop.
    let r = one(
        proxy,
        b"GET /a HTTP/1.1\r\nHost: a\r\nConnection: X-A\r\nConnection: X-B\r\nX-A: 1\r\nX-B: 2\r\n\r\n",
    )
    .await;
    assert_eq!(r.status, 200);
    let seen = up.last();
    assert_eq!((seen.header("x-a"), seen.header("x-b")), (None, Some("2")));
    assert_eq!(seen.header("connection"), None);
    // `keep-alive` first: the names in the second line are not stripped.
    let r = one(
        proxy,
        b"GET /a HTTP/1.1\r\nHost: a\r\nConnection: keep-alive\r\nConnection: X-A\r\nX-A: 1\r\n\r\n",
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(up.last().header("x-a"), Some("1"));
    // A request that is not HTTP/1.1 and lists no keep-alive has the close flag: `peek` is
    // `close`, so the names of its `Connection` line stay.
    let r = one(
        proxy,
        b"GET /a HTTP/1.0\r\nHost: a\r\nConnection: X-A\r\nX-A: 1\r\n\r\n",
    )
    .await;
    assert_eq!(r.status, 200);
    assert_eq!(up.last().header("x-a"), Some("1"));
    // Every Connection line is scanned, not only the last one.
    let n = up.count();
    let req = format!(
        "GET /a HTTP/1.1\r\nHost: a\r\nConnection: {SQLI}\r\nConnection: keep-alive\r\n\r\n"
    );
    assert_eq!(one(proxy, req.as_bytes()).await.status, 403);
    assert_eq!(s(&h.last_event().match_source), "header:Connection");
    // The Host header is scanned as written, not the URI host the target names.
    for ver in ["1.1", "1.0"] {
        let req = format!("GET http://a/a HTTP/{ver}\r\nHost: {SQLI}\r\n\r\n");
        assert_eq!(one(proxy, req.as_bytes()).await.status, 403, "HTTP/{ver}");
        assert_eq!(s(&h.last_event().match_source), "header:Host");
    }
    assert_eq!(up.count(), n, "a blocked request reached the upstream");
}

const CT: &str = "Content-Type: text/plain; charset=utf-8";

/// The request protocol is copied to the upstream request and the upstream's protocol and
/// connection state to the answer: an HTTP/1.0 answer without `Connection: keep-alive` is written
/// as `HTTP/1.0` with `Connection: close` (last line) and the connection ends; an upstream that
/// answers HTTP/1.1 to an HTTP/1.0 keep-alive request gets `Connection: keep-alive` among the
/// headers; a body that ends with the upstream connection ends ours too.
#[tokio::test]
async fn http10_request_and_upstream_protocol_are_copied() {
    let up = raw_upstream(|seen| {
        let ok = |proto: &str| {
            format!("{proto} 200 OK\r\nContent-Length: 6\r\nSet-Cookie: b=2\r\n\r\ncookie")
                .into_bytes()
        };
        if seen.line.starts_with("GET /delim") {
            (b"HTTP/1.1 200 OK\r\n\r\nbody".to_vec(), true)
        } else if seen.line.starts_with("GET /old") && seen.line.ends_with("HTTP/1.0") {
            (ok("HTTP/1.0"), true)
        } else {
            (ok("HTTP/1.1"), false)
        }
    })
    .await;
    let port = free_port();
    let (_h, proxy) =
        Harness::serve_with_fake_engine(vec![app("a1", port, &format!("http://{}", up.addr))]);
    use tokio::io::AsyncWriteExt;
    for req in [
        "GET /old HTTP/1.0\r\nHost: a\r\nConnection: keep-alive\r\n\r\n",
        "GET /old HTTP/1.0\r\nHost: a\r\n\r\n",
    ] {
        let mut c = Client::connect(proxy).await.unwrap();
        c.0.get_mut().write_all(req.as_bytes()).await.unwrap();
        let raw = read_raw(&mut c.0, false).await.unwrap();
        assert_eq!(
            raw,
            format!(
                "HTTP/1.0 200 OK\r\nServer: wafio-route-proxy\r\nDate: <date>\r\n{CT}\r\nContent-Length: 6\r\nSet-Cookie: b=2\r\nConnection: close\r\n\r\ncookie"
            )
        );
        assert!(at_eof(&mut c.0).await, "connection kept open");
        let seen = up.last();
        assert_eq!(
            (seen.line.as_str(), seen.header("connection")),
            ("GET /old HTTP/1.0", None)
        );
    }
    // HTTP/1.1 answer to an HTTP/1.0 keep-alive request: open, `Connection: keep-alive` before the cookies.
    let mut c = Client::connect(proxy).await.unwrap();
    for _ in 0..2 {
        c.0.get_mut()
            .write_all(b"GET /new HTTP/1.0\r\nHost: a\r\nConnection: keep-alive\r\n\r\n")
            .await
            .unwrap();
        let raw = read_raw(&mut c.0, false).await.unwrap();
        assert_eq!(
            raw,
            format!(
                "HTTP/1.1 200 OK\r\nServer: wafio-route-proxy\r\nDate: <date>\r\n{CT}\r\nContent-Length: 6\r\nConnection: keep-alive\r\nSet-Cookie: b=2\r\n\r\ncookie"
            )
        );
    }
    assert_eq!(up.last().line, "GET /new HTTP/1.0");
    // HTTP/1.1 request, answer delimited by the upstream closing: relayed the same way, with no length.
    let mut c = Client::connect(proxy).await.unwrap();
    c.0.get_mut().write_all(&get("/delim")).await.unwrap();
    let raw = read_raw(&mut c.0, false).await.unwrap();
    assert_eq!(
        raw,
        format!(
            "HTTP/1.1 200 OK\r\nServer: wafio-route-proxy\r\nDate: <date>\r\n{CT}\r\nConnection: close\r\n\r\nbody"
        )
    );
    assert!(at_eof(&mut c.0).await);
}

/// `Content-Length` is never written for 1xx/204/304 but the default `Content-Type` still is (the
/// upstream's length state is not 0); a HEAD answer keeps the upstream's `Content-Length`.
#[tokio::test]
async fn no_body_statuses_and_head_keep_the_upstream_length_state() {
    let up = raw_upstream(|seen| {
        let r: &[u8] = match seen.line.split(' ').nth(1) {
            Some("/204") => b"HTTP/1.1 204 No Content\r\n\r\n",
            Some("/304") => b"HTTP/1.1 304 Not Modified\r\nEtag: x\r\n\r\n",
            _ => b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 12\r\n\r\n",
        };
        (r.to_vec(), false)
    })
    .await;
    let port = free_port();
    let (_h, proxy) =
        Harness::serve_with_fake_engine(vec![app("a1", port, &format!("http://{}", up.addr))]);
    let mut c = Client::connect(proxy).await.unwrap();
    use tokio::io::AsyncWriteExt;
    let head = "Server: wafio-route-proxy\r\nDate: <date>\r\n";
    let cases = [
        (
            "GET /204 HTTP/1.1",
            format!("HTTP/1.1 204 No Content\r\n{head}{CT}\r\n\r\n"),
        ),
        (
            "GET /304 HTTP/1.1",
            format!("HTTP/1.1 304 Not Modified\r\n{head}{CT}\r\nEtag: x\r\n\r\n"),
        ),
        (
            "HEAD /h HTTP/1.1",
            format!(
                "HTTP/1.1 200 OK\r\n{head}Content-Type: text/html\r\nContent-Length: 12\r\n\r\n"
            ),
        ),
    ];
    for (line, want) in cases {
        c.0.get_mut()
            .write_all(format!("{line}\r\nHost: a\r\n\r\n").as_bytes())
            .await
            .unwrap();
        assert_eq!(read_raw(&mut c.0, true).await.unwrap(), want, "{line}");
    }
    assert_eq!(up.accepts(), 1);
}

/// The header map the handler builds after the body read (the analysed headers, the decision's
/// `request_headers`): `Transfer-Encoding: chunked` stays (lower-cased) for a chunked body and
/// goes, with `Content-Length: 0` set, when it was empty (the swap-delete reorders the lines
/// behind it); a request without length that is not GET/HEAD has `Content-Length: 0`; the
/// upstream always gets the length of the body it is sent and never the `Transfer-Encoding`.
#[tokio::test]
async fn header_map_after_the_body_read() {
    let up = http_upstream().await;
    let port = free_port();
    let (h, proxy) =
        Harness::serve_with_fake_engine(vec![app("a1", port, &format!("http://{}", up.addr))]);
    let ev = |h: &Harness, k: &str| {
        let e = h.last_event();
        e.request_headers
            .get(k.as_bytes())
            .map(|v| String::from_utf8_lossy(v).into_owned())
    };
    let send =
        |tail: &'static str| format!("POST /h HTTP/1.1\r\nHost: app.test\r\n{tail}").into_bytes();
    // Chunked, not empty.
    let t =
        "Transfer-Encoding: CHUNKED\r\nX-A: 1\r\nX-A: 2\r\nX-A: 3\r\n\r\n5\r\nhello\r\n0\r\n\r\n";
    assert_eq!(one(proxy, &send(t)).await.status, 200);
    assert_eq!(ev(&h, "Transfer-Encoding").as_deref(), Some("chunked"));
    assert_eq!(ev(&h, "Content-Length"), None);
    assert_eq!(ev(&h, "X-A").as_deref(), Some("1, 2, 3"));
    let seen = up.last();
    assert_eq!(seen.header("content-length"), Some("5"));
    assert_eq!(seen.header("transfer-encoding"), None);
    assert_eq!(seen.body, b"hello");
    // Chunked, empty: no Transfer-Encoding, Content-Length 0, the last line took its place.
    let t = "Transfer-Encoding: chunked\r\nX-A: 1\r\nX-A: 2\r\nX-A: 3\r\n\r\n0\r\n\r\n";
    assert_eq!(one(proxy, &send(t)).await.status, 200);
    assert_eq!(ev(&h, "Transfer-Encoding"), None);
    assert_eq!(ev(&h, "Content-Length").as_deref(), Some("0"));
    assert_eq!(ev(&h, "X-A").as_deref(), Some("3, 1, 2"));
    assert_eq!(up.last().header("content-length"), Some("0"));
    // The cookies are collected after the swap: `c=3; a=1; b=2`.
    let t = "Transfer-Encoding: chunked\r\nCookie: a=1\r\nX-A: v\r\nCookie: b=2\r\nCookie: c=3\r\n\r\n0\r\n\r\n";
    assert_eq!(one(proxy, &send(t)).await.status, 200);
    assert_eq!(ev(&h, "Cookie").as_deref(), Some("c=3; a=1; b=2"));
    // No length at all: POST and PUT have `Content-Length: 0`, GET has none, a chunked empty GET does.
    assert_eq!(one(proxy, &send("\r\n")).await.status, 200);
    assert_eq!(ev(&h, "Content-Length").as_deref(), Some("0"));
    assert_eq!(one(proxy, &get("/h")).await.status, 200);
    assert_eq!(ev(&h, "Content-Length"), None);
    let t = b"GET /h HTTP/1.1\r\nHost: app.test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    assert_eq!(one(proxy, t).await.status, 200);
    assert_eq!(ev(&h, "Content-Length").as_deref(), Some("0"));
    assert_eq!(ev(&h, "Transfer-Encoding"), None);
    assert_eq!(up.last().header("content-length"), Some("0"));
    // `identity` is not kept.
    let t = "Transfer-Encoding: identity\r\n\r\n";
    assert_eq!(one(proxy, &send(t)).await.status, 200);
    assert_eq!(ev(&h, "Transfer-Encoding"), None);
}

/// `Trailer` removes no header line, whoever added it, and is not forwarded: the upstream gets the
/// body with its length and no trailer section.
#[tokio::test]
async fn a_trailer_header_removes_no_line_and_is_not_forwarded() {
    let up = http_upstream().await;
    let port = free_port();
    let mut a = app("a1", port, &format!("http://{}", up.addr));
    a.proxy_config = br#"{"req_headers":{"add":{"X-External":"1"}}}"#.to_vec();
    let (h, proxy) = Harness::serve_with_fake_engine(vec![a]);
    let send = |tail: &str| {
        format!("POST /t HTTP/1.1\r\nHost: app.test\r\nContent-Length: 3\r\n{tail}\r\nabc")
            .into_bytes()
    };
    let r = one(proxy, &send("Trailer: x-a, X-External\r\nX-A: 1\r\n")).await;
    assert_eq!(r.status, 200);
    let seen = up.last();
    assert_eq!(seen.header("x-external"), Some("1"));
    assert_eq!(seen.header("x-a"), Some("1"));
    assert_eq!(seen.header("trailer"), None);
    // The analysed headers still carry `Trailer`.
    let trailer = h.last_event().request_headers.get(&b"Trailer"[..]).cloned();
    assert_eq!(trailer.as_deref(), Some(&b"X-A, X-External"[..]));
    // A name the agent refuses is still a bad request.
    assert_eq!(one(proxy, &send("Trailer: X-A,,X-B\r\n")).await.status, 400);
}

/// The trailer of a chunked body is inspected like a header and is not sent on as one.
#[tokio::test]
async fn a_body_trailer_is_inspected_and_not_forwarded() {
    let up = http_upstream().await;
    let (fcgi, fake) = fake_fcgi().await;
    let (port, php) = (free_port(), free_port());
    let (h, proxy) = Harness::serve_with_fake_engine(vec![
        app("a1", port, &format!("http://{}", up.addr)),
        fcgi_app(php, format!("fcgi://{fcgi}"), "", ""),
    ]);
    let send = |trailer: &str| {
        format!(
            "POST /t HTTP/1.1\r\nHost: app.test\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n{trailer}\r\n"
        )
        .into_bytes()
    };
    assert_eq!(one(proxy, &send("X-Other: t\r\n")).await.status, 200);
    let seen = up.last();
    assert_eq!(
        (seen.header("x-other"), seen.body.as_slice()),
        (None, &b"abc"[..])
    );
    let kept = h.last_event().request_headers.get(&b"X-Other"[..]).cloned();
    assert_eq!(kept.as_deref(), Some(&b"t"[..]));
    let php = format!("127.0.0.1:{php}").parse().unwrap();
    assert_eq!(one(php, &send("X-Other: t\r\n")).await.status, 201);
    assert!(!fake.params.lock().unwrap()[0].contains_key("HTTP_X_OTHER"));
    // The engine reads it.
    assert_eq!(
        one(proxy, &send("X-Other: wafio-test-sql\r\n"))
            .await
            .status,
        403
    );
    assert_eq!(up.count(), 1);
}

/// The application gets no trailer line: a condition on what a request does not have reads the
/// header lines alone, and so does whatever lets a request through. A condition that looks for
/// something reads the trailer lines too.
#[tokio::test]
async fn a_trailer_line_is_no_header_the_application_has() {
    use wafio_engine_rules::{CustomGuiRule, RuleCondition};
    let rule =
        |priority, action: &str, field: &str, operator: &str, value: &str, negate| CustomGuiRule {
            id: format!("{action} {field}"),
            enabled: true,
            priority,
            action: action.into(),
            conditions: vec![RuleCondition {
                field: field.into(),
                operator: operator.into(),
                value: value.into(),
                negate,
                ..Default::default()
            }],
            ..Default::default()
        };
    let up = http_upstream().await;
    let (port, bots) = (free_port(), free_port());
    let url = format!("http://{}", up.addr);
    let mut a = app("a1", port, &url);
    let mut setup = wafio_proxy::testing::analysis_setup(b"{}");
    setup.analyze.custom_gui_rules = vec![
        rule(1, "allow", "header:X-Key", "equals", "open", false),
        rule(2, "block", "header:X-Tenant", "exists", "", true),
        rule(3, "block", "header:X-Note", "contains", "forbidden", false),
        rule(4, "block", "path", "starts_with", "/closed", false),
    ];
    a.analysis = std::sync::Arc::new(setup);
    let mut b = app("a2", bots, &url);
    b.analysis = analysis_setup(
        r#"{"bot_protection":{"enabled":true,"mode":"block","header_checks":true}}"#,
    );
    let (_h, proxy) = Harness::serve_with_fake_engine(vec![a, b]);
    let bots = format!("127.0.0.1:{bots}").parse().unwrap();
    let status = async |addr, path: &str, head: &str, trailer: &str| {
        let raw = format!(
            "POST {path} HTTP/1.1\r\nHost: app.test\r\nUser-Agent: tool/1\r\n{head}Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n{trailer}\r\n"
        );
        one(addr, raw.as_bytes()).await.status
    };
    let tenant = "X-Tenant: a\r\n";
    assert_eq!(status(proxy, "/t", tenant, "").await, 200);
    assert_eq!(status(proxy, "/t", "", tenant).await, 403);
    let note = "X-Note: forbidden\r\n";
    assert_eq!(status(proxy, "/t", tenant, note).await, 403);
    let key = "X-Tenant: a\r\nX-Key: open\r\n";
    assert_eq!(status(proxy, "/closed", key, "").await, 200);
    assert_eq!(
        status(proxy, "/closed", tenant, "X-Key: open\r\n").await,
        403
    );
    let accept = "Accept: */*\r\n";
    assert_eq!(status(bots, "/t", accept, "").await, 200);
    assert_eq!(status(bots, "/t", "", accept).await, 403);
}

/// A target that starts with `/` is a path: the application gets it under the `Host` the client
/// sent. A target or `Host` with userinfo is refused.
#[tokio::test]
async fn a_target_that_starts_with_a_slash_is_a_path() {
    let up = http_upstream().await;
    let port = free_port();
    let (_h, proxy) = Harness::serve(vec![app("a1", port, &format!("http://{}", up.addr))]);
    let request = |target: &str, host: &str| {
        format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes()
    };
    for (target, line, host) in [
        (
            "//else.test/reset?://",
            "GET /else.test/reset?:// HTTP/1.1",
            "shop.test",
        ),
        (
            "//u:p@else.test/a?://",
            "GET /u:p@else.test/a?:// HTTP/1.1",
            "shop.test",
        ),
        ("http://other.test/p", "GET /p HTTP/1.1", "other.test"),
    ] {
        let r = one(proxy, &request(target, "shop.test")).await;
        assert_eq!(r.status, 200, "{target}");
        let seen = up.last();
        assert_eq!(seen.line, line);
        assert_eq!(seen.header("host"), Some(host), "{target}");
        assert_eq!(seen.header("x-forwarded-host"), Some(host), "{target}");
        assert_eq!(seen.header("authorization"), None, "{target}");
    }
    for (target, host) in [
        ("http://u:p@shop.test/", "shop.test"),
        ("/", "u:p@shop.test"),
        ("://shop.test/p", "shop.test"),
        ("http:///admin", "shop.test"),
        ("http://?x=1", "shop.test"),
        ("http://#x", "shop.test"),
        ("http://:80/admin", "shop.test"),
    ] {
        let r = one(proxy, &request(target, host)).await;
        assert_eq!(r.status, 400, "{target} {host}");
    }
    assert_eq!(up.count(), 3);
}

/// Of an absolute URL the application gets the host of the URL, not the `Host` header, and that
/// is the one rules on the header read.
#[tokio::test]
async fn a_rule_on_the_host_header_reads_what_the_application_gets() {
    use wafio_engine_rules::{CustomGuiRule, RuleCondition};
    let up = http_upstream().await;
    let (fcgi, fake) = fake_fcgi().await;
    let (port, php) = (free_port(), free_port());
    let mut a = app("a1", port, &format!("http://{}", up.addr));
    let mut setup = wafio_proxy::testing::analysis_setup(b"{}");
    setup.analyze.custom_gui_rules = vec![CustomGuiRule {
        id: "one-host".into(),
        enabled: true,
        action: "block".into(),
        conditions: vec![RuleCondition {
            field: "header:Host".into(),
            operator: "not_equals".into(),
            value: "shop.test".into(),
            ..Default::default()
        }],
        ..Default::default()
    }];
    a.analysis = std::sync::Arc::new(setup);
    let b = fcgi_app(php, format!("fcgi://{fcgi}"), "", "");
    let (_h, proxy) = Harness::serve_with_fake_engine(vec![a, b]);
    let status = async |target: &str, host: &str| {
        let raw = format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n\r\n");
        one(proxy, raw.as_bytes()).await.status
    };
    assert_eq!(status("http://evil.test/", "shop.test").await, 403);
    assert_eq!(status("/", "evil.test").await, 403);
    assert_eq!(up.count(), 0);
    assert_eq!(status("http://shop.test/", "evil.test").await, 200);
    assert_eq!(up.last().header("host"), Some("shop.test"));
    // PHP gets the same host an HTTP application does.
    let php = format!("127.0.0.1:{php}").parse().unwrap();
    let raw = b"GET http://shop.test/ HTTP/1.1\r\nHost: evil.test\r\n\r\n";
    assert_eq!(one(php, raw).await.status, 201);
    assert_eq!(fake.params.lock().unwrap()[0]["HTTP_HOST"], "shop.test");
}

/// An HTTP/1.0 client may send no `Host`, as the health check of a load balancer does: the
/// application gets the backend's own address, as from nginx.
#[tokio::test]
async fn a_request_without_a_host_goes_out_under_the_backends() {
    let up = http_upstream().await;
    let port = free_port();
    let (_h, proxy) =
        Harness::serve_with_fake_engine(vec![app("a1", port, &format!("http://{}", up.addr))]);
    let r = one(proxy, b"GET /health HTTP/1.0\r\n\r\n").await;
    assert_eq!(r.status, 200);
    let seen = up.last();
    assert_eq!(seen.line, "GET /health HTTP/1.0");
    assert_eq!(seen.header("host"), Some(up.addr.to_string().as_str()));
}

/// `OPTIONS *` asks about the server and names no path: the application gets it as written.
#[tokio::test]
async fn options_for_the_server_keeps_its_asterisk() {
    let up = http_upstream().await;
    let port = free_port();
    let (_h, proxy) =
        Harness::serve_with_fake_engine(vec![app("a1", port, &format!("http://{}", up.addr))]);
    let r = one(proxy, b"OPTIONS * HTTP/1.1\r\nHost: app.test\r\n\r\n").await;
    assert_eq!(r.status, 200);
    assert_eq!(up.last().line, "OPTIONS * HTTP/1.1");
}

/// The status message of an upstream answer is copied byte for byte, obs-text and invalid UTF-8
/// included, and the standard text is written only when it said none; httparse (Pingora's parser)
/// drops one that holds obs-text.
#[tokio::test]
async fn upstream_status_message_bytes_are_kept() {
    let up = raw_upstream(|seen: &Seen| {
        let status: &[u8] = match seen.line.split(' ').nth(1).unwrap() {
            "/utf8" => b"200 Caf\xc3\xa9",
            "/bytes" => b"201 \xe9\xff\xfe",
            "/mixed" => b"202 Fine \xe9 thanks",
            "/empty" => b"200 ",
            "/none" => b"200",
            _ => b"200   spaced  out ",
        };
        let mut out = b"HTTP/1.1 ".to_vec();
        out.extend_from_slice(status);
        out.extend_from_slice(b"\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        (out, true)
    })
    .await;
    let port = free_port();
    let (_h, proxy) =
        Harness::serve_with_fake_engine(vec![app("a1", port, &format!("http://{}", up.addr))]);
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
    let cases: [(&str, &[u8]); 6] = [
        ("/utf8", b"HTTP/1.1 200 Caf\xc3\xa9\r\n"),
        ("/bytes", b"HTTP/1.1 201 \xe9\xff\xfe\r\n"),
        ("/mixed", b"HTTP/1.1 202 Fine \xe9 thanks\r\n"),
        ("/empty", b"HTTP/1.1 200 OK\r\n"),
        ("/none", b"HTTP/1.1 200 OK\r\n"),
        ("/spaced", b"HTTP/1.1 200   spaced  out \r\n"),
    ];
    for (path, want) in cases {
        let mut c = Client::connect(proxy).await.unwrap();
        c.0.get_mut().write_all(&get(path)).await.unwrap();
        let mut line = Vec::new();
        c.0.read_until(b'\n', &mut line).await.unwrap();
        assert_eq!(line, want, "{path}: {:?}", String::from_utf8_lossy(&line));
    }
}

/// A raw `"`, `<` or `>` in the query: the upstream client refuses such a target, so an allowed
/// request used to end in a 502. The three bytes go out escaped, the rest of the query as written,
/// and what the analysis sees does not change: the marker next to them is still found.
#[tokio::test]
async fn raw_quote_and_angle_brackets_in_the_query_reach_the_upstream_escaped() {
    let up = http_upstream().await;
    let port = free_port();
    let (h, proxy) =
        Harness::serve_with_fake_engine(vec![app("a1", port, &format!("http://{}", up.addr))]);

    let resp = one(proxy, &get("/search?q=<b>\"hi\"</b>&n=%3C1")).await;
    assert_eq!(resp.status, 200);
    assert_eq!(
        up.last().line,
        "GET /search?q=%3Cb%3E%22hi%22%3C/b%3E&n=%3C1 HTTP/1.1"
    );
    let ev = h.last_event();
    assert_eq!(s(&ev.action), "allow");
    // The event keeps the target the client sent.
    assert_eq!(s(&ev.uri), "/search?q=<b>\"hi\"</b>&n=%3C1");

    let seen = up.count();
    let resp = one(proxy, &get("/search?q=<b>wafio-test-xss</b>")).await;
    assert_eq!(resp.status, 403);
    assert_eq!(
        up.count(),
        seen,
        "a blocked request never contacts the upstream"
    );
    assert_eq!(s(&h.last_event().action), "block");
}
