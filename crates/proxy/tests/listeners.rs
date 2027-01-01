//! Per-app listeners through the public API: they follow the bundle's apps, and the apply
//! errors have fixed texts.

mod common;

use std::net::SocketAddr;
use std::time::{Duration, Instant};

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn addr(port: u16) -> SocketAddr {
    format!("127.0.0.1:{port}").parse().unwrap()
}

#[tokio::test]
async fn listeners_follow_the_bundle() {
    let u1 = http_upstream_with("X-Tag: u1\r\n", b"ok").await;
    let u2 = http_upstream_with("X-Tag: u2\r\n", b"ok").await;
    let slow = http_upstream_delayed("X-Tag: slow\r\n", b"ok", Duration::from_millis(800)).await;
    let h = Harness::new();
    let (a, b) = (free_port(), free_port());
    let up = |u: &TestUpstream| format!("http://{}", u.addr);

    h.proxy.apply(vec![app("A", a, &up(&slow))]).unwrap();
    let mut keep_a = Client::connect(addr(a)).await.unwrap();
    assert_eq!(
        keep_a.send(&get("/")).await.unwrap().header("x-tag"),
        Some("slow")
    );
    assert!(
        Client::connect(addr(b)).await.is_err(),
        "B not configured yet"
    );

    // A's upstream changes in place on a live keep-alive connection, B appears.
    h.proxy
        .apply(vec![app("A", a, &up(&u1)), app("B", b, &up(&u2))])
        .unwrap();
    assert_eq!(
        keep_a.send(&get("/")).await.unwrap().header("x-tag"),
        Some("u1"),
        "same connection, new route"
    );
    assert_eq!(one(addr(b), &get("/")).await.header("x-tag"), Some("u2"));

    // A request in flight on A when A is removed still completes; the port refuses at once.
    h.proxy
        .apply(vec![app("A", a, &up(&slow)), app("B", b, &up(&u2))])
        .unwrap();
    let in_flight = tokio::spawn(async move {
        Client::connect(addr(a))
            .await
            .unwrap()
            .send(&get("/slow"))
            .await
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let t = Instant::now();
    h.proxy.apply(vec![app("B", b, &up(&u2))]).unwrap();
    assert!(
        t.elapsed() < Duration::from_millis(100),
        "apply does not wait for the drain"
    );
    assert!(
        Client::connect(addr(a)).await.is_err(),
        "removed port refuses at once"
    );
    let resp = in_flight.await.unwrap().unwrap();
    assert_eq!((resp.status, resp.header("x-tag")), (200, Some("slow")));
    assert_eq!(h.proxy.addresses(), vec![format!("127.0.0.1:{b}")]);

    // The port can be bound again by a later bundle; apps without a port are ignored.
    let mut no_port = app("C", 0, &up(&u1));
    no_port.listen_host.clear();
    h.proxy
        .apply(vec![app("A", a, &up(&u1)), app("B", b, &up(&u2)), no_port])
        .unwrap();
    assert_eq!(one(addr(a), &get("/")).await.header("x-tag"), Some("u1"));
}

#[tokio::test]
async fn idle_keepalive_connection_is_closed_on_removal() {
    let u1 = http_upstream().await;
    let a = free_port();
    let (h, _) = Harness::serve(vec![app("A", a, &format!("http://{}", u1.addr))]);
    let mut c = Client::connect(addr(a)).await.unwrap();
    assert_eq!(c.send(&get("/")).await.unwrap().status, 200);
    h.proxy.apply(vec![]).unwrap();
    let mut buf = [0u8; 1];
    let n = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::io::AsyncReadExt::read(&mut c.0, &mut buf),
    )
    .await
    .unwrap();
    assert!(
        matches!(n, Ok(0) | Err(_)),
        "idle connection closed, not held for the drain timeout"
    );
}

#[tokio::test]
async fn apply_errors_change_nothing() {
    let u1 = http_upstream_with("X-Tag: u1\r\n", b"ok").await;
    let u2 = http_upstream_with("X-Tag: u2\r\n", b"ok").await;
    let a = free_port();
    let (h, _) = Harness::serve(vec![app("A", a, &format!("http://{}", u1.addr))]);
    let up2 = format!("http://{}", u2.addr);
    let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let busy_port = busy.local_addr().unwrap().port();
    assert_eq!(
        h.proxy
            .apply(vec![app("A", a, &up2), app("X", busy_port, &up2)]),
        Err("failed to bind WAF route listener".into())
    );
    assert_eq!(
        h.proxy.apply(vec![app("A", a, &up2), app("B", a, &up2)]),
        Err("duplicate listener in WAF bundle".into())
    );
    assert_eq!(
        h.proxy.apply(vec![app("A", a, "ftp://x")]),
        Err("invalid app route in WAF bundle".into())
    );
    let mut bad_ws = app("A", a, &up2);
    bad_ws.rules_json = br#"{"websocket":{"limits":{"max_text_bytes":-1}}}"#.to_vec();
    assert_eq!(
        h.proxy.apply(vec![bad_ws]),
        Err("invalid app route in WAF bundle".into())
    );
    // A keeps its old route and stays up.
    assert_eq!(one(addr(a), &get("/")).await.header("x-tag"), Some("u1"));
    // proxy_config changes in place.
    let mut hdr = app("A", a, &up2);
    hdr.proxy_config = br#"{"resp_headers":{"add":{"x-new":"1"}}}"#.to_vec();
    h.proxy.apply(vec![hdr]).unwrap();
    let r = one(addr(a), &get("/")).await;
    assert_eq!(
        (r.header("x-tag"), r.header("x-new")),
        (Some("u2"), Some("1"))
    );
}

/// The listen address of an app changes and its port does not: from every address to one, and back.
#[tokio::test]
async fn an_app_moves_to_another_address_on_its_port() {
    let up = http_upstream_delayed("X-Tag: up\r\n", b"ok", Duration::from_millis(500)).await;
    let port = free_port();
    let at = |host: &str| {
        let mut a = app("A", port, &format!("http://{}", up.addr));
        a.listen_host = host.into();
        a
    };
    let elsewhere = SocketAddr::from(([127, 0, 0, 2], port));
    let h = Harness::new();
    h.proxy.apply(vec![at("0.0.0.0")]).unwrap();
    assert_eq!(one(elsewhere, &get("/")).await.status, 200);

    // A request that is running completes, and an apply that fails further on changes nothing.
    let running = tokio::spawn(async move { one(elsewhere, &get("/slow")).await.status });
    tokio::time::sleep(Duration::from_millis(100)).await;
    let busy = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let taken = app("X", busy.local_addr().unwrap().port(), "http://127.0.0.1:9");
    assert!(h.proxy.apply(vec![at("127.0.0.1"), taken]).is_err());
    assert_eq!(h.proxy.addresses(), [format!("0.0.0.0:{port}")]);
    assert_eq!(one(elsewhere, &get("/")).await.status, 200);

    h.proxy.apply(vec![at("127.0.0.1")]).unwrap();
    assert!(Client::connect(elsewhere).await.is_err(), "still open");
    assert_eq!(one(addr(port), &get("/")).await.status, 200);
    assert_eq!(running.await.unwrap(), 200);
    assert!(std::net::TcpListener::bind(addr(port)).is_err());

    h.proxy.apply(vec![at("0.0.0.0")]).unwrap();
    assert_eq!(one(elsewhere, &get("/")).await.status, 200);
}

/// Each way to move on one port, IPv6 included: the new address answers and the old one does not.
#[tokio::test]
async fn an_app_moves_between_all_kinds_of_addresses() {
    let up = http_upstream().await;
    let (v4, other_v4, v6) = ("127.0.0.1", "127.0.0.2", "::1");
    let (all_v4, all) = ("0.0.0.0", "::");
    // Where it listens, and which of the three addresses answer.
    let answers = |host: &str| match host {
        "0.0.0.0" => [true, true, false],
        "::" => [true, true, true],
        host => [v4, other_v4, v6].map(|a| a == host),
    };
    let hosts = [v4, other_v4, v6, all_v4, all];
    for from in hosts {
        for to in hosts {
            let port = free_port();
            let h = Harness::new();
            for host in [from, to] {
                let mut a = app("A", port, &format!("http://{}", up.addr));
                a.listen_host = host.into();
                h.proxy
                    .apply(vec![a])
                    .unwrap_or_else(|e| panic!("{from} to {to}: {e}"));
                let mut got = [false; 3];
                for (got, ip) in got.iter_mut().zip([v4, other_v4, v6]) {
                    let at = SocketAddr::new(ip.parse().unwrap(), port);
                    *got = match Client::connect(at).await {
                        Ok(mut c) => c.send(&get("/")).await.is_ok_and(|r| r.status == 200),
                        Err(_) => false,
                    };
                }
                assert_eq!(got, answers(host), "{from} to {to}, at {host}");
            }
        }
    }
}

/// An app that wants the port at an address another app keeps is refused, and both go on as before.
#[tokio::test]
async fn an_app_does_not_move_over_another_app() {
    let u1 = http_upstream_with("X-Tag: u1\r\n", b"ok").await;
    let u2 = http_upstream_with("X-Tag: u2\r\n", b"ok").await;
    let port = free_port();
    let at = |id: &str, host: &str, up: &TestUpstream| {
        let mut a = app(id, port, &format!("http://{}", up.addr));
        a.listen_host = host.into();
        a
    };
    let second = SocketAddr::from(([127, 0, 0, 2], port));
    let third = SocketAddr::from(([127, 0, 0, 3], port));
    let h = Harness::new();
    let a = |host: &str| at("A", host, &u1);
    let b = |host: &str| at("B", host, &u2);
    let before = [Some("u1".to_string()), Some("u2".to_string())];
    let tags = async || {
        let mut tags = Vec::new();
        for at in [addr(port), second] {
            let r = one(at, &get("/")).await;
            tags.push(r.header("x-tag").map(str::to_string));
        }
        tags
    };
    h.proxy.apply(vec![a("127.0.0.1"), b("127.0.0.2")]).unwrap();
    assert_eq!(tags().await, before);
    for wide in ["0.0.0.0", "::"] {
        assert!(h.proxy.apply(vec![a(wide), b("127.0.0.2")]).is_err());
        assert_eq!(
            h.proxy.bind_failure().unwrap().0.rsplit(':').next(),
            Some(&*port.to_string())
        );
        assert_eq!(tags().await, before);
        assert!(Client::connect(third).await.is_err());
    }
    // Also once the other app has moved on the port itself.
    h.proxy.apply(vec![b("0.0.0.0")]).unwrap();
    h.proxy.apply(vec![a("127.0.0.1"), b("127.0.0.2")]).unwrap();
    for wide in ["0.0.0.0", "::", "::ffff:127.0.0.2"] {
        assert!(h.proxy.apply(vec![a(wide), b("127.0.0.2")]).is_err());
        assert_eq!(tags().await, before);
    }
    // Beside the other app it moves, and that does not open the way to the address of the other.
    h.proxy.apply(vec![a("127.0.0.3"), b("127.0.0.2")]).unwrap();
    assert_eq!(one(third, &get("/")).await.header("x-tag"), Some("u1"));
    assert!(h.proxy.apply(vec![a("0.0.0.0"), b("127.0.0.2")]).is_err());
    // With the other app gone the port is free.
    h.proxy.apply(vec![a("0.0.0.0")]).unwrap();
    assert_eq!(one(second, &get("/")).await.header("x-tag"), Some("u1"));
}

/// Many apps coming and going: 200 listeners added, then half removed, under one process.
#[tokio::test]
async fn many_listeners_churn() {
    let u1 = http_upstream().await;
    let h = Harness::new();
    let ports: Vec<u16> = (0..200).map(|_| free_port()).collect();
    let apps = |ps: &[u16]| {
        ps.iter()
            .map(|&p| app(&format!("app{p}"), p, &format!("http://{}", u1.addr)))
            .collect::<Vec<_>>()
    };
    let t = Instant::now();
    h.proxy.apply(apps(&ports)).unwrap();
    let add = t.elapsed();
    for &p in ports.iter().step_by(37) {
        assert_eq!(one(addr(p), &get("/")).await.status, 200);
    }
    let t = Instant::now();
    h.proxy.apply(apps(&ports[..100])).unwrap();
    let remove = t.elapsed();
    assert!(Client::connect(addr(ports[150])).await.is_err());
    assert_eq!(one(addr(ports[50]), &get("/")).await.status, 200);
    eprintln!("apply: 200 listeners added in {add:?}, 100 removed in {remove:?}");
}

#[tokio::test]
async fn stop_accepting_returns_before_the_connections_drain_and_closes_the_door() {
    let slow = http_upstream_delayed("X-Tag: slow\r\n", b"ok", Duration::from_millis(800)).await;
    let h = Harness::new();
    let port = free_port();
    h.proxy
        .apply(vec![app("A", port, &format!("http://{}", slow.addr))])
        .unwrap();
    let in_flight = tokio::spawn(async move {
        Client::connect(addr(port))
            .await
            .unwrap()
            .send(&get("/slow"))
            .await
    });
    tokio::time::sleep(Duration::from_millis(200)).await;

    let t = Instant::now();
    h.proxy.stop_accepting(false).await;
    assert!(
        t.elapsed() < Duration::from_millis(400),
        "the stop does not wait for the request in flight: {:?}",
        t.elapsed()
    );
    assert!(
        Client::connect(addr(port)).await.is_err(),
        "nothing is accepted after the stop"
    );
    assert_eq!(
        h.proxy
            .apply(vec![app("A", port, &format!("http://{}", slow.addr))])
            .unwrap_err(),
        "agent is shutting down"
    );
    let resp = in_flight.await.unwrap().unwrap();
    assert_eq!((resp.status, resp.header("x-tag")), (200, Some("slow")));
    h.proxy.shutdown(false).await;
}

fn configured(id: &str, port: u16, upstream: &str, proxy_config: &str) -> wafio_proxy::AppSpec {
    let mut a = app(id, port, upstream);
    a.proxy_config = proxy_config.as_bytes().to_vec();
    a
}

/// A request with a 32 KiB header: past the smallest read buffer, inside a 64 KiB one.
fn long_head() -> Vec<u8> {
    format!(
        "GET / HTTP/1.1\r\nHost: a\r\nX-Long: {}\r\n\r\n",
        "a".repeat(32 << 10)
    )
    .into_bytes()
}

#[tokio::test]
async fn a_new_read_buffer_holds_for_the_next_request() {
    let u1 = http_upstream_with("X-Tag: u1\r\n", b"ok").await;
    let u2 = http_upstream_with("X-Tag: u2\r\n", b"ok").await;
    let (a, b) = (free_port(), free_port());
    let up = |u: &TestUpstream| format!("http://{}", u.addr);
    let apps = |read_buf: &str, b_up: &TestUpstream| {
        vec![
            configured("A", a, &up(&u1), read_buf),
            app("B", b, &up(b_up)),
        ]
    };
    let h = Harness::new();
    h.proxy.apply(apps("", &u1)).unwrap();
    let mut open = Client::connect(addr(a)).await.unwrap();
    assert_eq!(open.send(&get("/")).await.unwrap().status, 200);

    // The open connection waits for its next request while the change arrives, and the other
    // app of the same bundle changes with it.
    h.proxy.apply(apps(r#"{"read_buf":65536}"#, &u2)).unwrap();
    assert_eq!(open.send(&long_head()).await.unwrap().status, 200);
    assert_eq!(one(addr(a), &long_head()).await.status, 200);
    assert_eq!(one(addr(b), &get("/")).await.header("x-tag"), Some("u2"));

    h.proxy.apply(apps("", &u2)).unwrap();
    assert_eq!(open.send(&long_head()).await.unwrap().status, 431);
    assert_eq!(one(addr(a), &long_head()).await.status, 431);
}

#[tokio::test]
async fn a_new_read_timeout_holds_for_the_next_request() {
    let u1 = http_upstream().await;
    let a = free_port();
    let apps = |ms: u32| {
        let cfg = format!(r#"{{"timeouts":{{"read_ms":{ms}}}}}"#);
        vec![configured("A", a, &format!("http://{}", u1.addr), &cfg)]
    };
    let (h, _) = Harness::serve(apps(10_000));
    let mut open = Client::connect(addr(a)).await.unwrap();
    assert_eq!(open.send(&get("/")).await.unwrap().status, 200);

    h.proxy.apply(apps(300)).unwrap();
    let mut open = Some(open);
    for _ in 0..2 {
        let mut c = match open.take() {
            Some(c) => c,
            None => Client::connect(addr(a)).await.unwrap(),
        };
        c.0.get_mut()
            .write_all(b"GET / HTTP/1.1\r\n")
            .await
            .unwrap();
        let mut answer = String::new();
        tokio::time::timeout(Duration::from_secs(3), c.0.read_to_string(&mut answer))
            .await
            .expect("the unfinished head ends on the new timeout")
            .unwrap();
        assert!(answer.starts_with("HTTP/1.1 400"), "{answer}");
    }
}

/// FastCGI: the write timeout is the one of the request being answered.
#[tokio::test]
async fn a_new_write_timeout_holds_for_the_next_request() {
    const LEN: usize = 32 << 20;
    let head = format!("Content-Type: application/zip\r\nContent-Length: {LEN}\r\n\r\n");
    let (fcgi, _) = download_fcgi(head, LEN, LEN).await;
    let a = free_port();
    let apps = |ms: u32| {
        let cfg = format!(r#"{{"timeouts":{{"write_ms":{ms}}}}}"#);
        vec![fcgi_app(a, format!("fcgi://{fcgi}"), "/srv", &cfg)]
    };
    let (h, _) = Harness::serve(apps(60_000));
    let mut open = Client::connect(addr(a)).await.unwrap();
    let pause = Duration::from_millis(1500);
    assert!(download(&mut open, &get("/dl.php"), pause).await.complete);

    h.proxy.apply(apps(200)).unwrap();
    assert!(!download(&mut open, &get("/dl.php"), pause).await.complete);
    let mut new = Client::connect(addr(a)).await.unwrap();
    assert!(!download(&mut new, &get("/dl.php"), pause).await.complete);
}

#[tokio::test]
async fn a_change_of_limits_does_not_cut_a_running_request() {
    let slow = http_upstream_delayed("X-Tag: slow\r\n", b"ok", Duration::from_millis(800)).await;
    let a = free_port();
    let apps = |cfg: &str| vec![configured("A", a, &format!("http://{}", slow.addr), cfg)];
    let (h, _) = Harness::serve(apps(""));
    let in_flight =
        tokio::spawn(async move { Client::connect(addr(a)).await?.send(&get("/")).await });
    tokio::time::sleep(Duration::from_millis(300)).await;
    h.proxy
        .apply(apps(
            r#"{"timeouts":{"read_ms":100,"write_ms":100},"read_buf":65536}"#,
        ))
        .unwrap();
    let r = in_flight.await.unwrap().unwrap();
    assert_eq!((r.status, r.header("x-tag")), (200, Some("slow")));
}
