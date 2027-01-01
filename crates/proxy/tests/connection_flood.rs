//! Addresses that hold every connection of the agent: idle, with a body they do not send, or with an
//! answer they do not take. New visitors still get their answers. Only public items that do not
//! depend on how the limit is kept are used here.

mod common;

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use wafio_proxy::BodySpool;

/// One at a time: each holds hundreds of sockets, and the limit on open files is the process's.
static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The socket of a client with segments as on the internet, not the 64 KiB of one on this machine.
fn socket() -> TcpSocket {
    let socket = TcpSocket::new_v4().unwrap();
    nix::sys::socket::setsockopt(&socket, nix::sys::socket::sockopt::TcpMaxSeg, &1448).unwrap();
    socket
}

/// A connection to `proxy` from the loopback address `source`.
async fn from(source: &str, proxy: SocketAddr) -> TcpStream {
    let socket = socket();
    socket.bind(format!("{source}:0").parse().unwrap()).unwrap();
    socket.connect(proxy).await.unwrap()
}

async fn client_from(source: &str, proxy: SocketAddr) -> Client {
    Client(BufReader::new(from(source, proxy).await))
}

async fn answered(client: &mut Client, who: &str) {
    let status = client.send(&get("/")).await.map(|r| r.status);
    assert_eq!(status.ok(), Some(200), "{who}");
}

async fn serve(limit: usize, proxy_config: &str) -> (Harness, SocketAddr) {
    let up = http_upstream().await;
    let mut site = app("shop", free_port(), &format!("http://{}", up.addr));
    site.proxy_config = proxy_config.as_bytes().to_vec();
    Harness::serve_with(vec![site], |o| o.connection_limit = limit)
}

#[tokio::test]
async fn one_address_that_holds_the_limit_idle_does_not_keep_new_visitors_out() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (_h, proxy) = serve(50, "").await;
    let mut held = Vec::new();
    for _ in 0..50 {
        held.push(from("127.0.0.2", proxy).await);
    }
    for i in 0..20 {
        let mut visitor = client_from("127.0.0.3", proxy).await;
        answered(&mut visitor, &format!("visitor {i}")).await;
    }
}

#[tokio::test]
async fn two_hundred_addresses_that_hold_the_limit_idle_do_not_keep_new_visitors_out() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (_h, proxy) = serve(200, "").await;
    let mut held = Vec::new();
    for i in 1..=200 {
        held.push(from(&format!("127.1.0.{i}"), proxy).await);
    }
    let mut visitors = Vec::new();
    for i in 0..20 {
        let mut visitor = client_from("127.0.0.3", proxy).await;
        answered(&mut visitor, &format!("visitor {i}")).await;
        visitors.push(visitor);
    }
}

/// The kept-alive connections of a proxy in front are many and from one address. They stay while
/// there are waiting connections of others to end.
#[tokio::test]
async fn a_trusted_proxy_keeps_its_connections_while_others_hold_the_rest_idle() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let trusts = r#"{"trust_forwarded":true,"trusted_proxies":["127.0.0.1"]}"#;
    let (_h, proxy) = serve(40, trusts).await;
    let mut honest = Vec::new();
    for i in 0..20 {
        let mut connection = client_from("127.0.0.1", proxy).await;
        answered(&mut connection, &format!("kept alive {i}")).await;
        honest.push(connection);
    }
    let mut held = Vec::new();
    for i in 1..=50 {
        held.push(from(&format!("127.2.0.{i}"), proxy).await);
    }
    let mut new = Vec::new();
    for i in 0..10 {
        let mut connection = client_from("127.0.0.1", proxy).await;
        answered(&mut connection, &format!("new behind the proxy {i}")).await;
        new.push(connection);
    }
    for (i, connection) in honest.iter_mut().enumerate() {
        answered(connection, &format!("kept alive {i} again")).await;
    }
}

/// The answer of `/big`: far more than the kernel holds for a client that does not read.
const BIG: usize = 2 << 20;

fn text(len: usize) -> Vec<u8> {
    (0..len).map(|i| b'a' + (i % 26) as u8).collect()
}

/// A proxy with `limit` in front of an application that answers `/big` with [`BIG`] bytes.
async fn serve_big(limit: usize, spool: Option<BodySpool>) -> (Harness, SocketAddr, TestUpstream) {
    let up = raw_upstream(|seen| {
        let body = if seen.line.contains("/big") {
            text(BIG)
        } else {
            b"ok".to_vec()
        };
        let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", body.len());
        ([head.into_bytes(), body].concat(), false)
    })
    .await;
    let site = app("shop", free_port(), &format!("http://{}", up.addr));
    let (h, proxy) = Harness::serve_with(vec![site], |o| {
        o.connection_limit = limit;
        o.body_spool = spool;
    });
    (h, proxy, up)
}

fn upload_head(length: usize) -> Vec<u8> {
    format!(
        "POST /up HTTP/1.1\r\nHost: app.test\r\nContent-Type: application/octet-stream\r\nContent-Length: {length}\r\n\r\n"
    )
    .into_bytes()
}

/// A whole head and one byte of its body.
async fn holds_a_body(source: &str, proxy: SocketAddr) -> TcpStream {
    let mut c = from(source, proxy).await;
    c.write_all(&[upload_head(1000), b"a".to_vec()].concat())
        .await
        .unwrap();
    c
}

/// A client with a receive buffer of `buffer` bytes, which asks for `/big` and has read nothing yet.
async fn asks_big(source: &str, proxy: SocketAddr, buffer: u32) -> TcpStream {
    let socket = socket();
    socket.set_recv_buffer_size(buffer).unwrap();
    socket.bind(format!("{source}:0").parse().unwrap()).unwrap();
    let mut c = socket.connect(proxy).await.unwrap();
    c.write_all(&get("/big")).await.unwrap();
    c
}

async fn new_visitors(proxy: SocketAddr) -> Vec<Client> {
    let mut visitors = Vec::new();
    for i in 0..20 {
        let mut visitor = client_from("127.0.0.3", proxy).await;
        answered(&mut visitor, &format!("visitor {i}")).await;
        visitors.push(visitor);
    }
    visitors
}

#[tokio::test]
async fn one_address_that_sends_no_more_of_its_bodies_does_not_keep_new_visitors_out() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (_h, proxy, _up) = serve_big(50, None).await;
    let mut held = Vec::new();
    for _ in 0..50 {
        held.push(holds_a_body("127.0.0.2", proxy).await);
    }
    settle().await;
    new_visitors(proxy).await;
}

#[tokio::test]
async fn two_hundred_addresses_that_send_no_more_of_their_bodies_do_not_keep_new_visitors_out() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (_h, proxy, _up) = serve_big(200, None).await;
    let mut held = Vec::new();
    for i in 1..=200 {
        held.push(holds_a_body(&format!("127.1.0.{i}"), proxy).await);
    }
    settle().await;
    new_visitors(proxy).await;
}

#[tokio::test]
async fn one_address_that_takes_none_of_its_answers_does_not_keep_new_visitors_out() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (_h, proxy, _up) = serve_big(50, None).await;
    let mut held = Vec::new();
    for _ in 0..50 {
        held.push(asks_big("127.0.0.2", proxy, 4096).await);
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    new_visitors(proxy).await;
}

#[tokio::test]
async fn two_hundred_addresses_that_take_none_of_their_answers_do_not_keep_new_visitors_out() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (_h, proxy, _up) = serve_big(200, None).await;
    let mut held = Vec::new();
    for i in 1..=200 {
        held.push(asks_big(&format!("127.1.0.{i}"), proxy, 4096).await);
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    new_visitors(proxy).await;
}

/// Holds `addresses` x `each` answers of `/big`, taking 64 KiB of each every 300 ms: every write
/// goes on within a second, and none is ever at its end while the test runs.
async fn take_a_little(proxy: SocketAddr, sources: Vec<String>) {
    // Spread over the 300 ms, so that they do not all read at once.
    let apart = Duration::from_millis(300) / u32::try_from(sources.len()).unwrap();
    for source in sources {
        let mut c = asks_big(&source, proxy, 64 << 10).await;
        tokio::spawn(async move {
            let mut piece = vec![0; 64 << 10];
            while c.read_exact(&mut piece).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
        });
        tokio::time::sleep(apart).await;
    }
}

#[tokio::test]
async fn one_address_that_takes_a_little_of_its_answers_does_not_keep_new_visitors_out() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (_h, proxy, _up) = serve_big(50, None).await;
    take_a_little(proxy, vec!["127.0.0.2".to_owned(); 50]).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    new_visitors(proxy).await;
}

#[tokio::test]
async fn two_hundred_addresses_that_take_a_little_of_their_answers_do_not_keep_new_visitors_out() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (_h, proxy, _up) = serve_big(200, None).await;
    let sources = (1..=200).map(|i| format!("127.1.0.{i}")).collect();
    take_a_little(proxy, sources).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    new_visitors(proxy).await;
}

/// The honest transfers take longer than two windows of the pace of a body (3 s each).
#[tokio::test]
async fn during_a_flood_of_bodies_a_steady_upload_and_a_slow_download_come_through_whole() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (_h, proxy, up) = serve_big(200, None).await;
    let mut held = Vec::new();
    for i in 1..=200 {
        held.push(holds_a_body(&format!("127.1.0.{i}"), proxy).await);
    }
    settle().await;

    let upload = text(16 * (64 << 10));
    let sends = upload.clone();
    let uploading = tokio::spawn(async move {
        let mut c = client_from("127.0.0.4", proxy).await;
        c.0.get_mut()
            .write_all(&upload_head(sends.len()))
            .await
            .unwrap();
        for piece in sends.chunks(64 << 10) {
            c.0.get_mut().write_all(piece).await.expect("the upload");
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        read_reply(&mut c.0).await.expect("an answer").status
    });
    let downloading = tokio::spawn(async move {
        let mut c = client_from("127.0.0.5", proxy).await;
        c.0.get_mut().write_all(&get("/big")).await.unwrap();
        read_head(&mut c.0).await.unwrap().expect("an answer");
        let mut got = vec![0; BIG];
        for piece in got.chunks_mut(64 << 10) {
            c.0.read_exact(piece).await.expect("the download");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        got
    });

    let visitors = new_visitors(proxy).await;
    // The flood goes on while the transfers run.
    for round in 0..120 {
        let source = format!("127.1.0.{}", round % 200 + 1);
        held.push(holds_a_body(&source, proxy).await);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(uploading.await.unwrap(), 200);
    assert!(
        downloading.await.unwrap() == text(BIG),
        "the download arrived changed"
    );
    let seen = up.seen.lock().unwrap();
    let sent = seen.iter().find(|s| s.line.starts_with("POST")).unwrap();
    assert!(sent.body == upload, "the upload arrived changed");
    drop(visitors);
}

/// The files of `dir` this process holds open.
fn open_files_in(dir: &Path) -> usize {
    std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|e| std::fs::read_link(e.ok()?.path()).ok())
        .filter(|target| target.starts_with(dir))
        .count()
}

#[tokio::test]
async fn an_upload_that_is_ended_gives_back_its_file() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let dir: PathBuf = std::env::temp_dir().join(format!("flood-upload-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut spool = BodySpool::new(dir.clone());
    spool.resident_bytes = 0;
    spool.disk_margin = 0;
    let (_h, proxy, up) = serve_big(1, Some(spool)).await;
    let mut held = from("127.0.0.2", proxy).await;
    held.write_all(&upload_head(900_000)).await.unwrap();
    held.write_all(&text(500_000)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(open_files_in(&dir) > 0, "the body is in a file");

    let mut visitor = client_from("127.0.0.3", proxy).await;
    answered(&mut visitor, "visitor").await;
    let mut answer = Vec::new();
    let read = held.read_to_end(&mut answer);
    let _ = tokio::time::timeout(Duration::from_secs(5), read)
        .await
        .expect("closed");
    assert!(answer.is_empty(), "closed without an answer");
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(open_files_in(&dir), 0);
    assert_eq!(up.count(), 1, "the application saw nothing of it");
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_download_that_is_ended_is_seen_as_cut() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (_h, proxy, _up) = serve_big(1, None).await;
    let mut held = asks_big("127.0.0.2", proxy, 4096).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let mut visitor = client_from("127.0.0.3", proxy).await;
    answered(&mut visitor, "visitor").await;
    let (mut got, mut piece) = (0, vec![0; 64 << 10]);
    loop {
        let read = tokio::time::timeout(Duration::from_secs(5), held.read(&mut piece));
        match read.await.expect("closed") {
            Ok(0) | Err(_) => break,
            Ok(n) => got += n,
        }
    }
    assert!(got < BIG, "{got} bytes of an answer of {BIG} and its head");
}

/// Every client takes its piece in the same moment, and a visitor arrives right after.
#[tokio::test]
async fn clients_that_all_take_a_little_at_the_same_instant_do_not_keep_new_visitors_out() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (_h, proxy, _up) = serve_big(40, None).await;
    let mut held = Vec::new();
    for _ in 0..40 {
        held.push(asks_big("127.0.0.2", proxy, 64 << 10).await);
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let (tick, _) = tokio::sync::watch::channel(0);
    for mut c in held {
        let mut tick = tick.subscribe();
        tokio::spawn(async move {
            let mut piece = vec![0; 64 << 10];
            while tick.changed().await.is_ok() {
                // One that was ended gives the rest of its bytes and then an error.
                let _ = c.read_exact(&mut piece).await;
            }
        });
    }
    let mut visitors = Vec::new();
    for i in 0..20 {
        tick.send_replace(i + 1);
        settle().await;
        let mut visitor = client_from("127.0.0.3", proxy).await;
        answered(&mut visitor, &format!("visitor {i}")).await;
        visitors.push(visitor);
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
}

/// An application that sends a small event every 500 ms to a client that takes everything: no write
/// is held up, so the connection does not wait, and a new one is refused rather than it ended.
#[tokio::test]
async fn an_event_stream_that_is_taken_as_it_comes_is_not_ended() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = l.local_addr().unwrap();
    tokio::spawn(async move {
        let (s, _) = l.accept().await.unwrap();
        let mut r = BufReader::new(s);
        read_head(&mut r).await.unwrap();
        let head = b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
        r.get_mut().write_all(head).await.unwrap();
        while r.get_mut().write_all(b"9\r\ndata: x\n\n\r\n").await.is_ok() {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    });
    let site = app("shop", free_port(), &format!("http://{up}"));
    let (_h, proxy) = Harness::serve_with(vec![site], |o| o.connection_limit = 1);
    let mut stream = client_from("127.0.0.2", proxy).await;
    stream.0.get_mut().write_all(&get("/events")).await.unwrap();
    read_head(&mut stream.0).await.unwrap().expect("an answer");
    let mut piece = [0; 64];
    for _ in 0..3 {
        assert!(stream.0.read(&mut piece).await.unwrap() > 0);
    }
    let mut other = from("127.0.0.3", proxy).await;
    let mut refusal = String::new();
    let read = other.read_to_string(&mut refusal);
    let done = tokio::time::timeout(Duration::from_secs(5), read).await;
    done.expect("closed").unwrap();
    assert!(refusal.starts_with("HTTP/1.1 503"), "{refusal}");
    for _ in 0..3 {
        assert!(stream.0.read(&mut piece).await.unwrap() > 0, "still open");
    }
}

/// An application that falls silent after a piece its client took late: the connection still waits.
/// Once it is ended for a visitor it closes at once, not at the next word of the application.
#[tokio::test]
async fn an_ended_stream_closes_while_its_application_is_silent() {
    let _alone = ONE_AT_A_TIME.lock().await;
    const PIECE: usize = 16 << 20;
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = l.local_addr().unwrap();
    tokio::spawn(async move {
        let (s, _) = l.accept().await.unwrap();
        let mut r = BufReader::new(s);
        read_head(&mut r).await.unwrap();
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n{PIECE:x}\r\n"
        );
        r.get_mut().write_all(head.as_bytes()).await.unwrap();
        r.get_mut().write_all(&vec![b'x'; PIECE]).await.unwrap();
        r.get_mut().write_all(b"\r\n").await.unwrap();
        std::future::pending::<()>().await;
    });
    let site = app("shop", free_port(), &format!("http://{up}"));
    let (_h, proxy) = Harness::serve_with(vec![site], |o| o.connection_limit = 1);
    let mut stream = client_from("127.0.0.2", proxy).await;
    stream.0.get_mut().write_all(&get("/events")).await.unwrap();
    read_head(&mut stream.0).await.unwrap().expect("an answer");
    tokio::time::sleep(Duration::from_secs(1)).await;
    let (mut got, mut piece) = (0, vec![0; 64 << 10]);
    while got < PIECE {
        let n = stream.0.read(&mut piece).await.unwrap();
        assert!(n > 0, "{got} bytes and the end");
        got += n;
    }
    let _visitor = from("127.0.0.3", proxy).await;
    let rest = async { while stream.0.read(&mut piece).await.is_ok_and(|n| n > 0) {} };
    let done = tokio::time::timeout(Duration::from_secs(2), rest).await;
    done.expect("closed while the application says nothing");
}

/// One connection for each address, and new addresses keep coming.
/// 384 KiB at 64 KiB a second, and the status of the answer.
async fn upload_steadily(proxy: SocketAddr, upload: &[u8]) -> u16 {
    let mut c = client_from("127.0.0.4", proxy).await;
    let head = upload_head(upload.len());
    c.0.get_mut().write_all(&head).await.unwrap();
    for piece in upload.chunks(16 << 10) {
        c.0.get_mut().write_all(piece).await.expect("the upload");
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    read_reply(&mut c.0).await.expect("an answer").status
}

/// New addresses keep coming into a full table. An upload that keeps the pace comes through, and a
/// visitor whose request head takes a second is served.
#[tokio::test]
async fn while_new_addresses_keep_coming_a_steady_upload_and_a_new_visitor_are_served() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (_h, proxy, _up) = serve_big(50, None).await;
    let upload = text(24 * (16 << 10));
    let mut held = Vec::new();
    let coming = async {
        for i in 1..=100 {
            held.push(from(&format!("127.1.0.{i}"), proxy).await);
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let visiting = async {
        tokio::time::sleep(Duration::from_secs(3)).await;
        let mut visitor = client_from("127.0.0.3", proxy).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        answered(&mut visitor, "a new one").await;
    };
    let (status, (), ()) = tokio::join!(upload_steadily(proxy, &upload), coming, visiting);
    assert_eq!(status, 200);
}

/// A table full of connections that all had an answer, one for each address. New ones keep coming,
/// and the head of each arrives several accepts after its own.
#[tokio::test]
async fn a_new_visitor_has_time_for_its_head_when_every_held_connection_had_an_answer() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (_h, proxy) = serve(40, "").await;
    let mut held = Vec::new();
    for i in 1..=40 {
        let mut c = client_from(&format!("127.1.0.{i}"), proxy).await;
        answered(&mut c, &format!("held {i}")).await;
        held.push(c);
    }
    let mut coming = VecDeque::new();
    for i in 1..=30 {
        coming.push_back(client_from(&format!("127.2.0.{i}"), proxy).await);
        tokio::time::sleep(Duration::from_millis(20)).await;
        if coming.len() > 5 {
            let mut c = coming.pop_front().unwrap();
            answered(&mut c, &format!("the newcomer before {i}")).await;
            held.push(c);
        }
    }
}

/// A full table, one connection for each address, each sending 22 KiB of its body every 6 s. A
/// visitor whose request head comes a second after its connection is served all the same.
#[tokio::test]
async fn senders_of_a_little_from_many_addresses_do_not_push_newcomers_out() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (_h, proxy, _up) = serve_big(40, None).await;
    let mut senders = Vec::new();
    for i in 1..=40 {
        let mut c = from(&format!("127.1.0.{i}"), proxy).await;
        c.write_all(&upload_head(1 << 17)).await.unwrap();
        senders.push(c);
    }
    let sending = tokio::spawn(async move {
        let piece = text(22 << 10);
        loop {
            for c in &mut senders {
                // One that was ended fails here.
                let _ = c.write_all(&piece).await;
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
        }
    });
    // Each has had its turn.
    tokio::time::sleep(Duration::from_secs(7)).await;
    let mut newcomers = Vec::new();
    for i in 1..=20 {
        let mut c = client_from(&format!("127.2.0.{i}"), proxy).await;
        newcomers.push(tokio::spawn(async move {
            tokio::time::sleep(Duration::from_secs(1)).await;
            answered(&mut c, &format!("newcomer {i}")).await;
            c
        }));
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let mut kept = Vec::new();
    for newcomer in newcomers {
        kept.push(newcomer.await.expect("answered"));
    }
    sending.abort();
}

/// `proxy` serves an application that takes 2 connections and answers after a while, `other`
/// one that answers at once.
async fn serve_slow_and_quick(limit: usize) -> (Harness, SocketAddr, SocketAddr, TestUpstream) {
    let slow = http_upstream_delayed("", b"ok", Duration::from_secs(2)).await;
    let quick = http_upstream().await;
    let mut shop = app("shop", free_port(), &format!("http://{}", slow.addr));
    shop.proxy_config = br#"{"max_conns":2,"conn_wait_ms":60000}"#.to_vec();
    let port = free_port();
    let blog = app("blog", port, &format!("http://{}", quick.addr));
    let (h, proxy) = Harness::serve_with(vec![shop, blog], |o| o.connection_limit = limit);
    (h, proxy, SocketAddr::from(([127, 0, 0, 1], port)), slow)
}

/// Each of `sources` sends two requests in one write. The application has the first two of all, the
/// others queue for it, and new visitors of the other app are answered.
async fn queued_requests_do_not_hold_the_table(sources: Vec<String>) {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (_h, proxy, other, slow) = serve_slow_and_quick(sources.len()).await;
    let two = [get("/a"), get("/b")].concat();
    let mut held = Vec::new();
    for (i, source) in sources.iter().enumerate() {
        if i == 2 {
            settle().await;
        }
        let mut c = client_from(source, proxy).await;
        c.0.get_mut().write_all(&two).await.unwrap();
        held.push(c);
    }
    settle().await;
    assert_eq!(slow.count(), 2, "at the application");
    let mut visitors = Vec::new();
    for i in 0..20 {
        let mut visitor = client_from("127.0.0.3", other).await;
        answered(&mut visitor, &format!("visitor {i}")).await;
        visitors.push(visitor);
    }
    for c in &mut held[..2] {
        let reply = read_reply(&mut c.0)
            .await
            .expect("the request at the application");
        assert_eq!((reply.status, reply.text().as_str()), (200, "ok"));
    }
}

#[tokio::test]
async fn one_address_whose_requests_queue_does_not_keep_new_visitors_of_another_app_out() {
    queued_requests_do_not_hold_the_table(vec!["127.0.0.2".to_string(); 40]).await;
}

#[tokio::test]
async fn two_hundred_addresses_whose_requests_queue_do_not_keep_new_visitors_of_another_app_out() {
    let sources = (1..=200).map(|i| format!("127.1.0.{i}")).collect();
    queued_requests_do_not_hold_the_table(sources).await;
}

#[tokio::test]
async fn a_queued_post_that_is_ended_never_reaches_the_application() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (_h, proxy, other, slow) = serve_slow_and_quick(3).await;
    let mut busy = Vec::new();
    for _ in 0..2 {
        let mut c = client_from("127.0.0.4", proxy).await;
        c.0.get_mut().write_all(&get("/a")).await.unwrap();
        busy.push(c);
    }
    settle().await;
    let mut queued = client_from("127.0.0.2", proxy).await;
    let pay = post("/pay", "text/plain", b"amount=1");
    queued.0.get_mut().write_all(&pay).await.unwrap();
    settle().await;
    let mut visitor = client_from("127.0.0.3", other).await;
    answered(&mut visitor, "the visitor").await;
    assert!(read_reply(&mut queued.0).await.is_err(), "ended");
    for c in &mut busy {
        assert_eq!(read_reply(&mut c.0).await.expect("an answer").status, 200);
    }
    settle().await;
    assert_eq!(slow.count(), 2, "the application never saw the POST");
}

/// 20 addresses with 10 requests each, for an application that takes 8 at once and a second for
/// each. A new visitor waits for two rounds at most, not for the 200 requests before it.
#[tokio::test]
async fn many_requests_in_line_do_not_keep_new_visitors_of_the_same_app_waiting() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let slow = http_upstream_delayed("", b"ok", Duration::from_secs(1)).await;
    let mut shop = app("shop", free_port(), &format!("http://{}", slow.addr));
    shop.proxy_config = br#"{"max_conns":8,"conn_wait_ms":60000}"#.to_vec();
    let (_h, proxy) = Harness::serve_with(vec![shop], |_| {});
    let mut busy = Vec::new();
    for _ in 0..10 {
        for i in 1..=20 {
            let mut c = client_from(&format!("127.1.0.{i}"), proxy).await;
            c.0.get_mut().write_all(&get("/a")).await.unwrap();
            busy.push(c);
        }
    }
    settle().await;
    let mut visitors = Vec::new();
    for i in 3..6 {
        let mut c = client_from(&format!("127.0.0.{i}"), proxy).await;
        visitors.push(tokio::spawn(async move {
            let answer = answered(&mut c, "a new visitor");
            tokio::time::timeout(Duration::from_secs(5), answer)
                .await
                .expect("served before the line");
        }));
    }
    for visitor in visitors {
        visitor.await.expect("a visitor");
    }
}

/// 20 addresses, or a single one, ask for a slow page at once, more requests than the application
/// takes, and each request waits less long than one answer takes. Part of the connections is left for
/// new visitors.
#[tokio::test]
async fn slow_requests_sent_at_once_leave_connections_for_new_visitors() {
    let _alone = ONE_AT_A_TIME.lock().await;
    for (addresses, visitors) in [(20, 4), (1, 1)] {
        slow_requests_at_once(addresses, visitors).await;
    }
}

async fn slow_requests_at_once(addresses: usize, new: usize) {
    let slow = http_upstream_delayed("", b"ok", Duration::from_secs(3)).await;
    let mut shop = app("shop", free_port(), &format!("http://{}", slow.addr));
    shop.proxy_config = br#"{"max_conns":32,"conn_wait_ms":1000}"#.to_vec();
    let (_h, proxy) = Harness::serve_with(vec![shop], |_| {});
    let mut busy = Vec::new();
    for i in 0..60 {
        let source = format!("127.1.0.{}", i % addresses + 1);
        busy.push(client_from(&source, proxy).await);
    }
    // Each address holds a connection before the rest come: one that holds none yet may have a kept
    // one, and there are no more of those than visitors.
    let (first, rest) = busy.split_at_mut(addresses);
    for part in [first, rest] {
        for c in part {
            c.0.get_mut().write_all(&get("/a")).await.unwrap();
        }
        settle().await;
    }
    let mut visitors = Vec::new();
    for i in 3..3 + new {
        let mut c = client_from(&format!("127.0.0.{i}"), proxy).await;
        visitors.push(tokio::spawn(async move {
            answered(&mut c, "a new visitor").await;
        }));
    }
    for visitor in visitors {
        visitor.await.expect("a visitor");
    }
    let mut refused = 0;
    for c in &mut busy {
        let status = read_reply(&mut c.0).await.expect("an answer").status;
        refused += usize::from(status == 502);
    }
    assert!(
        refused > 0,
        "the requests past the connections waited in vain"
    );
}

/// An application that sends 6 MB in some 20 s for `/long`, 8 KiB at a time, and `ok` for the rest.
async fn trickling_upstream() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut head = vec![0; 4096];
                while let Ok(n @ 1..) = c.read(&mut head).await {
                    let long = head[..n].starts_with(b"GET /long");
                    let (len, step) = if long { (6 << 20, 64 << 10) } else { (2, 2) };
                    let start = format!("HTTP/1.1 200 OK\r\nContent-Length: {len}\r\n\r\n");
                    c.write_all(start.as_bytes()).await?;
                    for _ in 0..len / step {
                        c.write_all(&text(step)).await?;
                        if long {
                            tokio::time::sleep(Duration::from_millis(200)).await;
                        }
                    }
                }
                std::io::Result::Ok(())
            });
        }
    });
    address
}

/// Clients of many addresses that take nothing, or a little each second, of answers the application
/// is long at hold every connection to it. A visitor gets one within the 5 s it waits by default,
/// and one that takes 15 KB a second keeps its own.
#[tokio::test]
async fn slow_takers_of_long_answers_do_not_keep_every_connection_to_the_application() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let run = |files, little| tokio::spawn(slow_takers(files, little));
    let runs = [(true, false), (true, true), (false, false), (false, true)];
    for run in runs.map(|(files, little)| run(files, little)) {
        run.await.unwrap();
    }
}

async fn slow_takers(files: bool, little: bool) {
    let who = format!("files: {files}, a little: {little}");
    let up = trickling_upstream().await;
    let mut shop = app("shop", free_port(), &format!("http://{up}"));
    shop.proxy_config = br#"{"max_conns":16,"conn_wait_ms":5000}"#.to_vec();
    let dir = std::env::temp_dir().join(format!(
        "slow-takers-{}-{files}-{little}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let (_h, proxy) = Harness::serve_with(vec![shop], |o| {
        o.body_spool = files.then(|| BodySpool::new(dir.clone()));
    });
    let asks_long = async |source: &str| {
        let socket = socket();
        socket.set_recv_buffer_size(4096).unwrap();
        socket.bind(format!("{source}:0").parse().unwrap()).unwrap();
        let mut c = socket.connect(proxy).await.unwrap();
        c.write_all(&get("/long")).await.unwrap();
        c
    };
    let mut phone = asks_long("127.0.0.9").await;
    let phone = tokio::spawn(async move {
        let mut piece = vec![0; 1500];
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(9) {
            phone.read_exact(&mut piece).await?;
            tokio::time::sleep(Duration::from_millis(95)).await;
        }
        std::io::Result::Ok(())
    });
    let mut held = Vec::new();
    for i in 1..=20 {
        let mut c = asks_long(&format!("127.1.0.{i}")).await;
        held.push(tokio::spawn(async move {
            let mut piece = vec![0; 8 << 10];
            while little && c.read_exact(&mut piece).await.is_ok() {
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            std::future::pending::<()>().await;
            drop(c);
        }));
    }
    settle().await;
    let mut visitor = client_from("127.0.0.3", proxy).await;
    answered(&mut visitor, &who).await;
    // Only the phone's answer: one that nobody takes is not read ahead to the disk.
    let in_files = open_files_in(&dir);
    assert!(little || in_files <= 1, "{who}: {in_files} files");
    phone.await.unwrap().expect(&who);
    for c in held {
        c.abort();
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Connections from ever new addresses that never send a byte, for `long`: the table stays full, and
/// each is closed after 1.5 s, when its successors are there already.
async fn never_askers_from_new_addresses(proxy: SocketAddr, long: Duration) {
    let start = Instant::now();
    let mut open = VecDeque::new();
    let mut i = 0;
    while start.elapsed() < long {
        let source = format!("127.3.{}.{}", i / 250, i % 250 + 1);
        open.push_back((Instant::now(), from(&source, proxy).await));
        i += 1;
        while open
            .front()
            .is_some_and(|(at, _)| at.elapsed() > Duration::from_millis(1500))
        {
            open.pop_front();
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test]
async fn a_steady_upload_outlives_never_askers_from_ever_new_addresses() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (_h, proxy, up) = serve_big(60, None).await;
    let upload = text(24 * (16 << 10));
    let flood = async {
        // Its first window is over before the table is full.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        never_askers_from_new_addresses(proxy, Duration::from_secs(8)).await;
    };
    let (status, ()) = tokio::join!(upload_steadily(proxy, &upload), flood);
    assert_eq!(status, 200);
    let seen = up.seen.lock().unwrap();
    assert!(seen[0].body == upload, "the upload arrived changed");
}

#[tokio::test]
async fn a_steady_slow_download_outlives_never_askers_from_ever_new_addresses() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (_h, proxy, _up) = serve_big(60, None).await;
    let taking = async {
        let mut c = BufReader::new(asks_big("127.0.0.5", proxy, 64 << 10).await);
        read_head(&mut c).await.unwrap().expect("an answer");
        let mut got = vec![0; BIG];
        // 30 KiB a second for 12 s, then the rest as it comes.
        let (slowly, rest) = got.split_at_mut(12 * (30 << 10));
        for piece in slowly.chunks_mut(3 << 10) {
            c.read_exact(piece).await.expect("the download");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        c.read_exact(rest).await.expect("the rest of it");
        got
    };
    let flood = async {
        tokio::time::sleep(Duration::from_secs(3)).await;
        never_askers_from_new_addresses(proxy, Duration::from_secs(8)).await;
    };
    let (got, ()) = tokio::join!(taking, flood);
    assert!(got == text(BIG), "the download arrived changed");
}
