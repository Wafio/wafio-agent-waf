//! WebSocket messages that never end do not fill the memory, and ordinary ones pass meanwhile. The
//! heap of the whole test process is counted, so this binary holds one test and its clients and
//! upstream keep no long message.

mod common;
#[path = "common/heap.rs"]
mod heap;

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use heap::{LIVE, PEAK};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use wafio_agent_io::ws_frame::WsConnection;

const MIB: usize = 1 << 20;
const LONG: usize = 1_000_000;
/// More than the memory has room for, and fewer than the 192 WebSockets that 1,024 open files allow.
const CLIENTS: usize = 150;

static PICTURE: [u8; LONG] = [0xff; LONG];

/// The upstream pauses for 7 s in the middle of what it sends.
static SLOW: AtomicBool = AtomicBool::new(true);

/// An upstream that sends every message back and notes its length. `picture` gets [`PICTURE`].
async fn upstream() -> (SocketAddr, Arc<Mutex<Vec<usize>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let got: Arc<Mutex<Vec<usize>>> = Arc::default();
    let all = got.clone();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let got = all.clone();
            let (own, pipe) = tokio::io::duplex(64 << 10);
            tokio::spawn(async move {
                let (mut from_proxy, mut to_proxy) = s.into_split();
                let (mut from_app, mut to_app) = tokio::io::split(pipe);
                let answers = async {
                    let (mut sent, mut part) = (0, vec![0; 64 << 10]);
                    while let Ok(n @ 1..) = from_app.read(&mut part).await {
                        if SLOW.load(SeqCst) && (sent < LONG / 2) != (sent + n < LONG / 2) {
                            tokio::time::sleep(Duration::from_secs(7)).await;
                        }
                        sent += n;
                        if to_proxy.write_all(&part[..n]).await.is_err() {
                            break;
                        }
                    }
                };
                tokio::select! {
                    _ = answers => {}
                    _ = tokio::io::copy(&mut from_proxy, &mut to_app) => {}
                }
            });
            tokio::spawn(async move {
                let Ok(c) = WsConnection::server(Box::new(own)).await else {
                    return;
                };
                while let Ok((kind, message)) = c.next_data_message().await {
                    got.lock().unwrap().push(message.len());
                    let message = if message == b"picture" {
                        PICTURE.to_vec()
                    } else {
                        message
                    };
                    let kind = if message.len() == LONG { 2 } else { kind };
                    if c.send_data_message(kind, &message).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (addr, got)
}

async fn session(proxy: SocketAddr, client: &str) -> WsConnection {
    let s = TcpStream::connect(proxy).await.unwrap();
    let from = [("X-Forwarded-For".to_string(), client.to_string())];
    WsConnection::client(Box::new(s), "app.test", "/ws", &from)
        .await
        .map(|(c, _)| c)
        .map_err(|(e, _)| e)
        .unwrap()
}

/// A connection after its handshake, to write frames of its own on.
async fn raw(proxy: SocketAddr, client: &str) -> TcpStream {
    let mut s = TcpStream::connect(proxy).await.unwrap();
    let head = format!(
        "GET /ws HTTP/1.1\r\nHost: app.test\r\nX-Forwarded-For: {client}\r\nConnection: Upgrade\r\n\
         Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    s.write_all(head.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    while !answer.ends_with(b"\r\n\r\n") {
        answer.push(s.read_u8().await.unwrap());
    }
    assert!(
        answer.starts_with(b"HTTP/1.1 101"),
        "{client}: {}",
        String::from_utf8_lossy(&answer)
    );
    s
}

/// The head of a frame whose mask is zero.
fn head(first: u8, len: usize) -> Vec<u8> {
    let mut h = vec![first, 0xff];
    h.extend_from_slice(&(len as u64).to_be_bytes());
    h.extend_from_slice(&[0; 4]);
    h
}

async fn echoes(c: &WsConnection, kind: u8, message: &[u8]) -> bool {
    c.send_data_message(kind, message).await.is_ok()
        && matches!(
            tokio::time::timeout(Duration::from_secs(20), c.next_data_message()).await,
            Ok(Ok((k, m))) if k == kind && m == message
        )
}

/// The code of the close frame that a connection of [`raw`] ends with.
async fn close_code(s: &mut TcpStream, within: Duration) -> Option<u16> {
    let mut frame = [0; 4];
    let read = tokio::time::timeout(within, s.read_exact(&mut frame)).await;
    (read.is_ok_and(|r| r.is_ok()) && frame[0] == 0x88)
        .then(|| u16::from_be_bytes([frame[2], frame[3]]))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn messages_that_never_end_do_not_fill_the_memory() {
    let (up, got) = upstream().await;
    let mut app = app("ws", free_port(), &format!("http://{up}"));
    app.proxy_config = br#"{"trust_forwarded":true,"trusted_proxies":["127.0.0.1"]}"#.to_vec();
    let (_h, proxy) = Harness::serve(vec![app]);
    let chat = session(proxy, "9.9.9.9").await;
    assert!(echoes(&chat, 2, &PICTURE).await, "a long message passes");

    // The application sends a long message to more clients than fit, slowly, and they take a few
    // seconds each.
    let readers: Vec<_> = (0..120)
        .map(|i| {
            tokio::spawn(async move {
                let mut s = raw(proxy, &format!("20.9.0.{i}")).await;
                let mut ask = vec![0x81, 0x87, 0, 0, 0, 0];
                ask.extend_from_slice(b"picture");
                s.write_all(&ask).await.unwrap();
                let mut head = [0; 10];
                s.read_exact(&mut head).await.is_ok() && head[0] == 0x82 && {
                    let mut left = LONG;
                    let mut part = vec![0; 100_000];
                    while left > 0 {
                        let Ok(n @ 1..) = s.read(&mut part).await else {
                            break;
                        };
                        left -= n;
                        tokio::time::sleep(Duration::from_millis(n as u64 / 300)).await;
                    }
                    left == 0
                }
            })
        })
        .collect();
    let mut whole = 0;
    for r in readers {
        whole += usize::from(r.await.unwrap());
    }
    assert_eq!(whole, 120, "all get the long message");
    SLOW.store(false, SeqCst);

    // One frame that lacks its last byte, and a message in parts without the last one.
    for in_parts in [false, true] {
        got.lock().unwrap().clear();
        let idle = LIVE.load(SeqCst);
        PEAK.store(idle, SeqCst);
        let attack: Vec<_> = (0..CLIENTS)
            .map(|i| {
                tokio::spawn(async move {
                    let mut s = raw(proxy, &format!("20.0.{}.{}", i / 250, i % 250)).await;
                    if in_parts {
                        for (n, part) in PICTURE.chunks(10_000).enumerate() {
                            let first = if n == 0 { 0x02 } else { 0x00 };
                            if s.write_all(&head(first, part.len())).await.is_err()
                                || s.write_all(part).await.is_err()
                            {
                                break;
                            }
                        }
                    } else if s.write_all(&head(0x82, LONG + 1)).await.is_ok() {
                        let _ = s.write_all(&PICTURE).await;
                    }
                    close_code(&mut s, Duration::from_secs(12)).await;
                })
            })
            .collect();
        for n in 0..40 {
            assert!(echoes(&chat, 1, b"hello").await, "message {n}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        for a in attack {
            a.await.unwrap();
        }
        let peak = (PEAK.load(SeqCst) - idle) / MIB;
        assert!(peak < 110, "peak {peak} MiB, in parts: {in_parts}");
        assert!(got.lock().unwrap().iter().all(|len| *len == 5));
        settle().await;
        assert!(echoes(&chat, 2, &PICTURE).await, "the room is free again");
    }

    // One address holds what it gets and sends a byte now and then. Its own next message passes.
    let mut slow = Vec::new();
    for _ in 0..40 {
        let mut s = raw(proxy, "9.9.9.9").await;
        s.write_all(&head(0x82, LONG + 1)).await.unwrap();
        s.write_all(&PICTURE[..LONG - 100]).await.unwrap();
        slow.push(tokio::spawn(async move {
            while s.write_all(&[0]).await.is_ok() {
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
        }));
    }
    assert!(
        echoes(&session(proxy, "8.8.8.8").await, 2, &PICTURE).await,
        "another address has room"
    );
    tokio::time::sleep(Duration::from_secs(8)).await;
    assert!(echoes(&chat, 2, &PICTURE).await, "so has the same one");
    for s in slow {
        s.abort();
    }

    // A compressed frame is an error: no side offers compression.
    let mut s = raw(proxy, "9.9.9.9").await;
    s.write_all(&head(0xc1, 5)).await.unwrap();
    s.write_all(b"hello").await.unwrap();
    assert_eq!(close_code(&mut s, Duration::from_secs(2)).await, Some(1002));
    let mut s = raw(proxy, "9.9.9.9").await;
    s.write_all(&head(0x82, 2 * MIB)).await.unwrap();
    assert_eq!(close_code(&mut s, Duration::from_secs(2)).await, Some(1009));
}
