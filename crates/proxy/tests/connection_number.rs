//! A change of the connection limit while the agent serves, and what it reports.

mod common;

use std::net::SocketAddr;
use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, BufReader};
use tokio::net::{TcpSocket, TcpStream};

async fn from(source: &str, proxy: SocketAddr) -> TcpStream {
    let socket = TcpSocket::new_v4().unwrap();
    socket.bind(format!("{source}:0").parse().unwrap()).unwrap();
    socket.connect(proxy).await.unwrap()
}

/// A proxy with `limit` in front of an application that takes a second for each answer.
async fn slow(limit: usize) -> (Harness, SocketAddr, TestUpstream) {
    let up = http_upstream_delayed("", b"ok", Duration::from_secs(1)).await;
    let site = app("shop", free_port(), &format!("http://{}", up.addr));
    let (h, proxy) = Harness::serve_with(vec![site], |o| o.connection_limit = limit);
    (h, proxy, up)
}

/// A request on a connection of its own, waiting at the application when this returns.
async fn being_served(
    proxy: SocketAddr,
    up: &TestUpstream,
) -> tokio::task::JoinHandle<std::io::Result<ReplyParts>> {
    let before = up.count();
    let mut client = Client::connect(proxy).await.unwrap();
    let answer = tokio::spawn(async move { client.send(&get("/")).await });
    while up.count() == before {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    answer
}

/// How many of `held` the agent has closed.
async fn closed(held: &mut [TcpStream]) -> usize {
    settle().await;
    let mut closed = 0;
    for c in held {
        let read = tokio::time::timeout(Duration::from_millis(20), c.read(&mut [0u8; 1])).await;
        closed += usize::from(matches!(read, Ok(Ok(0) | Err(_))));
    }
    closed
}

#[tokio::test]
async fn a_lower_number_ends_waiting_connections_and_not_the_answer_that_is_being_sent() {
    let (h, proxy, up) = slow(100).await;
    let answer = being_served(proxy, &up).await;
    let mut held = Vec::new();
    for _ in 0..5 {
        held.push(from("127.0.0.2", proxy).await);
    }
    settle().await;
    h.proxy.set_connection_limit(Some(3));
    assert_eq!(closed(&mut held).await, 0, "the change closes nothing");

    let mut visitor = Client(BufReader::new(from("127.0.0.3", proxy).await));
    let second = tokio::spawn(async move { visitor.send(&get("/")).await });
    assert_eq!(closed(&mut held).await, 2, "two for one new connection");
    assert_eq!(second.await.unwrap().unwrap().status, 200);
    assert_eq!(answer.await.unwrap().unwrap().status, 200);
    let report = h.proxy.connection_report();
    assert_eq!(
        (report.limit, report.automatic, report.closed_total),
        (3, 100, 2)
    );
    assert!(report.full_at > 0);
}

#[tokio::test]
async fn with_nothing_waiting_a_new_connection_is_refused_and_automatic_comes_back() {
    let (h, proxy, up) = slow(100).await;
    let answer = being_served(proxy, &up).await;
    h.proxy.set_connection_limit(Some(1));
    // The refusal comes without a request.
    let mut refused = TcpStream::connect(proxy).await.unwrap();
    let mut text = String::new();
    let read = refused.read_to_string(&mut text);
    let done = tokio::time::timeout(Duration::from_secs(5), read).await;
    done.expect("closed").unwrap();
    assert!(text.starts_with("HTTP/1.1 503"), "{text}");
    assert_eq!(h.proxy.connection_report().closed_total, 1);
    h.proxy.set_connection_limit(None);
    assert_eq!(h.proxy.connection_report().limit, 100);
    assert_eq!(one(proxy, &get("/")).await.status, 200);
    assert_eq!(answer.await.unwrap().unwrap().status, 200);
}

/// The bytes of an answer that wait in the kernel, unsent, for one client.
#[derive(Clone, Copy)]
struct UnsentLimit;
#[allow(unsafe_code)]
mod unsent_limit {
    use nix::libc::{self, IPPROTO_TCP, TCP_NOTSENT_LOWAT};
    use nix::sys::socket::sockopt::GetStruct;

    use super::UnsentLimit;

    nix::getsockopt_impl!(
        UnsentLimit,
        IPPROTO_TCP,
        TCP_NOTSENT_LOWAT,
        u32,
        GetStruct<u32>
    );
}

/// After a reload the sockets are those that an earlier agent opened, maybe one without the limit.
#[tokio::test]
async fn a_socket_of_the_agent_before_gets_the_unsent_limit() {
    let handed_over = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    handed_over.set_nonblocking(true).unwrap();
    let (address, same) = (
        handed_over.local_addr().unwrap(),
        handed_over.try_clone().unwrap(),
    );
    let site = app("shop", address.port(), "http://127.0.0.1:1");
    let (_h, _) = Harness::serve_with(vec![site], |o| {
        o.inherited = [(address.to_string(), handed_over)].into();
    });
    let limit = nix::sys::socket::getsockopt(&same, UnsentLimit).unwrap();
    assert_eq!(limit, 32 << 10);
}
