//! Frame connection tests, plus the connection behaviours the relay relies on.

use std::sync::Arc;

use super::*;

/// An in-memory client/server pair after a real handshake.
async fn connected_pair() -> (Arc<WsConnection>, Arc<WsConnection>) {
    let (nc, ns) = tokio::io::duplex(1 << 20);
    let client =
        tokio::spawn(
            async move { WsConnection::client(Box::new(nc), "pipe.test", "/", &[]).await },
        );
    let server = WsConnection::server(Box::new(ns))
        .await
        .expect("server handshake");
    let (client, sub) = client
        .await
        .unwrap()
        .map_err(|(e, _)| e)
        .expect("client handshake");
    assert_eq!(sub, "");
    (Arc::new(client), Arc::new(server))
}

#[tokio::test]
async fn client_text_to_server() {
    let (client, server) = connected_pair().await;
    client.send_data_message(OP_TEXT, b"hello").await.unwrap();
    assert_eq!(
        server.next_data_message().await.unwrap(),
        (OP_TEXT, b"hello".to_vec())
    );
}

#[tokio::test]
async fn server_binary_to_client_and_large() {
    let (client, server) = connected_pair().await;
    server
        .send_data_message(OP_BINARY, &[1, 2, 3])
        .await
        .unwrap();
    assert_eq!(
        client.next_data_message().await.unwrap(),
        (OP_BINARY, vec![1, 2, 3])
    );
    let big: Vec<u8> = (0..200_000u32).map(|i| i as u8).collect();
    client.send_data_message(OP_BINARY, &big).await.unwrap();
    assert_eq!(server.next_data_message().await.unwrap().1, big);
    server
        .send_data_message(OP_TEXT, &big[..300])
        .await
        .unwrap();
    assert_eq!(
        client.next_data_message().await.unwrap().1,
        big[..300].to_vec()
    );
}

/// Writes raw frames as a client would (masked).
fn client_frame(fin: bool, op: u8, payload: &[u8]) -> Vec<u8> {
    let key = [1u8, 2, 3, 4];
    let mut f = vec![if fin { 0x80 | op } else { op }, 0x80 | payload.len() as u8];
    f.extend_from_slice(&key);
    f.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i & 3]));
    f
}

async fn raw_server() -> (tokio::io::DuplexStream, Arc<WsConnection>) {
    let (nc, ns) = tokio::io::duplex(1 << 16);
    (
        nc,
        Arc::new(WsConnection::new(Box::new(ns), true, Vec::new())),
    )
}

#[tokio::test]
async fn fragmented_message_assembled_with_ping_between() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut nc, server) = raw_server().await;
    let mut raw = client_frame(false, OP_TEXT, b"frag");
    raw.extend(client_frame(true, OP_PING, b"p"));
    raw.extend(client_frame(false, OP_CONTINUATION, b"ment"));
    raw.extend(client_frame(true, OP_CONTINUATION, b"ed"));
    nc.write_all(&raw).await.unwrap();
    assert_eq!(
        server.next_data_message().await.unwrap(),
        (OP_TEXT, b"fragmented".to_vec())
    );
    let mut pong = [0u8; 3];
    nc.read_exact(&mut pong).await.unwrap();
    assert_eq!(pong, [0x80 | OP_PONG, 1, b'p']);
}

/// The ping handler ignores a pong that cannot be written within the reply timeout
/// (a data write to a slow peer holds the writer); the read goes on ("hi" after 1 s).
#[tokio::test]
async fn ping_while_writer_busy_keeps_reading() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut nc, server) = raw_server().await;
    let big = vec![7u8; 1 << 20];
    let s = server.clone();
    let b = big.clone();
    let writer = tokio::spawn(async move { s.send_data_message(OP_BINARY, &b).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let mut raw = client_frame(true, OP_PING, b"p");
    raw.extend(client_frame(true, OP_TEXT, b"hi"));
    nc.write_all(&raw).await.unwrap();
    let start = Instant::now();
    assert_eq!(
        server.next_data_message().await.unwrap(),
        (OP_TEXT, b"hi".to_vec())
    );
    assert!(start.elapsed() >= REPLY_WRITE_TIMEOUT - Duration::from_millis(100));
    // the pong timed out waiting for the writer: not sticky, no frame written
    let mut got = vec![0u8; 10 + big.len()];
    nc.read_exact(&mut got).await.unwrap();
    assert_eq!(
        got[..10],
        [0x80 | OP_BINARY, 127, 0, 0, 0, 0, 0, 0x10, 0, 0]
    );
    assert_eq!(got[10..], big[..]);
    writer.await.unwrap().unwrap();
    server.send_data_message(OP_TEXT, b"ok").await.unwrap();
    let mut ok = [0u8; 4];
    nc.read_exact(&mut ok).await.unwrap();
    assert_eq!(ok, [0x80 | OP_TEXT, 2, b'o', b'k']);
}

/// A pong that took the writer but timed out mid-write is sticky,
/// so no later frame follows a torn one; the read still goes on.
#[tokio::test]
async fn pong_write_timeout_is_sticky_for_writes() {
    use tokio::io::AsyncWriteExt;
    let (mut nc, server) = raw_server().await;
    server
        .send_data_message(OP_BINARY, &vec![0u8; (1 << 16) - 4])
        .await
        .unwrap(); // fills the pipe exactly
    let mut raw = client_frame(true, OP_PING, b"p");
    raw.extend(client_frame(true, OP_TEXT, b"hi"));
    nc.write_all(&raw).await.unwrap();
    assert_eq!(
        server.next_data_message().await.unwrap(),
        (OP_TEXT, b"hi".to_vec())
    );
    assert_eq!(
        server.send_data_message(OP_TEXT, b"x").await.unwrap_err(),
        WsError::Timeout
    );
}

/// A stream half whose writes fail.
struct Unwritable;
impl tokio::io::AsyncWrite for Unwritable {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        _: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::task::Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into()))
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

/// A pong write I/O error does not end the read either; it stays the write side's sticky error.
#[tokio::test]
async fn pong_io_error_keeps_reading() {
    let mut raw = client_frame(true, OP_PING, b"p");
    raw.extend(client_frame(true, OP_TEXT, b"hi"));
    let server = WsConnection::new(
        Box::new(tokio::io::join(std::io::Cursor::new(raw), Unwritable)),
        true,
        Vec::new(),
    );
    assert_eq!(
        server.next_data_message().await.unwrap(),
        (OP_TEXT, b"hi".to_vec())
    );
    assert!(server.send_data_message(OP_TEXT, b"x").await.is_err());
}

/// A write whose caller gives up part way leaves a torn frame on the wire, so nothing follows
/// it: not a data frame, not the close frame of a relay that ends the session.
#[tokio::test]
async fn a_write_dropped_part_way_lets_no_frame_follow() {
    use tokio::io::AsyncReadExt;
    let (mut nc, server) = raw_server().await;
    // The pipe holds 64 KiB, so the 1 MiB frame stops part way and the caller drops it.
    let big = vec![7u8; 1 << 20];
    assert!(
        tokio::time::timeout(
            Duration::from_millis(50),
            server.send_data_message(OP_BINARY, &big)
        )
        .await
        .is_err()
    );
    let mut torn = vec![0u8; 1 << 16];
    nc.read_exact(&mut torn).await.unwrap();
    assert_eq!(torn[..2], [0x80 | OP_BINARY, 127]);
    assert_eq!(
        server
            .send_close(WS_CLOSE_GOING_AWAY, "Maintenance")
            .await
            .unwrap_err(),
        WsError::Closed
    );
    assert_eq!(
        server.send_data_message(OP_TEXT, b"x").await.unwrap_err(),
        WsError::Closed
    );
    let mut more = [0u8; 1];
    assert!(
        tokio::time::timeout(Duration::from_millis(50), nc.read(&mut more))
            .await
            .is_err(),
        "nothing was written after the torn frame"
    );
}

/// The same for a control frame that an outer timeout drops.
#[tokio::test]
async fn a_close_frame_dropped_part_way_lets_no_frame_follow() {
    use tokio::io::AsyncReadExt;
    let (mut nc, server) = raw_server().await;
    server
        .send_data_message(OP_BINARY, &vec![0u8; (1 << 16) - 4])
        .await
        .unwrap(); // fills the pipe exactly
    assert!(
        tokio::time::timeout(
            Duration::from_millis(50),
            server.send_close(WS_CLOSE_GOING_AWAY, "Maintenance")
        )
        .await
        .is_err()
    );
    let mut full = vec![0u8; 1 << 16];
    nc.read_exact(&mut full).await.unwrap();
    assert!(
        server.send_data_message(OP_TEXT, b"x").await.is_err(),
        "no frame after a close frame that may be torn"
    );
    let mut more = [0u8; 1];
    assert!(
        tokio::time::timeout(Duration::from_millis(50), nc.read(&mut more))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn close_surfaces_as_typed_error() {
    let (client, server) = connected_pair().await;
    server
        .send_close(WS_CLOSE_POLICY_VIOLATION, "policy violation")
        .await
        .unwrap();
    assert_eq!(
        client.next_data_message().await.unwrap_err(),
        WsError::Close {
            code: 1008,
            text: "policy violation".into()
        }
    );
    // the client answered with a close frame of its own
    assert_eq!(
        server.next_data_message().await.unwrap_err(),
        WsError::Close {
            code: 1008,
            text: String::new()
        }
    );
    // later writes fail: a close was sent
    assert_eq!(
        server.send_data_message(OP_TEXT, b"x").await.unwrap_err(),
        WsError::CloseSent
    );
}

#[tokio::test]
async fn peer_disconnect_is_abnormal_closure() {
    let (nc, server) = raw_server().await;
    drop(nc);
    assert_eq!(
        server.next_data_message().await.unwrap_err(),
        WsError::Close {
            code: 1006,
            text: "unexpected EOF".into()
        }
    );
    // sticky
    assert!(server.next_data_message().await.is_err());
}

#[tokio::test]
async fn write_deadline_enforced() {
    let (client, _server) = connected_pair().await;
    client.set_write_expiry(Some(Instant::now() - Duration::from_secs(1)));
    assert_eq!(
        client.send_data_message(OP_TEXT, b"x").await.unwrap_err(),
        WsError::Timeout
    );
}

#[tokio::test]
async fn read_deadline_wakes_reader() {
    let (_client, server) = connected_pair().await;
    let s = server.clone();
    let t = tokio::spawn(async move { s.next_data_message().await });
    tokio::time::sleep(Duration::from_millis(20)).await;
    server.set_read_expiry(Some(Instant::now()));
    assert_eq!(
        tokio::time::timeout(Duration::from_secs(2), t)
            .await
            .unwrap()
            .unwrap()
            .unwrap_err(),
        WsError::Timeout
    );
}

#[tokio::test]
async fn write_close_after_close_is_safe() {
    let (client, _server) = connected_pair().await;
    client.close().await;
    client.close().await;
    assert_eq!(
        client
            .send_close(WS_CLOSE_NORMAL_CLOSURE, "done")
            .await
            .unwrap_err(),
        WsError::Closed
    );
}

#[tokio::test]
async fn read_limit_closes_1009() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut nc, server) = raw_server().await;
    server.set_max_message_bytes(4);
    nc.write_all(&client_frame(true, OP_BINARY, b"too long"))
        .await
        .unwrap();
    assert_eq!(
        server.next_data_message().await.unwrap_err(),
        WsError::ReadLimit
    );
    let mut close = [0u8; 4];
    nc.read_exact(&mut close).await.unwrap();
    assert_eq!(close, [0x80 | OP_CLOSE, 2, 0x03, 0xf1]);
}

#[tokio::test]
async fn protocol_errors_close_1002() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for (raw, msg) in [
        (vec![0x81, 0x01, b'x'], "bad MASK"),
        (
            client_frame(true, OP_CONTINUATION, b"x"),
            "continuation after FIN",
        ),
        (client_frame(true, 3, b""), "bad opcode 3"),
        (client_frame(false, OP_PING, b""), "FIN not set on control"),
        (
            client_frame(true, OP_CLOSE, &[0x03, 0xed]),
            "bad close code 1005",
        ),
        (
            {
                let mut f = client_frame(true, OP_TEXT, b"");
                f[0] |= 0x40;
                f
            },
            "RSV1 set",
        ),
    ] {
        let (mut nc, server) = raw_server().await;
        nc.write_all(&raw).await.unwrap();
        assert_eq!(
            server.next_data_message().await.unwrap_err(),
            WsError::Protocol(msg.into()),
            "{msg}"
        );
        let mut head = [0u8; 4];
        nc.read_exact(&mut head).await.unwrap();
        assert_eq!(
            (head[0], head[2], head[3]),
            (0x80 | OP_CLOSE, 0x03, 0xea),
            "{msg}"
        );
    }
}

#[tokio::test]
async fn server_from_request_validates_and_echoes_subprotocol() {
    use tokio::io::AsyncReadExt;
    let req = |key: &str, version: &str| WsRequestHead {
        method: "GET".into(),
        request_target: "/chat".into(),
        headers: vec![
            ("Connection".into(), "keep-alive, Upgrade".into()),
            ("Upgrade".into(), "WebSocket".into()),
            ("Sec-WebSocket-Version".into(), version.into()),
            ("Sec-WebSocket-Key".into(), key.into()),
        ],
    };
    let (mut nc, ns) = tokio::io::duplex(4096);
    WsConnection::server_from_request(Box::new(ns), &req("dGhlIHNhbXBsZSBub25jZQ==", "13"), "chat")
        .await
        .unwrap();
    let mut buf = vec![0u8; 512];
    let n = nc.read(&mut buf).await.unwrap();
    let resp = String::from_utf8_lossy(&buf[..n]).into_owned();
    assert!(
        resp.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
        "{resp}"
    );
    assert!(
        resp.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"),
        "{resp}"
    );
    assert!(resp.contains("Sec-WebSocket-Protocol: chat\r\n"), "{resp}");
    for (key, version) in [("short", "13"), ("dGhlIHNhbXBsZSBub25jZQ==", "8")] {
        let (_nc, ns) = tokio::io::duplex(4096);
        assert!(
            WsConnection::server_from_request(Box::new(ns), &req(key, version), "")
                .await
                .is_err()
        );
    }
}

#[tokio::test]
async fn client_handshake_rejects_bad_accept() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (nc, mut ns) = tokio::io::duplex(4096);
    let t = tokio::spawn(async move { WsConnection::client(Box::new(nc), "h", "/", &[]).await });
    let mut buf = vec![0u8; 1024];
    let _ = ns.read(&mut buf).await.unwrap();
    ns.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: nope\r\nSec-WebSocket-Protocol: v2\r\n\r\n").await.unwrap();
    let (err, sub) = t.await.unwrap().err().unwrap();
    assert_eq!(
        (err, sub.as_str()),
        (WsError::Handshake("websocket: bad handshake".into()), "v2")
    );
}

/// The handshake adds the agent's own `User-Agent` when its headers carry
/// none, writes the first one given and none for an empty value.
#[tokio::test]
async fn client_handshake_default_user_agent() {
    use tokio::io::AsyncReadExt;
    let head = |headers: Vec<(String, String)>| async move {
        let (nc, mut ns) = tokio::io::duplex(4096);
        tokio::spawn(async move { WsConnection::client(Box::new(nc), "h", "/", &headers).await });
        let mut buf = vec![0u8; 2048];
        let n = ns.read(&mut buf).await.unwrap();
        String::from_utf8(buf[..n].to_vec()).unwrap()
    };
    let h = |k: &str, v: &str| (k.to_string(), v.to_string());
    let req = head(vec![]).await;
    assert_eq!(req.matches("User-Agent: ").count(), 1, "{req}");
    assert!(
        req.contains(&format!("User-Agent: {}\r\n", crate::user_agent())),
        "{req}"
    );
    let req = head(vec![h("User-Agent", "ua/1")]).await;
    assert!(
        req.contains("User-Agent: ua/1\r\n") && !req.contains("wafio-waf-agent/"),
        "{req}"
    );
    let req = head(vec![h("User-Agent", "")]).await;
    assert!(!req.contains("User-Agent"), "{req}");
}

#[test]
fn close_codes_and_format() {
    assert_eq!(
        (WS_CLOSE_POLICY_VIOLATION, WS_CLOSE_MESSAGE_TOO_BIG),
        (1008, 1009)
    );
    assert!(encode_close_payload(1005, "x").is_empty());
    assert_eq!(
        encode_close_payload(1000, "ok"),
        vec![0x03, 0xe8, b'o', b'k']
    );
    assert!(
        is_acceptable_close_code(1000)
            && is_acceptable_close_code(4999)
            && is_acceptable_close_code(1014)
    );
    assert!(
        !is_acceptable_close_code(1004)
            && !is_acceptable_close_code(1006)
            && !is_acceptable_close_code(1015)
            && !is_acceptable_close_code(2999)
    );
}

/// A masked client frame with an explicit length header (126 or 127 take the extended forms).
fn client_frame_long(op: u8, payload: &[u8], wide: bool) -> Vec<u8> {
    let key = [9u8, 8, 7, 6];
    let mut f = vec![0x80 | op];
    if wide {
        f.push(0x80 | 127);
        f.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    } else {
        f.push(0x80 | 126);
        f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    f.extend_from_slice(&key);
    f.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i & 3]));
    f
}

#[tokio::test]
async fn extended_length_headers_carry_the_payload() {
    use tokio::io::AsyncWriteExt;
    let (mut nc, server) = raw_server().await;
    let medium = vec![b'm'; 300];
    let large: Vec<u8> = (0..5_000u32).map(|i| (i % 251) as u8).collect();
    nc.write_all(&client_frame_long(OP_TEXT, &medium, false))
        .await
        .unwrap();
    nc.write_all(&client_frame_long(OP_BINARY, &large, true))
        .await
        .unwrap();
    assert_eq!(server.next_data_message().await.unwrap(), (OP_TEXT, medium));
    assert_eq!(
        server.next_data_message().await.unwrap(),
        (OP_BINARY, large)
    );
}

#[tokio::test]
async fn a_length_past_i64_is_a_read_limit_error_without_a_close_frame() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut nc, server) = raw_server().await;
    let mut raw = vec![0x80 | OP_BINARY, 0x80 | 127];
    raw.extend_from_slice(&(1u64 << 63).to_be_bytes());
    raw.extend_from_slice(&[1, 2, 3, 4]);
    nc.write_all(&raw).await.unwrap();
    assert_eq!(
        server.next_data_message().await.unwrap_err(),
        WsError::ReadLimit
    );
    drop(server);
    let mut rest = Vec::new();
    nc.read_to_end(&mut rest).await.unwrap();
    assert!(rest.is_empty(), "{rest:?}");
}

#[tokio::test]
async fn a_read_limit_counts_every_fragment_of_one_message() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut nc, server) = raw_server().await;
    server.set_max_message_bytes(8);
    let mut raw = client_frame(false, OP_TEXT, b"12345");
    raw.extend(client_frame(true, OP_CONTINUATION, b"6789"));
    nc.write_all(&raw).await.unwrap();
    assert_eq!(
        server.next_data_message().await.unwrap_err(),
        WsError::ReadLimit
    );
    let mut close = [0u8; 4];
    nc.read_exact(&mut close).await.unwrap();
    assert_eq!(close, [0x80 | OP_CLOSE, 2, 0x03, 0xf1]);
    // The same two fragments pass under a limit that fits them.
    let (mut nc, server) = raw_server().await;
    server.set_max_message_bytes(9);
    nc.write_all(&raw).await.unwrap();
    assert_eq!(
        server.next_data_message().await.unwrap(),
        (OP_TEXT, b"123456789".to_vec())
    );
}

#[tokio::test]
async fn header_faults_are_joined_in_one_close_reason() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut nc, server) = raw_server().await;
    // RSV2 set, opcode 3, not masked.
    nc.write_all(&[0x80 | 0x20 | 3, 0]).await.unwrap();
    let want = "RSV2 set, bad opcode 3, bad MASK";
    assert_eq!(
        server.next_data_message().await.unwrap_err(),
        WsError::Protocol(want.into())
    );
    let mut head = vec![0u8; 4 + want.len()];
    nc.read_exact(&mut head).await.unwrap();
    assert_eq!(
        &head[..4],
        &[0x80 | OP_CLOSE, (2 + want.len()) as u8, 0x03, 0xea]
    );
    assert_eq!(&head[4..], want.as_bytes());
}

#[tokio::test]
async fn frame_header_rules_by_opcode() {
    use tokio::io::AsyncWriteExt;
    let mut long_ping = vec![0x80 | OP_PING, 0x80 | 126, 0, 126, 1, 2, 3, 4];
    long_ping.extend(vec![0u8; 126]);
    let two_texts = {
        let mut raw = client_frame(false, OP_TEXT, b"a");
        raw.extend(client_frame(true, OP_TEXT, b"b"));
        raw
    };
    for (raw, msg) in [
        (long_ping, "len > 125 for control"),
        (two_texts, "data before FIN"),
        (
            {
                let mut f = client_frame(true, OP_BINARY, b"");
                f[0] |= 0x30;
                f
            },
            "RSV2 set, RSV3 set",
        ),
        (
            {
                let mut f = client_frame(false, OP_CLOSE, &[0u8; 1]);
                f[1] = 0x80 | 126;
                f.splice(2..2, [0, 126]);
                f.extend(vec![0u8; 125]);
                f
            },
            "len > 125 for control, FIN not set on control",
        ),
    ] {
        let (mut nc, server) = raw_server().await;
        nc.write_all(&raw).await.unwrap();
        assert_eq!(
            server.next_data_message().await.unwrap_err(),
            WsError::Protocol(msg.into()),
            "{msg}"
        );
    }
}

#[tokio::test]
async fn close_frame_payloads() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    for (payload, want) in [
        (
            &b""[..],
            WsError::Close {
                code: 1005,
                text: String::new(),
            },
        ),
        (
            &b"\x03\xe9going"[..],
            WsError::Close {
                code: 1001,
                text: "going".into(),
            },
        ),
        (
            &b"\x03"[..],
            WsError::Close {
                code: 1005,
                text: String::new(),
            },
        ),
        (
            &b"\x03\xe8\xff"[..],
            WsError::Protocol("invalid utf8 payload in close frame".into()),
        ),
        (
            &b"\x03\xed"[..],
            WsError::Protocol("bad close code 1005".into()),
        ),
    ] {
        let (mut nc, server) = raw_server().await;
        nc.write_all(&client_frame(true, OP_CLOSE, payload))
            .await
            .unwrap();
        assert_eq!(
            server.next_data_message().await.unwrap_err(),
            want,
            "{payload:?}"
        );
        // Every close is answered: a close frame echoing the code, or code 1002 for a protocol error.
        let mut first = [0u8; 2];
        nc.read_exact(&mut first).await.unwrap();
        assert_eq!(first[0], 0x80 | OP_CLOSE, "{payload:?}");
    }
}

#[tokio::test]
async fn a_pong_frame_is_read_and_dropped() {
    use tokio::io::AsyncWriteExt;
    let (mut nc, server) = raw_server().await;
    let mut raw = client_frame(true, OP_PONG, b"late");
    raw.extend(client_frame(true, OP_TEXT, b"after"));
    nc.write_all(&raw).await.unwrap();
    assert_eq!(
        server.next_data_message().await.unwrap(),
        (OP_TEXT, b"after".to_vec())
    );
}

/// A stream that hands out at most `piece` bytes a read.
struct Pieces {
    data: Vec<u8>,
    at: usize,
    piece: usize,
}

impl tokio::io::AsyncRead for Pieces {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        _: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let end = self
            .data
            .len()
            .min(self.at + self.piece.min(buf.remaining()));
        buf.put_slice(&self.data[self.at..end]);
        self.at = end;
        std::task::Poll::Ready(Ok(()))
    }
}

#[tokio::test]
async fn the_read_buffer_does_not_grow_with_the_frames_read() {
    let mut raw = client_frame(true, OP_PONG, b"abc");
    for _ in 0..4000 {
        raw.extend(client_frame(true, OP_PONG, &[0u8; 125]));
    }
    raw.extend(client_frame(true, OP_TEXT, b"end"));
    for piece in [7, 133, 4105, 8192] {
        let pieces = Pieces {
            data: raw.clone(),
            at: 0,
            piece,
        };
        let stream = tokio::io::join(pieces, tokio::io::sink());
        let server = WsConnection::new(Box::new(stream), true, Vec::new());
        assert_eq!(
            server.next_data_message().await.unwrap(),
            (OP_TEXT, b"end".to_vec()),
            "piece {piece}"
        );
        let held = server.reader.lock().await.buffer.len();
        assert!(held <= 8192 + 125, "piece {piece}: {held} bytes held");
    }
}

#[tokio::test]
async fn a_read_limit_is_reported_when_the_close_frame_cannot_be_written() {
    let server = WsConnection::new(
        Box::new(tokio::io::join(
            std::io::Cursor::new(client_frame(true, OP_BINARY, b"too long")),
            Unwritable,
        )),
        true,
        Vec::new(),
    );
    server.set_max_message_bytes(4);
    assert_eq!(
        server.next_data_message().await.unwrap_err(),
        WsError::ReadLimit
    );
}
