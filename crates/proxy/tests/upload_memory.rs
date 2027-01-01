//! Uploads that never end fill neither the memory nor the files, and those of other visitors pass
//! meanwhile. The heap of the whole test process is counted, so this binary holds one test.

mod common;
#[path = "common/heap.rs"]
mod heap;

use std::fs::File;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use common::*;
use heap::{LIVE, PEAK};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::{TcpSocket, TcpStream};
use wafio_proxy::BodySpool;

const KIB: usize = 1 << 10;
const MIB: usize = 1 << 20;

fn full(_: &File) -> io::Result<(u64, u64)> {
    Ok((0, 100 << 30))
}

async fn connect_from(last: u8, addr: SocketAddr) -> BufReader<TcpStream> {
    let socket = TcpSocket::new_v4().unwrap();
    socket
        .bind(format!("127.0.0.{last}:0").parse().unwrap())
        .unwrap();
    BufReader::new(socket.connect(addr).await.unwrap())
}

/// `count` uploads from 127.0.0.2 that each lack the last byte of `len`.
async fn unfinished(addr: SocketAddr, count: usize, len: usize) -> Vec<BufReader<TcpStream>> {
    let whole = post("/u", "text/plain", &vec![b'a'; len]);
    let mut open = Vec::new();
    for _ in 0..count {
        let mut c = connect_from(2, addr).await;
        let send = c.get_mut().write_all(&whole[..whole.len() - 1]);
        // The proxy reads no more of an upload that waits for memory.
        let _ = tokio::time::timeout(Duration::from_millis(20), send).await;
        open.push(c);
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    open
}

async fn upload(addr: SocketAddr, len: usize) -> u16 {
    one(addr, &post("/u", "text/plain", &vec![b'b'; len]))
        .await
        .status
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uploads_that_never_end_leave_room_for_others() {
    let dir = std::env::temp_dir().join(format!("upload-memory-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let up = http_upstream().await;
    let files = || BodySpool::new(dir.clone());
    let few_files = || BodySpool {
        disk_bytes: 40 * MIB as u64,
        resident_bytes: 0,
        ..files()
    };
    let no_space = || BodySpool {
        free_space: full,
        resident_bytes: 0,
        ..files()
    };
    let block = r#"{"semantic_policies":{"on_uninspected":"block"}}"#;
    let log = r#"{"semantic_policies":{"on_uninspected":"log"}}"#;
    // What an ordinary upload of 1 MiB meets: only without files and memory it is refused.
    let cases = [
        ("no files", None, log, 1000 * KIB, 200),
        ("files", Some(few_files()), log, 1000 * KIB, 200),
        ("a full disk", Some(no_space()), log, 1000 * KIB, 200),
        (
            "a full disk, strict",
            Some(no_space()),
            block,
            1000 * KIB,
            200,
        ),
        ("small bodies", Some(files()), log, 63 * KIB, 200),
    ];
    for (name, spool, rules, len, status) in cases {
        let mut a = app("a1", free_port(), &format!("http://{}", up.addr));
        a.analysis = analysis_setup(rules);
        let (_h, addr) = Harness::serve_with(vec![a], |o| o.body_spool = spool);
        assert_eq!(upload(addr, MIB).await, 200, "{name}");
        let seen = up.count();
        let before = LIVE.load(SeqCst);
        PEAK.store(before, SeqCst);
        let open = unfinished(addr, 220, len).await;
        for len in [100, 3 * KIB, 40 * KIB, MIB] {
            assert_eq!(upload(addr, len).await, status, "{name}: {len} bytes");
        }
        let peak = PEAK.load(SeqCst) - before;
        eprintln!("{name}: {} MiB", peak / MIB);
        assert!(peak < 100 * MIB, "{name}: {peak} bytes");
        assert_eq!(
            up.count(),
            seen + 4,
            "{name}: no unfinished upload is passed on"
        );
        drop(open);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
