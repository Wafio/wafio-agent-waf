//! Clients that ask for a long answer and read it slowly, or that do not read while no file takes
//! it, do not fill the memory, and each of them still gets its whole answer. The heap of the whole test process is counted, so this binary
//! holds one test, and its application and clients keep no body.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use wafio_proxy::BodySpool;

const MIB: usize = 1 << 20;
const BODY: usize = 6 * MIB;
const CLIENTS: usize = 60;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);

struct Counting;

fn grew(by: usize) {
    PEAK.fetch_max(LIVE.fetch_add(by, SeqCst) + by, SeqCst);
}

// SAFETY: every call is forwarded to `System` with the same arguments; the counters are atomics.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        grew(layout.size());
        // SAFETY: the caller's contract for `alloc` is passed on unchanged.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), SeqCst);
        // SAFETY: `ptr` came from `System` with this layout (see `alloc`).
        unsafe { System.dealloc(ptr, layout) }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        grew(size);
        LIVE.fetch_sub(layout.size(), SeqCst);
        // SAFETY: the caller's contract for `realloc` is passed on unchanged.
        unsafe { System.realloc(ptr, layout, size) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// An application that sends `BODY` patterned bytes, and how many answers it has sent whole.
async fn application() -> (SocketAddr, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (addr, sent) = (l.local_addr().unwrap(), Arc::new(AtomicUsize::new(0)));
    let count = sent.clone();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let count = count.clone();
            tokio::spawn(async move {
                let mut r = BufReader::new(s);
                while let Ok(Some((line, _))) = read_head(&mut r).await {
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nEtag: \"one\"\r\n\
                         Content-Length: {BODY}\r\n\r\n"
                    );
                    if r.get_mut().write_all(head.as_bytes()).await.is_err() {
                        return;
                    }
                    let mut piece = [0; 251 * 64];
                    for (i, b) in piece.iter_mut().enumerate() {
                        *b = (i % 251) as u8;
                    }
                    let mut left = if line.starts_with("HEAD") { 0 } else { BODY };
                    while left > 0 {
                        let n = left.min(piece.len());
                        if r.get_mut().write_all(&piece[..n]).await.is_err() {
                            return;
                        }
                        left -= n;
                    }
                    count.fetch_add(1, SeqCst);
                }
            });
        }
    });
    (addr, sent)
}

async fn sent_at_least(sent: &AtomicUsize, n: usize) {
    let all = async {
        while sent.load(SeqCst) < n {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), all)
        .await
        .expect("a slow client holds a connection to the application");
}

/// Reads 160 KB a second of the answer until `hurry`, then the rest of it: how many bytes came.
async fn reads_slowly(mut c: Client, hurry: tokio::sync::watch::Receiver<bool>) -> usize {
    c.0.get_mut().write_all(&get("/file")).await.unwrap();
    let (line, _) = read_head(&mut c.0).await.unwrap().unwrap();
    assert!(line.starts_with("HTTP/1.1 200"), "{line}");
    let (mut got, mut piece) = (0, [0; 16_000]);
    while got < BODY {
        match c.0.read(&mut piece).await {
            Ok(n) if n > 0 => got += n,
            _ => break,
        }
        if !*hurry.borrow() {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
    got
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn clients_that_do_not_read_share_a_bounded_room() {
    let dir = std::env::temp_dir().join(format!("answer-memory-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let spool = BodySpool::new(dir.clone());
    // With files no client that reads slowly holds one of the four connections to the application:
    // each asks when at most three answers before it are still on their way. Without files the
    // clients do not read, and each one past the room holds a connection.
    for (config, most) in [
        (
            r#"{"max_conns":4,"timeouts":{"write_ms":120000}}"#,
            200 * MIB,
        ),
        (
            r#"{"body_spool":false,"timeouts":{"write_ms":120000}}"#,
            120 * MIB,
        ),
    ] {
        let (addr, sent) = application().await;
        let mut site = app("files", free_port(), &format!("http://{addr}"));
        site.proxy_config = config.into();
        let (h, proxy) = Harness::serve_with(vec![site], |o| o.body_spool = Some(spool.clone()));
        let idle = LIVE.load(SeqCst);
        PEAK.store(idle, SeqCst);
        let (mut idlers, mut slow) = (Vec::new(), Vec::new());
        let (hurry, all_sent) = tokio::sync::watch::channel(false);
        for i in 0..CLIENTS {
            let mut c = Client::connect(proxy).await.unwrap();
            if config.contains("max_conns") {
                sent_at_least(&sent, (i + 1).saturating_sub(4)).await;
                slow.push(tokio::spawn(reads_slowly(c, all_sent.clone())));
            } else {
                c.0.get_mut().write_all(&get("/file")).await.unwrap();
                idlers.push(c);
            }
        }
        if config.contains("max_conns") {
            sent_at_least(&sent, CLIENTS).await;
        } else {
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
        let mut reads = Client::connect(proxy).await.unwrap();
        let got = download(&mut reads, &get("/file"), Duration::ZERO).await;
        assert_eq!((got.len, got.complete), (BODY, true));
        assert_eq!(header(&got.headers, "etag"), Some("\"one\""));
        assert_eq!(header(&got.headers, "content-length"), Some("6291456"));
        let peak = PEAK.load(SeqCst) - idle;
        assert!(peak < most, "peak {} MiB with {config}", peak / MIB);
        hurry.send(true).unwrap();
        for c in slow {
            assert_eq!(c.await.unwrap(), BODY);
        }
        // The first to ask got the room; the last did not.
        let last = idlers.split_off(idlers.len().saturating_sub(3));
        idlers.truncate(3);
        for mut c in idlers.into_iter().chain(last) {
            let (_, headers) = read_head(&mut c.0).await.unwrap().unwrap();
            let got = download_body(&mut c.0, headers, Duration::ZERO).await;
            assert_eq!((got.len, got.complete), (BODY, true));
        }
        drop(reads);
        settle().await;
        let left = LIVE.load(SeqCst).saturating_sub(idle);
        assert!(left < 4 * MIB, "{} MiB stay allocated", left / MIB);
        drop(h);
    }
    std::fs::remove_dir_all(&dir).unwrap();
}
