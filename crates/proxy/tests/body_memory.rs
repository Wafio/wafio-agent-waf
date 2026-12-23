//! An upload is in memory once: from the read, through inspection, to the application. The heap of
//! the whole test process is counted, and can be made to refuse blocks, so this binary holds one
//! test and its client and upstream keep no body.

mod common;

use std::alloc::{GlobalAlloc, Layout, System};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::time::Duration;

use common::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use wafio_proxy::{BodySpool, Proxy, ProxyOptions};

const MIB: usize = 1 << 20;
const PIECE: usize = 64 << 10;
const BODY: usize = 16 * MIB;
/// What a request takes besides its body: buffers, the preview, the decision.
const REST: usize = 2 * MIB;

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
/// Blocks of this size and larger are refused, as when memory is out.
static REFUSED_FROM: AtomicUsize = AtomicUsize::new(usize::MAX);
/// Blocks of exactly this size are refused.
static REFUSED: AtomicUsize = AtomicUsize::new(0);

fn refused(size: usize) -> bool {
    size >= REFUSED_FROM.load(SeqCst) || size == REFUSED.load(SeqCst)
}

struct Counting;

fn grew(by: usize) {
    PEAK.fetch_max(LIVE.fetch_add(by, SeqCst) + by, SeqCst);
}

// SAFETY: every call is forwarded to `System` with the same arguments; the counters are atomics.
#[allow(unsafe_code)]
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if refused(layout.size()) {
            return std::ptr::null_mut();
        }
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
        if refused(size) {
            return std::ptr::null_mut();
        }
        // Counted as if both blocks live while the bytes move.
        grew(size);
        LIVE.fetch_sub(layout.size(), SeqCst);
        // SAFETY: the caller's contract for `realloc` is passed on unchanged.
        unsafe { System.realloc(ptr, layout, size) }
    }
}

#[global_allocator]
static COUNTING: Counting = Counting;

/// An upstream that reads each body and keeps none of it, and reads none before `gate` has a
/// permit for it. The second value counts the heads it has read.
async fn discarding_upstream(gate: Arc<Semaphore>) -> (SocketAddr, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let heads = Arc::new(AtomicUsize::new(0));
    let seen = heads.clone();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { return };
            let (gate, seen) = (gate.clone(), seen.clone());
            tokio::spawn(async move {
                let mut r = BufReader::new(s);
                while let Ok(Some((_, headers))) = read_head(&mut r).await {
                    seen.fetch_add(1, SeqCst);
                    gate.acquire().await.unwrap().forget();
                    let n: u64 =
                        header(&headers, "content-length").map_or(0, |v| v.parse().unwrap());
                    let mut body = (&mut r).take(n);
                    let got = tokio::io::copy(&mut body, &mut tokio::io::sink()).await;
                    assert_eq!(got.unwrap(), n);
                    let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
                    r.get_mut().write_all(ok).await.unwrap();
                }
            });
        }
    });
    (addr, heads)
}

/// What the heap holds once it stops changing.
async fn settled() -> usize {
    let mut held = LIVE.load(SeqCst);
    loop {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let now = LIVE.load(SeqCst);
        if now == held {
            return held;
        }
        held = now;
    }
}

/// Starts `count` uploads of `whole` declared bytes and sends `sent` of each. The connections, and
/// what the heap holds for them once the proxy has taken it all in.
async fn arriving(
    addr: SocketAddr,
    count: usize,
    whole: usize,
    sent: usize,
) -> (Vec<Client>, usize) {
    let piece = vec![b'a'; PIECE];
    let head = format!(
        "POST /u HTTP/1.1\r\nHost: app.test\r\nContent-Type: text/plain\r\nContent-Length: {whole}\r\n\r\n"
    );
    let before = LIVE.load(SeqCst);
    let mut open = Vec::new();
    for _ in 0..count {
        let mut c = Client::connect(addr).await.unwrap();
        c.0.get_mut().write_all(head.as_bytes()).await.unwrap();
        for _ in 0..sent / PIECE {
            c.0.get_mut().write_all(&piece).await.unwrap();
        }
        open.push(c);
    }
    (open, settled().await.saturating_sub(before))
}

/// Sends what `c` still owes of its `whole` bytes; the status.
async fn finish(c: &mut Client, whole: usize, sent: usize) -> u16 {
    let piece = vec![b'a'; PIECE];
    for _ in 0..(whole - sent) / PIECE {
        c.0.get_mut().write_all(&piece).await.unwrap();
    }
    read_reply(&mut c.0).await.unwrap().status
}

/// Uploads `open`, `pieces` times `piece` and `close`; the status and what the heap grew by at its
/// largest.
async fn upload(
    addr: SocketAddr,
    content_type: &str,
    [open, close]: [&str; 2],
    piece: &[u8],
    pieces: usize,
    chunked: bool,
) -> (u16, usize) {
    let mut c = Client::connect(addr).await.unwrap();
    let framing = if chunked {
        "Transfer-Encoding: chunked".to_owned()
    } else {
        let length = open.len() + pieces * piece.len() + close.len();
        format!("Content-Length: {length}")
    };
    let head = format!(
        "POST /u HTTP/1.1\r\nHost: app.test\r\nContent-Type: {content_type}\r\n{framing}\r\n\r\n"
    );
    let size = format!("{:x}\r\n", piece.len());
    let before = LIVE.load(SeqCst);
    PEAK.store(before, SeqCst);
    let out = c.0.get_mut();
    out.write_all(head.as_bytes()).await.unwrap();
    out.write_all(open.as_bytes()).await.unwrap();
    for _ in 0..pieces {
        if chunked {
            out.write_all(size.as_bytes()).await.unwrap();
        }
        out.write_all(piece).await.unwrap();
        if chunked {
            out.write_all(b"\r\n").await.unwrap();
        }
    }
    let end = if chunked { "0\r\n\r\n" } else { close };
    out.write_all(end.as_bytes()).await.unwrap();
    let status = read_reply(&mut c.0).await.unwrap().status;
    (status, PEAK.load(SeqCst) - before)
}

#[tokio::test]
async fn an_upload_is_in_memory_once() {
    let (up, _) = discarding_upstream(Arc::new(Semaphore::new(Semaphore::MAX_PERMITS))).await;
    let mut a = app("a1", free_port(), &format!("http://{up}"));
    a.analysis = analysis_setup(r#"{"request_body_limit":"64M"}"#);
    let (_h, addr) = Harness::serve(vec![a]);
    let piece = vec![b'a'; PIECE];
    let file = [
        "--XX\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a.bin\"\r\n\r\n",
        "\r\n--XX--\r\n",
    ];
    let cases = [
        ("text/plain", ["", ""], false),
        ("application/octet-stream", ["", ""], false),
        ("multipart/form-data; boundary=XX", file, false),
        ("text/plain", ["", ""], true),
    ];
    for (content_type, around, chunked) in cases {
        // The first request of a kind makes what the process keeps.
        upload(addr, content_type, around, &piece, 4, chunked).await;
        let (status, peak) =
            upload(addr, content_type, around, &piece, BODY / PIECE, chunked).await;
        assert_eq!(status, 200, "{content_type} chunked={chunked}");
        eprintln!("{content_type} chunked={chunked}: {} KiB", peak >> 10);
        // A chunked body has no declared length: its vector doubles as it grows.
        let bodies = if chunked { BODY * 3 / 2 } else { BODY };
        assert!(
            peak < bodies + REST,
            "{content_type} chunked={chunked}: {peak} bytes for a body of {BODY}"
        );
    }

    // No memory for a body: that request gets 503, and the process and the next request go on.
    REFUSED_FROM.store(BODY / 2, SeqCst);
    for chunked in [false, true] {
        let pieces = BODY / PIECE;
        let (status, _) = upload(addr, "text/plain", ["", ""], &piece, pieces, chunked).await;
        assert_eq!(status, 503, "chunked={chunked}");
        let (status, _) = upload(addr, "text/plain", ["", ""], &piece, 4, chunked).await;
        assert_eq!(status, 200, "chunked={chunked}");
    }
    REFUSED_FROM.store(usize::MAX, SeqCst);

    // The claim of a whole declared length fails: the body grows as it arrives. The length is odd,
    // so that no block of a growing vector has it.
    let odd = 12 * MIB + 1;
    REFUSED.store(odd, SeqCst);
    let (mut c, _) = arriving(addr, 1, odd, 0).await;
    c[0].0.get_mut().write_all(b"a").await.unwrap();
    assert_eq!(finish(&mut c[0], odd, 0).await, 200);
    REFUSED.store(0, SeqCst);

    // Twelve bodies of 64 MiB, 5 MiB of each here: claimed whole they would take 768 MiB. The
    // claims of all of them stay under 256 MiB, the other bodies take what arrived, and every one
    // goes through.
    let (whole, sent) = (64 * MIB, 5 * MIB);
    let (mut open, held) = arriving(addr, 12, whole, sent).await;
    eprintln!("12 arriving bodies: {} MiB", held >> 20);
    assert!(held < 256 * MIB + 12 * 9 * MIB, "{held} bytes held");
    for i in [0, 11] {
        assert_eq!(finish(&mut open[i], whole, sent).await, 200, "body {i}");
    }
    drop(open);
    // What the cut uploads had claimed is free again: four bodies are claimed whole.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (_open, held) = arriving(addr, 4, whole, sent).await;
    assert!(held >= 4 * whole, "{held} bytes held after the cut uploads");
    drop(_open);

    uploads_in_files_together_take_no_more_than_their_inspection_budget(&piece).await;
}

/// Six uploads held open at once, then finished, for an application that reads none of them yet:
/// in files they are in memory one at a time, and only to be inspected.
async fn uploads_in_files_together_take_no_more_than_their_inspection_budget(piece: &[u8]) {
    const AT_ONCE: usize = 6;
    let gate = Arc::new(Semaphore::new(0));
    let (up, heads) = discarding_upstream(gate.clone()).await;
    let dir = std::env::temp_dir().join(format!("body-memory-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut spool = BodySpool::new(dir.clone());
    spool.resident_bytes = 0;
    spool.inspect_bytes = BODY;
    let mut opts = ProxyOptions::new(Arc::new(|_| {}));
    opts.body_spool = Some(spool);
    let proxy = Proxy::new(opts);
    let mut a = app("a1", free_port(), &format!("http://{up}"));
    a.analysis = analysis_setup(r#"{"request_body_limit":"64M"}"#);
    let addr: SocketAddr = format!("127.0.0.1:{}", a.listen_port).parse().unwrap();
    proxy.apply(vec![a]).unwrap();

    // What earlier uploads held is free by now.
    let before = settled().await;
    PEAK.store(before, SeqCst);
    let mut clients = Vec::new();
    for _ in 0..AT_ONCE {
        let mut c = Client::connect(addr).await.unwrap();
        let head = format!(
            "POST /u HTTP/1.1\r\nHost: app.test\r\nContent-Type: text/plain\r\nContent-Length: {BODY}\r\n\r\n"
        );
        c.0.get_mut().write_all(head.as_bytes()).await.unwrap();
        for _ in 1..BODY / PIECE {
            c.0.get_mut().write_all(piece).await.unwrap();
        }
        clients.push(c);
    }
    for c in &mut clients {
        c.0.get_mut().write_all(piece).await.unwrap();
    }
    // Every one is inspected and on its way.
    let inspected = async {
        while heads.load(SeqCst) < AT_ONCE {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(30), inspected)
        .await
        .expect("all reach the application");
    gate.add_permits(AT_ONCE);
    for c in &mut clients {
        assert_eq!(read_reply(&mut c.0).await.unwrap().status, 200);
    }
    let peak = PEAK.load(SeqCst) - before;
    eprintln!("{AT_ONCE} uploads in files: {} KiB", peak >> 10);
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(
        peak < BODY + REST,
        "{peak} bytes for {AT_ONCE} bodies of {BODY}"
    );
}
