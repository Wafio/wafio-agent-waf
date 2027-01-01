//! A long FastCGI reply is not held whole, however slowly its clients read. The heap of the whole
//! test process is counted, so this binary holds one test and its responder and clients keep no
//! body.

mod common;
#[path = "common/heap.rs"]
mod heap;

use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use common::*;
use heap::{LIVE, PEAK};
use tokio::io::AsyncWriteExt;
use wafio_proxy::BodySpool;

const MIB: usize = 1 << 20;
const BODY: usize = 100 * MIB;
const CLIENTS: usize = 6;
/// What one client may cost: the part held before the reply is known to be long (8 MiB) and the
/// buffers on the way.
const EACH: usize = 12 * MIB;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_clients_of_a_long_reply_do_not_hold_it_in_memory() {
    for head in [
        "Content-Type: application/zip\r\n\r\n".to_string(),
        format!("Content-Type: application/zip\r\nContent-Length: {BODY}\r\n\r\n"),
    ] {
        let (addr, _fake) = download_fcgi(head.clone(), BODY, BODY).await;
        let (h, proxy) = Harness::serve(vec![fcgi_app(
            free_port(),
            format!("fcgi://{addr}"),
            "/srv",
            "",
        )]);
        let idle = LIVE.load(SeqCst);
        PEAK.store(idle, SeqCst);
        let clients: Vec<_> = (0..CLIENTS)
            .map(|_| {
                tokio::spawn(async move {
                    let mut c = Client::connect(proxy).await.unwrap();
                    download(&mut c, &get("/dl.php"), Duration::from_secs(2)).await
                })
            })
            .collect();
        for c in clients {
            let got = c.await.unwrap();
            assert_eq!((got.len, got.complete), (BODY, true));
        }
        let peak = PEAK.load(SeqCst) - idle;
        assert!(
            peak < CLIENTS * EACH,
            "peak {} MiB for {head:?}",
            peak / MIB
        );
        settle().await;
        let left = LIVE.load(SeqCst).saturating_sub(idle);
        assert!(left < 4 * MIB, "{} MiB stay allocated", left / MIB);
        drop(h);
    }

    // Clients that do not read, once no file takes more of a reply.
    let (addr, _fake) =
        download_fcgi("Content-Type: application/zip\r\n\r\n".into(), BODY, BODY).await;
    let dir = std::env::temp_dir().join(format!("fcgi-memory-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let mut spool = BodySpool::new(dir.clone());
    spool.reply_bytes = 0;
    let app = fcgi_app(free_port(), format!("fcgi://{addr}"), "/srv", "");
    let (_h, proxy) = Harness::serve_with(vec![app], |o| o.body_spool = Some(spool));
    let idle = LIVE.load(SeqCst);
    PEAK.store(idle, SeqCst);
    let mut idlers = Vec::new();
    for _ in 0..60 {
        let mut c = Client::connect(proxy).await.unwrap();
        c.0.get_mut().write_all(&get("/dl.php")).await.unwrap();
        idlers.push(c);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let peak = PEAK.load(SeqCst) - idle;
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(peak < 200 * MIB, "peak {} MiB with no file", peak / MIB);
}
