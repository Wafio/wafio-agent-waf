//! Black-box: requests wait for decode memory, for room to be read back from a file and for a
//! detection slot, and one whose client leaves meanwhile gives up its place. A file of its own, and
//! one test at a time, since the memory and the slots are one for the whole process.

mod common;

use std::io::Write;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use common::*;
use flate2::Compression;
use flate2::write::GzEncoder;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use wafio_bodyinspect::{
    DEFAULT_INFLIGHT_DECODE_BYTES, Room, inflight_decode_bytes_used, room_for,
    set_inflight_decode_bytes, waiting_for_room,
};
use wafio_domain::request::Headers;
use wafio_proxy::metrics::left_waiting_samples;
use wafio_proxy::{
    BodySpool, ProxyOptions, run_detection_async, runtime_builder, waiting_for_a_slot,
};

/// Long enough to wait with the heavy requests for a slot.
const HEAVY: usize = 300 << 10;
const WITHIN: Duration = Duration::from_secs(10);

static ONE_AT_A_TIME: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// `POST path` with `text` in gzip.
fn packed(path: &str, text: &[u8]) -> Vec<u8> {
    let mut w = GzEncoder::new(Vec::new(), Compression::default());
    w.write_all(text).unwrap();
    let body = w.finish().unwrap();
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: app.test\r\nContent-Type: application/x-www-form-urlencoded\r\n\
         Content-Encoding: gzip\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    [head.as_bytes(), &body].concat()
}

/// All of the decode memory: a body as large as the whole budget asks for no less.
async fn all_the_memory() -> Room {
    let gzip = Headers::from([(b"Content-Encoding".to_vec(), vec![b"gzip".to_vec()])]);
    let large = vec![0; DEFAULT_INFLIGHT_DECODE_BYTES as usize];
    let held = room_for(&gzip, &large, 0).await;
    assert_eq!(inflight_decode_bytes_used(), DEFAULT_INFLIGHT_DECODE_BYTES);
    held
}

async fn serve(change: impl FnOnce(&mut ProxyOptions)) -> (Harness, SocketAddr, TestUpstream) {
    serve_app("a1", "{}", change).await
}

async fn serve_app(
    id: &str,
    rules: &str,
    change: impl FnOnce(&mut ProxyOptions),
) -> (Harness, SocketAddr, TestUpstream) {
    wafio_engine_fake::install();
    let up = http_upstream().await;
    let mut a = app(id, free_port(), &format!("http://{}", up.addr));
    a.analysis = analysis_setup(rules);
    let (h, addr) = Harness::serve_with(vec![a], change);
    (h, addr, up)
}

async fn sent(addr: SocketAddr, raw: &[u8]) -> Client {
    let mut c = Client::connect(addr).await.unwrap();
    c.0.get_mut().write_all(raw).await.unwrap();
    c
}

/// The decode memory is `bytes` until this is dropped, by a test that fails too.
struct DecodeMemory;

impl DecodeMemory {
    fn of(bytes: i64) -> DecodeMemory {
        set_inflight_decode_bytes(bytes);
        DecodeMemory
    }
}

impl Drop for DecodeMemory {
    fn drop(&mut self) {
        set_inflight_decode_bytes(-1);
    }
}

/// Sends `raw` and returns when it stands in the queue for the memory as the `n`th.
async fn queued(addr: SocketAddr, raw: &[u8], n: usize) -> Client {
    let c = sent(addr, raw).await;
    until("a place in the queue", || waiting_for_room() == n).await;
    c
}

/// The next answer on the connection.
async fn status(c: &mut Client) -> u16 {
    let reply = tokio::time::timeout(WITHIN, read_reply(&mut c.0)).await;
    reply.expect("an answer").unwrap().status
}

/// How many requests of the app left, as the metrics say.
fn left(app: &str) -> u64 {
    let all = left_waiting_samples();
    all.iter().find(|(id, _)| id == app).map_or(0, |(_, n)| *n)
}

/// The client ends its side, and the agent drops the connection without an answer.
async fn leaves(c: &mut Client) {
    c.0.get_mut().shutdown().await.unwrap();
    let mut got = Vec::new();
    let end = tokio::time::timeout(WITHIN, c.0.read_to_end(&mut got)).await;
    end.expect("still waits for a client that is gone").unwrap();
    assert_eq!(s(&got), "");
}

async fn until(what: &str, ready: impl Fn() -> bool) {
    let reach = async {
        while !ready() {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    };
    tokio::time::timeout(WITHIN, reach).await.expect(what);
}

fn paths(h: &Harness) -> Vec<String> {
    let events = h.events();
    events.iter().map(|e| s(&e.uri).to_owned()).collect()
}

/// Every detection slot for heavy requests, taken until this is dropped.
struct HeavySlots(std::sync::Arc<AtomicBool>);

impl Drop for HeavySlots {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

async fn heavy_slots(workers: usize) -> HeavySlots {
    static TAKEN: AtomicUsize = AtomicUsize::new(0);
    TAKEN.store(0, Ordering::SeqCst);
    let done = HeavySlots(Default::default());
    for _ in 0..workers {
        let done = done.0.clone();
        tokio::spawn(run_detection_async(HEAVY, move || {
            TAKEN.fetch_add(1, Ordering::SeqCst);
            while !done.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(1));
            }
        }));
    }
    until("the slots", || TAKEN.load(Ordering::SeqCst) == workers).await;
    done
}

/// Runs `test` on the runtime of the agent, which has detection slots.
fn on_the_runtime_of_the_agent(test: impl Future<Output = ()>) {
    let runtime = runtime_builder().build().unwrap();
    runtime.block_on(test);
}

fn workers() -> usize {
    tokio::runtime::Handle::current()
        .metrics()
        .num_workers()
        .max(2)
}

#[tokio::test]
async fn a_compressed_request_waits_for_the_decode_memory() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (_h, addr, _up) = serve(|_| {}).await;
    let held = all_the_memory().await;
    let mut c = queued(addr, &packed("/u", b"q=wafio-test-sql"), 1).await;
    drop(held);
    assert_eq!(status(&mut c).await, 403);
}

#[tokio::test]
async fn those_whose_clients_stay_take_the_memory_in_the_order_in_which_they_came() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (h, addr, up) = serve(|_| {}).await;
    let held = all_the_memory().await;
    let mut clients = Vec::new();
    for (i, path) in ["/1", "/gone", "/2", "/reset", "/3"].iter().enumerate() {
        clients.push(queued(addr, &packed(path, b"q=1"), i + 1).await);
    }
    leaves(&mut clients[1]).await;
    let reset = clients.remove(3);
    reset.0.get_ref().set_zero_linger().unwrap();
    drop(reset);
    until("three in the queue", || waiting_for_room() == 3).await;
    // Each one takes the whole budget now, so they are read one after another.
    let _small = DecodeMemory::of(1);
    drop(held);
    for i in [0, 2, 3] {
        assert_eq!(status(&mut clients[i]).await, 200);
    }
    assert_eq!(paths(&h), ["/1", "/2", "/3"]);
    assert_eq!(up.count(), 3);
    assert_eq!(inflight_decode_bytes_used(), 0);
}

#[tokio::test]
async fn nobody_waits_for_memory_when_the_only_client_is_gone() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (h, addr, up) = serve(|_| {}).await;
    let held = all_the_memory().await;
    let mut c = queued(addr, &packed("/gone", b"q=1"), 1).await;
    leaves(&mut c).await;
    assert_eq!(waiting_for_room(), 0);
    drop(held);
    assert_eq!(inflight_decode_bytes_used(), 0);
    assert_eq!((paths(&h).len(), up.count()), (0, 0));
}

#[tokio::test]
async fn a_second_request_sent_during_the_wait_is_answered_after_the_first_and_inspected() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (h, addr, up) = serve(|_| {}).await;
    let held = all_the_memory().await;
    let mut c = queued(addr, &packed("/first", b"q=1"), 1).await;
    let attack = get("/second?q=wafio-test-sql");
    c.0.get_mut().write_all(&attack).await.unwrap();
    // The agent takes it off the socket while the first one still waits.
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(waiting_for_room(), 1);
    drop(held);
    assert_eq!((status(&mut c).await, status(&mut c).await), (200, 403));
    assert_eq!(paths(&h), ["/first", "/second?q=wafio-test-sql"]);
    assert_eq!(up.count(), 1);
}

#[tokio::test]
async fn a_client_that_closes_behind_a_second_request_is_gone() {
    let _alone = ONE_AT_A_TIME.lock().await;
    let (h, addr, up) = serve(|_| {}).await;
    let held = all_the_memory().await;
    let mut c = queued(addr, &packed("/first", b"q=1"), 1).await;
    c.0.get_mut().write_all(&get("/second")).await.unwrap();
    leaves(&mut c).await;
    drop(held);
    assert_eq!(inflight_decode_bytes_used(), 0);
    assert_eq!((paths(&h).len(), up.count()), (0, 0));
}

/// Two leave, two are analyzed, and the limit of four holds back the fifth and no earlier one.
#[tokio::test]
async fn a_request_that_left_is_counted_once_in_the_metrics_and_toward_the_flood_limits() {
    let _alone = ONE_AT_A_TIME.lock().await;
    for (id, limit) in [
        (
            "by-key",
            r#""max_requests":4,"key_fields":["remote_addr","user_agent"]"#,
        ),
        (
            "by-address",
            r#""max_requests":100,"max_requests_per_address":4"#,
        ),
    ] {
        let rules = format!(r#"{{"l7_flood":{{"enabled":true,"window_sec":600,{limit}}}}}"#);
        let (h, addr, up) = serve_app(id, &rules, |_| {}).await;
        let held = all_the_memory().await;
        for n in 1..=2 {
            let mut c = queued(addr, &packed("/gone", b"q=1"), 1).await;
            leaves(&mut c).await;
            assert_eq!(left(id), n);
        }
        drop(held);
        let mut statuses = Vec::new();
        for _ in 0..3 {
            statuses.push(one(addr, &packed("/stay", b"q=1")).await.status);
        }
        assert_eq!(statuses, [200, 200, 403], "{id}");
        assert_eq!(h.last_event().categories, [b"L7Flood".to_vec()]);
        assert_eq!((paths(&h).len(), up.count(), left(id)), (3, 2, 2));
    }
}

#[test]
fn the_scan_of_an_unpacked_body_does_not_start_when_its_client_left() {
    on_the_runtime_of_the_agent(async {
        let _alone = ONE_AT_A_TIME.lock().await;
        let (h, addr, up) = serve(|_| {}).await;
        let slots = heavy_slots(workers()).await;
        let text = [b"q=", "abc ".repeat(HEAVY / 4).as_bytes()].concat();
        let mut c = sent(addr, &packed("/gone", &text)).await;
        // Light slots are free, so what waits is the scan of the unpacked copy.
        until("the scan at the slots", || waiting_for_a_slot() == 1).await;
        assert!(inflight_decode_bytes_used() > 0);
        leaves(&mut c).await;
        // Given back while the slots are still taken.
        assert_eq!(inflight_decode_bytes_used(), 0);
        drop(slots);
        assert_eq!(one(addr, &packed("/next", &text)).await.status, 200);
        assert_eq!(paths(&h), ["/next"]);
        assert_eq!(up.count(), 1);
    });
}

#[test]
fn a_body_in_a_file_leaves_the_queues_with_its_client() {
    on_the_runtime_of_the_agent(async {
        let _alone = ONE_AT_A_TIME.lock().await;
        let dir = std::env::temp_dir().join(format!("body-room-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        /// Asked before each write to a file.
        static WRITES: AtomicUsize = AtomicUsize::new(0);
        fn free_space(_: &std::fs::File) -> std::io::Result<(u64, u64)> {
            WRITES.fetch_add(1, Ordering::SeqCst);
            Ok((50 << 30, 100 << 30))
        }
        let mut spool = BodySpool::new(dir.clone());
        spool.free_space = free_space;
        spool.resident_bytes = 0;
        // Room for one of them.
        spool.inspect_bytes = HEAVY + (64 << 10);
        let (h, addr, up) = serve(|o| o.body_spool = Some(spool)).await;
        let body = b"abc ".repeat(HEAVY / 4);
        let slots = heavy_slots(workers()).await;
        let mut first = sent(addr, &post("/slot", "text/plain", &body)).await;
        until("the first at the slots", || waiting_for_a_slot() == 1).await;
        let writes = WRITES.load(Ordering::SeqCst);
        assert!(writes > 0, "the first body is in memory");
        // The first one has the room, so this one gets no further than its file.
        let mut second = sent(addr, &post("/room", "text/plain", &body)).await;
        leaves(&mut second).await;
        assert_eq!(WRITES.load(Ordering::SeqCst), 2 * writes);
        assert_eq!(waiting_for_a_slot(), 1);
        leaves(&mut first).await;
        assert_eq!(waiting_for_a_slot(), 0);
        drop(slots);
        assert_eq!(
            one(addr, &post("/next", "text/plain", &body)).await.status,
            200
        );
        assert_eq!(paths(&h), ["/next"]);
        assert_eq!(up.count(), 1);
        drop(h);
        let _ = std::fs::remove_dir_all(dir);
    });
}

/// Some send a request and close their side at once. One that does not wait is served as ever.
#[test]
fn a_request_that_waits_for_nothing_is_served_after_its_client_closed_its_side() {
    on_the_runtime_of_the_agent(async {
        let _alone = ONE_AT_A_TIME.lock().await;
        let (h, addr, up) = serve(|_| {}).await;
        let text = b"abc ".repeat(HEAVY / 4);
        for raw in [packed("/1", &text), post("/2", "text/plain", &text)] {
            let mut c = sent(addr, &raw).await;
            c.0.get_mut().shutdown().await.unwrap();
            assert_eq!(status(&mut c).await, 200);
        }
        assert_eq!(paths(&h), ["/1", "/2"]);
        assert_eq!(up.count(), 2);
    });
}

#[test]
fn two_hundred_requests_with_clients_that_leave_give_all_memory_back() {
    on_the_runtime_of_the_agent(async {
        let _alone = ONE_AT_A_TIME.lock().await;
        let (h, addr, up) = serve(|_| {}).await;
        let held = all_the_memory().await;
        let (mut stay, mut gone) = (Vec::new(), Vec::new());
        for i in 0..200 {
            let text: &[u8] = match i % 8 {
                4 => b"q=wafio-test-sql",
                5 => b"q=wafio-test-panic",
                _ => b"q=1",
            };
            let mut raw = packed(if i % 8 < 4 { "/gone" } else { "/stay" }, text);
            if i % 8 == 0 {
                // It leaves in the middle of its body.
                raw.truncate(raw.len() - 5);
            }
            let c = sent(addr, &raw).await;
            if i % 8 < 4 {
                gone.push(c);
            } else {
                stay.push((c, if i % 8 == 4 { 403 } else { 200 }));
            }
        }
        // All but the 25 whose bodies are not whole.
        until("the queue", || waiting_for_room() == 175).await;
        for (i, mut c) in gone.into_iter().enumerate() {
            match i % 4 {
                0 => drop(c),
                1 => c.0.get_ref().set_zero_linger().unwrap(),
                _ => leaves(&mut c).await,
            }
        }
        until("those that stay", || waiting_for_room() == 100).await;
        drop(held);
        for (mut c, expected) in stay {
            assert_eq!(status(&mut c).await, expected);
        }
        until("the memory back", || inflight_decode_bytes_used() == 0).await;
        assert_eq!(waiting_for_room(), 0);
        let served = paths(&h);
        assert_eq!(served.iter().filter(|p| *p == "/gone").count(), 0);
        assert_eq!((served.len(), up.count()), (100, 75));
    });
}
