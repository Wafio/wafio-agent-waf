//! An inspection that turns out long asks for its next slot in the middle of its work. That is no
//! queue of its request: the work cannot be dropped there. Alone in its file, as it takes every
//! slot of the process.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use std::time::Duration;

use wafio_agent_io::queue::{WAITER, Waiter};
use wafio_engine_api::inspection::note_long_scan;
use wafio_proxy::{run_detection_async, runtime_builder, waiting_for_a_slot};

/// Long enough to wait with the heavy requests for a slot.
const HEAVY: usize = 300 << 10;

#[derive(Default)]
struct Joins(AtomicUsize);

impl Waiter for Joins {
    fn join(&self) {
        self.0.fetch_add(1, SeqCst);
    }

    fn leave(&self) -> bool {
        true
    }
}

async fn until(what: &str, done: impl Fn() -> bool) {
    let reach = async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    let within = Duration::from_secs(20);
    tokio::time::timeout(within, reach).await.expect(what);
}

fn spin_until(flag: &AtomicBool) {
    while !flag.load(SeqCst) {
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn a_long_inspection_takes_its_next_slot_without_queueing_its_request() {
    wafio_engine_fake::install();
    runtime_builder().build().unwrap().block_on(async {
        let workers = tokio::runtime::Handle::current().metrics().num_workers();
        let [end_long, end_heavy, go, inside] = [(); 4].map(|()| Arc::new(AtomicBool::new(false)));
        let long = Arc::new(AtomicUsize::new(0));
        // Every long slot is taken.
        for _ in 0..(workers / 2).max(1) {
            let (long, end) = (long.clone(), end_long.clone());
            tokio::spawn(run_detection_async(HEAVY, move || {
                note_long_scan();
                long.fetch_add(1, SeqCst);
                spin_until(&end);
            }));
        }
        until("the long slots", || {
            long.load(SeqCst) == (workers / 2).max(1)
        })
        .await;
        let joins = Arc::new(Joins::default());
        let (in_it, go_on) = (inside.clone(), go.clone());
        let tested = tokio::spawn(WAITER.scope(
            joins.clone(),
            run_detection_async(HEAVY, move || {
                in_it.store(true, SeqCst);
                spin_until(&go_on);
                note_long_scan();
            }),
        ));
        until("the one under test", || inside.load(SeqCst)).await;
        // The other slots are taken too, with one more waiting for the one it gives up.
        for _ in 0..workers.max(2) {
            let end = end_heavy.clone();
            tokio::spawn(run_detection_async(HEAVY, move || spin_until(&end)));
        }
        until("one in the queue", || waiting_for_a_slot() == 1).await;
        go.store(true, SeqCst);
        // Past its wait for a long slot: it takes whichever is free first.
        tokio::time::sleep(Duration::from_secs(2)).await;
        end_heavy.store(true, SeqCst);
        tested.await.unwrap();
        assert_eq!(joins.0.load(SeqCst), 0);
        end_long.store(true, SeqCst);
    });
}
