//! The memory a thread keeps of the states its regex conditions built. Alone in its process: it
//! counts what this thread allocates.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;

use wafio_application::{AnalyzeConfig, analyze};
use wafio_domain::{Headers, IncomingRequest};
use wafio_engine_fake::FakeEngine;
use wafio_engine_rules::{CustomGuiRule, RuleCondition, cached_rule_regex};

thread_local! {
    static LIVE: Cell<isize> = const { Cell::new(0) };
    static PEAK: Cell<isize> = const { Cell::new(0) };
}

struct Counting;

unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, l: Layout) -> *mut u8 {
        count(l.size() as isize);
        unsafe { System.alloc(l) }
    }
    unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
        count(-(l.size() as isize));
        unsafe { System.dealloc(p, l) }
    }
}

fn count(bytes: isize) {
    let _ = LIVE.try_with(|live| {
        live.set(live.get() + bytes);
        let _ = PEAK.try_with(|peak| peak.set(peak.get().max(live.get())));
    });
}

#[global_allocator]
static COUNTING: Counting = Counting;

#[test]
fn the_states_a_thread_keeps_stay_under_their_limit() {
    wafio_engine_api::install(&FakeEngine);
    let rules: Vec<_> = (0..2000)
        .map(|i| {
            let value = format!(r#"(?i)['"=].{{0,{}}}kw{i}"#, 40 + i % 60);
            cached_rule_regex(&value);
            CustomGuiRule {
                id: format!("r{i}"),
                enabled: true,
                logic: "and".into(),
                action: "block".into(),
                conditions: vec![RuleCondition {
                    field: "query".into(),
                    operator: "regex".into(),
                    value,
                    ..Default::default()
                }],
                ..Default::default()
            }
        })
        .collect();
    let cfg = AnalyzeConfig {
        custom_gui_rules: rules,
        ..Default::default()
    };
    let req = IncomingRequest {
        method: b"GET".to_vec(),
        uri: format!("/p?{}", "'xx=xxxxx".repeat(40)).into_bytes(),
        headers: Headers::new(),
        remote_address: b"203.0.113.4:1234".to_vec(),
        ..Default::default()
    };
    let before = LIVE.get();
    PEAK.set(before);
    analyze(&req, &cfg);
    let most = (PEAK.get() - before) >> 10;
    // 8 MiB of states, and what the request itself takes.
    assert!(most < 10 << 10, "{most} KiB");
}
