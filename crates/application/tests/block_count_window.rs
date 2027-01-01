//! `count_window_sec`: the block policy hands its window to the store with every counted block.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use wafio_application::deps::engine::{bot_protection_from_rules, load_rules_json};
use wafio_application::{AnalyzeConfig, BlockStore, analyze};
use wafio_domain::IncomingRequest;

#[derive(Default)]
struct Windows(Mutex<Vec<Option<Duration>>>);

impl BlockStore for Windows {
    fn block_until(&self, _: &[u8]) -> Option<Instant> {
        None
    }
    fn record_block(&self, _: &[u8], window: Option<Duration>) {
        self.0.lock().expect("lock").push(window);
    }
    fn block_count(&self, _: &[u8]) -> i64 {
        0
    }
    fn set_block_until(&self, _: &[u8], _: Instant) {}
    fn clear_block(&self, _: &[u8]) {}
    fn note_client(&self, _: &[u8], _: &[u8]) {}
    fn clear_client(&self, _: &[u8]) -> usize {
        0
    }
}

#[test]
fn the_window_of_the_policy_reaches_the_store() {
    for (key, want) in [
        ("", None),
        (r#","count_window_sec":0"#, None),
        (
            r#","count_window_sec":86400"#,
            Some(Duration::from_secs(86400)),
        ),
    ] {
        let rules = format!(
            r#"{{"bot_protection":{{"enabled":true,"mode":"block","ua_blocklist":["evilbot"]}},"block_policy":{{"enabled":true{key}}}}}"#
        );
        let res = load_rules_json(rules.as_bytes()).expect("rules");
        let store = Arc::new(Windows::default());
        let cfg = AnalyzeConfig {
            block_store: Some(store.clone()),
            project_id: "p1".into(),
            block_policy: res.block_policy,
            bot_protection: res
                .bot_protection
                .as_ref()
                .map(|b| Arc::new(bot_protection_from_rules(b))),
            ..Default::default()
        };
        let r = analyze(
            &IncomingRequest {
                method: "GET".into(),
                uri: "/".into(),
                forwarded_path: b"/".to_vec(),
                remote_address: "203.0.113.7".into(),
                user_agent: "evilbot".into(),
                ..Default::default()
            },
            &cfg,
        );
        assert_eq!(r.action, "block", "{key}");
        assert_eq!(*store.0.lock().expect("lock"), [want], "{key}");
    }
}
