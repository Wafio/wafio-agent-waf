//! A country lookup that fails is logged once, not for each request. This file holds one test, so that no other
//! test has said it first.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tracing::{Event, Level, Metadata, Subscriber, span};
use wafio_application::deps::engine::load_rules_json;
use wafio_application::{AnalyzeConfig, GeoLookup, analyze};
use wafio_domain::IncomingRequest;

struct Broken;

impl GeoLookup for Broken {
    fn country(&self, _ip: &[u8]) -> Result<Vec<u8>, String> {
        Err("the Country method does not support the database".into())
    }
}

struct Warnings(Arc<AtomicUsize>);

impl Subscriber for Warnings {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        *metadata.level() == Level::WARN
    }
    fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }
    fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
    fn event(&self, _: &Event<'_>) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
    fn enter(&self, _: &span::Id) {}
    fn exit(&self, _: &span::Id) {}
}

#[test]
fn a_failed_country_lookup_is_logged_once() {
    let rules = br#"{"geo":{"allow_countries":["ID"],"block_unknown_country":true}}"#;
    let cfg = AnalyzeConfig {
        geo: load_rules_json(rules).expect("rules").geo,
        geo_lookup: Some(Arc::new(Broken)),
        ..Default::default()
    };
    let request = IncomingRequest {
        method: "GET".into(),
        uri: "/".into(),
        remote_address: b"203.0.113.4:1234".to_vec(),
        ..Default::default()
    };
    let warnings = Arc::new(AtomicUsize::new(0));
    tracing::subscriber::with_default(Warnings(warnings.clone()), || {
        for _ in 0..3 {
            assert_ne!(analyze(&request, &cfg).action, "block");
        }
    });
    assert_eq!(warnings.load(Ordering::SeqCst), 1);
}
