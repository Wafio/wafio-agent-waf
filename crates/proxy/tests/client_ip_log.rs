//! The line about forwarded headers that name different clients comes once for an app, not once a request.

mod common;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use common::*;
use tracing::{Event, Metadata, Subscriber, field, span};

/// Counts the events whose message holds "name different clients".
struct Lines(Arc<AtomicUsize>);

impl Subscriber for Lines {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &span::Attributes<'_>) -> span::Id {
        span::Id::from_u64(1)
    }
    fn record(&self, _: &span::Id, _: &span::Record<'_>) {}
    fn record_follows_from(&self, _: &span::Id, _: &span::Id) {}
    fn event(&self, event: &Event<'_>) {
        struct Holds(bool);
        impl field::Visit for Holds {
            fn record_debug(&mut self, _: &field::Field, value: &dyn std::fmt::Debug) {
                self.0 |= format!("{value:?}").contains("name different clients");
            }
        }
        let mut holds = Holds(false);
        event.record(&mut holds);
        if holds.0 {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    fn enter(&self, _: &span::Id) {}
    fn exit(&self, _: &span::Id) {}
}

#[tokio::test]
async fn forwarded_headers_that_disagree_are_logged_once_for_an_app() {
    let lines = Arc::new(AtomicUsize::new(0));
    tracing::subscriber::set_global_default(Lines(lines.clone())).unwrap();
    let up = http_upstream().await;
    let upstream = format!("http://{}", up.addr);
    let ports = [free_port(), free_port()];
    let apps = ["a", "b"]
        .into_iter()
        .zip(ports)
        .map(|(id, port)| {
            let mut a = app(id, port, &upstream);
            a.proxy_config =
                br#"{"trust_forwarded":true,"trusted_proxies":["127.0.0.1"]}"#.to_vec();
            a
        })
        .collect();
    let (_harness, _) = Harness::serve(apps);
    let request = b"GET / HTTP/1.1\r\nHost: app.test\r\nX-Forwarded-For: 203.0.113.4\r\nX-Real-IP: 198.51.100.7\r\n\r\n";
    for port in ports {
        for _ in 0..3 {
            let reply = one(format!("127.0.0.1:{port}").parse().unwrap(), request).await;
            assert_eq!(reply.status, 200);
        }
    }
    assert_eq!(
        lines.load(Ordering::SeqCst),
        2,
        "one line for each of the two apps"
    );
}
