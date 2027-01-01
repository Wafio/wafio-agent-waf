//! The next order, its backoff, hand-overs between processes and the metrics.

use super::*;
use crate::tls::acme::ca::CaError;

// The next order: its time, a crash, and what is counted.

const DIR: &str = "https://ca.test/dir";
const T0: i64 = 1_800_000_000;

fn acme(request_id: &str) -> String {
    format!(
        r#"{{"listen":"0.0.0.0:443","hosts":["shop.example.com"],"source":"acme","acme_request_id":"{request_id}"}}"#
    )
}

/// The order that is due at `now`, which counts as running from then on.
fn order(k: &mut Keys, now: i64) -> Job {
    match k.next_order(now, DIR).0 {
        NextOrder::Order(job) => job,
        NextOrder::Wait(until) => {
            panic!("an order is due at {now}, not waiting until {until:?}")
        }
    }
}

/// The time the next order waits for, if it waits.
fn waits_until(k: &mut Keys, now: i64) -> Option<i64> {
    match k.next_order(now, DIR).0 {
        NextOrder::Wait(until) => until,
        NextOrder::Order(job) => panic!("no order is due at {now}, one is: {job:?}"),
    }
}

fn fails(k: &mut Keys, job: &Job, now: i64, error: CaError) {
    k.finish_order(job, Err(error), &CertBook::default(), DIR, now);
}

fn record_on_disk(s: &Scratch) -> AppRecord {
    state_on_disk(&s.dir()).apps[APP].clone()
}

fn rate_limited(retry_after: Option<&str>) -> CaError {
    CaError {
        problem: Some(acme::wait::RATE_LIMITED.to_owned()),
        text: "too many certificates already issued".to_owned(),
        retry_after: retry_after.map(str::to_owned),
    }
}

/// A certificate that is a year long from a fortnight before `T0`: not due for renewal for
/// months.
fn issued() -> Issued {
    let (pem, key) = acme::mock::dated_pair(&["shop.example.com"], (2027, 1, 1), (2028, 1, 1));
    Issued {
        key,
        file: Zeroizing::new(pem),
    }
}

#[test]
fn the_backoff_is_10_minutes_1_hour_4_hours_12_hours_then_a_day_and_a_success_resets_it() {
    let s = Scratch::new();
    let mut k = keys(&s);
    apply(&mut k, &[(APP, acme("r1"))]);
    let mut now = T0;
    for (failures, wait) in [
        (1, 600),
        (2, 3600),
        (3, 4 * 3600),
        (4, 12 * 3600),
        (5, 86_400),
        (6, 86_400),
        (7, 86_400),
    ] {
        let job = order(&mut k, now);
        fails(&mut k, &job, now, CaError::new("the authority said no"));
        let record = record_on_disk(&s);
        assert_eq!(
            (record.failures, record.next_attempt_unix - now),
            (failures, wait)
        );
        let at = record.next_attempt_unix;
        assert_eq!(waits_until(&mut k, at - 1), Some(at), "not a second before");
        now = at;
    }

    // A success forgets the failures, and the next failure is the first again.
    let job = order(&mut k, now);
    k.finish_order(&job, Ok(issued()), &book_of(&[APP]), DIR, now);
    let record = record_on_disk(&s);
    assert_eq!(
        (
            record.failures,
            record.next_attempt_unix,
            record.worked.as_str()
        ),
        (0, 0, job.kind.as_str())
    );
    assert_eq!(record.directory, DIR);
    // The certificate is whole now and nothing is due; a new id asks for another.
    apply(&mut k, &[(APP, acme("r2"))]);
    let job = order(&mut k, now + 1);
    fails(&mut k, &job, now + 1, CaError::new("no"));
    let record = record_on_disk(&s);
    assert_eq!((record.failures, record.next_attempt_unix), (1, now + 601));
}

#[test]
fn a_new_request_id_starts_the_backoff_again_and_is_ordered_at_once() {
    let s = Scratch::new();
    let mut k = keys(&s);
    apply(&mut k, &[(APP, acme("r1"))]);
    let mut now = T0;
    for _ in 0..3 {
        let job = order(&mut k, now);
        fails(&mut k, &job, now, CaError::new("no"));
        now = record_on_disk(&s).next_attempt_unix;
    }
    let record = record_on_disk(&s);
    assert_eq!(record.failures, 3);
    // Inside the backoff of four hours, the new id goes at once, and its first failure is the
    // first rung of the ladder.
    let inside = now - 3600;
    apply(&mut k, &[(APP, acme("r2"))]);
    let job = order(&mut k, inside);
    assert_eq!(job.request_id, "r2");
    fails(&mut k, &job, inside, CaError::new("no"));
    let record = record_on_disk(&s);
    assert_eq!(
        (
            record.failures,
            record.next_attempt_unix,
            record.request_id.as_str()
        ),
        (1, inside + 600, "r2")
    );
}

#[test]
fn a_rate_limit_waits_for_the_time_the_authority_names_and_a_new_request_id_does_not_lift_it() {
    let s = Scratch::new();
    let mut k = keys(&s);
    apply(&mut k, &[(APP, acme("r1"))]);
    let job = order(&mut k, T0);
    fails(&mut k, &job, T0, rate_limited(Some("7200")));
    let record = record_on_disk(&s);
    assert_eq!(
        (record.next_attempt_unix, record.ca_wait_unix),
        (T0 + 600, T0 + 7200),
        "the backoff of the agent and the wait of the authority are kept apart"
    );
    // The agent's backoff is over at T0 + 600: the authority's wait holds the order.
    assert_eq!(waits_until(&mut k, T0 + 601), Some(T0 + 7200));
    let [status] = &k.statuses(Some(APP))[..] else {
        panic!("one status");
    };
    assert_eq!(
        (
            status.state.as_str(),
            status.request_id.as_str(),
            status.next_attempt_unix
        ),
        ("failed", "r1", T0 + 7200),
        "the status gives the time the worker waits for"
    );

    // A new request id lifts the backoff, not the wait; its status is failed with that time.
    apply(&mut k, &[(APP, acme("r2"))]);
    assert_eq!(waits_until(&mut k, T0 + 601), Some(T0 + 7200));
    let [status] = &k.statuses(Some(APP))[..] else {
        panic!("one status");
    };
    assert_eq!(
        (
            status.state.as_str(),
            status.request_id.as_str(),
            status.next_attempt_unix
        ),
        ("failed", "r2", T0 + 7200)
    );
    assert!(
        status.error.contains("too many certificates"),
        "{}",
        status.error
    );
    assert_eq!(waits_until(&mut k, T0 + 7199), Some(T0 + 7200));

    // At its end the new id is ordered, and a failure that is no rate limit leaves no wait.
    let job = order(&mut k, T0 + 7200);
    assert_eq!(job.request_id, "r2");
    fails(&mut k, &job, T0 + 7200, CaError::new("no"));
    let record = record_on_disk(&s);
    assert_eq!(
        (
            record.failures,
            record.next_attempt_unix,
            record.ca_wait_unix
        ),
        (1, T0 + 7800, 0)
    );
}

#[test]
fn a_change_of_source_does_not_lift_the_wait_of_the_authority() {
    let s = Scratch::new();
    let mut k = keys(&s);
    apply(&mut k, &[(APP, acme("r1"))]);
    let job = order(&mut k, T0);
    fails(&mut k, &job, T0, rate_limited(Some("7200")));

    // The app is uploaded for a while and then ordered again, under a new id.
    apply(&mut k, &[(APP, uploaded(X, &"ab".repeat(32)))]);
    apply(&mut k, &[(APP, acme("r2"))]);
    assert_eq!(waits_until(&mut k, T0 + 601), Some(T0 + 7200));
    let [status] = &k.statuses(Some(APP))[..] else {
        panic!("one status");
    };
    assert_eq!(
        (
            status.state.as_str(),
            status.request_id.as_str(),
            status.next_attempt_unix
        ),
        ("failed", "r2", T0 + 7200)
    );
    assert!(
        status.error.contains("too many certificates"),
        "{}",
        status.error
    );
    assert_eq!(record_on_disk(&s).ca_wait_unix, T0 + 7200);
    // Once it has passed, the order goes ahead.
    assert_eq!(order(&mut k, T0 + 7200).request_id, "r2");
}

#[test]
fn taking_the_tls_object_off_and_putting_it_back_does_not_lift_the_wait_of_the_authority() {
    let s = Scratch::new();
    let mut k = keys(&s);
    apply(&mut k, &[(APP, acme("r1"))]);
    let job = order(&mut k, T0);
    fails(&mut k, &job, T0, rate_limited(Some("7200")));

    apply(&mut k, &[]);
    assert_eq!(record_on_disk(&s).ca_wait_unix, T0 + 7200);
    apply(&mut k, &[(APP, acme("r2"))]);
    assert_eq!(waits_until(&mut k, T0 + 601), Some(T0 + 7200));
    assert_eq!(order(&mut k, T0 + 7200).request_id, "r2");
}

#[test]
fn a_rate_limit_waits_an_hour_at_least_and_a_week_at_most() {
    for (retry_after, wait) in [
        (None, 3600),
        (Some("60"), 3600),
        (Some("not a time"), 3600),
        (Some("90000"), 90_000),
        (Some("99999999999999999999"), 7 * 86_400),
    ] {
        let s = Scratch::new();
        let mut k = keys(&s);
        apply(&mut k, &[(APP, acme("r1"))]);
        let job = order(&mut k, T0);
        fails(&mut k, &job, T0, rate_limited(retry_after));
        assert_eq!(
            record_on_disk(&s).ca_wait_unix - T0,
            wait,
            "{retry_after:?}"
        );
    }
}

#[test]
fn the_start_of_an_order_is_on_disk_and_a_start_that_finds_it_counts_it() {
    let s = Scratch::new();
    let mut k = keys(&s);
    apply(&mut k, &[(APP, acme("r1"))]);
    let job = order(&mut k, T0);
    assert!(!s.dir().join(STATE_FILE).exists(), "nothing yet");
    k.begin_attempt(&job, T0 + 1).unwrap();
    let record = record_on_disk(&s);
    assert_eq!(
        (
            record.attempt_started,
            record.attempt_request_id.as_str(),
            record.interrupted
        ),
        (T0 + 1, "r1", 0)
    );

    // The process is killed: it lets go of nothing but the lock, which the system takes.
    drop(k);
    let mut k = keys(&s);
    apply(&mut k, &[(APP, acme("r1"))]);
    // The first unfinished attempt is no failure; the order is made again at once.
    let job = order(&mut k, T0 + 6);
    let record = record_on_disk(&s);
    assert_eq!(
        (record.attempt_started, record.interrupted, record.failures),
        (0, 1, 0)
    );
    k.begin_attempt(&job, T0 + 6).unwrap();
    assert_eq!(
        record_on_disk(&s).interrupted,
        1,
        "carried with the next note"
    );

    // Killed again: the second in a row is a failure, with the backoff, and no order.
    drop(k);
    let mut k = keys(&s);
    apply(&mut k, &[(APP, acme("r1"))]);
    let (next, changed) = k.next_order(T0 + 11, DIR);
    assert!(matches!(next, NextOrder::Wait(Some(at)) if at == T0 + 11 + 600));
    assert!(changed, "the failure it counts is for the caller to report");
    let record = record_on_disk(&s);
    assert_eq!(
        (
            record.failures,
            record.next_attempt_unix,
            record.request_id.as_str()
        ),
        (1, T0 + 611, "r1")
    );
    assert_eq!(record.error, INTERRUPTED);
    let [status] = &k.statuses(Some(APP))[..] else {
        panic!("one status");
    };
    assert_eq!(
        (
            status.state.as_str(),
            status.next_attempt_unix,
            status.error.as_str()
        ),
        ("failed", T0 + 611, INTERRUPTED)
    );

    // A start inside the wait finds nothing unfinished, and orders nothing.
    drop(k);
    let mut k = keys(&s);
    apply(&mut k, &[(APP, acme("r1"))]);
    assert_eq!(waits_until(&mut k, T0 + 16), Some(T0 + 611));
    assert!(
        !k.next_order(T0 + 17, DIR).1,
        "nothing counted, nothing to say"
    );

    // After the wait the order is made, and killed again: the next one counts at once, with
    // the next rung of the ladder, and does not order again before it.
    let job = order(&mut k, T0 + 611);
    k.begin_attempt(&job, T0 + 611).unwrap();
    drop(k);
    let mut k = keys(&s);
    apply(&mut k, &[(APP, acme("r1"))]);
    assert_eq!(waits_until(&mut k, T0 + 616), Some(T0 + 616 + 3600));
    assert_eq!(record_on_disk(&s).failures, 2);

    // An order that ends, whatever way, is no unfinished attempt: the count starts again.
    let job = order(&mut k, T0 + 616 + 3600);
    k.begin_attempt(&job, T0 + 4300).unwrap();
    fails(&mut k, &job, T0 + 4300, CaError::new("no"));
    let record = record_on_disk(&s);
    assert_eq!(
        (
            record.attempt_started,
            record.attempt_request_id.as_str(),
            record.interrupted
        ),
        (0, "", 0)
    );
    assert_eq!(record.failures, 3);
}

#[test]
fn an_attempt_without_a_note_in_the_state_file_is_not_made() {
    let s = Scratch::new();
    let mut first = keys(&s);
    apply(&mut first, &[(APP, acme("r1"))]);
    let job = order(&mut first, T0);
    // A process that does not hold the lock cannot write the note, so it asks nothing.
    let mut second = keys(&s);
    apply(&mut second, &[(APP, acme("r1"))]);
    assert!(second.begin_attempt(&job, T0).is_err());
    assert!(first.begin_attempt(&job, T0).is_ok());
}

/// A first process that holds the lock with an order begun, and a second that started over the
/// same directory meanwhile and has read that note.
fn begun_with_a_successor(s: &Scratch) -> (Keys, Keys, CertBook) {
    let mut first = keys(s);
    apply(&mut first, &[(APP, acme("r1"))]);
    let job = order(&mut first, T0);
    first.begin_attempt(&job, T0).unwrap();
    let mut second = keys(s);
    assert!(!second.holds_lock());
    assert_eq!(second.state.apps[APP].attempt_started, T0);
    apply(&mut second, &[(APP, acme("r1"))]);
    (first, second, book_of(&[APP]))
}

#[test]
fn an_order_cut_short_by_a_hand_over_is_no_crash_for_the_process_that_takes_over() {
    let s = Scratch::new();
    let (mut first, mut second, book) = begun_with_a_successor(&s);
    first.release();
    assert!(second.take_over(&book));
    let job = order(&mut second, T0 + 3);
    assert_eq!(job.request_id, "r1", "it orders at once");
    let record = &second.state.apps[APP];
    assert_eq!(
        (record.interrupted, record.failures, record.attempt_started),
        (0, 0, 0),
        "neither a crash nor a failure"
    );
    // Nor does the one after it count the attempt the successor has begun as a crash.
    second.begin_attempt(&job, T0 + 3).unwrap();
    assert_eq!(record_on_disk(&s).interrupted, 0);
}

#[test]
fn an_order_the_predecessor_finishes_is_adopted_and_counts_for_nothing() {
    let s = Scratch::new();
    let (mut first, mut second, book) = begun_with_a_successor(&s);
    // The predecessor's order ends in a failure after the successor read its note.
    let job = Job {
        app_id: APP.to_owned(),
        hosts: vec!["shop.example.com".to_owned()],
        request_id: "r1".to_owned(),
        kind: acme::Kind::TlsAlpn01,
        missing_listener: None,
    };
    fails(&mut first, &job, T0 + 2, CaError::new("no"));
    first.release();
    assert!(second.take_over(&book));
    let record = &second.state.apps[APP];
    assert_eq!(
        (record.failures, record.attempt_started, record.interrupted),
        (1, 0, 0),
        "the failure is adopted, and the note of the order is gone with it"
    );
    assert_eq!(waits_until(&mut second, T0 + 3), Some(T0 + 602));
}

#[test]
fn an_order_that_a_killed_predecessor_left_unfinished_counts_for_the_successor() {
    let s = Scratch::new();
    let (first, mut second, book) = begun_with_a_successor(&s);
    drop(first);
    assert!(second.take_over(&book));
    let job = order(&mut second, T0 + 6);
    assert_eq!(job.request_id, "r1");
    assert_eq!(second.state.apps[APP].interrupted, 1);
}

#[test]
fn a_state_the_agent_could_not_read_back_is_not_written_and_the_file_stays() {
    let s = Scratch::new();
    let mut k = keys(&s);
    apply(&mut k, &[(APP, acme("r1"))]);
    let job = order(&mut k, T0);
    fails(&mut k, &job, T0, CaError::new("no"));
    let before = std::fs::read(s.dir().join(STATE_FILE)).unwrap();

    // More apps than a file can hold, as a corrupt or hostile state in memory might say.
    let mut state = StateFile::default();
    for n in 0..20_000 {
        let record = AppRecord {
            error: "e".repeat(1024),
            request_id: format!("request-{n}"),
            directory: "d".repeat(64),
            ..AppRecord::default()
        };
        state
            .apps
            .insert(format!("{n:08x}-0000-4000-8000-000000000000"), record);
    }
    k.state = state;
    assert!(!k.save_state());
    assert_eq!(std::fs::read(s.dir().join(STATE_FILE)).unwrap(), before);
    assert!(
        k.begin_attempt(&job, T0).is_err(),
        "no order without its note"
    );
    // The file is still one the agent reads.
    assert_eq!(StateFile::load(&k.dir).0.apps.len(), 1);
}

/// A key directory whose `state.json` holds this record for the app.
fn seeded_with_record(record: &str) -> Scratch {
    let s = Scratch::new();
    let state = format!(r#"{{"apps":{{"{APP}":{record}}}}}"#);
    keys(&s).dir.write(STATE_FILE, state.as_bytes()).unwrap();
    s
}

/// An issued certificate valid between two days.
fn dated(from: acme::mock::Day, to: acme::mock::Day) -> Issued {
    let (pem, key) = acme::mock::dated_pair(&["shop.example.com"], from, to);
    Issued {
        key,
        file: Zeroizing::new(pem),
    }
}

#[test]
fn a_certificate_that_is_due_for_renewal_when_it_is_kept_counts_as_a_failed_order() {
    let m = Arc::new(TlsMetrics::default());
    let s = Scratch::new();
    let mut k = keys(&s).with_metrics(m.clone());
    let book = book_of(&[APP]);
    apply(&mut k, &[(APP, acme("r1"))]);
    // It ended before T0, so it is due the moment it is kept.
    let mut now = T0;
    for (failures, wait) in [(1, 600), (2, 3600), (3, 4 * 3600)] {
        let job = order(&mut k, now);
        let issued = dated((2026, 10, 1), (2027, 1, 1));
        let leaf = leaf_sha256(&issued.key);
        k.finish_order(&job, Ok(issued), &book, DIR, now);
        let record = record_on_disk(&s);
        assert_eq!(
            (
                record.failures,
                record.next_attempt_unix - now,
                record.error.as_str(),
                record.tried_hosts.as_slice()
            ),
            (
                failures,
                wait,
                DUE_AT_ISSUE,
                ["shop.example.com".to_owned()].as_slice()
            )
        );
        assert_eq!(
            record.served,
            Some(format!("acme-{APP}.pem")),
            "it is served"
        );
        let [status] = &k.statuses(Some(APP))[..] else {
            panic!("one status");
        };
        assert_eq!(
            (
                status.state.as_str(),
                status.error.as_str(),
                status.next_attempt_unix,
                status.leaf_sha256.as_str()
            ),
            ("failed", DUE_AT_ISSUE, now + wait, leaf.as_str()),
            "it is described, and the next order is when the wait ends"
        );
        assert_eq!(waits_until(&mut k, now + wait - 1), Some(now + wait));
        now += wait;
    }

    // A certificate that is not due ends it: the failures are forgotten.
    let job = order(&mut k, now);
    k.finish_order(&job, Ok(issued()), &book, DIR, now);
    let record = record_on_disk(&s);
    assert_eq!(
        (
            record.failures,
            record.next_attempt_unix,
            record.error.as_str()
        ),
        (0, 0, "")
    );
    assert_eq!(k.statuses(Some(APP))[0].state, "active");
    // Four orders gave a certificate, and none failed.
    let text = metric_lines(&m);
    assert!(
        text.contains("wafio_waf_acme_orders_total{result=\"issued\"} 4\n")
            && text.contains("wafio_waf_acme_orders_total{result=\"failed\"} 0\n"),
        "{text}"
    );
}

#[test]
fn a_certificate_due_within_a_minute_of_being_kept_counts_as_failed_and_a_later_one_does_not() {
    let s = Scratch::new();
    let mut k = keys(&s);
    let book = book_of(&[APP]);
    apply(&mut k, &[(APP, acme("r1"))]);
    // Valid from a second before it is kept, for `lasts` seconds.
    let kept_at = |now: i64, lasts: u64| {
        let from = u64::try_from(now - 1).unwrap();
        let (pem, key) = acme::mock::short_pair(&["shop.example.com"], from, lasts);
        Issued {
            key,
            file: Zeroizing::new(pem),
        }
    };

    // Ten seconds: its renewal is 6 seconds after it is kept.
    let job = order(&mut k, T0);
    k.finish_order(&job, Ok(kept_at(T0, 10)), &book, DIR, T0);
    let record = record_on_disk(&s);
    assert_eq!(
        (
            record.failures,
            record.next_attempt_unix - T0,
            record.error.as_str()
        ),
        (1, 600, DUE_AT_ISSUE)
    );
    assert_eq!(k.statuses(Some(APP))[0].state, "failed");

    // Two minutes: its renewal is 79 seconds after it is kept, and a private authority that
    // issues such certificates is renewed from by the schedule, not held back.
    let now = T0 + 600;
    let job = order(&mut k, now);
    k.finish_order(&job, Ok(kept_at(now, 120)), &book, DIR, now);
    let record = record_on_disk(&s);
    assert_eq!(
        (
            record.failures,
            record.next_attempt_unix,
            record.error.as_str()
        ),
        (0, 0, "")
    );
    assert_eq!(k.statuses(Some(APP))[0].state, "active");
    assert_eq!(waits_until(&mut k, now + 1), Some(now + 79));
}

#[test]
fn a_due_certificate_for_a_new_request_id_starts_the_ladder_again() {
    let s = Scratch::new();
    let mut k = keys(&s);
    let book = book_of(&[APP]);
    apply(&mut k, &[(APP, acme("r1"))]);
    for failures in 1..=2_u32 {
        let at = T0 + i64::from(failures) * 100_000;
        let job = order(&mut k, at);
        k.finish_order(&job, Ok(dated((2026, 10, 1), (2027, 1, 1))), &book, DIR, at);
        assert_eq!(record_on_disk(&s).failures, failures);
    }
    // The new id is ordered at once, and its certificate is due again: the first rung.
    apply(&mut k, &[(APP, acme("r2"))]);
    let at = T0 + 300_000;
    let job = order(&mut k, at);
    assert_eq!(job.request_id, "r2");
    k.finish_order(&job, Ok(dated((2026, 10, 1), (2027, 1, 1))), &book, DIR, at);
    let record = record_on_disk(&s);
    assert_eq!(
        (
            record.failures,
            record.next_attempt_unix,
            record.request_id.as_str()
        ),
        (1, at + 600, "r2")
    );
}

#[test]
fn a_wait_of_the_authority_that_has_passed_is_dropped_and_a_new_request_id_reports_pending() {
    let record = format!(
        r#"{{"request_id":"r1","failures":1,"tried":"tls-alpn-01","tried_hosts":["shop.example.com"],"next_attempt_unix":{},"ca_wait_unix":{},"error":"too many certificates"}}"#,
        T0 - 100,
        T0 - 5
    );
    let s = seeded_with_record(&record);
    let mut k = keys(&s);
    apply(&mut k, &[(APP, acme("r2"))]);
    // Before the look the wait is on record, and the status holds it against the new id.
    assert_eq!(k.statuses(Some(APP))[0].state, "failed");
    let (next, changed) = k.next_order(T0, DIR);
    let NextOrder::Order(job) = next else {
        panic!("an order is due");
    };
    assert_eq!(job.request_id, "r2");
    assert!(changed, "the status of the app changed with the look");
    assert_eq!(record_on_disk(&s).ca_wait_unix, 0);
    k.abandon_order(APP);
    let [status] = &k.statuses(Some(APP))[..] else {
        panic!("one status");
    };
    assert_eq!(
        (
            status.state.as_str(),
            status.error.as_str(),
            status.next_attempt_unix
        ),
        ("pending", "", 0)
    );
}

#[test]
fn a_wait_that_a_clock_set_ahead_left_is_cut_to_what_the_code_sets_at_the_next_look() {
    let month = 30 * 86_400;
    let record = format!(
        r#"{{"request_id":"r1","failures":1,"tried":"tls-alpn-01","tried_hosts":["shop.example.com"],"next_attempt_unix":{},"ca_wait_unix":{},"error":"too many certificates"}}"#,
        T0 + month,
        T0 + month
    );
    let s = seeded_with_record(&record);
    let mut k = keys(&s);
    apply(&mut k, &[(APP, acme("r1"))]);
    assert_eq!(k.statuses(Some(APP))[0].next_attempt_unix, T0 + month);
    // At most a week for the authority's wait and a day for the agent's own.
    let (next, changed) = k.next_order(T0, DIR);
    assert!(matches!(next, NextOrder::Wait(Some(at)) if at == T0 + 7 * 86_400));
    assert!(changed);
    let on_disk = record_on_disk(&s);
    assert_eq!(
        (on_disk.next_attempt_unix, on_disk.ca_wait_unix),
        (T0 + 86_400, T0 + 7 * 86_400)
    );
    assert_eq!(k.statuses(Some(APP))[0].next_attempt_unix, T0 + 7 * 86_400);
    // A look that finds nothing to cut says nothing.
    assert!(!k.next_order(T0 + 1, DIR).1);
    // The cut wait ends at its time, and the order follows.
    let job = order(&mut k, T0 + 7 * 86_400);
    assert_eq!(job.request_id, "r1");
    assert_eq!(record_on_disk(&s).ca_wait_unix, 0);
}

#[test]
fn a_hand_over_drops_the_note_of_the_order_and_keeps_the_crashes_counted_before_it() {
    let s = Scratch::new();
    let mut k = keys(&s);
    apply(&mut k, &[(APP, acme("r1"))]);
    let job = order(&mut k, T0);
    k.begin_attempt(&job, T0).unwrap();
    drop(k);
    // The process was killed during the order: the next start counts it once and orders again.
    let mut k = keys(&s);
    apply(&mut k, &[(APP, acme("r1"))]);
    let job = order(&mut k, T0 + 5);
    k.begin_attempt(&job, T0 + 5).unwrap();
    assert_eq!(record_on_disk(&s).interrupted, 1);
    k.release();
    let record = record_on_disk(&s);
    assert_eq!(
        (
            record.attempt_started,
            record.attempt_request_id.as_str(),
            record.interrupted
        ),
        (0, "", 1),
        "no crash of its own, and the earlier one is not forgotten"
    );
    // The process that takes over is killed during its order: that is the second in a row.
    let mut k = keys(&s);
    apply(&mut k, &[(APP, acme("r1"))]);
    let job = order(&mut k, T0 + 10);
    k.begin_attempt(&job, T0 + 10).unwrap();
    drop(k);
    let mut k = keys(&s);
    apply(&mut k, &[(APP, acme("r1"))]);
    assert_eq!(waits_until(&mut k, T0 + 15), Some(T0 + 15 + 600));
    assert_eq!(record_on_disk(&s).failures, 1);
}

fn metric_lines(m: &Arc<TlsMetrics>) -> String {
    let reg = wafio_agent_io::metrics::Registry::new();
    m.register(&reg);
    String::from_utf8(reg.write()).unwrap()
}

#[test]
fn orders_and_installs_are_counted_and_the_expiry_series_follows_what_is_served() {
    let m = Arc::new(TlsMetrics::default());
    let s = Scratch::new();
    let mut k = keys(&s).with_metrics(m.clone());
    let book = book_of(&[APP]);
    let f = fixture();

    // Orders: a failure, then a certificate.
    apply(&mut k, &[(APP, acme("r1"))]);
    let job = order(&mut k, T0);
    fails(&mut k, &job, T0, CaError::new("no"));
    assert!(
        !metric_lines(&m).contains("app_id="),
        "the placeholder has no series"
    );
    let job = order(&mut k, T0 + 600);
    k.finish_order(&job, Ok(issued()), &book, DIR, T0 + 600);
    let text = metric_lines(&m);
    assert!(
        text.contains("wafio_waf_acme_orders_total{result=\"failed\"} 1\n"),
        "{text}"
    );
    assert!(
        text.contains("wafio_waf_acme_orders_total{result=\"issued\"} 1\n"),
        "{text}"
    );
    let expiry = format!("wafio_waf_tls_certificate_expiry_seconds{{app_id=\"{APP}\"}} ");
    assert!(text.contains(&expiry), "{text}");
    assert!(
        text.matches("app_id=").count() == 1 && !text.contains(&format!("{OTHER_APP}\"")),
        "{text}"
    );

    // An order that is dropped, or one that is cut short once, counts as neither.
    apply(&mut k, &[(APP, acme("r2"))]);
    let job = order(&mut k, T0 + 700);
    k.begin_attempt(&job, T0 + 700).unwrap();
    apply(&mut k, &[]);
    k.finish_order(&job, Ok(issued()), &book, DIR, T0 + 800);
    let text = metric_lines(&m);
    assert!(
        text.contains("wafio_waf_acme_orders_total{result=\"issued\"} 1\n"),
        "{text}"
    );
    assert!(!text.contains("app_id="), "the app left the bundle: {text}");

    // Installs: a refusal and an install that holds, then the app stops serving it.
    apply(&mut k, &[(APP, uploaded(X, &f.ec.leaf))]);
    let book = book_of(&[APP]);
    assert_eq!(
        install_pair(&mut k, &book, &f.rsa, Y),
        Err(AckCode::NotInBundle)
    );
    assert_eq!(install_pair(&mut k, &book, &f.ec, X), Ok(()));
    let text = metric_lines(&m);
    for line in [
        "wafio_waf_certificate_installs_total{result=\"ok\"} 1\n",
        "wafio_waf_certificate_installs_total{result=\"not_in_bundle\"} 1\n",
    ] {
        assert!(text.contains(line), "{line}: {text}");
    }
    assert!(text.contains(&expiry), "served after the install: {text}");
    let nothing = r#"{"listen":"0.0.0.0:443","hosts":["shop.example.com"],"source":""}"#;
    apply(&mut k, &[(APP, nothing.to_owned())]);
    assert!(
        !metric_lines(&m).contains("app_id="),
        "it stops serving that certificate"
    );
}
