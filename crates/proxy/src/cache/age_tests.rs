//! The age of an answer, which counts against the lifetime it is kept for.

use super::*;
use crate::response::http_date;

const NOW: u64 = 1_700_000_000;

/// The seconds an answer with these headers is kept for, and the age it is kept with.
fn kept_for(headers: &[(&str, &str)]) -> Result<(u64, u32), NotKept> {
    let req = InboundRequest::from_head(b"GET /a HTTP/1.1\r\nHost: shop.test\r\n\r\n");
    let ask = Ask {
        primary: b"a".to_vec(),
        primary_id: primary_id(b"a"),
        bucket: Bucket::Identity,
        fillable: true,
        cookie: false,
        rule_ttl: None,
        rule_signed_in: false,
        purge_gen: 0,
    };
    let resp = OutboundResponse::from_upstream(
        200,
        false,
        headers.iter().map(|(k, v)| (k.as_bytes(), v.as_bytes())),
    );
    let settings = Settings::new(&CacheSpec::default());
    decide(&settings, &ask, &req, &resp, NOW)
        .map(|p| (p.times.fresh_until - NOW, p.times.initial_age))
}

#[test]
fn the_age_is_the_larger_of_age_and_the_time_since_date() {
    let ago = |seconds: u64| http_date(NOW - seconds);
    let ten_minutes = ("Cache-Control", "max-age=600");
    let date = ("Date", &ago(100)[..]);
    assert_eq!(kept_for(&[ten_minutes, date]), Ok((500, 100)));
    assert_eq!(
        kept_for(&[ten_minutes, date, ("Age", "200")]),
        Ok((400, 200))
    );
    assert_eq!(
        kept_for(&[ten_minutes, date, ("Age", "50")]),
        Ok((500, 100))
    );
    // A clock ahead of the agent's, and a date that cannot be read, add nothing.
    let ahead = http_date(NOW + 100);
    assert_eq!(kept_for(&[ten_minutes, ("Date", &ahead)]), Ok((600, 0)));
    assert_eq!(
        kept_for(&[ten_minutes, ("Date", "yesterday")]),
        Ok((600, 0))
    );
    assert_eq!(
        kept_for(&[ten_minutes, ("Date", &ago(600))]),
        Err(NotKept::NoLifetime)
    );
}

#[test]
fn an_answer_past_its_expires_is_not_kept() {
    let date = http_date(NOW - 86_400);
    let past = http_date(NOW - 3600);
    assert_eq!(
        kept_for(&[("Date", &date), ("Expires", &past)]),
        Err(NotKept::NoLifetime)
    );
    // One still to come is kept until then.
    let to_come = http_date(NOW + 3600);
    assert_eq!(
        kept_for(&[("Date", &date), ("Expires", &to_come)]),
        Ok((3600, 86_400))
    );
}
