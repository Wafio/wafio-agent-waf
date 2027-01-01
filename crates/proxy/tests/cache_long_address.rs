//! The response cache and long addresses: up to the longest key a copy is made, past it the request
//! goes to the application as it is.

#[path = "common/cache_site.rs"]
mod cache_site;
mod common;

use cache_site::*;
use common::*;

#[tokio::test]
async fn an_address_over_the_longest_key_goes_to_the_application_and_is_not_kept() {
    let s = site(counting("200 OK", PUBLIC).await, spec(), |_| {}).await;
    let long = get(&format!("/p?q={}", "a".repeat(4096)));
    for answer in ["answer 1", "answer 2"] {
        let reply = fetch(s.addr, &long).await;
        assert_eq!(
            (reply.status, x_cache(&reply), reply.text().as_str()),
            (200, "BYPASS", answer)
        );
    }
    assert!(answer_files(&s.dir.0).is_empty());
    let counted = s.host.counters("shop").unwrap();
    assert_eq!((counted.bypass, counted.misses, counted.objects), (2, 0, 0));
    // An address the length of a signed URL or of a search with many filters is kept.
    let signed = get(&format!("/p?q={}", "a".repeat(3900)));
    assert_eq!(x_cache(&fetch(s.addr, &signed).await), "MISS");
    assert_eq!(x_cache(&fetch(s.addr, &signed).await), "HIT");
}
