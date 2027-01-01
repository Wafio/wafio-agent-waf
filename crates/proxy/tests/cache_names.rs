//! Request headers in the spellings an application reads as one name, and lines the connection
//! takes out, with the response cache on.

#[path = "common/cache_site.rs"]
mod cache_site;
mod common;

use cache_site::*;

#[tokio::test]
async fn an_override_with_dots_and_a_header_named_in_connection_bypass_the_cache() {
    let s = site(counting("200 OK", PUBLIC).await, spec(), |_| {}).await;
    for line in [
        "X.HTTP.Method.Override: HEAD",
        "Connection: Accept-Language",
        "Connection: keep-alive, X-Theme",
    ] {
        let reply = fetch(s.addr, &with("/a", &[line])).await;
        assert_eq!(x_cache(&reply), "BYPASS", "{line}");
    }
    // The words of the connection itself take nothing the application reads.
    let reply = fetch(s.addr, &with("/a", &["Connection: keep-alive, TE"])).await;
    assert_eq!(x_cache(&reply), "MISS");
}

#[tokio::test]
async fn vary_reads_a_request_header_in_every_spelling() {
    let up = counting(
        "200 OK",
        "Cache-Control: public, max-age=600\r\nVary: Accept-Language\r\n",
    )
    .await;
    let s = site(up, spec(), |_| {}).await;
    let plain = with("/v", &["Accept-Language: en"]);
    for spelled in ["Accept_Language: xx", "Accept.Language: yy"] {
        let both = with("/v", &["Accept-Language: en", spelled]);
        assert_eq!(x_cache(&fetch(s.addr, &both).await), "MISS", "{spelled}");
    }
    assert_eq!(x_cache(&fetch(s.addr, &plain).await), "MISS");
    assert_eq!(x_cache(&fetch(s.addr, &plain).await), "HIT");
}
