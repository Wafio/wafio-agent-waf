//! The first dial through a proxy at an `https://` address that says nothing to a ClientHello. A
//! file of its own, because the process environment is read once.

mod proxied;

use proxied::{control_plane, link, proxy};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_dial_outlasts_the_wait_for_a_silent_proxy() {
    let cp = control_plane().await;
    // It reads on for the end of a request head, so it says nothing to a ClientHello.
    let (pp, seen) = proxy(None, cp).await;
    // Before the first dial: the environment is read once.
    unsafe { std::env::set_var("https_proxy", format!("https://127.0.0.1:{pp}")) };

    link(&format!("cp.test:{cp}"))
        .exchange_hello()
        .await
        .unwrap();
    assert_eq!(seen.lock().unwrap().len(), 1);
}
