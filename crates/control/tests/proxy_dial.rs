//! The control-plane dial through an outbound proxy: `HTTPS_PROXY` and `NO_PROXY` decide, a
//! `CONNECT host:port` carries the unresolved target name, a refusal is a dial error. One
//! test, because the process environment is read once.

mod proxied;

use std::sync::atomic::Ordering;

use proxied::{SOCKETS_AT_WELCOME, control_plane, link, proxy};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_control_link_dials_through_https_proxy() {
    let cp = control_plane().await;
    let (pp, seen) = proxy(None, cp).await;
    // Before the first dial: the environment is read once. A lower-case HTTP_PROXY pointing
    // nowhere must be ignored (the channel only reads HTTPS_PROXY).
    unsafe {
        std::env::set_var("https_proxy", format!("http://u:p@127.0.0.1:{pp}"));
        std::env::set_var("HTTP_PROXY", "http://127.0.0.1:1");
        std::env::set_var("NO_PROXY", "skip.test, .internal");
    }

    // The name does not resolve here: only the proxy can reach it.
    link(&format!("cp.test:{cp}"))
        .exchange_hello()
        .await
        .unwrap();
    // The link to the proxy and the proxy to the control plane, two ends each: the link opens no
    // connection to itself on the way.
    assert_eq!(SOCKETS_AT_WELCOME.load(Ordering::SeqCst), 4);
    {
        let heads = seen.lock().unwrap();
        assert_eq!(heads.len(), 1, "{heads:?}");
        assert!(
            heads[0].starts_with(&format!("CONNECT cp.test:{cp} HTTP/1.1\r\n")),
            "{}",
            heads[0]
        );
        assert!(
            heads[0].contains(&format!("\r\nHost: cp.test:{cp}\r\n")),
            "{}",
            heads[0]
        );
        assert!(
            heads[0].contains("\r\nProxy-Authorization: Basic dTpw\r\n"),
            "{}",
            heads[0]
        );
    }

    // NO_PROXY: dialled directly, which cannot resolve; the proxy hears nothing.
    let e = link(&format!("skip.test:{cp}"))
        .exchange_hello()
        .await
        .unwrap_err();
    assert!(!e.rejected(), "{e}");
    assert_eq!(seen.lock().unwrap().len(), 1);
    let e = link(&format!("db.internal:{cp}"))
        .exchange_hello()
        .await
        .unwrap_err();
    assert!(!e.rejected(), "{e}");
    assert_eq!(seen.lock().unwrap().len(), 1);

    // A refusal is a dial error, not a rejection of the agent.
    let e = link(&format!("denied.test:{cp}"))
        .exchange_hello()
        .await
        .unwrap_err();
    assert!(!e.rejected(), "{e}");
    assert!(
        e.to_string().contains(
            "transport: Error while dialing: failed to do connect handshake, response: \"HTTP/1.1 403 Forbidden"
        ),
        "{e}"
    );

    // Loopback is never proxied, so a local control plane works whatever HTTPS_PROXY says.
    link(&format!("127.0.0.1:{cp}"))
        .exchange_hello()
        .await
        .unwrap();
    assert_eq!(
        seen.lock().unwrap().len(),
        2,
        "only cp.test and denied.test were proxied"
    );
}
