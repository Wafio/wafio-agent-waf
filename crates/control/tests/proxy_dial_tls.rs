//! The control-plane dial through an `https://` proxy: TLS to the proxy, `CONNECT` inside it, the
//! TLS of the link inside that. A file of its own, because the process environment is read once.

mod proxied;

use std::sync::Arc;

use pingora_rustls::{CryptoProvider, ServerConfig, TlsAcceptor};
use proxied::{control_plane, fixture, link, proxy};
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use wafio_control::proxy_env::{ProxyUrl, open_grpc_tunnel};

/// The proxy shows the fixture certificate of the control plane (`localhost`, 127.0.0.1).
fn acceptor() -> TlsAcceptor {
    pingora_rustls::install_default_crypto_provider();
    let (cert, key) = (fixture("server.crt"), fixture("server.key"));
    let (certs, key) =
        pingora_rustls::load_certs_and_key_files(cert.to_str().unwrap(), key.to_str().unwrap())
            .unwrap()
            .expect("fixture certificate and key");
    let config =
        ServerConfig::builder_with_provider(CryptoProvider::get_default().unwrap().clone())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(certs, key)
            .unwrap();
    TlsAcceptor::from(Arc::new(config))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_control_link_speaks_tls_to_an_https_proxy() {
    let cp = control_plane().await;
    // The proxy reads nothing that is not TLS, so a head it records came through TLS.
    let (pp, seen) = proxy(Some(acceptor()), cp).await;
    // Before the first dial: the environment is read once.
    unsafe {
        std::env::set_var("SSL_CERT_FILE", fixture("ca.crt"));
        std::env::set_var("https_proxy", format!("https://u:p@127.0.0.1:{pp}"));
    }

    link(&format!("cp.test:{cp}"))
        .exchange_hello()
        .await
        .unwrap();
    {
        let heads = seen.lock().unwrap();
        assert_eq!(heads.len(), 1, "{heads:?}");
        assert!(
            heads[0].starts_with(&format!("CONNECT cp.test:{cp} HTTP/1.1\r\n")),
            "{}",
            heads[0]
        );
        assert!(
            heads[0].contains("\r\nProxy-Authorization: Basic dTpw\r\n"),
            "{}",
            heads[0]
        );
    }

    // The certificate has to name the address the proxy is given as. A proxy of the same authority
    // at another address of this host is refused before anything is sent to it.
    let listener = TcpListener::bind("127.0.0.2:0").await.unwrap();
    let port = listener.local_addr().unwrap().port().to_string();
    let tls = acceptor();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        match tls.accept(tcp).await {
            Ok(mut c) => c.read(&mut [0u8; 1]).await.unwrap_or(0),
            Err(_) => 0,
        }
    });
    let misnamed = ProxyUrl {
        scheme: "https".into(),
        host: "127.0.0.2".into(),
        port,
        user: Some((b"u".to_vec(), b"p".to_vec())),
    };
    let e = open_grpc_tunnel(&misnamed, "cp.test:1", "t/1")
        .await
        .err()
        .unwrap();
    assert!(e.contains("certificate"), "{e}");
    assert_eq!(server.await.unwrap(), 0);
}
