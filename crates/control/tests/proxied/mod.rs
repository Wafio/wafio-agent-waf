//! A fake control plane, a fake `CONNECT` proxy and a link that dials through it.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use pingora_rustls::TlsAcceptor;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tonic::codegen::tokio_stream::wrappers::ReceiverStream;
use tonic::transport::server::TcpIncoming;
use tonic::transport::{Certificate, Identity, Server, ServerTlsConfig};
use tonic::{Request, Response, Status, Streaming};
use wafio_control::*;
use wafio_proto::v1::agent_control_server::{AgentControl, AgentControlServer};
use wafio_proto::v1::server_message::Kind as In;
use wafio_proto::v1::*;

pub fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn read(name: &str) -> Vec<u8> {
    std::fs::read(fixture(name)).unwrap()
}

/// The ends of TCP connections this process held when the control plane last welcomed an agent.
pub static SOCKETS_AT_WELCOME: AtomicUsize = AtomicUsize::new(0);

fn established_sockets() -> usize {
    let mine: HashSet<String> = std::fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|fd| std::fs::read_link(fd.ok()?.path()).ok())
        .filter_map(|l| {
            Some(
                l.to_str()?
                    .strip_prefix("socket:[")?
                    .trim_end_matches(']')
                    .into(),
            )
        })
        .collect();
    ["/proc/self/net/tcp", "/proc/self/net/tcp6"]
        .iter()
        .map(|table| {
            let table = std::fs::read_to_string(table).unwrap_or_default();
            let held = |line: &&str| {
                let field: Vec<&str> = line.split_whitespace().collect();
                field.get(3) == Some(&"01") && field.get(9).is_some_and(|i| mine.contains(*i))
            };
            table.lines().filter(held).count()
        })
        .sum()
}

/// A control plane that welcomes every agent.
struct Welcomer;

#[tonic::codegen::async_trait]
impl AgentControl for Welcomer {
    type StreamStream = ReceiverStream<Result<ServerMessage, Status>>;
    async fn stream(
        &self,
        _: Request<Streaming<AgentMessage>>,
    ) -> Result<Response<Self::StreamStream>, Status> {
        SOCKETS_AT_WELCOME.store(established_sockets(), Ordering::SeqCst);
        let (tx, rx) = mpsc::channel(4);
        tx.send(Ok(ServerMessage {
            kind: Some(In::Welcome(Welcome {
                agent_id: "a".into(),
                server_time_unix: 1,
                heartbeat_seconds: 30,
            })),
        }))
        .await
        .unwrap();
        // keep the stream open until the agent hangs up
        tokio::spawn(async move {
            tx.closed().await;
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    type DownloadMalwareDatabaseStream = tonic::codegen::tokio_stream::Iter<
        std::vec::IntoIter<Result<MalwareDatabaseChunk, Status>>,
    >;
    async fn download_malware_database(
        &self,
        _: Request<MalwareDatabaseRequest>,
    ) -> Result<Response<Self::DownloadMalwareDatabaseStream>, Status> {
        Err(Status::unimplemented("not served"))
    }
}

pub async fn control_plane() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let tls = ServerTlsConfig::new()
        .identity(Identity::from_pem(read("server.crt"), read("server.key")))
        .client_ca_root(Certificate::from_pem(read("ca.crt")));
    tokio::spawn(
        Server::builder()
            .tls_config(tls)
            .unwrap()
            .add_service(AgentControlServer::new(Welcomer))
            .serve_with_incoming(TcpIncoming::from(listener)),
    );
    port
}

/// A CONNECT proxy (`tls`: reached over TLS): records every request head; `denied.test` is refused,
/// everything else is tunnelled to the control plane on `cp_port` whatever name was asked for.
pub async fn proxy(tls: Option<TlsAcceptor>, cp_port: u16) -> (u16, Arc<Mutex<Vec<String>>>) {
    async fn serve<S: AsyncRead + AsyncWrite + Unpin>(
        mut c: S,
        cp_port: u16,
        log: Arc<Mutex<Vec<String>>>,
    ) {
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if c.read(&mut b).await.unwrap_or(0) == 0 {
                return;
            }
            head.push(b[0]);
        }
        let head = String::from_utf8_lossy(&head).into_owned();
        let denied = head.starts_with("CONNECT denied.test:");
        log.lock().unwrap().push(head);
        if denied {
            let _ = c
                .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                .await;
            let _ = c.flush().await;
            return;
        }
        let Ok(mut up) = TcpStream::connect(("127.0.0.1", cp_port)).await else {
            return;
        };
        let _ = c
            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
            .await;
        let _ = c.flush().await;
        let _ = tokio::io::copy_bidirectional(&mut c, &mut up).await;
    }
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    tokio::spawn(async move {
        while let Ok((c, _)) = l.accept().await {
            let (tls, log) = (tls.clone(), log.clone());
            tokio::spawn(async move {
                match tls {
                    Some(tls) => {
                        if let Ok(c) = tls.accept(c).await {
                            serve(c, cp_port, log).await;
                        }
                    }
                    None => serve(c, cp_port, log).await,
                }
            });
        }
    });
    (port, seen)
}

pub fn link(addr: &str) -> Arc<ControlLink> {
    let p = |n: &str| fixture(n).to_string_lossy().to_string();
    let cfg = ControlConfig::load(
        addr,
        "localhost",
        &p("client.crt"),
        &p("client.key"),
        &p("ca.crt"),
        "edge-1",
        "wafh_old",
        "test",
    )
    .unwrap();
    struct NoStats;
    impl AgentStats for NoStats {
        fn counters(&self) -> HeartbeatCounters {
            HeartbeatCounters::default()
        }
        fn host_info_json(&self) -> Vec<u8> {
            b"{}".to_vec()
        }
    }
    struct NoSink;
    impl BundleSink for NoSink {
        fn apply(&self, _: &[u8], _: i64) -> Result<(), BundleError> {
            Ok(())
        }
        fn check(&self, _: &[u8]) -> Result<(), String> {
            Ok(())
        }
    }
    struct NoCertificates;
    impl CertificateSink for NoCertificates {
        fn install(&self, _: &mut CertificateInstall) -> Result<(), AckCode> {
            Err(AckCode::NotInBundle)
        }
    }
    struct NoSec;
    impl SecurityData for NoSec {
        fn replace_malware_snapshot(&self, _: &Path, _: Vec<u8>) -> Result<(), String> {
            Ok(())
        }
        fn download_components(&self, _: &Path, _: &[String], _: bool) -> Vec<FetchResult> {
            Vec::new()
        }
    }
    ControlLink::new(
        cfg,
        Hooks {
            bundles: Arc::new(NoSink),
            certificates: Arc::new(NoCertificates),
            edge: Arc::new(NoEdge),
            stats: Arc::new(NoStats),
            security_data: Arc::new(NoSec),
            redact: |_| {},
            on_dial: |_| {},
        },
    )
}
