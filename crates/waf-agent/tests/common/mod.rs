//! What the test files of this crate share: ports that stay reserved, the wait for the bundle
//! cache and a scratch folder that removes itself.
#![allow(dead_code)]

use std::ops::Deref;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The sockets that keep the ports of [`free_port`] taken until the test process ends.
static RESERVED_PORTS: Mutex<Vec<tokio::net::TcpSocket>> = Mutex::new(Vec::new());

/// A local port that stays reserved for the caller. A port that was bound and released could be
/// handed to another test's bind to port 0 or outgoing connection before the agent bound it. The
/// port stays bound with SO_REUSEADDR and never listens: Linux then gives it to no bind to port 0
/// and no outgoing connection, refuses connections to it, and still lets the agent, which also
/// binds with SO_REUSEADDR, bind and listen on it.
pub fn free_port() -> u16 {
    let sock = tokio::net::TcpSocket::new_v4().unwrap();
    sock.set_reuseaddr(true).unwrap();
    sock.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let port = sock.local_addr().unwrap().port();
    RESERVED_PORTS.lock().unwrap().push(sock);
    port
}

/// The text of `<state>/last-bundle.json` once it holds `generation` or a later one. The agent acks
/// a bundle before it writes the cache, and an older file would pass a check the newer one fails.
pub async fn cached_bundle(state: &Path, generation: i64) -> String {
    let file = state.join("last-bundle.json");
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        if let Ok(cached) = wafio_control::load_bundle_cache(state, &|_| Ok(()))
            && cached.generation >= generation
            && let Ok(text) = std::fs::read_to_string(&file)
        {
            return text;
        }
        assert!(
            Instant::now() < end,
            "generation {generation} not in {} within a minute",
            file.display()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A folder in the system temp directory, empty when made and removed when dropped, so a test that
/// panics leaves nothing behind. Make it before a guard that stops a process which writes into it:
/// locals drop in reverse order.
pub struct Scratch(PathBuf);

impl Scratch {
    pub fn new(name: &str) -> Scratch {
        let dir = std::env::temp_dir().join(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }
}

impl Deref for Scratch {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl AsRef<Path> for Scratch {
    fn as_ref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
