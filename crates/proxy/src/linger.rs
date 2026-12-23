//! The end of a request whose answer is ready while the client may still be sending. A connection
//! closed with unread bytes is reset and the client can lose the answer, so what is still coming is
//! read and thrown away.

use std::time::Duration;

use bytes::{Buf, BytesMut};
use pingora::protocols::Stream;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;

use crate::route::run_until_deadline;
use crate::upstream::ms;

/// How long the drain of a refused body waits for more of it, and how long it lasts at most.
#[derive(Clone, Copy)]
pub(crate) struct Drain {
    pub idle: Duration,
    pub total: Duration,
}

/// nginx's `lingering_timeout` and `lingering_time`.
pub(crate) const DRAIN: Drain = Drain {
    idle: Duration::from_secs(5),
    total: Duration::from_secs(30),
};
const SINK: usize = 16 << 10;

/// Writes `wire` (a `Connection: close` answer), then closes the way nginx's lingering close does:
/// FIN first and a bounded drain.
pub(crate) async fn finish_close(mut stream: Stream, wire: Vec<u8>, write_ms: i64) {
    let send = async {
        stream.write_all(&wire).await?;
        stream.flush().await?;
        stream.shutdown().await
    };
    if !matches!(
        run_until_deadline(ms(write_ms).map(|d| Instant::now() + d), send).await,
        Ok(Ok(()))
    ) {
        return;
    }
    let drain = async {
        let (mut sink, mut left) = ([0u8; 4096], 256 * 1024usize);
        while left > 0 {
            match stream.read(&mut sink).await {
                Ok(n) if n > 0 => left = left.saturating_sub(n),
                _ => break,
            }
        }
    };
    let _ = tokio::time::timeout(Duration::from_secs(1), drain).await;
}

/// [`finish_close`] for a body that was refused: the client may be far from done, so the answer
/// is written while its bytes are drained, until it stops.
pub(crate) async fn close_refused<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    wire: Vec<u8>,
    write_ms: i64,
    limits: Drain,
) {
    let (mut from, mut to) = tokio::io::split(stream);
    let send = async {
        let write = async {
            to.write_all(&wire).await?;
            to.flush().await?;
            to.shutdown().await
        };
        let _ = run_until_deadline(ms(write_ms).map(|d| Instant::now() + d), write).await;
    };
    let drain = async {
        let mut sink = vec![0; SINK];
        while let Ok(Ok(1..)) = tokio::time::timeout(limits.idle, from.read(&mut sink)).await {}
    };
    let _ = tokio::join!(send, tokio::time::timeout(limits.total, drain));
}

/// Writes `wire`, an answer that keeps the connection, while the `rest` bytes of the body still to
/// come are read to nowhere, so that the next request is read from where this one ends. The read
/// ends at the request's `deadline` or at the drain's `limits`, whichever comes first. `None`: the
/// connection is done.
pub(crate) async fn skip_rest<S: AsyncRead + AsyncWrite + Unpin>(
    stream: S,
    mut buf: BytesMut,
    rest: usize,
    wire: Vec<u8>,
    write_ms: i64,
    deadline: Option<Instant>,
    limits: Drain,
) -> Option<(S, BytesMut)> {
    let buffered = buf.len().min(rest);
    buf.advance(buffered);
    let (mut from, mut to) = tokio::io::split(stream);
    let send = async {
        let write = async {
            to.write_all(&wire).await?;
            to.flush().await
        };
        matches!(
            run_until_deadline(ms(write_ms).map(|d| Instant::now() + d), write).await,
            Ok(Ok(()))
        )
    };
    let drain = async {
        let mut left = rest - buffered;
        let mut sink = vec![0; left.min(SINK)];
        let last = Instant::now() + limits.total;
        let end = Some(deadline.map_or(last, |d| d.min(last)));
        while left > 0 {
            let want = left.min(sink.len());
            let read = tokio::time::timeout(limits.idle, from.read(&mut sink[..want]));
            match run_until_deadline(end, read).await {
                Ok(Ok(Ok(n @ 1..))) => left -= n,
                _ => return false,
            }
        }
        true
    };
    match tokio::join!(send, drain) {
        (true, true) => Some((from.unsplit(to), buf)),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use std::future::Future;

    use tokio::io::{DuplexStream, duplex};

    use super::*;

    const SHORT: Duration = Duration::from_millis(50);
    const LONG: Duration = Duration::from_secs(600);

    /// Fails a drain that no limit ends.
    async fn ends<T>(f: impl Future<Output = T>) -> T {
        tokio::time::timeout(Duration::from_secs(5), f)
            .await
            .expect("still draining")
    }

    /// The client sends without end, until its peer is gone.
    fn flood(mut client: DuplexStream) {
        tokio::spawn(async move { while client.write_all(&[b'a'; 64]).await.is_ok() {} });
    }

    #[tokio::test]
    async fn the_drain_before_a_close_ends() {
        for (idle, total, sends) in [(SHORT, LONG, false), (LONG, SHORT, true)] {
            let (client, server) = duplex(1024);
            let silent = if sends {
                flood(client);
                None
            } else {
                Some(client)
            };
            ends(close_refused(
                server,
                b"no".to_vec(),
                0,
                Drain { idle, total },
            ))
            .await;
            drop(silent);
        }
    }

    #[tokio::test]
    async fn the_read_of_the_rest_of_a_body_ends() {
        // (idle, total, the request's deadline from now, the client sends)
        let cases = [
            (SHORT, LONG, None, false),
            (LONG, SHORT, None, true),
            (LONG, LONG, Some(SHORT), true),
        ];
        for (idle, total, deadline, sends) in cases {
            let (client, server) = duplex(1024);
            let silent = if sends {
                flood(client);
                None
            } else {
                Some(client)
            };
            let deadline = deadline.map(|d| Instant::now() + d);
            let limits = Drain { idle, total };
            let rest = usize::MAX / 2;
            let kept = skip_rest(
                server,
                BytesMut::new(),
                rest,
                Vec::new(),
                0,
                deadline,
                limits,
            );
            assert!(
                ends(kept).await.is_none(),
                "{idle:?} {total:?} {deadline:?}"
            );
            drop(silent);
        }
    }
}
