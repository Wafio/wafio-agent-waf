//! The client side of one connection. Every answer is written through here, so that a client that
//! takes one slowly makes its connection wait, as a client that sends nothing does. A write that
//! goes through takes no lock.

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use pingora::protocols::Stream;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;
use wafio_agent_io::shared_room::PACE_TIME;

use crate::connections::{FAST_BYTES, GULP, Place, STEADY_BYTES, STEADY_CREDIT, STEADY_WINDOW};

/// How long a write may take nothing before the connection waits, for a client that is near. One and
/// a half round trips for one that is far, up to [`UNREAD_FAR`]: its first acknowledgement of an
/// answer that fills the buffers comes after one.
const UNREAD: Duration = Duration::from_millis(100);
const UNREAD_FAR: Duration = Duration::from_millis(500);
/// How long, in ms, a client may take nothing of the end of its answer after the close.
const GONE: u32 = 10_000;

pub(crate) struct ClientStream {
    inner: Stream,
    place: Arc<Place>,
    /// The write that is not done.
    stalled: Option<Stalled>,
    /// Set from a write the client held up until it has kept up again. The connection waits all that
    /// time, also between the writes: one that stopped waiting with each bit taken would be out of
    /// the ranking whenever it pleased.
    slow: Option<Slow>,
    /// The connection was ended in the middle of an answer.
    cut: bool,
}

struct Slow {
    /// When the last write that the client held up was done.
    held: Instant,
    /// The window of the pace and the bytes it brought.
    window: Instant,
    out: usize,
}

struct Stalled {
    since: Instant,
    late: Pin<Box<Sleep>>,
    /// Longer than [`unread_after`].
    long: bool,
    /// Listens for the end of the connection while it waits.
    ended: Option<Pin<Box<dyn Future<Output = ()> + Send + Sync>>>,
}

/// [`UNREAD`] for the client of `socket`.
fn unread_after(socket: std::os::fd::RawFd) -> Duration {
    let info = pingora::protocols::l4::ext::get_tcp_info(socket);
    let round_trip = info.map_or(0, |info| u64::from(info.tcpi_rtt));
    Duration::from_micros(round_trip * 3 / 2).clamp(UNREAD, UNREAD_FAR)
}

fn cut_off() -> io::Error {
    io::Error::new(
        io::ErrorKind::ConnectionAborted,
        "ended to make room for a new connection",
    )
}

/// How far ahead the time of a client is set that took `out` in `window`, among the slow ones: a
/// gulp every few seconds is worth less than the same bytes each second.
fn credit(out: usize, window: Duration) -> Duration {
    let whole = STEADY_BYTES as f64 * window.as_secs_f64();
    STEADY_CREDIT.mul_f64((out as f64 / whole).min(1.0))
}

impl ClientStream {
    pub(crate) fn new(inner: Stream, place: Arc<Place>) -> ClientStream {
        ClientStream {
            inner,
            place,
            stalled: None,
            slow: None,
            cut: false,
        }
    }

    pub(crate) fn place(&self) -> Arc<Place> {
        self.place.clone()
    }

    /// The answers so far are written: what the client held up of them no longer counts.
    pub(crate) fn new_request(&mut self) {
        if self.slow.take().is_some() {
            self.place.taken();
        }
    }

    /// Takes note of `n` written bytes, after a wait for the client that was `long` or not. A client
    /// that held up no write for [`PACE_TIME`] stops waiting. Its time is set ahead once it took
    /// [`STEADY_BYTES`] for each second since a window of at least [`STEADY_WINDOW`] began, or for what
    /// it took when it is `full` again and the next write waits. Less than [`STEADY_BYTES`] in all is
    /// counted on.
    fn kept_up(&mut self, n: usize, long: bool, full: bool, now: Instant) {
        let Some(slow) = &mut self.slow else { return };
        if long {
            slow.held = now;
        } else if now - slow.held >= PACE_TIME {
            return self.new_request();
        }
        slow.out += n;
        let window = now - slow.window;
        let credit = credit(slow.out, window);
        let enough = slow.out >= STEADY_BYTES;
        if window < STEADY_WINDOW || !(full || credit == STEADY_CREDIT) || !enough && window <= GULP
        {
            return;
        }
        // A window that lasted much longer says nothing of the pace.
        if window <= GULP {
            let fast = slow.out as f64 >= FAST_BYTES as f64 * window.as_secs_f64();
            self.place
                .unread_paced(now + STEADY_CREDIT, now + credit, fast);
        }
        (slow.window, slow.out) = (now, 0);
    }

    /// A write, a flush or a shutdown (0 bytes). Once the connection was ended each one fails, so
    /// that an answer is cut short of its end.
    fn write_with(
        &mut self,
        cx: &mut Context<'_>,
        write: impl FnOnce(Pin<&mut Stream>, &mut Context<'_>) -> Poll<io::Result<usize>>,
    ) -> Poll<io::Result<usize>> {
        if self.place.is_ended() {
            self.cut = true;
            return Poll::Ready(Err(cut_off()));
        }
        if let Poll::Ready(done) = write(Pin::new(&mut self.inner), cx) {
            let long = self.stalled.take().is_some_and(|s| s.long);
            if let Ok(n) = done {
                self.kept_up(n, long, false, Instant::now());
            }
            return Poll::Ready(done);
        }
        if self.stalled.is_none() {
            self.kept_up(0, false, true, Instant::now());
        }
        let stalled = self.stalled.get_or_insert_with(|| Stalled {
            since: Instant::now(),
            late: Box::pin(tokio::time::sleep(UNREAD)),
            long: false,
            ended: None,
        });
        // Asked only now: most waits of a fast download are over sooner.
        if !stalled.long && stalled.late.as_mut().poll(cx).is_ready() {
            let late = stalled.since + unread_after(self.inner.id());
            stalled.late.as_mut().reset(late.into());
        }
        if !stalled.long && stalled.late.as_mut().poll(cx).is_ready() {
            stalled.long = true;
            if self.slow.is_none() {
                let since = stalled.since;
                self.slow = Some(Slow {
                    held: since,
                    window: since,
                    out: 0,
                });
                self.place.unread_since(since + STEADY_CREDIT, true);
            }
        }
        if self.slow.is_none() {
            return Poll::Pending;
        }
        let place = &self.place;
        let ended = stalled.ended.get_or_insert_with(|| {
            let place = place.clone();
            Box::pin(async move { place.ended().await })
        });
        if ended.as_mut().poll(cx).is_pending() {
            return Poll::Pending;
        }
        (self.stalled, self.cut) = (None, true);
        Poll::Ready(Err(cut_off()))
    }
}

impl Drop for ClientStream {
    fn drop(&mut self) {
        close_soon(self.inner.id(), self.cut || self.stalled.is_some());
    }
}

/// What the client has not taken of an answer stays in the kernel after the close. An answer that
/// is `cut` anyway is dropped with a reset; the end of a whole one goes when the client takes
/// nothing of it for [`GONE`], and not after the minutes the kernel would wait.
#[allow(unsafe_code)]
fn close_soon(socket: std::os::fd::RawFd, cut: bool) {
    use nix::sys::socket::{setsockopt, sockopt};
    // SAFETY: the descriptor belongs to the stream that the caller still holds, so it is open.
    let socket = unsafe { std::os::fd::BorrowedFd::borrow_raw(socket) };
    let _ = if cut {
        let at_once = nix::libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        setsockopt(&socket, sockopt::Linger, &at_once)
    } else {
        setsockopt(&socket, sockopt::TcpUserTimeout, &GONE)
    };
}

impl AsyncRead for ClientStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.place.is_ended() {
            return Poll::Ready(Err(cut_off()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for ClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.write_with(cx, |to, cx| to.poll_write(cx, data))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write_with(cx, |to, cx| to.poll_flush(cx).map_ok(|()| 0))
            .map_ok(|_| ())
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.write_with(cx, |to, cx| to.poll_shutdown(cx).map_ok(|()| 0))
            .map_ok(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connections::{Connections, MAX_CONNECTIONS, STARTED_CREDIT};
    use tokio::io::AsyncWriteExt;

    const SEC: Duration = Duration::from_secs(1);

    #[test]
    fn a_gulp_every_three_seconds_is_worth_less_than_a_steady_phone() {
        assert_eq!(credit(30_000, SEC), STEADY_CREDIT);
        let gulp = credit(24_000, SEC * 29 / 10);
        assert!(gulp > 4 * SEC && gulp < 5 * SEC, "{gulp:?}");
    }

    /// A client that held up a write at `at`.
    fn slow(at: Instant) -> ClientStream {
        let table = Connections::new(4, 0, MAX_CONNECTIONS);
        let place = table.take(None, false).expect("a place");
        place.serve();
        place.unread_since(at, false);
        let mut stream = ClientStream::new(Box::new(tokio::io::duplex(64).0), place);
        stream.slow = Some(Slow {
            held: at,
            window: at,
            out: 0,
        });
        stream
    }

    #[test]
    fn what_a_slow_client_takes_in_time_renews_its_time() {
        let start = Instant::now();
        let mut client = slow(start);
        client.kept_up(STEADY_BYTES, true, false, start + SEC / 2);
        assert_eq!(client.place.unread(), Some(start));
        client.kept_up(1, true, false, start + SEC);
        assert_eq!(client.place.unread(), Some(start + SEC + STEADY_CREDIT));
    }

    /// What a program that reads 30 KB a second takes, as the kernel passes it on: in two writes
    /// every 4.4 s. Its time never comes before that of a connection that has just started.
    #[test]
    fn a_steady_client_that_takes_its_answer_in_gulps_keeps_the_pace() {
        let start = Instant::now();
        let mut client = slow(start);
        client.place.unread_since(start + STEADY_CREDIT, false);
        for gulp in 1..5 {
            let now = start + gulp * SEC * 44 / 10;
            assert!(client.place.unread() > Some(now + STARTED_CREDIT));
            client.kept_up(20_000, true, false, now);
            client.kept_up(112_000, false, false, now);
            client.kept_up(0, false, true, now);
            assert_eq!(client.place.unread(), Some(now + STEADY_CREDIT));
        }
    }

    /// 19 KB each second: each second alone is short of the least.
    #[test]
    fn a_client_just_under_the_pace_is_renewed_every_other_second() {
        let start = Instant::now();
        let mut client = slow(start);
        for second in [1, 2] {
            client.kept_up(19_000, true, false, start + second * SEC);
            client.kept_up(0, false, true, start + second * SEC);
        }
        assert_eq!(client.place.unread(), Some(start + 2 * SEC + STEADY_CREDIT));
    }

    #[test]
    fn one_burst_a_minute_does_not_renew_it() {
        let start = Instant::now();
        let mut client = slow(start);
        for minute in 0..3 {
            let now = start + SEC / 2 + minute * 60 * SEC;
            client.kept_up(STEADY_BYTES, true, false, now);
            client.kept_up(0, false, true, now);
        }
        assert_eq!(client.place.unread(), Some(start));
    }

    #[test]
    fn one_that_held_up_no_write_for_a_while_stops_waiting() {
        let start = Instant::now();
        let mut client = slow(start);
        client.kept_up(1, false, false, start + 2 * SEC);
        assert!(client.place.unread().is_some());
        client.kept_up(1, false, false, start + 3 * SEC);
        assert!(client.slow.is_none() && client.place.unread().is_none());
    }

    #[tokio::test]
    async fn a_write_that_is_held_up_counts_from_ahead() {
        let table = Connections::new(4, 0, MAX_CONNECTIONS);
        let place = table.take(None, false).expect("a place");
        place.serve();
        let (near, _far) = tokio::io::duplex(4);
        let mut stream = ClientStream::new(Box::new(near), place);
        let write = stream.write_all(b"12345678");
        assert!(tokio::time::timeout(SEC / 4, write).await.is_err());
        let from = stream.place.unread().expect("it waits");
        assert!(from > Instant::now() + 5 * SEC);
    }

    #[test]
    fn a_new_request_forgets_what_was_held_up() {
        let mut client = slow(Instant::now());
        client.new_request();
        assert!(client.slow.is_none() && client.place.unread().is_none());
    }

    #[tokio::test]
    async fn an_answer_that_is_given_up_leaves_nothing_in_the_kernel() {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        for whole in [true, false] {
            let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
            let inner =
                pingora::protocols::l4::stream::Stream::from(listener.accept().await.unwrap().0);
            let table = Connections::new(4, 0, MAX_CONNECTIONS);
            let place = table.take(None, false).expect("a place");
            let mut stream = ClientStream::new(Box::new(inner), place);
            let answer = vec![0; if whole { 1000 } else { 32 << 20 }];
            let write = async {
                stream.write_all(&answer).await.unwrap();
                stream.flush().await.unwrap();
            };
            let written = tokio::time::timeout(SEC / 2, write).await;
            assert_eq!(written.is_ok(), whole);
            drop(stream);
            let mut got = Vec::new();
            let end = client.read_to_end(&mut got).await;
            assert_eq!(end.is_ok(), whole, "{end:?}");
            assert_eq!(got.len() == answer.len(), whole);
        }
    }
}
