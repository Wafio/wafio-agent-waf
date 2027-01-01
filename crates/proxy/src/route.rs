//! A listener's connection handler, for the plain listener of one app and for an HTTPS listener
//! shared by several: the request read on the raw stream (read buffer size
//! and read timeout, the head parsed by `head_parser`, the body framed and read by `body_reader`),
//! the maintenance gate at the head, then the body limits (`body_limit`): a body over one is
//! refused without being read whole, every other one is read before anything else is decided,
//! then the pipeline. Nothing of Pingora's HTTP/1 session is used: the stream is read and written
//! here. The route is swapped in place on a bundle apply; a running request keeps the route it
//! loaded, and a WebSocket session or event stream follows later swaps through a subscription.

use std::future::Future;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::time::Duration;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use pingora::server::ShutdownWatch;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::watch;
use tokio::time::Instant;
use wafio_agent_io::client_ip::{effective_client_ip, tcp_peer_address};
use wafio_agent_io::shared_room::{self, PACE};
use wafio_application::client_network;

use crate::answer_room::SMALL;
use crate::body_limit;
use crate::body_reader::{self, BodyState, Stop};
use crate::client_stream::ClientStream;
use crate::config::Route;
use crate::connections::Place;
use crate::head_parser::{self, HeadError, UriParts};
use crate::https::RedirectTable;
use crate::linger::{self, finish_close};
use crate::maintenance::{self, Watch};
use crate::pipeline::{self, Arriving, Done};
use crate::proxy::Shared;
use crate::reply_spool::STALLED;
use crate::request::{InboundRequest, TlsClient};
use crate::response::OutboundResponse;
use crate::spool::{self, Spool, SpoolFile};
use crate::upstream::ms;

pub struct RouteApp {
    route: watch::Sender<Arc<Route>>,
    shared: Arc<Shared>,
}

/// Aborts a spawned task when dropped (a drained connection takes its WebSocket relay along).
struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The answer for everything that cannot be parsed: 400.
fn malformed_request_response() -> OutboundResponse {
    OutboundResponse::error(400, "Error when parsing request")
}

/// A head or trailer block that does not fit the read buffer: 431.
fn too_big_request() -> OutboundResponse {
    OutboundResponse::error(431, "Too big request header")
}

/// Whether `b` is CR and LF bytes only. An unfinished head like that (whatever ended the read: a
/// full buffer, the end of the stream, a timeout) closes the connection without an answer.
fn only_crlf(b: &[u8]) -> bool {
    b.iter().all(|&c| c == b'\r' || c == b'\n')
}

impl RouteApp {
    pub(crate) fn new(route: Arc<Route>, shared: Arc<Shared>) -> Self {
        RouteApp {
            route: watch::Sender::new(route),
            shared,
        }
    }

    pub fn route(&self) -> Arc<Route> {
        self.route.borrow().clone()
    }

    pub(crate) fn set_route(&self, route: Arc<Route>) {
        self.route.send_replace(route);
    }

    /// Follows the swaps of this app's route, and no other app's.
    fn subscribe(&self) -> watch::Receiver<Arc<Route>> {
        self.route.subscribe()
    }

    /// One request whose head `read_head` parsed (`parts` is its request target): `buf` holds the
    /// head and whatever followed it. `Some`: the connection stays open for the next request (its
    /// stream and the bytes read past this one).
    #[allow(clippy::too_many_arguments)]
    async fn serve_one(
        self: Arc<Self>,
        mut stream: ClientStream,
        mut buf: BytesMut,
        head: head_parser::Head,
        parts: head_parser::UriParts,
        deadline: Option<Instant>,
        peer: &Peer,
        shutdown: &ShutdownWatch,
    ) -> Option<(ClientStream, BytesMut)> {
        let route = self.route();
        let write_ms = route.proxy_config.timeouts.write_ms;
        buf.advance(head.len);
        // An app in maintenance mode answers from the head: no `100 Continue`, no body read.
        if let Some(r) = maintenance::gate(&route, &head, peer.ip) {
            return write_answer(stream, buf, &head, r, head.len, write_ms, None, shutdown).await;
        }
        let limits = body_limit::Limits::of(&route, &head);
        // A declared length over a limit: the body is not asked for.
        let declared = usize::try_from(head.content_length).unwrap_or(0);
        let over = declared > limits.stop;
        // `Expect: 100-continue` is answered before the body is read.
        if head.expect_continue && !over {
            let send = async {
                stream.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
                stream.flush().await
            };
            if !matches!(
                run_until_deadline(ms(write_ms).map(|d| Instant::now() + d), send).await,
                Ok(Ok(()))
            ) {
                return None;
            }
        }
        // Only a policy refusal looks at the start of the body, and a client that was not told to
        // go on may never send it.
        let keep = if declared > limits.max || (head.expect_continue && over) {
            0
        } else {
            limits.keep
        };
        let st = BodyState::of(peer.place.clone());
        // Whose share of the room a body takes; a short one takes none.
        let client: Arc<[u8]> = if head.content_length == -1 || declared > shared_room::SMALL {
            let from = tcp_peer_address(peer.ip);
            let from = effective_client_ip(&from, &head.lines, &route.proxy_config);
            client_network(from.as_bytes()).into()
        } else {
            Arc::default()
        };
        let body = match run_until_deadline(
            deadline,
            body_reader::read_framed_body(
                &mut stream,
                &mut buf,
                head.content_length,
                limits.stop,
                keep,
                route.header_buffer_size(),
                self.shared
                    .spool
                    .as_ref()
                    .filter(|_| !route.proxy_config.body_spool_off),
                (&self.shared.bodies, client),
                &st,
            ),
        )
        .await
        {
            Ok(Ok(b)) => b,
            Ok(Err(Stop::Ended)) => return None,
            Ok(Err(Stop::TooLong { data, size })) => {
                // What the policy refuses is dropped for as long as its read may last; a body over
                // `max_body_bytes` for the plain drain time.
                let drain = if size <= limits.max {
                    linger::Drain::until(deadline)
                } else {
                    linger::DRAIN
                };
                // Only a policy refusal of a declared length that was asked for reads on; the
                // others close.
                let rest =
                    (size <= limits.max && head.content_length >= 0 && !head.expect_continue)
                        .then(|| size - data.len());
                let consumed = head.len + data.len();
                let mut req = InboundRequest::from_parsed(&head, parts, &[], false);
                req.tls = peer.tls.clone();
                let refusal =
                    body_limit::refuse(&self.shared, &route, req, data, size, limits.max, peer.ip);
                let r = Box::pin(peer.place.queueing(refusal)).await??;
                let close = closes(&r, &head, shutdown);
                let Some(rest) = rest.filter(|_| !close) else {
                    drop(buf);
                    let wire = wire(&r, &head, true);
                    let close = linger::close_refused(stream, wire, write_ms, drain);
                    peer.place.while_waiting(close).await;
                    return None;
                };
                let wire = wire(&r, &head, false);
                let skip = linger::skip_rest(stream, buf, rest, wire, write_ms, drain);
                return peer
                    .place
                    .while_waiting(skip)
                    .await
                    .flatten()
                    .map(|(stream, next)| (stream, shrink_idle_buffer(next, consumed)));
            }
            Ok(Err(stop @ (Stop::NoMemory | Stop::Spool(_)))) => {
                let why = if let Stop::Spool(why) = stop {
                    spool::warn_refused(&route.app_id, &why);
                    "No room for the request body"
                } else {
                    body_reader::warn_no_memory(&route.app_id);
                    "Not enough memory for the request body"
                };
                drop(buf);
                let r = OutboundResponse::error(503, why);
                let wire = wire(&r, &head, true);
                let close = linger::close_refused(stream, wire, write_ms, linger::DRAIN);
                peer.place.while_waiting(close).await;
                return None;
            }
            // A bare EOF at a chunk boundary ends the connection silently, except after `Expect:
            // 100-continue`: every error of that body gets the 400.
            Ok(Err(Stop::Failed)) if st.closed_silently() && !head.expect_continue => return None,
            Ok(Err(Stop::Failed)) => {
                let r = if st.too_big() {
                    too_big_request()
                } else {
                    malformed_request_response()
                };
                reject(stream, r, write_ms).await;
                return None;
            }
            Ok(Err(Stop::Slow)) => {
                reject(
                    stream,
                    OutboundResponse::error(408, "Request timeout"),
                    write_ms,
                )
                .await;
                return None;
            }
            Err(_) => {
                let r = if st.on_disk() {
                    let why = spool::Refused::Failed(std::io::ErrorKind::TimedOut.into());
                    spool::warn_refused(&route.app_id, &why);
                    OutboundResponse::error(503, "No room for the request body")
                } else if st.timeout_is_408() {
                    OutboundResponse::error(408, "Request timeout")
                } else {
                    malformed_request_response()
                };
                reject(stream, r, write_ms).await;
                return None;
            }
        };
        let consumed = head.len + body.data.len();
        let mut req =
            InboundRequest::from_parsed(&head, parts, &body.trailers, body.data.is_empty());
        req.tls = peer.tls.clone();
        let size = body.data.len();
        let left = client_left(&mut stream, &mut buf, route.header_buffer_size());
        // Ended while the request stood in a queue: there is no connection left to answer.
        // In memory of its own: a connection that only waits does not hold the room for it.
        let work = Box::pin(pipeline::handle(
            &self.shared,
            &route,
            req,
            body.data,
            size,
            peer.ip,
            left,
        ));
        let done = peer
            .place
            .queueing(work)
            .await
            .unwrap_or_else(|| Err(pingora::Error::new(pingora::ErrorType::ConnectionClosed)));
        // The body has reached the application or is gone: its room is free for the next one.
        drop(body.room);
        // The allocator gives a block this long pages of its own. Freed by another thread than the one
        // that made it, they stay counted in the process until that thread is told to collect.
        if size > OWN_PAGES_BYTES
            && let Some(release) = wafio_engine_rules::rule_memory::AFTER_BODY.get()
        {
            release();
        }
        let r = match done {
            Ok(Done::Respond(r)) => r,
            Ok(Done::Stream(s)) => {
                let close = head.connection_close || *shutdown.borrow();
                // An event stream has no end of its own: it stops when maintenance turns on.
                let watch = maintenance::is_event_stream(s.head().content_type())
                    .then(|| Watch::for_request(self.subscribe(), &route, &head, peer.ip));
                let spool = self.shared.spool.as_ref();
                let spool = spool.filter(|_| !route.proxy_config.body_spool_off);
                return relay(
                    &self.shared,
                    stream,
                    buf,
                    &head,
                    s,
                    close,
                    write_ms,
                    spool,
                    watch,
                )
                .await
                .map(|(stream, rest)| (stream, shrink_idle_buffer(rest, consumed)));
            }
            Ok(Done::File(f)) => {
                let close = head.connection_close || *shutdown.borrow();
                return relay_file(&self.shared, stream, buf, &head, *f, close, write_ms)
                    .await
                    .map(|(stream, rest)| (stream, shrink_idle_buffer(rest, consumed)));
            }
            Err(_) => return None,
            Ok(Done::Upgrade(plan)) => {
                // WebSockets have their own share of the agent's connections.
                if !peer.place.websocket(plan.visitor()) {
                    let r = plan.refuse();
                    return write_answer(stream, buf, &head, r, consumed, write_ms, None, shutdown)
                        .await;
                }
                // The client stream (and the bytes read past the handshake) become the relay's.
                let task = tokio::spawn(crate::websocket::serve(
                    self.shared.clone(),
                    plan,
                    stream,
                    buf.to_vec(),
                    self.subscribe(),
                    shutdown.clone(),
                    peer.place.clone(),
                ));
                let _guard = AbortOnDrop(task.abort_handle());
                if let Err(e) = task.await
                    && e.is_panic()
                {
                    crate::metrics::count_agent_panic();
                    tracing::warn!("[ws-proxy] app={} relay panic", route.app_id);
                }
                return None;
            }
        };
        let spool = self.shared.spool.as_ref();
        let spool = spool.filter(|_| !route.proxy_config.body_spool_off);
        let long = Some((&*self.shared, spool));
        write_answer(stream, buf, &head, r, consumed, write_ms, long, shutdown).await
    }
}

/// Ends when the client has closed its side of the connection or broke it off. What it sends before
/// that is the start of its next request and stays in `buf`; with `cap` bytes of it nobody looks on.
async fn client_left(stream: &mut ClientStream, buf: &mut BytesMut, cap: usize) {
    while buf.len() < cap {
        let room = cap - buf.len();
        buf.reserve(room.min(4096));
        if !matches!(stream.read_buf(&mut (&mut *buf).limit(room)).await, Ok(1..)) {
            // Ended for another connection, not left by the client: the work is dropped for that.
            if stream.place().is_ended() {
                break;
            }
            return;
        }
    }
    std::future::pending().await
}

/// Writes the answer. The connection ends with it when the response says so (`Connection:
/// close`, an upstream HTTP/1.0 answer, a close-delimited body) or the request / the draining
/// server does; else it stays open for the next request. `consumed` is what the request took
/// off the front of `buf`.
#[allow(clippy::too_many_arguments)]
async fn write_answer(
    mut stream: ClientStream,
    buf: BytesMut,
    head: &head_parser::Head,
    r: OutboundResponse,
    consumed: usize,
    write_ms: i64,
    long: Option<(&Shared, Option<&Arc<Spool>>)>,
    shutdown: &ShutdownWatch,
) -> Option<(ClientStream, BytesMut)> {
    let close = closes(&r, head, shutdown);
    if let Some((shared, spool)) = long
        && r.body.len() > SMALL
        && !sends_no_body(&r, head)
    {
        let deadline = ms(write_ms).map(|d| Instant::now() + d);
        let scarce = || shared.answers_are_scarce();
        let send = send_long(&mut stream, head, r, close, spool, scarce);
        if !matches!(run_until_deadline(deadline, send).await, Ok(Ok(()))) {
            return None;
        }
        if close {
            finish_close(stream, Vec::new(), write_ms).await;
            return None;
        }
        return Some((stream, shrink_idle_buffer(buf, consumed)));
    }
    let wire = wire(&r, head, close);
    if close {
        finish_close(stream, wire, write_ms).await;
        return None;
    }
    let send = async {
        stream.write_all(&wire).await?;
        stream.flush().await
    };
    match run_until_deadline(ms(write_ms).map(|d| Instant::now() + d), send).await {
        Ok(Ok(())) => Some((stream, shrink_idle_buffer(buf, consumed))),
        _ => None,
    }
}

/// How long a client may take its answer from memory.
const FROM_MEMORY: Duration = Duration::from_secs(1);
/// The bytes of an answer written to its file at once.
const TO_FILE: usize = 1 << 20;

/// Writes an answer that is in memory. What a slow client has not taken after [`FROM_MEMORY`] goes
/// to a file, which gives the room to the next answer; not while others hold the same body, since
/// that frees nothing. A short rest stays in memory without the room, as a short answer does. Where
/// no file takes a longer one, it stays in memory, and while memory for answers is scarce a client
/// that takes less than [`Pace::LEAST`] in [`STALLED`] loses it.
async fn send_long(
    stream: &mut ClientStream,
    head: &head_parser::Head,
    r: OutboundResponse,
    close: bool,
    spool: Option<&Arc<Spool>>,
    scarce: impl Fn() -> bool,
) -> std::io::Result<()> {
    let mut wire = Vec::with_capacity(512);
    r.head_wire(&mut wire, head.http10, false, close, now_unix());
    let OutboundResponse { mut body, room, .. } = r;
    stream.write_all(&wire).await?;
    loop {
        if let Ok(sent) = tokio::time::timeout(FROM_MEMORY, write_off(stream, &mut body)).await {
            return sent;
        }
        if !room.is_shared() || body.is_unique() {
            break;
        }
    }
    let patience = Duration::from_millis(REPLY_STALL_MS as u64);
    let file = if body.len() > SMALL {
        in_a_file(spool, &body).await
    } else {
        None
    };
    let Some(file) = file else {
        loop {
            let left = body.len();
            if left <= SMALL {
                // A copy, since a slice would keep the memory of the whole answer.
                let mut rest = Bytes::copy_from_slice(&body);
                drop((body, room));
                return tokio::time::timeout(patience, write_off(stream, &mut rest)).await?;
            }
            match tokio::time::timeout(STALLED, write_off(stream, &mut body)).await {
                Ok(sent) => return sent,
                Err(_) if left - body.len() < Pace::LEAST && scarce() => {
                    return Err(std::io::ErrorKind::TimedOut.into());
                }
                Err(_) => {}
            }
        }
    };
    drop((body, room));
    let mut at = 0;
    while at < file.len() {
        let piece = file
            .read(at)
            .await
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        at += piece.len();
        let write = stream.write_all(&piece);
        tokio::time::timeout(patience, write).await??;
    }
    stream.flush().await
}

/// Writes `body` and takes off it what went out, so that a write that is cut off can go on.
async fn write_off(stream: &mut ClientStream, body: &mut Bytes) -> std::io::Result<()> {
    while !body.is_empty() {
        let n = stream.write(body).await?;
        if n == 0 {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        body.advance(n);
    }
    stream.flush().await
}

/// What is left of an answer, in a file; `None` when no file takes it.
async fn in_a_file(spool: Option<&Arc<Spool>>, body: &[u8]) -> Option<SpoolFile> {
    let mut file = spool?.reply_file();
    for piece in body.chunks(TO_FILE) {
        file.append(&mut piece.to_vec()).await.ok()?;
    }
    Some(file)
}

fn sends_no_body(r: &OutboundResponse, head: &head_parser::Head) -> bool {
    head.method == b"HEAD" || (100..200).contains(&r.status) || r.status == 204 || r.status == 304
}

fn closes(r: &OutboundResponse, head: &head_parser::Head, shutdown: &ShutdownWatch) -> bool {
    r.close || head.connection_close || *shutdown.borrow()
}

/// `r` as the client of `head` reads it.
fn wire(r: &OutboundResponse, head: &head_parser::Head, close: bool) -> Vec<u8> {
    r.wire(head.http10, sends_no_body(r, head), close, now_unix())
}

/// Writes `parts` and flushes them within the write deadline; false when that fails.
async fn send(stream: &mut ClientStream, parts: &[&[u8]], write_ms: i64) -> bool {
    send_counted(stream, parts, write_ms, &AtomicUsize::new(0)).await
}

/// [`send`], with the bytes that went out so far in `went`.
async fn send_counted(
    stream: &mut ClientStream,
    parts: &[&[u8]],
    write_ms: i64,
    went: &AtomicUsize,
) -> bool {
    let write = async {
        for mut p in parts.iter().copied() {
            while !p.is_empty() {
                let n = stream.write(p).await?;
                if n == 0 {
                    return Err(std::io::ErrorKind::WriteZero.into());
                }
                went.fetch_add(n, Relaxed);
                p = &p[n..];
            }
        }
        stream.flush().await
    };
    matches!(
        run_until_deadline(ms(write_ms).map(|d| Instant::now() + d), write).await,
        Ok(Ok(()))
    )
}

/// The write deadline, for an app with none, of an answer whose rest waits in a file.
const REPLY_STALL_MS: i64 = 60_000;

/// What a client took of an answer since [`STALLED`] of being waited for began.
#[derive(Default)]
struct Pace {
    waited: Duration,
    took: usize,
    /// What it took in the time before.
    before: usize,
    /// The client was waited for before: what goes out from then on is what it took.
    filled: bool,
}

impl Pace {
    /// The least a client takes in that time to keep an answer that holds a connection to the
    /// application while every one of them is taken, or memory while that is scarce: 11 KB a second.
    const LEAST: usize = PACE / 2;

    /// `n` bytes went out since `began`. What fills the buffers before the client is waited for the
    /// first time does not count. `true`: the time is over, and it took less than the least, also
    /// together with the time before: a program that reads slowly takes its answer in gulps some
    /// seconds apart.
    fn is_short(&mut self, began: Instant, n: usize) -> bool {
        const AT_ONCE: Duration = Duration::from_millis(10);
        let waited = began.elapsed();
        if !self.filled && waited < AT_ONCE {
            return false;
        }
        self.waited += waited;
        if std::mem::replace(&mut self.filled, true) {
            self.took += n;
        }
        if self.waited < STALLED {
            return false;
        }
        self.waited = Duration::ZERO;
        let (took, before) = (std::mem::take(&mut self.took), self.before);
        self.before = took;
        took < Self::LEAST && took + before < 2 * Self::LEAST
    }

    /// How long until the time is over, or until the first look: what fills the buffers is not
    /// counted, and should take none of the time.
    fn left(&self) -> Duration {
        if self.filled {
            STALLED.saturating_sub(self.waited)
        } else {
            FROM_MEMORY / 4
        }
    }
}

enum Pass {
    Sent,
    /// The client left or took too long.
    Failed,
    /// The rest is better read before the client takes it.
    Slow,
}

/// Writes a piece of `up` to its client. Slow is a client of an answer that got no room after
/// `until`, and while every connection to the application is taken any client that takes only a
/// part. One that takes nothing then waits with its connection until `pace` ends it: to read ahead
/// for it would fill the disk with what it may never take.
async fn pass_on(
    stream: &mut ClientStream,
    piece: &mut Bytes,
    up: &mut Arriving,
    until: Instant,
    write_ms: i64,
    pace: &mut Pace,
) -> Pass {
    let end = ms(write_ms).map(|d| Instant::now() + d);
    loop {
        let (began, left, filled) = (Instant::now(), piece.len(), pace.filled);
        let look = began + FROM_MEMORY;
        let stop = match (up.had_no_room(), up.holds_the_last()) {
            (_, true) => began + FROM_MEMORY / 4,
            (true, false) => until.min(look),
            (false, false) => look,
        };
        let written = tokio::time::timeout_at(stop, write_off(stream, piece)).await;
        let took = left - piece.len();
        let short = pace.is_short(began, took);
        match written {
            Ok(Ok(())) => return Pass::Sent,
            Ok(Err(_)) => return Pass::Failed,
            Err(_) if up.holds_the_last() => {
                if short {
                    return Pass::Failed;
                }
                if filled && took > 0 {
                    return Pass::Slow;
                }
            }
            Err(_) if up.had_no_room() && Instant::now() >= until => return Pass::Slow,
            Err(_) if end.is_some_and(|end| Instant::now() >= end) => return Pass::Failed,
            Err(_) => {}
        }
    }
}

/// A response whose body is not held whole (no length up front, or too long): the head goes out at
/// once, then every piece the application sends, flushed as it comes. Without a length it is chunked
/// for an HTTP/1.1 client and delimited by the connection's close otherwise. `closing`: the request
/// or the draining server ends the connection with this answer. A failure on either side drops the
/// connection with no closing chunk or short of the length, which is how the client learns the body
/// is cut. `watch`: an event stream, which ends
/// with the closing chunk and the connection when maintenance turns on for its client; the
/// upstream connection is dropped, not pooled.
#[allow(clippy::too_many_arguments)]
async fn relay(
    shared: &Arc<Shared>,
    mut stream: ClientStream,
    buf: BytesMut,
    req: &head_parser::Head,
    mut up: Arriving,
    closing: bool,
    write_ms: i64,
    spool: Option<&Arc<Spool>>,
    mut watch: Option<Watch>,
) -> Option<(ClientStream, BytesMut)> {
    let chunked = up.head().upstream_chunked() && !req.http10;
    up.head_mut().chunked = chunked;
    let close = up.head().close || closing || !(chunked || up.exact_length());
    // A client that does not read holds a reply's file, or a PHP worker where there is none, so an
    // app with no write timeout does not wait for ever.
    let mut write_ms = write_ms;
    if up.is_reply() && write_ms <= 0 {
        write_ms = REPLY_STALL_MS;
    }
    let wire = up.head().wire(req.http10, true, close, now_unix());
    if !send(&mut stream, &[&wire], write_ms).await {
        drop(stream);
        up.visitor_left().await;
        return None;
    }
    let mut spool = spool.filter(|_| up.can_read_ahead());
    // A client that takes an answer that got no room faster than this needs no file.
    let until = Instant::now() + FROM_MEMORY;
    let place = stream.place();
    let mut pace = Pace::default();
    loop {
        let next = match watch.as_mut() {
            Some(w) => tokio::select! {
                biased;
                () = w.maintenance_on() => {
                    if chunked {
                        send(&mut stream, &[b"0\r\n\r\n"], write_ms).await;
                    }
                    finish_close(stream, Vec::new(), write_ms).await;
                    return None;
                }
                next = place.unless_ended(up.next()) => next,
            },
            None => place.unless_ended(up.next()).await,
        };
        // A client that was slow a moment ago lost its place while the application was silent.
        let Some(next) = next else {
            drop(stream);
            up.visitor_left().await;
            return None;
        };
        match next {
            Ok(Some(piece)) if piece.is_empty() => {}
            Ok(Some(mut piece)) => {
                if let Some(files) = spool {
                    let pass =
                        pass_on(&mut stream, &mut piece, &mut up, until, write_ms, &mut pace).await;
                    match pass {
                        Pass::Sent => continue,
                        Pass::Failed => {
                            drop(stream);
                            up.visitor_left().await;
                            return None;
                        }
                        Pass::Slow => {
                            (up, spool) = (up.read_ahead(files, shared), None);
                            if write_ms <= 0 {
                                write_ms = REPLY_STALL_MS;
                            }
                        }
                    }
                }
                let size = format!("{:x}\r\n", piece.len());
                let parts: &[&[u8]] = if chunked {
                    &[size.as_bytes(), &piece, b"\r\n"]
                } else {
                    &[&piece]
                };
                let (mut began, went) = (Instant::now(), AtomicUsize::new(0));
                let sent = {
                    let sending = send_counted(&mut stream, parts, write_ms, &went);
                    let mut sending = std::pin::pin!(sending);
                    // What a client takes at the pace of `send_long`.
                    let (mut due, mut step) = (0, began);
                    loop {
                        let left = pace.left().min(STALLED.saturating_sub(step.elapsed()));
                        match tokio::time::timeout(left, &mut sending).await {
                            Ok(sent) => break sent,
                            Err(_)
                                if pace.is_short(began, went.swap(0, Relaxed))
                                    && up.holds_the_last() =>
                            {
                                break false;
                            }
                            Err(_) => {
                                began = Instant::now();
                                if began - step < STALLED {
                                    continue;
                                }
                                (due, step) = (due + Pace::LEAST, began);
                                if due >= piece.len()
                                    && up.holds_room()
                                    && shared.answers_are_scarce()
                                {
                                    break false;
                                }
                            }
                        }
                    }
                };
                if !sent {
                    drop(stream);
                    up.visitor_left().await;
                    return None;
                }
                pace.is_short(began, went.into_inner());
            }
            Ok(None) => break,
            Err(e) => {
                tracing::warn!("[inline-proxy] streamed response ended early: {e}");
                return None;
            }
        }
    }
    if chunked && !send(&mut stream, &[b"0\r\n\r\n"], write_ms).await {
        return None;
    }
    up.finish(shared).await;
    if close {
        finish_close(stream, Vec::new(), write_ms).await;
        return None;
    }
    Some((stream, buf))
}

/// A file answer: the head goes out, then the span of the file in reads of
/// [`crate::static_files::CHUNK`] bytes, each written within the write deadline. The length in the
/// head was the file's size when it was opened and nothing is sent past it, so a file that grew is
/// cut at that size. A file that is cut short (or cannot be read) ends the connection with no more
/// bytes, which is how the client learns the body is incomplete: so does a read that gets no disk
/// slot or no answer from the disk in time. The connection stays open for the next request when the
/// answer, the request and the draining server allow it.
async fn relay_file(
    shared: &Shared,
    mut stream: ClientStream,
    buf: BytesMut,
    req: &head_parser::Head,
    file: crate::static_files::FileAnswer,
    closing: bool,
    write_ms: i64,
) -> Option<(ClientStream, BytesMut)> {
    let close = file.head.close || closing;
    let wire = file.head.wire(req.http10, true, close, now_unix());
    if !send(&mut stream, &[&wire], write_ms).await {
        return None;
    }
    let (mut at, end) = (file.offset, file.offset + file.len);
    // Made here, not on a disk thread: see `static_files::LOOKUP_READ_MAX`.
    let mut chunk = Vec::with_capacity(
        usize::try_from(file.len).map_or(crate::static_files::CHUNK, |n| {
            n.min(crate::static_files::CHUNK)
        }),
    );
    while at < end {
        let want = usize::try_from(end - at).map_or(crate::static_files::CHUNK, |n| {
            n.min(crate::static_files::CHUNK)
        });
        let source = file.file.clone();
        let read = shared
            .disk
            .run(shared.disk.deadline(), move || {
                chunk.resize(want, 0);
                let got = crate::static_files::read_at_full(&source, &mut chunk, at);
                (chunk, got)
            })
            .await;
        let Some((piece, Ok(got @ 1..))) = read else {
            return None;
        };
        if !send(&mut stream, &[&piece[..got]], write_ms).await {
            return None;
        }
        crate::metrics::count_static_bytes(got as u64);
        at += got as u64;
        chunk = piece;
    }
    if close {
        finish_close(stream, Vec::new(), write_ms).await;
        return None;
    }
    Some((stream, buf))
}

fn now_unix() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Runs `f` until `deadline` (none = unbounded); `Err` = the deadline passed.
pub(crate) async fn run_until_deadline<F: Future>(
    deadline: Option<Instant>,
    f: F,
) -> Result<F::Output, tokio::time::error::Elapsed> {
    match deadline {
        Some(t) => tokio::time::timeout_at(t, f).await,
        None => Ok(f.await),
    }
}

/// What the head read found.
enum Head {
    /// The complete head (and whatever followed it, at most the read buffer) is in `buf`.
    Ready {
        buffer: BytesMut,
        head: head_parser::Head,
        /// When the head's clock started: the accept, or the first byte of a kept-alive request.
        started: Instant,
        deadline: Option<Instant>,
    },
    /// An answer is written and the connection ends: a head that cannot be parsed (400), one that
    /// does not fit the read buffer (431), a first request that never started (408), a head cut
    /// off by the read timeout (400).
    Answer(OutboundResponse),
    /// Closed, timed out idle or draining before a request started.
    Close,
}

/// The request-head read for one connection: at most `cap` bytes (the read buffer size) until
/// the head parses, within one read timeout that also covers the body (the returned deadline).
/// `limits` gives both, and is asked again when a waiting connection gets its first byte.
/// The first request's clock starts at accept; a kept-alive connection waits `read_to` for its
/// first byte (the idle timeout equals the read timeout) and starts the clock there. The head is
/// parsed again whenever a line may have completed, over at most the first `cap` bytes; an
/// error in the request line is answered before the headers end.
async fn read_head(
    stream: &mut ClientStream,
    mut buf: BytesMut,
    first: bool,
    limits: impl Fn() -> HeadLimits,
    stop: &mut ShutdownWatch,
    place: &Place,
) -> Head {
    stream.new_request();
    let HeadLimits {
        mut cap,
        mut read_to,
        ..
    } = limits();
    let clock = |from: Instant, read_to: Option<Duration>| read_to.map(|d| from + d);
    let mut idle = !first && buf.is_empty();
    let mut started = Instant::now();
    let mut deadline = clock(started, read_to);
    // Bytes pipelined behind the previous request are parsed at once.
    let mut dirty = !buf.is_empty();
    loop {
        if dirty {
            match head_parser::parse_head(&buf[..buf.len().min(cap)]) {
                Ok(head) => {
                    return Head::Ready {
                        buffer: buf,
                        head,
                        started,
                        deadline,
                    };
                }
                Err(HeadError::Bad) => return Head::Answer(malformed_request_response()),
                Err(HeadError::NeedMore) => {}
            }
        }
        if buf.len() >= cap {
            return if only_crlf(&buf[..cap]) {
                Head::Close
            } else {
                Head::Answer(too_big_request())
            };
        }
        let room = cap - buf.len();
        buf.reserve(room.min(4096));
        let mut window = (&mut buf).limit(room);
        let read = run_until_deadline(deadline, stream.read_buf(&mut window));
        // Only a head that has to be waited for: one that came whole behind the last request is
        // being served.
        place.wait();
        let n = tokio::select! {
            biased;
            () = place.ended() => return Head::Close,
            _ = async { let _ = stop.wait_for(|v| *v).await; }, if idle => return Head::Close,
            r = read => r,
        };
        match n {
            Ok(Ok(n)) if n > 0 => {
                if idle {
                    idle = false;
                    // The route can have changed during the wait: this request gets the
                    // limits of now.
                    HeadLimits { cap, read_to, .. } = limits();
                    started = Instant::now();
                    deadline = clock(started, read_to);
                }
                dirty = buf[buf.len() - n..].contains(&b'\n');
            }
            // The end of the stream: nothing read (or CR/LF only) ends silently, a head cut off is
            // a parse error answered to a peer that may still read (it half-closed).
            Ok(_) if buf.is_empty() || only_crlf(&buf) => return Head::Close,
            Ok(_) => return Head::Answer(malformed_request_response()),
            // The read timeout: nothing read of the very first request is a 408, a head cut off is
            // a parse error, an idle kept-alive connection (or CR/LF only) ends silently.
            Err(_) if buf.is_empty() && first => {
                return Head::Answer(OutboundResponse::error(408, "Request timeout"));
            }
            Err(_) if buf.is_empty() || only_crlf(&buf) => return Head::Close,
            Err(_) => return Head::Answer(malformed_request_response()),
        }
    }
}

/// An error answer written with `Connection: close`, then the lingering close.
async fn reject(stream: ClientStream, r: OutboundResponse, write_ms: i64) {
    let wire = r.wire(false, false, true, now_unix());
    finish_close(stream, wire, write_ms).await;
}

/// Largest read buffer a kept-alive connection holds while it waits for its next request.
const IDLE_BUFFER_MAX: usize = 64 << 10;
/// A block over this has pages of its own in the allocator.
const OWN_PAGES_BYTES: usize = 16 << 20;

/// The read buffer a connection keeps for its next request. A long head leaves it big; with
/// hundreds of connections that is memory held for nothing, so a request that may have filled a big
/// buffer leaves the connection a fresh one holding only the bytes already read past it.
///
/// `consumed` is at least what the request took off the front of `buf`: that prefix is still part of
/// the allocation, but `capacity()` of what is left does not count it, so it is added back here.
fn shrink_idle_buffer(buf: BytesMut, consumed: usize) -> BytesMut {
    if consumed + buf.capacity() <= IDLE_BUFFER_MAX {
        return buf;
    }
    BytesMut::from(&buf[..])
}

/// What the head read of a connection is bounded by.
#[derive(Clone, Copy)]
pub(crate) struct HeadLimits {
    /// The read buffer size: the longest head.
    pub cap: usize,
    pub read_to: Option<Duration>,
    /// The write timeout of an answer made before an app serves the request.
    pub write_ms: i64,
}

/// What a connection asks of its listener, so that one loop serves the plain listener of an app
/// and an HTTPS listener shared by several. A type parameter, not a trait object: the plain path
/// pays for none of it.
pub(crate) trait Site {
    /// The limits for the next head, read afresh each time because the route can be swapped.
    fn limits(&self) -> HeadLimits;
    /// The app for a request to `host` (lower case, as `head_parser::uri_parts` gives it); `None`
    /// when this connection must not serve it.
    fn app(&self, host: &[u8]) -> Option<Arc<RouteApp>>;
    /// What the handshake of the connection told, if the agent terminated TLS.
    fn tls(&self) -> Option<Arc<TlsClient>>;

    /// An answer that is made before the request is routed, and ends the connection: a certificate
    /// validation, or the refusal to serve a connection that was set up for a placeholder
    /// certificate. `None`: route the request.
    fn early_answer(&self, _method: &[u8], _parts: &UriParts) -> Option<OutboundResponse> {
        None
    }

    /// Whether a head of `len` bytes fits `app`'s read buffer, for a listener whose head read
    /// used the largest buffer of its apps.
    fn head_fits(&self, _app: &RouteApp, _len: usize) -> bool {
        true
    }

    /// The deadline of the body of a request routed to `app`; `started` is when the head's clock
    /// began and `head_deadline` the one the head was read under.
    fn body_deadline(
        &self,
        _app: &RouteApp,
        _started: Instant,
        head_deadline: Option<Instant>,
    ) -> Option<Instant> {
        head_deadline
    }
}

/// The plain listener of one app.
pub(crate) struct PlainSite(pub Arc<RouteApp>);

impl Site for PlainSite {
    fn limits(&self) -> HeadLimits {
        let route = self.0.route();
        HeadLimits {
            cap: route.header_buffer_size(),
            read_to: ms(route.proxy_config.timeouts.read_ms),
            write_ms: route.proxy_config.timeouts.write_ms,
        }
    }

    fn app(&self, _host: &[u8]) -> Option<Arc<RouteApp>> {
        Some(self.0.clone())
    }

    fn tls(&self) -> Option<Arc<TlsClient>> {
        None
    }
}

/// The client side of one connection.
struct Peer {
    ip: Option<IpAddr>,
    tls: Option<Arc<TlsClient>>,
    place: Arc<Place>,
}

/// The connection loop for HTTP/1 (no h2c): the requests are read, bounded and answered one at a
/// time.
pub(crate) async fn serve_connection<S: Site>(
    site: S,
    stream: pingora::protocols::Stream,
    mut stop: ShutdownWatch,
    place: Arc<Place>,
) {
    let peer = Peer {
        ip: stream
            .get_socket_digest()
            .and_then(|d| d.peer_addr().and_then(|a| a.as_inet()).map(|a| a.ip())),
        tls: site.tls(),
        place,
    };
    let mut stream = ClientStream::new(stream, peer.place.clone());
    let (mut prefix, mut first) = (BytesMut::new(), true);
    loop {
        let limits = || site.limits();
        let head = read_head(&mut stream, prefix, first, limits, &mut stop, &peer.place).await;
        // The wait is over: nothing from here on may be ended.
        if !peer.place.serve() {
            return;
        }
        let limits = site.limits();
        match head {
            Head::Close => return,
            Head::Answer(r) => return reject(stream, r, limits.write_ms).await,
            Head::Ready {
                buffer: buf,
                head,
                started,
                deadline,
            } => {
                // The request target is parsed before the body is read.
                let Ok(parts) = head_parser::uri_parts(&head.host, &head.request_target) else {
                    return reject(stream, malformed_request_response(), limits.write_ms).await;
                };
                if let Some(r) = site.early_answer(&head.method, &parts) {
                    return reject(stream, r, limits.write_ms).await;
                }
                let Some(app) = site.app(&parts.host) else {
                    let r = OutboundResponse::error(421, "Misdirected Request");
                    return reject(stream, r, limits.write_ms).await;
                };
                // From here on the app of the request says whether the peer is a proxy.
                let from = tcp_peer_address(peer.ip);
                let trusted = app.route().proxy_config.may_supply_forwarded_headers(&from);
                peer.place.behind_proxy(trusted);
                if !site.head_fits(&app, head.len) {
                    // The app is chosen: its own write timeout holds, not the listener's.
                    let write_ms = app.route().proxy_config.timeouts.write_ms;
                    return reject(stream, too_big_request(), write_ms).await;
                }
                let deadline = site.body_deadline(&app, started, deadline);
                match app
                    .serve_one(stream, buf, head, parts, deadline, &peer, &stop)
                    .await
                {
                    Some((s, rest)) => (stream, prefix, first) = (s, rest, false),
                    None => return,
                }
            }
        }
    }
}

/// The connection of a plain listener that redirects to HTTPS: one answer (a certificate
/// validation, the redirect, or the wait for a certificate), then the connection closes. It has
/// no route, so the head is read with fixed limits.
pub(crate) async fn serve_redirect(
    table: Arc<RedirectTable>,
    stream: pingora::protocols::Stream,
    mut stop: ShutdownWatch,
    place: Arc<Place>,
) {
    const HEAD_LIMIT: usize = 16 * 1024;
    const READ_TIMEOUT: Duration = Duration::from_secs(10);
    const WRITE_MS: i64 = 10_000;
    let mut stream = ClientStream::new(stream, place.clone());
    let limits = || HeadLimits {
        cap: HEAD_LIMIT,
        read_to: Some(READ_TIMEOUT),
        write_ms: WRITE_MS,
    };
    let head = read_head(
        &mut stream,
        BytesMut::new(),
        true,
        limits,
        &mut stop,
        &place,
    )
    .await;
    if !place.serve() {
        return;
    }
    let answer = match head {
        Head::Close => return,
        Head::Answer(r) => r,
        Head::Ready { head, .. } => {
            match head_parser::uri_parts(&head.host, &head.request_target) {
                Ok(parts) => table.answer(&head.method, &parts),
                Err(()) => malformed_request_response(),
            }
        }
    };
    reject(stream, answer, WRITE_MS).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::connections::{Connections, MAX_CONNECTIONS};

    #[test]
    fn a_client_is_judged_by_what_it_takes_once_the_buffers_are_full() {
        const KB: usize = 1000;
        let judge = |looks: &[(u64, usize)]| {
            let mut pace = Pace::default();
            let mut short = Vec::new();
            for &(waited, took) in looks {
                let began = Instant::now() - Duration::from_millis(waited);
                short.push(pace.is_short(began, took));
            }
            short
        };
        assert_eq!(Pace::default().left(), Duration::from_millis(250));
        // Takes nothing: over after 3 s, whatever filled the buffers.
        assert_eq!(judge(&[(250, 200 * KB), (2750, 0)]), [false, true]);
        // 30 KB a second.
        assert_eq!(
            judge(&[(250, 60 * KB), (1950, 58 * KB), (800, 24 * KB)]),
            [false; 3]
        );
        // Less than 11 KB a second in the time before and this one together.
        assert_eq!(
            judge(&[(250, 0), (2750, 60 * KB), (3000, 0)]),
            [false, false, true]
        );
        // 128 KB at once every 4.4 s, and then no more.
        assert_eq!(
            judge(&[
                (250, 0),
                (2750, 128 * KB),
                (3000, 0),
                (3000, 128 * KB),
                (3000, 0),
                (3000, 0)
            ]),
            [false, false, false, false, false, true]
        );
    }

    #[test]
    fn idle_buffer_shrinks_only_when_big_and_keeps_the_pending_bytes() {
        let mut big = BytesMut::with_capacity(IDLE_BUFFER_MAX * 2);
        big.extend_from_slice(b"GET /");
        let kept = shrink_idle_buffer(big, 0);
        assert_eq!(&kept[..], b"GET /");
        assert!(kept.capacity() <= IDLE_BUFFER_MAX);
        assert_eq!(
            shrink_idle_buffer(BytesMut::with_capacity(4096), 300).capacity(),
            4096
        );
    }

    /// A body that ends near the end of a big allocation leaves a small view of it; the request
    /// still read a big buffer, so the next request must not inherit it.
    #[test]
    fn idle_buffer_shrinks_after_a_body_that_ended_near_the_allocation_end() {
        let mut big = BytesMut::with_capacity(IDLE_BUFFER_MAX * 3);
        big.resize(IDLE_BUFFER_MAX * 2 + 1000, 0);
        big.extend_from_slice(b"GET /");
        let consumed = big.len() - 5;
        big.advance(consumed);
        assert!(
            big.capacity() <= IDLE_BUFFER_MAX,
            "the view hides the allocation"
        );
        let kept = shrink_idle_buffer(big, consumed);
        assert_eq!(&kept[..], b"GET /");
        assert!(kept.capacity() < 1024);
    }

    /// While memory is scarce and no file takes an answer, a slow client gets it whole at 15 KB a
    /// second. The short end of one needs no room, so nothing hurries who takes that.
    #[tokio::test(start_paused = true)]
    async fn a_slow_client_gets_its_answer_while_memory_is_scarce() {
        for (len, a_second, whole, after) in [
            (50_000, 10_000, true, 4),
            (200_000, 15_000, true, 13),
            (200_000, 8_000, false, 4),
            (200_000, 0, false, 4),
            (50_000, 0, false, 61),
        ] {
            let table = Connections::new(4, 0, MAX_CONNECTIONS);
            let place = table.take(None, false).expect("a place");
            let (near, mut far) = tokio::io::duplex(4096);
            let taking = tokio::spawn(async move {
                let mut piece = vec![0; a_second];
                while !piece.is_empty() && far.read_exact(&mut piece).await.is_ok() {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                std::future::pending::<()>().await;
            });
            let mut stream = ClientStream::new(Box::new(near), place);
            let answer = OutboundResponse::with(200, "image/jpeg", vec![0; len]);
            let head = head_parser::Head::default();
            let began = tokio::time::Instant::now();
            let sent = send_long(&mut stream, &head, answer, false, None, || true).await;
            assert_eq!(sent.is_ok(), whole, "{len} at {a_second}");
            assert_eq!(began.elapsed().as_secs(), after, "{len} at {a_second}");
            taking.abort();
        }
    }

    #[tokio::test]
    async fn an_ended_connection_is_not_a_client_that_left() {
        let table = Connections::new(1, 0, MAX_CONNECTIONS);
        let place = table.take(None, false).expect("a place");
        let (near, _far) = tokio::io::duplex(64);
        let mut stream = ClientStream::new(Box::new(near), place);
        let _new = table.take(None, false).expect("the first one ends");
        let mut buf = BytesMut::new();
        let left = client_left(&mut stream, &mut buf, 1024);
        let soon = Duration::from_millis(50);
        assert!(tokio::time::timeout(soon, left).await.is_err());
    }
}
