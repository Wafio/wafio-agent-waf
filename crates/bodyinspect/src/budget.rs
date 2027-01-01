//! The process-wide in-flight decode memory budget. A request waits for [`Room`] in it before it
//! takes a detection slot. A decode without room that does not fit is skipped and the body is
//! marked `decompress_budget`.

use std::sync::Once;
use std::sync::atomic::{AtomicI64, AtomicU64, AtomicUsize, Ordering};

use tokio::sync::{Mutex, Notify};
use wafio_domain::request::Headers;
use wafio_domain::text_helpers::{to_lowercase, trim_whitespace};

/// The process-wide budget when neither the env nor
/// `set_inflight_decode_bytes` sets one.
pub const DEFAULT_INFLIGHT_DECODE_BYTES: i64 = 64 << 20;

/// Overrides the budget: a byte count, optionally with a KiB/MiB/GiB (or
/// K/M/G) suffix; "0" disables it. Read once, at the first decode.
pub const INFLIGHT_DECODE_BYTES_ENV: &str = "WAFIO_BODY_DECODE_BUDGET_BYTES";

pub(crate) struct ByteBudget {
    /// Bytes; 0 = unlimited.
    pub(crate) capacity: AtomicI64,
    /// Bytes currently reserved.
    pub(crate) in_use: AtomicI64,
    pub(crate) skips: AtomicU64,
}

static INFLIGHT_BUDGET: ByteBudget = ByteBudget {
    capacity: AtomicI64::new(0),
    in_use: AtomicI64::new(0),
    skips: AtomicU64::new(0),
};
static INFLIGHT_BUDGET_INIT: Once = Once::new();

pub(crate) fn shared_budget() -> &'static ByteBudget {
    INFLIGHT_BUDGET_INIT.call_once(|| {
        let v = std::env::var_os(INFLIGHT_DECODE_BYTES_ENV)
            .map(|v| v.into_encoded_bytes())
            .unwrap_or_default();
        INFLIGHT_BUDGET
            .capacity
            .store(parse_budget_env(&v), Ordering::SeqCst);
    });
    &INFLIGHT_BUDGET
}

/// Parses the env value; unset or invalid means the default.
pub(crate) fn parse_budget_env(v: &[u8]) -> i64 {
    let v = trim_whitespace(v);
    if v.is_empty() {
        return DEFAULT_INFLIGHT_DECODE_BYTES;
    }
    let Some(n) = parse_size_with_suffix(v) else {
        tracing::warn!(
            "[bodyinspect] invalid {INFLIGHT_DECODE_BYTES_ENV}={:?}, using the default {DEFAULT_INFLIGHT_DECODE_BYTES} bytes",
            String::from_utf8_lossy(v)
        );
        return DEFAULT_INFLIGHT_DECODE_BYTES;
    };
    if n == 0 {
        tracing::info!(
            "[bodyinspect] {INFLIGHT_DECODE_BYTES_ENV}=0: process-wide decode memory budget disabled"
        );
    } else {
        tracing::info!(
            "[bodyinspect] decode memory budget {n} bytes ({INFLIGHT_DECODE_BYTES_ENV})"
        );
    }
    n
}

/// Parses "123", "64MiB", "64M", "512KiB", "1GiB" (binary units,
/// case-insensitive). Negative values and overflow are rejected.
pub(crate) fn parse_size_with_suffix(v: &[u8]) -> Option<i64> {
    let lowered = to_lowercase(trim_whitespace(v));
    let mut s: &[u8] = &lowered;
    let mut shift = 0u32;
    for (suffix, sh) in [
        ("kib", 10),
        ("mib", 20),
        ("gib", 30),
        ("k", 10),
        ("m", 20),
        ("g", 30),
        ("b", 0),
    ] {
        if let Some(rest) = s.strip_suffix(suffix.as_bytes()) {
            s = trim_whitespace(rest);
            shift = sh;
            break;
        }
    }
    let n = wafio_bytetext::literal::parse_int(s, 10, 64).ok()?;
    if n < 0 || n > (1i64 << 62) >> shift {
        return None;
    }
    Some(n << shift)
}

/// Sets the process-wide in-flight decode budget in bytes: > 0 caps it, 0
/// disables it, < 0 restores the default. Overrides the env.
pub fn set_inflight_decode_bytes(bytes: i64) {
    let b = shared_budget();
    b.capacity.store(
        if bytes < 0 {
            DEFAULT_INFLIGHT_DECODE_BYTES
        } else {
            bytes
        },
        Ordering::SeqCst,
    );
}

/// The current process-wide budget (0 = unlimited).
pub fn inflight_decode_bytes_limit() -> i64 {
    shared_budget().capacity.load(Ordering::SeqCst)
}

/// Bytes currently reserved by in-flight decodes.
pub fn inflight_decode_bytes_used() -> i64 {
    shared_budget().in_use.load(Ordering::SeqCst)
}

/// Decodes skipped because the budget was exhausted since process start.
pub fn skipped_decode_count() -> u64 {
    shared_budget().skips.load(Ordering::SeqCst)
}

impl ByteBudget {
    /// Reserves n bytes without waiting; false when it would exceed the
    /// capacity. Without a capacity it always succeeds and still tracks use.
    pub(crate) fn try_acquire(&self, n: i64) -> bool {
        if n <= 0 {
            return true;
        }
        loop {
            let limit = self.capacity.load(Ordering::SeqCst);
            let cur = self.in_use.load(Ordering::SeqCst);
            if limit > 0 && cur + n > limit {
                return false;
            }
            if self
                .in_use
                .compare_exchange(cur, cur + n, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                return true;
            }
        }
    }

    /// Returns a reservation made by a successful try_acquire(n).
    pub(crate) fn release(&self, n: i64) {
        if n > 0 {
            self.in_use.fetch_sub(n, Ordering::SeqCst);
            FREED.notify_waiters();
        }
    }
}

/// Woken at every release.
static FREED: Notify = Notify::const_new();
/// Held by the request that takes room next: the others wait behind it in the order in which they came, so that a small
/// one does not overtake a large one for ever.
static NEXT: Mutex<()> = Mutex::const_new(());
static WAITING: AtomicUsize = AtomicUsize::new(0);

/// How many requests wait for room.
pub fn waiting_for_room() -> usize {
    WAITING.load(Ordering::SeqCst)
}

/// Takes `n` bytes of `budget`, or all of it when that is less, as soon as they are free. What was taken.
pub(crate) async fn wait_for(budget: &ByteBudget, n: i64) -> i64 {
    struct Waiting;
    impl Drop for Waiting {
        fn drop(&mut self) {
            WAITING.fetch_sub(1, Ordering::SeqCst);
        }
    }
    let take = || {
        let most = budget.capacity.load(Ordering::SeqCst);
        let n = if most > 0 { n.min(most) } else { n };
        budget.try_acquire(n).then_some(n)
    };
    if let Ok(_next) = NEXT.try_lock()
        && let Some(taken) = take()
    {
        return taken;
    }
    WAITING.fetch_add(1, Ordering::SeqCst);
    let _waiting = Waiting;
    let _next = NEXT.lock().await;
    loop {
        // Listen before the try, so that a release in between is not lost.
        let freed = FREED.notified();
        tokio::pin!(freed);
        freed.as_mut().enable();
        if let Some(taken) = take() {
            return taken;
        }
        freed.await;
    }
}

/// Room in the decode memory budget that one request holds until it has been judged.
#[derive(Default)]
pub struct Room(AtomicI64);

impl Room {
    pub(crate) fn held(&self) -> i64 {
        self.0.load(Ordering::SeqCst)
    }

    /// Keeps `n` bytes: gives back the rest, or takes more when there is room.
    pub(crate) fn keep(&self, n: i64) {
        let held = self.held();
        if n <= held {
            shared_budget().release(held - n);
        } else if !shared_budget().try_acquire(n - held) {
            return;
        }
        self.0.store(n, Ordering::SeqCst);
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        shared_budget().release(self.held());
    }
}

/// Waits for the room that reading `body` takes, however long that is: a body is not left unread because others are
/// being read. Who holds room waits for nothing that a waiting request has. A body that is neither compressed nor written
/// in another encoding takes none.
pub async fn room_for(headers: &Headers, body: &[u8], output_limit: i64) -> Room {
    let need = crate::room_needed(headers, body, output_limit);
    if need <= 0 {
        return Room::default();
    }
    Room(AtomicI64::new(wait_for(shared_budget(), need).await))
}
