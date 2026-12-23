//! The memory all requests together may hold for long JSON bodies: their copy, their parsed form and
//! the texts joined from it. A short body is not counted: what it takes is small beside its request.

use std::sync::{Condvar, Mutex, OnceLock, PoisonError};
use std::time::Duration;

/// Of all requests together, as [`memory_of`] counts.
pub const RULE_MEMORY_BYTES: usize = 192 << 20;

/// The room for long bodies.
pub static RULE_MEMORY: RuleMemory = RuleMemory::new(RULE_MEMORY_BYTES, Duration::from_millis(200));

/// Run when a share is given back, after what it covered was freed. The agent sets it to hand those
/// pages back to the system: an allocator keeps them for a while, and under load that is several
/// times what is in use.
pub static AFTER_BODY: OnceLock<fn()> = OnceLock::new();

#[derive(Debug)]
pub struct RuleMemory {
    limit: usize,
    /// How long a request waits for room.
    wait: Duration,
    held: Mutex<usize>,
    freed: Condvar,
}

/// A share of the room, given back when dropped.
#[derive(Debug)]
pub struct Room(&'static RuleMemory, usize);

impl RuleMemory {
    pub const fn new(limit: usize, wait: Duration) -> RuleMemory {
        RuleMemory {
            limit,
            wait,
            held: Mutex::new(0),
            freed: Condvar::new(),
        }
    }

    /// None when others hold too much of the room for the whole wait. One who is alone always gets
    /// what it asks: the body limit bounds that.
    pub fn take(&'static self, bytes: usize) -> Option<Room> {
        let held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        let full = |held: &mut usize| *held > 0 && held.saturating_add(bytes) > self.limit;
        let (mut held, waited) = self
            .freed
            .wait_timeout_while(held, self.wait, full)
            .unwrap_or_else(PoisonError::into_inner);
        if waited.timed_out() {
            return None;
        }
        *held += bytes;
        Some(Room(self, bytes))
    }
}

impl Drop for Room {
    fn drop(&mut self) {
        // Before the share is free, so that the next request starts after the pages are gone.
        if let Some(release) = AFTER_BODY.get() {
            release();
        }
        *self.0.held.lock().unwrap_or_else(PoisonError::into_inner) -= self.1;
        self.0.freed.notify_all();
    }
}

/// About what a JSON body takes once rules read it: six times its length for the copy, the strings and
/// the joined texts, and a slot and an allocation for each value and each name.
pub(crate) fn memory_of(body: &[u8]) -> usize {
    let (mut values, mut names, mut in_string, mut escaped) = (1usize, 0usize, false, false);
    for &c in body {
        if in_string {
            match c {
                _ if escaped => escaped = false,
                b'\\' => escaped = true,
                b'"' => in_string = false,
                _ => {}
            }
        } else {
            match c {
                b'"' => in_string = true,
                b',' | b'[' | b'{' => values += 1,
                b':' => names += 1,
                _ => {}
            }
        }
    }
    6 * body.len() + 64 * (values + names)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn room_is_shared_and_given_back() {
        let memory: &'static RuleMemory =
            Box::leak(Box::new(RuleMemory::new(100, Duration::from_millis(20))));
        // Alone, more than the whole room.
        drop(memory.take(1000).unwrap());
        let first = memory.take(60).unwrap();
        assert!(memory.take(50).is_none());
        let second = memory.take(40).unwrap();
        assert!(memory.take(1).is_none());
        drop(second);
        // A wait ends when the room is given back.
        let patient: &'static RuleMemory =
            Box::leak(Box::new(RuleMemory::new(100, Duration::from_secs(30))));
        let held = patient.take(100).unwrap();
        let freer = std::thread::spawn(move || drop(held));
        assert!(patient.take(100).is_some());
        freer.join().unwrap();
        drop(first);
    }

    #[test]
    fn a_share_given_back_runs_the_release() {
        static RAN: AtomicUsize = AtomicUsize::new(0);
        let _ = AFTER_BODY.set(|| {
            RAN.fetch_add(1, Ordering::Relaxed);
        });
        let memory: &'static RuleMemory = Box::leak(Box::new(RuleMemory::new(1, Duration::ZERO)));
        let before = RAN.load(Ordering::Relaxed);
        drop(memory.take(1));
        assert!(RAN.load(Ordering::Relaxed) > before);
    }

    #[test]
    fn what_stands_in_a_string_is_not_counted_as_a_value() {
        let body = br#"{"a":"[,{:\"","b":[1,2]}"#;
        // The object, its two members, the array and its second element, and two names.
        assert_eq!(memory_of(body), 6 * body.len() + 64 * (5 + 2));
    }
}
