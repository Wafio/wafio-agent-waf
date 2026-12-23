//! The memory all requests together may hold for long JSON bodies: their copy, their parsed form and
//! the texts joined from it. A short body is not counted: what it takes is small beside its request.

use std::sync::{Condvar, Mutex, OnceLock, PoisonError};
use std::time::Duration;

/// Of all requests together, as [`memory_of`] counts.
pub const RULE_MEMORY_BYTES: usize = 192 << 20;

/// The room for long bodies.
pub static RULE_MEMORY: RuleMemory = RuleMemory::new(RULE_MEMORY_BYTES, Duration::from_millis(200));

/// Run after the memory a long body took was freed: when a share of [`RELEASE_FROM`] or more is
/// given back here, and by the proxy when it is done with a body long enough to have pages of its
/// own. The agent sets it to hand those pages back to the system: an allocator keeps them for a
/// while, and under load that is several times what is in use.
pub static AFTER_BODY: OnceLock<fn()> = OnceLock::new();

/// The smallest share whose pages are handed back. The next body pays a page fault for each page that
/// was, so the CPU this costs grows with what is handed back: the longest bodies pay, which hold the
/// most memory for it.
const RELEASE_FROM: usize = 8 << 20;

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
        // A share this small may use all of the room. A larger one leaves a third to them, so that a
        // few senders of long bodies do not take what the requests with shorter ones need.
        // shortcut: a small share is sure of room with up to 16 requests read at once (the agent
        // reads as many as it has worker threads); past that it is likely. A share per worker when
        // machines with more of them see bodies without room.
        let most = match bytes > self.limit / 48 {
            true => self.limit - self.limit / 3,
            false => self.limit,
        };
        let full = |held: &mut usize| *held > 0 && held.saturating_add(bytes) > most;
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
        if self.1 >= RELEASE_FROM
            && let Some(release) = AFTER_BODY.get()
        {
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
    use std::cell::Cell;

    #[test]
    fn room_is_shared_and_given_back() {
        // Shares of up to 10 are small; larger ones have 320 of the 480.
        let memory: &'static RuleMemory =
            Box::leak(Box::new(RuleMemory::new(480, Duration::from_millis(20))));
        // Alone, more than the whole room.
        drop(memory.take(1000).unwrap());
        let large = memory.take(300).unwrap();
        assert!(memory.take(30).is_none());
        // Small ones have the third that large ones leave.
        let small: Vec<Room> = (0..18).map(|_| memory.take(10).unwrap()).collect();
        assert!(memory.take(1).is_none());
        drop((large, small));
        // A wait ends when the room is given back.
        let patient: &'static RuleMemory =
            Box::leak(Box::new(RuleMemory::new(100, Duration::from_secs(30))));
        let held = patient.take(100).unwrap();
        let freer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(50));
            drop(held);
        });
        let started = std::time::Instant::now();
        assert!(patient.take(100).is_some());
        // Woken then, not found free when the wait runs out.
        assert!(started.elapsed() < Duration::from_secs(10));
        freer.join().unwrap();
    }

    #[test]
    fn a_long_share_given_back_runs_the_release() {
        // Of this thread: other tests give shares back beside it.
        thread_local!(static RAN: Cell<usize> = const { Cell::new(0) });
        let _ = AFTER_BODY.set(|| RAN.set(RAN.get() + 1));
        let memory: &'static RuleMemory = Box::leak(Box::new(RuleMemory::new(1, Duration::ZERO)));
        drop(memory.take(RELEASE_FROM - 1));
        assert_eq!(RAN.get(), 0);
        drop(memory.take(RELEASE_FROM));
        assert_eq!(RAN.get(), 1);
    }

    #[test]
    fn what_stands_in_a_string_is_not_counted_as_a_value() {
        let body = br#"{"a":"[,{:\"","b":[1,2]}"#;
        // The object, its two members, the array and its second element, and two names.
        assert_eq!(memory_of(body), 6 * body.len() + 64 * (5 + 2));
    }
}
