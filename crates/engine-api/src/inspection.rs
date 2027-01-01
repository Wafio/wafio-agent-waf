//! The inspection of one request on this thread, between the agent that runs it and the engine that takes the time.
//! An engine in a shared library has a copy of its own of this state: there every scan counts by itself, and nobody is
//! told of a long one.

use std::cell::Cell;
use std::time::Duration;

#[derive(Clone, Copy)]
struct Inspection {
    scan_time: Duration,
    quick_time: Duration,
    when_long: Option<fn() -> bool>,
    is_cut_short: bool,
}

thread_local! {
    static CURRENT: Cell<Option<Inspection>> = const { Cell::new(None) };
}

/// The CPU time from which scans count as long: those of an ordinary body of 1 MB take less.
pub const QUICK_TIME: Duration = Duration::from_millis(100);

/// Marks the inspection of one request on this thread, which may scan more than one reading of it.
pub struct InspectionScope(());

impl InspectionScope {
    /// `when_long` runs once, on this thread, when the scans have taken `quick_time`. It may block, and says whether
    /// they may still read what can be left out.
    pub fn enter(quick_time: Duration, when_long: fn() -> bool) -> Self {
        CURRENT.set(Some(Inspection {
            scan_time: Duration::ZERO,
            quick_time,
            when_long: Some(when_long),
            is_cut_short: false,
        }));
        InspectionScope(())
    }
}

impl Drop for InspectionScope {
    fn drop(&mut self) {
        CURRENT.set(None);
    }
}

/// The CPU time that the scans of this inspection have taken before.
pub fn scan_time() -> Duration {
    CURRENT.get().map_or(Duration::ZERO, |now| now.scan_time)
}

pub fn add_scan_time(time: Duration) {
    CURRENT.set(CURRENT.get().map(|now| Inspection {
        scan_time: now.scan_time + time,
        ..now
    }));
}

/// The CPU time from which the scans of this inspection count as long.
pub fn quick_time() -> Duration {
    CURRENT.get().map_or(QUICK_TIME, |now| now.quick_time)
}

/// Whether the scans of this inspection read only what is always read.
pub fn is_cut_short() -> bool {
    CURRENT.get().is_some_and(|now| now.is_cut_short)
}

/// Says that the scans of this inspection take long. False when they are cut short.
pub fn note_long_scan() -> bool {
    let Some(now) = CURRENT.get() else {
        return true;
    };
    let is_cut_short = match now.when_long {
        Some(when_long) => !when_long(),
        None => now.is_cut_short,
    };
    CURRENT.set(Some(Inspection {
        when_long: None,
        is_cut_short,
        ..now
    }));
    !is_cut_short
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_long_inspection_is_told_once_and_adds_up_its_scans() {
        thread_local! {
            static TOLD: Cell<u32> = const { Cell::new(0) };
        }
        assert!(note_long_scan());
        add_scan_time(Duration::from_secs(1));
        assert_eq!((scan_time(), quick_time()), (Duration::ZERO, QUICK_TIME));
        {
            let _scope = InspectionScope::enter(Duration::from_secs(4), || {
                TOLD.set(TOLD.get() + 1);
                false
            });
            add_scan_time(Duration::from_secs(1));
            add_scan_time(Duration::from_secs(2));
            assert_eq!(scan_time(), Duration::from_secs(3));
            assert_eq!(
                (quick_time(), is_cut_short()),
                (Duration::from_secs(4), false)
            );
            assert!(!note_long_scan() && !note_long_scan() && is_cut_short());
        }
        assert_eq!((TOLD.get(), scan_time()), (1, Duration::ZERO));
        assert!(!is_cut_short());
    }
}
