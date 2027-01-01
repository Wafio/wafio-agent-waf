//! A `tracing` subscriber that writes "YYYY/MM/DD HH:MM:SS message" per line on stderr,
//! without levels: every event at INFO and above is printed, fields after the message as
//! `key=value`.
//!
//! After [`write_in_background`] a thread of its own writes the lines, so that a log that takes
//! nothing holds up no other thread. Lines wait in a queue of [`QUEUE_BYTES`]; what does not fit
//! is counted, and the count is written where the lines are missing. An ending process calls
//! [`flush`].
//!
//! Timestamps are UTC (no tz database in the workspace).
//! Under systemd the journal adds its own timestamp.

use std::backtrace::{Backtrace, BacktraceStatus};
use std::fmt::Write as _;
use std::io::Write;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Level, Metadata, Subscriber};

pub struct StderrLog;

const QUEUE_BYTES: usize = 1 << 20;

/// How long an ending process waits for a log that takes no line.
pub const PATIENCE: Duration = Duration::from_secs(5);

struct Waiting {
    /// A thread writes the queue. Without one each line is written by the thread that logs it.
    background: bool,
    lines: String,
    left_out: u64,
    writing: bool,
}

struct Log {
    waiting: Mutex<Waiting>,
    queued: Condvar,
    written: Condvar,
}

static LOG: Log = Log::new();

impl Log {
    const fn new() -> Self {
        Self {
            waiting: Mutex::new(Waiting {
                background: false,
                lines: String::new(),
                left_out: 0,
                writing: false,
            }),
            queued: Condvar::new(),
            written: Condvar::new(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Waiting> {
        self.waiting.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes the line, unless no thread writes the queue.
    fn queue(&self, line: &str) -> bool {
        let mut w = self.lock();
        if !w.background {
            return false;
        }
        // After one line left out all are, until the queue is taken: the count stands at the gap.
        let full = !w.lines.is_empty() && w.lines.len() + line.len() > QUEUE_BYTES;
        if full || w.left_out > 0 {
            w.left_out += 1;
        } else {
            w.lines.push_str(line);
        }
        self.queued.notify_one();
        true
    }

    fn write_to(&self, mut out: impl Write) {
        let mut w = self.lock();
        loop {
            while w.lines.is_empty() {
                w = self.queued.wait(w).unwrap_or_else(PoisonError::into_inner);
            }
            let mut batch = std::mem::take(&mut w.lines);
            let left_out = std::mem::take(&mut w.left_out);
            w.writing = true;
            drop(w);
            if left_out > 0 {
                let _ = writeln!(
                    batch,
                    "{} [log] WARNING: {left_out} lines left out: the log did not take them in time",
                    timestamp(now())
                );
            }
            // One write per line: during an upgrade the successor writes to the same log.
            for line in batch.split_inclusive('\n') {
                let _ = out.write_all(line.as_bytes());
                self.written.notify_all();
            }
            w = self.lock();
            w.writing = false;
            self.written.notify_all();
        }
    }

    fn flush(&self, patience: Duration) {
        let mut w = self.lock();
        while !w.lines.is_empty() || w.writing {
            let (next, timeout) = self
                .written
                .wait_timeout(w, patience)
                .unwrap_or_else(PoisonError::into_inner);
            if timeout.timed_out() {
                return;
            }
            w = next;
        }
    }
}

/// Writes a line, given with its newline, the way of every line of the log.
pub fn write_line(line: &str) {
    if !LOG.queue(line) {
        let _ = std::io::stderr().lock().write_all(line.as_bytes());
    }
}

/// Moves the writing to a thread of its own. Call it once the environment is set up.
pub fn write_in_background() {
    let mut w = LOG.lock();
    if !w.background {
        w.background = std::thread::Builder::new()
            .name("log".into())
            .spawn(|| LOG.write_to(std::io::stderr()))
            .is_ok();
    }
}

/// Waits until the queued lines are written, and gives up once the log has taken no line for
/// `patience`.
pub fn flush(patience: Duration) {
    LOG.flush(patience);
}

/// Writes the report of a panic like every other line, so that a request that panics does not
/// stand still at a log that takes nothing.
pub fn log_panics() {
    std::panic::set_hook(Box::new(|panic| {
        let thread = std::thread::current();
        let name = thread.name().unwrap_or("<unnamed>");
        let trace = Backtrace::capture();
        let trace = match trace.status() {
            BacktraceStatus::Captured => trace.to_string(),
            _ => String::new(),
        };
        write_line(&format!("thread '{name}' {panic}\n{trace}"));
        // A panic of the main thread ends the process, and the report must not be lost with it.
        flush(if name == "main" {
            PATIENCE
        } else {
            Duration::from_millis(100)
        });
    }));
}

fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

struct Fields(String, String);

impl Visit for Fields {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            let _ = write!(self.0, "{value:?}");
        } else {
            let _ = write!(self.1, " {}={value:?}", field.name());
        }
    }
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "message" {
            self.0.push_str(value);
        } else {
            let _ = write!(self.1, " {}={value}", field.name());
        }
    }
}

/// Civil date of days since 1970-01-01.
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
}

/// The "YYYY/MM/DD HH:MM:SS" timestamp prefix for a Unix time.
pub fn timestamp(unix: i64) -> String {
    let (y, m, d) = civil(unix.div_euclid(86_400));
    let s = unix.rem_euclid(86_400);
    format!(
        "{y:04}/{m:02}/{d:02} {:02}:{:02}:{:02}",
        s / 3600,
        s / 60 % 60,
        s % 60
    )
}

impl Subscriber for StderrLog {
    fn enabled(&self, m: &Metadata<'_>) -> bool {
        *m.level() <= Level::INFO
    }
    fn new_span(&self, _: &Attributes<'_>) -> Id {
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, _: &Record<'_>) {}
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, e: &Event<'_>) {
        let mut f = Fields(String::new(), String::new());
        e.record(&mut f);
        write_line(&format!("{} {}{}\n", timestamp(now()), f.0, f.1));
    }
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

/// Installs [`StderrLog`] as the process-wide subscriber (once).
pub fn init() {
    let _ = tracing::subscriber::set_global_default(StderrLog);
}

#[cfg(test)]
mod tests {
    use super::{Log, QUEUE_BYTES};
    use std::io::Write;
    use std::sync::{Arc, Mutex, mpsc};
    use std::time::Duration;

    /// Takes nothing until the sender of `let_go` is dropped.
    struct Stuck {
        let_go: mpsc::Receiver<()>,
        taken: Arc<Mutex<Vec<u8>>>,
    }

    impl Write for Stuck {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let _ = self.let_go.recv();
            self.taken.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_log_that_takes_nothing_holds_no_caller_and_names_what_it_left_out() {
        static LOG: Log = Log::new();
        let (release, let_go) = mpsc::channel();
        let taken = Arc::new(Mutex::new(Vec::new()));
        let out = Stuck {
            let_go,
            taken: taken.clone(),
        };
        LOG.lock().background = true;
        std::thread::spawn(move || LOG.write_to(out));
        assert!(LOG.queue("first\n"));
        while !LOG.lock().writing {
            std::thread::sleep(Duration::from_millis(1));
        }
        let line = format!("{}\n", "x".repeat(1023));
        for _ in 0..QUEUE_BYTES / line.len() + 3 {
            assert!(LOG.queue(&line));
        }
        // It would fit, but it comes after the gap.
        assert!(LOG.queue("short\n"));
        LOG.flush(Duration::from_millis(50));
        assert!(taken.lock().unwrap().is_empty());

        drop(release);
        LOG.flush(Duration::from_secs(60));
        let text = String::from_utf8(taken.lock().unwrap().clone()).unwrap();
        assert!(text.starts_with("first\nxxx"));
        assert_eq!(text.matches(&line).count(), QUEUE_BYTES / line.len());
        assert!(!text.contains("short"));
        assert!(
            text.ends_with(" [log] WARNING: 4 lines left out: the log did not take them in time\n")
        );
    }

    #[test]
    fn stderr_log_timestamp() {
        assert_eq!(super::timestamp(0), "1970/01/01 00:00:00");
        assert_eq!(super::timestamp(1_789_000_000), "2026/09/10 00:26:40");
        assert_eq!(super::timestamp(951_782_400), "2000/02/29 00:00:00");
    }
}
