//! Latency tracking, log of internal events and the watchdog.

use super::Owner;
use crate::dump::Dump;
use crate::Core;
use bird_lib::Btime;
use std::fmt::Write;
use std::sync::atomic::{AtomicI64, Ordering::SeqCst};
use std::sync::{Arc, Mutex, Weak};
use std::thread::Thread;
use std::time::Duration;

/// Options `debug latency` and `watchdog` of the configuration.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct LoopLimits {
    /// Measure duration of every event.
    pub latency_debug: bool,
    /// Report events longer than this.
    pub latency_limit: Btime,
    /// Report iterations of the loop longer than this.
    pub watchdog_warning: Btime,
    /// Abort when an iteration is longer than this, zero for never.
    pub watchdog_timeout: Btime,
}

impl Default for LoopLimits {
    fn default() -> Self {
        LoopLimits {
            latency_debug: false,
            latency_limit: Btime::secs(1),
            watchdog_warning: Btime::secs(5),
            watchdog_timeout: Btime(0),
        }
    }
}

const RING_SIZE: usize = 32;

/// Kind of the hook and who it belongs to.
#[derive(Clone, Copy, Default)]
struct Subject {
    kind: &'static str,
    name: [u8; 32],
    name_len: u8,
}

impl Subject {
    fn new(kind: &'static str, name: &str) -> Subject {
        let mut s = Subject { kind, ..Subject::default() };
        let mut len = name.len().min(s.name.len());
        while !name.is_char_boundary(len) {
            len -= 1;
        }
        s.name[..len].copy_from_slice(&name.as_bytes()[..len]);
        s.name_len = len as u8;
        s
    }
}
impl std::fmt::Display for Subject {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.kind, String::from_utf8_lossy(&self.name[..self.name_len as usize]))
    }
}

#[derive(Clone, Copy, Default)]
struct Entry {
    subject: Subject,
    time: Btime,
    /// Known only with latency tracking.
    duration: Btime,
}

/// The last events in a circle.
#[derive(Default)]
struct Ring {
    entries: [Entry; RING_SIZE],
    count: usize,
}

impl Ring {
    fn add(&mut self, e: Entry) {
        self.entries[self.count % RING_SIZE] = e;
        self.count += 1;
    }
    fn dump(&self, now: Btime, out: &mut Dump<'_>) {
        *out += "Event log:\n";
        for i in self.count.saturating_sub(RING_SIZE)..self.count {
            let e = &self.entries[i % RING_SIZE];
            let (age, dur) = ((now - e.time).to_ms(), e.duration.to_ms());
            let _ = writeln!(out, "  Event {} at {age:8} for {dur} ms", e.subject);
        }
    }
}

/// Part shared with the watchdog thread.
#[derive(Default)]
struct Shared {
    ring: Mutex<Ring>,
    timeout: AtomicI64,
    /// Time when the current iteration must be finished, zero while waiting.
    deadline: AtomicI64,
}

#[derive(Default)]
pub(crate) struct Monitor {
    limits: LoopLimits,
    shared: Arc<Shared>,
    watchdog: Option<Thread>,
    /// Start of the event being measured.
    open: Option<(Btime, Subject)>,
    /// Start of the iteration and number of events in it.
    loop_start: Btime,
    loop_events: u32,
}

fn duration_ms(d: Btime) -> String {
    format!("{}.{:03} ms", d.to_us() / 1000, d.to_us() % 1000)
}

impl Monitor {
    fn ring(&self) -> std::sync::MutexGuard<'_, Ring> {
        self.shared.ring.lock().unwrap_or_else(|e| e.into_inner())
    }
    fn close(&mut self, now: Btime) {
        let Some((start, subject)) = self.open.take() else { return };
        let duration = now - start;
        let mut ring = self.ring();
        let last = ring.count.wrapping_sub(1) % RING_SIZE;
        ring.entries[last].duration = duration;
        drop(ring);
        if duration > self.limits.latency_limit {
            crate::log_warn!("Event {subject} took {}", duration_ms(duration));
        }
    }
    /// Waiting for events ended (`watchdog_start`).
    pub fn loop_begin(&mut self, now: Btime) {
        self.loop_start = now;
        self.loop_events = 0;
        if self.limits.watchdog_timeout > Btime(0) {
            self.shared.deadline.store((self.loop_start + self.limits.watchdog_timeout).0, SeqCst);
        }
    }
    /// The loop is going to wait (`watchdog_stop`).
    pub fn loop_end(&mut self, now: Btime) {
        if self.limits.watchdog_timeout > Btime(0) {
            self.shared.deadline.store(0, SeqCst);
        }
        let start = std::mem::take(&mut self.loop_start);
        let duration = now - start;
        if start > Btime(0) && duration > self.limits.watchdog_warning {
            crate::log_warn!(
                "I/O loop cycle took {} for {} events",
                duration_ms(duration),
                self.loop_events
            );
        }
    }
}

/// Body of the watchdog thread. It never sleeps longer than the timeout, so it
/// always wakes up before the nearest possible deadline.
fn watchdog(shared: Weak<Shared>) {
    loop {
        let Some(s) = shared.upgrade() else { return };
        let (timeout, deadline) = (s.timeout.load(SeqCst), s.deadline.load(SeqCst));
        let now = Btime::now_mono();
        let wait = match (timeout, deadline) {
            (0, _) => None,
            (_, 0) => Some(timeout),
            _ if now.0 >= deadline => {
                expired(&s, now);
                std::process::abort();
            }
            _ => Some(deadline - now.0),
        };
        drop(s);
        match wait {
            None => std::thread::park(),
            Some(us) => std::thread::park_timeout(Duration::from_micros(us as u64)),
        }
    }
}

fn expired(s: &Shared, now: Btime) {
    let mut text = "Watchdog timer timed out\n".to_owned();
    if let Ok(ring) = s.ring.try_lock() {
        text += &Dump::text(|out| ring.dump(now, out));
    }
    // The main thread may be stuck in logging, so this must not wait for it.
    let _ = std::thread::Builder::new().spawn(move || {
        crate::debug!("{text}");
        crate::log_fatal!("Watchdog timer timed out");
    });
    std::thread::sleep(Duration::from_millis(200));
}

impl Core {
    /// Use new limits, given by the configuration.
    pub fn set_loop_limits(&mut self, limits: LoopLimits) {
        let m = &mut self.evloop.monitor;
        m.limits = limits;
        m.shared.timeout.store(limits.watchdog_timeout.0.max(0), SeqCst);
        if limits.watchdog_timeout <= Btime(0) {
            m.shared.deadline.store(0, SeqCst);
        } else if m.watchdog.is_none() {
            let weak = Arc::downgrade(&m.shared);
            match std::thread::Builder::new().name("watchdog".into()).spawn(move || watchdog(weak)) {
                Ok(t) => m.watchdog = Some(t.thread().clone()),
                Err(e) => crate::log_err!("Cannot create watchdog thread: {e}"),
            }
        }
        if let Some(t) = &m.watchdog {
            t.unpark();
        }
    }

    /// Note an approaching event (`io_log_event`).
    pub(super) fn monitor_event(&mut self, kind: &'static str, owner: Owner) {
        let name = match owner {
            Owner::Core => "core",
            Owner::Proto(p) => self.protos.get(p).map_or("?", |p| &*p.name),
        };
        let subject = Subject::new(kind, name);
        let m = &mut self.evloop.monitor;
        let mut now = self.evloop.now;
        if m.limits.latency_debug {
            now = Btime::now_mono();
            m.close(now);
        }
        m.ring().add(Entry { subject, time: now, duration: Btime(0) });
        m.loop_events += 1;
        m.open = m.limits.latency_debug.then_some((now, subject));
    }

    /// Finish measuring of the last event (`io_close_event`).
    pub(super) fn monitor_close_event(&mut self) {
        if self.evloop.monitor.open.is_some() {
            self.evloop.monitor.close(Btime::now_mono());
        }
    }

    /// Text for `dump events` (`io_log_dump`).
    pub fn events_dump(&self, out: &mut Dump<'_>) {
        self.evloop.monitor.ring().dump(Btime::now_mono(), out);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evloop::Hook;
    use crate::log::{log_capture, Level};
    use std::rc::Rc;

    /// Check a message about a hook which sleeps for 20 ms: it has the given
    /// beginning and end with a time, which may be longer on a busy machine.
    #[track_caller]
    fn check_time(msg: &str, begin: &str, end: &str) {
        let time = msg.strip_prefix(begin).and_then(|m| m.strip_suffix(end));
        let time: Option<f64> = time.and_then(|t| t.parse().ok());
        assert!(time.is_some_and(|t| (20.0..5000.0).contains(&t)), "{msg}");
    }

    fn sleepy_core(limits: LoopLimits) -> Core {
        let mut core = Core::new(vec![]);
        core.set_loop_limits(limits);
        let hook: Hook = Rc::new(|_: &mut Core| std::thread::sleep(Duration::from_millis(20)));
        let e = core.event_new(Owner::Core, hook);
        core.run_once(Btime(0));
        core.event_schedule(e);
        core
    }

    #[test]
    fn slow_events_are_reported() {
        let mut core = sleepy_core(LoopLimits {
            latency_debug: true,
            latency_limit: Btime::millis(10),
            ..LoopLimits::default()
        });
        let ((), msgs) = log_capture(|| core.run_once(Btime(0)));
        assert_eq!(msgs.len(), 1, "{msgs:?}");
        assert_eq!(msgs[0].0, Level::Warn);
        check_time(&msgs[0].1, "Event event core took ", " ms");
        let dump = Dump::text(|out| core.events_dump(out));
        assert!(dump.starts_with("Event log:\n  Event event core at "), "{dump}");
        assert_eq!(dump.lines().count(), 2);
    }

    #[test]
    fn slow_iterations_are_reported() {
        let mut core =
            sleepy_core(LoopLimits { watchdog_warning: Btime::millis(10), ..LoopLimits::default() });
        let ((), msgs) = log_capture(|| core.run_once(Btime(0)));
        assert_eq!(msgs.len(), 1, "{msgs:?}");
        check_time(&msgs[0].1, "I/O loop cycle took ", " ms for 1 events");
    }

    #[test]
    fn watchdog_does_not_fire_in_a_live_loop() {
        let mut core = sleepy_core(LoopLimits { watchdog_timeout: Btime::millis(200), ..LoopLimits::default() });
        for _ in 0..5 {
            // Longer waiting than the timeout is not a failure.
            core.run_once(Btime::millis(100));
        }
        core.set_loop_limits(LoopLimits::default());
    }

    /// Runs in a process of its own, started by the next test.
    #[test]
    #[ignore]
    fn watchdog_child() {
        crate::log::debug_init("").unwrap();
        let mut core = sleepy_core(LoopLimits { watchdog_timeout: Btime::millis(30), ..LoopLimits::default() });
        let stuck: Hook = Rc::new(|_: &mut Core| std::thread::sleep(Duration::from_secs(20)));
        let e = core.event_new(Owner::Core, stuck);
        core.event_schedule(e);
        core.run_once(Btime(0));
    }

    #[test]
    fn watchdog_aborts_a_stuck_loop() {
        use std::os::unix::process::ExitStatusExt;
        let start = std::time::Instant::now();
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "evloop::monitor::tests::watchdog_child", "--ignored", "--nocapture"])
            .output()
            .unwrap();
        assert_eq!(out.status.signal(), Some(6), "{out:?}");
        assert!(start.elapsed() < Duration::from_secs(10));
        let text = String::from_utf8_lossy(&out.stderr);
        assert!(text.contains("Watchdog timer timed out\nEvent log:\n  Event event core"), "{text}");
    }
}
