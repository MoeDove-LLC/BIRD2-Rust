//! Thread serving sessions of one instance (`birdloop` of the original).

use crate::engine::Engine;
use crate::socket::new_batch;
use bird_core::lib::Btime;
use bird_core::sys::poll::{poll, pollfd, Waker, POLLIN};
use std::io;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::{Builder, JoinHandle};
use std::time::Duration;

struct Shared {
    engine: Mutex<Engine>,
    /// Held while waiting for the engine.
    turn: Mutex<()>,
    waker: Waker,
    /// The thread should end.
    quit: AtomicBool,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Engine> {
        // The one who has just released the engine stands in the queue behind others. Otherwise,
        // the main thread would wait for a long time during a flood of packets, as the system
        // gives the lock to a running thread rather than to a waiting one.
        let _turn = self.turn.lock().unwrap_or_else(PoisonError::into_inner);
        self.engine.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Handle of the main thread. Dropping it ends the thread.
pub struct BfdThread {
    shared: Arc<Shared>,
    thread: Option<JoinHandle<()>>,
}

impl BfdThread {
    /// The thread itself is started later by [`BfdThread::start`].
    pub fn new(engine: Engine) -> io::Result<BfdThread> {
        let shared = Shared {
            engine: Mutex::new(engine),
            turn: Mutex::new(()),
            waker: Waker::new()?,
            quit: AtomicBool::new(false),
        };
        Ok(BfdThread { shared: Arc::new(shared), thread: None })
    }
    pub fn start(&mut self) -> io::Result<()> {
        let shared = self.shared.clone();
        self.thread = Some(Builder::new().name("bfd".into()).spawn(move || run(&shared))?);
        Ok(())
    }
    /// Look at sessions. The lock must not be held for long.
    pub fn read<R>(&self, f: impl FnOnce(&Engine) -> R) -> R {
        f(&self.shared.lock())
    }
    /// Change something. The thread is woken, as its next deadline may differ.
    pub fn change<R>(&self, f: impl FnOnce(&mut Engine, Btime) -> R) -> R {
        let r = f(&mut self.shared.lock(), Btime::now_mono());
        self.shared.waker.wake();
        r
    }
}

impl Drop for BfdThread {
    fn drop(&mut self) {
        self.shared.quit.store(true, SeqCst);
        self.shared.waker.wake();
        if let Some(t) = self.thread.take() {
            // A panic was reported by its hook already.
            let _ = t.join();
        }
    }
}

/// How long packets may wait for others to be read together with them. Pauses end at its
/// multiples, when packets are sent, too.
const PAUSE: Btime = Btime::micros(500);
/// Number of packets per second which makes that worth it.
const HIGH_RATE: i64 = 4000;
const FEW_SOCKETS: usize = 4;
/// Most groups of packets read from a socket at once. Its buffer has space for fewer of them.
const MAX_BATCHES: usize = 1024;
/// How often the rate is measured.
const RATE_TIME: Btime = Btime::millis(10);

/// Rate of packets.
#[derive(Default)]
struct Rate {
    since: Btime,
    packets: u64,
    is_high: bool,
}
impl Rate {
    /// Tell the present number of packets.
    fn update(&mut self, now: Btime, packets: u64) {
        let time = now - self.since;
        if time >= RATE_TIME {
            let new = packets.wrapping_sub(self.packets) as i64;
            self.is_high = new > HIGH_RATE.saturating_mul(time.to_us()) / 1_000_000;
            (self.since, self.packets) = (now, packets);
        }
    }
}

/// Every wakeup costs more than processing of a packet, therefore packets are read in
/// groups when there are many of them. There are no pauses while more than one group is
/// waiting, otherwise a flood by one neighbor would push packets of others out.
fn run(shared: &Shared) {
    let (mut fds, mut batch) = (vec![], new_batch());
    let (mut rate, mut is_behind) = (Rate::default(), false);
    while !shared.quit.load(SeqCst) {
        let (sockets, next, now) = {
            let mut e = shared.lock();
            let now = Btime::now_mono();
            rate.update(now, e.packets);
            (e.descriptors(), e.deadline().map(|t| (t - now).max(Btime::ZERO)), now)
        };
        // Descriptors stay open until the end of the iteration, even if the main
        // thread closes some socket meanwhile.
        fds.clear();
        fds.push(pollfd(shared.waker.fd(), POLLIN));
        fds.extend(sockets.iter().map(|s| pollfd(s.1.as_raw_fd(), POLLIN)));
        let duration = |t: Btime| Duration::from_micros(t.0 as u64);
        let result = if is_behind {
            poll(&mut fds, Some(Duration::ZERO))
        } else if rate.is_high {
            // Only the main thread may interrupt the pause.
            let pause = Btime(PAUSE.0 - now.0 % PAUSE.0);
            let pause = next.map_or(pause, |t| t.min(pause));
            let result = poll(&mut fds[..1], Some(duration(pause)));
            if sockets.len() <= FEW_SOCKETS {
                // An attempt to read costs less than a question whether it is possible.
                fds[1..].iter_mut().for_each(|f| f.revents = POLLIN);
                result
            } else {
                result.and_then(|_| poll(&mut fds, Some(Duration::ZERO)))
            }
        } else {
            poll(&mut fds, next.map(duration))
        };
        if let Err(e) = result {
            shared.lock().log_failure("poll", &e);
            std::thread::sleep(Duration::from_secs(1));
            continue;
        }
        if fds[0].revents != 0 {
            shared.waker.clear();
        }
        let mut e = shared.lock();
        let now = Btime::now_mono();
        if e.run_timers(now) {
            let now = Btime::now_mono();
            for (key, fd) in &e.suspect_sockets() {
                // Somebody may send packets as fast as they are read.
                (0..MAX_BATCHES).take_while(|_| e.read(now, key, fd, &mut batch)).for_each(drop);
            }
            e.check_suspects(now);
        } else {
            let ready = sockets.iter().zip(&fds[1..]).filter(|(_, f)| f.revents != 0);
            is_behind = ready.fold(false, |more, ((key, fd), _)| e.read(now, key, fd, &mut batch) | more);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    /// The main thread gets the engine soon although another one uses it nearly all the time.
    #[test]
    fn turns() {
        let engine = Engine::new("test", 0, None, Box::new(|_| {}));
        let t = BfdThread::new(engine).unwrap();
        let (shared, uses) = (t.shared.clone(), Arc::new(AtomicUsize::new(0)));
        let other = std::thread::spawn({
            let uses = uses.clone();
            move || {
                while !shared.quit.load(SeqCst) {
                    let _e = shared.lock();
                    uses.fetch_add(1, SeqCst);
                    std::thread::sleep(Duration::from_micros(200));
                }
            }
        });
        let mut waited: Vec<_> = (0..101)
            .map(|_| {
                std::thread::sleep(Duration::from_micros(300));
                let before = uses.load(SeqCst);
                t.read(|_| uses.load(SeqCst) - before)
            })
            .collect();
        waited.sort_unstable();
        t.shared.quit.store(true, SeqCst);
        other.join().unwrap();
        assert!(waited[50] <= 1 && waited[90] <= 3, "{waited:?}");
    }

    #[test]
    fn rate_of_packets() {
        let mut r = Rate { since: Btime::secs(1), ..Rate::default() };
        let mut packets = 0;
        let mut after = |r: &mut Rate, ms, new| {
            packets += new;
            let now = r.since + Btime::millis(ms);
            r.update(now, packets);
            r.is_high
        };
        assert!(!after(&mut r, 5, 100));
        assert!(after(&mut r, 10, 0));
        assert!(after(&mut r, 100, 500) && !after(&mut r, 100, 300));
        // Nothing for a long time, and a few packets after that
        assert!(!after(&mut r, 100_000, 1000));
    }
}
