//! Thread serving sessions of one instance (`birdloop` of the original).

use crate::engine::Engine;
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
    waker: Waker,
    /// The thread should end.
    quit: AtomicBool,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Engine> {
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
        let shared =
            Shared { engine: Mutex::new(engine), waker: Waker::new()?, quit: AtomicBool::new(false) };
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

fn run(shared: &Shared) {
    let mut fds = vec![];
    while !shared.quit.load(SeqCst) {
        let (sockets, next) = {
            let mut e = shared.lock();
            let next = e.run_timers(Btime::now_mono());
            (e.descriptors(), next)
        };
        // Descriptors stay open until the end of the iteration, even if the main
        // thread closes some socket meanwhile.
        fds.clear();
        fds.push(pollfd(shared.waker.fd(), POLLIN));
        fds.extend(sockets.iter().map(|s| pollfd(s.1.as_raw_fd(), POLLIN)));
        let timeout = next.map(|t| Duration::from_micros((t - Btime::now_mono()).0.max(0) as u64));
        if let Err(e) = poll(&mut fds, timeout) {
            shared.lock().log_failure("poll", &e);
            std::thread::sleep(Duration::from_secs(1));
            continue;
        }
        if fds[0].revents != 0 {
            shared.waker.clear();
        }
        if fds[1..].iter().any(|f| f.revents != 0) {
            let mut e = shared.lock();
            let now = Btime::now_mono();
            let ready = sockets.iter().zip(&fds[1..]).filter(|(_, f)| f.revents != 0);
            ready.for_each(|((key, fd), _)| e.read(now, key, fd));
        }
    }
}
