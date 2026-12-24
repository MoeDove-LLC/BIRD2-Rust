//! Main loop: time, timers and events (`lib/timer.c`, `lib/event.c`, the loop
//! of `sysdep/unix/io.c`). Sockets are in [`crate::sock`].
//!
//! Every hook is invoked with no protocol instance checked out and with the
//! deferred queue empty; the queue is drained again right after the hook.

use crate::arena::{Arena, Id};
use crate::proto::{Proto, ProtoId};
use crate::Core;
use bird_lib::Btime;
use std::rc::Rc;

/// Who a timer, an event or a socket belongs to. Objects of a protocol are
/// freed automatically when the protocol goes down.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Owner {
    Core,
    Proto(ProtoId),
}

pub type Hook = Rc<dyn Fn(&mut Core)>;

/// Wrap a function working with a protocol instance into a plain hook. The
/// hook does nothing when the protocol no longer exists.
pub fn proto_hook<P: Proto>(pid: ProtoId, f: impl Fn(&mut P, &mut Core) + 'static) -> Hook {
    Rc::new(move |core: &mut Core| {
        core.with_proto::<P, _>(pid, |p, core| f(p, core));
    })
}

pub struct Timer {
    pub owner: Owner,
    hook: Hook,
    /// Zero when inactive.
    expires: Btime,
    recurrent: Btime,
    randomize: Btime,
}
pub type TimerId = Id<Timer>;

pub struct Event {
    pub owner: Owner,
    hook: Hook,
    scheduled: bool,
}
pub type EventId = Id<Event>;

/// State of the main loop.
#[derive(Default)]
pub struct EvLoop {
    /// Monotonic time of the current iteration.
    pub now: Btime,
    /// Wall clock time of the current iteration.
    pub now_real: Btime,
    pub boot_time: Btime,
    pub timers: Arena<Timer>,
    pub events: Arena<Event>,
    /// Events to run in this iteration.
    queue: Vec<EventId>,
    /// Lower priority events, a limited number per iteration.
    work: std::collections::VecDeque<EventId>,
    /// Active timers ordered by expiration.
    heap: std::collections::BTreeSet<(Btime, TimerId)>,
}

impl Core {
    /// Cached monotonic time (`current_time()`).
    pub fn now(&self) -> Btime {
        self.evloop.now
    }
    /// Cached wall clock time (`current_real_time()`).
    pub fn now_real(&self) -> Btime {
        self.evloop.now_real
    }

    /// Create an inactive timer. `recurrent` is the period or zero;
    /// `randomize` is the upper bound of a random delay added at every start.
    pub fn timer_new(&mut self, owner: Owner, recurrent: Btime, randomize: Btime, hook: Hook) -> TimerId {
        self.evloop.timers.insert(Timer { owner, hook, expires: Btime(0), recurrent, randomize })
    }
    pub fn timer_free(&mut self, id: TimerId) {
        self.timer_stop(id);
        self.evloop.timers.remove(id);
    }
    /// Start or restart to expire at the given time (`tm_set`).
    pub fn timer_set(&mut self, id: TimerId, when: Btime) {
        let _ = (id, when);
        todo!()
    }
    /// Start or restart to expire after the given time (`tm_start`).
    pub fn timer_start(&mut self, id: TimerId, after: Btime) {
        let when = self.now() + after.max(Btime(0));
        self.timer_set(id, when)
    }
    /// Start unless it would expire sooner already (`tm_set_min`).
    pub fn timer_set_min(&mut self, id: TimerId, when: Btime) {
        if !self.timer_active(id) || when < self.evloop.timers[id].expires {
            self.timer_set(id, when)
        }
    }
    /// Postpone, never shorten (`tm_set_max`).
    pub fn timer_set_max(&mut self, id: TimerId, when: Btime) {
        if when > self.evloop.timers[id].expires {
            self.timer_set(id, when)
        }
    }
    /// `tm_start_max`
    pub fn timer_start_max(&mut self, id: TimerId, after: Btime) {
        let t = self.timer_remains(id).max(after);
        self.timer_start(id, t)
    }
    /// Deactivate; does nothing for a freed timer.
    pub fn timer_stop(&mut self, id: TimerId) {
        if let Some(t) = self.evloop.timers.get_mut(id) {
            let e = std::mem::take(&mut t.expires);
            self.evloop.heap.remove(&(e, id));
        }
    }
    /// Change the period; takes effect at the next expiration or start.
    pub fn timer_set_recurrent(&mut self, id: TimerId, recurrent: Btime) {
        self.evloop.timers[id].recurrent = recurrent;
    }
    pub fn timer_active(&self, id: TimerId) -> bool {
        self.evloop.timers.get(id).is_some_and(|t| t.expires.0 != 0)
    }
    /// Time of expiration, zero when inactive.
    pub fn timer_expires(&self, id: TimerId) -> Btime {
        self.evloop.timers[id].expires
    }
    /// Time to expiration, zero when inactive or due.
    pub fn timer_remains(&self, id: TimerId) -> Btime {
        self.evloop.timers.get(id).map_or(Btime(0), |t| (t.expires - self.now()).max(Btime(0)))
    }

    pub fn event_new(&mut self, owner: Owner, hook: Hook) -> EventId {
        self.evloop.events.insert(Event { owner, hook, scheduled: false })
    }
    pub fn event_free(&mut self, id: EventId) {
        self.evloop.events.remove(id);
    }
    /// Run the event once later in this or the next iteration (`ev_schedule`).
    /// Scheduling an already scheduled event has no effect.
    pub fn event_schedule(&mut self, id: EventId) {
        if let Some(e) = self.evloop.events.get_mut(id) {
            if !std::mem::replace(&mut e.scheduled, true) {
                self.evloop.queue.push(id);
            }
        }
    }
    /// As [`Core::event_schedule`], for long running background work
    /// (`ev_schedule_work`).
    pub fn event_schedule_work(&mut self, id: EventId) {
        if let Some(e) = self.evloop.events.get_mut(id) {
            if !std::mem::replace(&mut e.scheduled, true) {
                self.evloop.work.push_back(id);
            }
        }
    }
    /// Cancel a scheduled event (`ev_postpone`).
    pub fn event_postpone(&mut self, id: EventId) {
        if let Some(e) = self.evloop.events.get_mut(id) {
            if std::mem::take(&mut e.scheduled) {
                self.evloop.queue.retain(|i| *i != id);
                self.evloop.work.retain(|i| *i != id);
            }
        }
    }
    pub fn event_active(&self, id: EventId) -> bool {
        self.evloop.events.get(id).is_some_and(|e| e.scheduled)
    }

    /// Update cached time from the system clocks.
    pub fn update_time(&mut self) {
        self.evloop.now = Btime::now_mono();
        self.evloop.now_real = Btime::now_real();
    }

    /// Free all timers, events and sockets of a protocol.
    pub fn free_owned(&mut self, pid: ProtoId) {
        let _ = pid;
        todo!()
    }

    /// The main loop (`io_loop`); returns after [`Core::request_exit`].
    pub fn run(&mut self) {
        todo!()
    }

    /// One iteration, waiting for at most `max_wait`; the building block of
    /// [`Core::run`] and of tests.
    pub fn run_once(&mut self, max_wait: Btime) {
        let _ = max_wait;
        todo!()
    }
}
