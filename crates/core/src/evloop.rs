//! Main loop: time, timers and events (`lib/timer.c`, `lib/event.c`, the loop
//! of `sysdep/unix/io.c`). Sockets are in [`crate::sock`].
//!
//! Every hook is invoked with no protocol instance checked out and with the
//! deferred queue empty; the queue is drained again right after the hook.
//!
//! Other threads talk to the main one through a [`Mailbox`].

mod mail;
mod monitor;

pub use mail::{proto_mail, Mailbox, MailboxId};
pub use monitor::LoopLimits;

use crate::arena::{Arena, Id};
use crate::bfd::BfdRequestId;
use crate::bus::Registration;
use crate::locks::LockId;
use crate::proto::{Proto, ProtoId};
use crate::sock::SockId;
use crate::Core;
use bird_lib::Btime;
use bird_sys::poll::Waker;
use bird_sys::random::random_upto;
use bird_sys::signal::{self, Request};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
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

/// Priority of a scheduled event.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Class {
    Normal,
    Work,
}

pub struct Event {
    pub owner: Owner,
    hook: Hook,
    /// List and position where the event is waiting.
    scheduled: Option<(Class, u64)>,
}
pub type EventId = Id<Event>;

/// Something what is freed with its protocol. Kinds are freed in this order, and objects
/// of one kind in the order in which they were made.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Owned {
    Timer(TimerId),
    Event(EventId),
    Sock(SockId),
    Lock(LockId),
    Bfd(BfdRequestId),
    Bus(Registration),
}
impl Owned {
    fn kind(&self) -> u8 {
        match self {
            Owned::Timer(_) => 0,
            Owned::Event(_) => 1,
            Owned::Sock(_) => 2,
            Owned::Lock(_) => 3,
            Owned::Bfd(_) => 4,
            Owned::Bus(_) => 5,
        }
    }
}
/// Belongings of a protocol. Some of them may not exist any more.
#[derive(Default)]
struct Belongings {
    list: Vec<Owned>,
    /// The number of them after the last check.
    checked: usize,
}

/// Longest time spent by waiting when nothing is planned.
const MAX_WAIT: Btime = Btime::secs(3600);
/// Maximum of work events run in one iteration.
const WORK_EVENTS_MAX: usize = 10;

/// State of the main loop.
#[derive(Default)]
pub struct EvLoop {
    /// Monotonic time of the current iteration.
    pub now: Btime,
    /// Wall clock time corresponding to `now`, when somebody has asked for it
    now_real: Cell<Option<Btime>>,
    pub boot_time: Btime,
    pub timers: Arena<Timer>,
    pub events: Arena<Event>,
    /// Scheduled events in order; all of them are run in each iteration.
    queue: BTreeMap<u64, EventId>,
    /// Lower priority events, a limited number per iteration.
    work: BTreeMap<u64, EventId>,
    /// Source of positions in both lists.
    event_seq: u64,
    /// Active timers ordered by expiration.
    heap: BTreeSet<(Btime, TimerId)>,
    mail: mail::Mail,
    /// So that the end of one protocol does not depend on the number of others.
    owned: HashMap<ProtoId, Belongings>,
    waker: Option<Waker>,
    /// A shutdown or rejected reload has already used this iteration's signal slot.
    signal_handled: bool,
    pub(crate) monitor: monitor::Monitor,
    /// End of the last waiting for sockets
    pub(crate) woken: Btime,
    trim: Trim,
}

/// When to return unused memory to the system. The allocator does it on its own just as a
/// side effect of further work, so queues needed for the transfer of a table, for example,
/// would stay as long as nothing happens.
#[derive(Default)]
struct Trim {
    /// Time spent by work since the last larger piece of it
    worked: Btime,
    /// Objects dropped since then
    released: usize,
    at: Option<Btime>,
}

impl Trim {
    /// So many dropped objects may have left a lot of memory.
    const MANY: usize = 4096;
    /// So long work may have left a lot of memory.
    const LONG: Btime = Btime::millis(20);
    const DELAY: Btime = Btime::millis(100);

    /// Take account of work which has just ended. Returns `true` when it is time to return
    /// memory.
    fn is_due(&mut self, now: Btime, worked: Btime) -> bool {
        self.worked += worked;
        if self.worked >= Self::LONG {
            *self = Trim { at: Some(now + Self::DELAY), ..Trim::default() };
        }
        self.at.take_if(|at| *at <= now).is_some()
    }
}

impl EvLoop {
    fn list(&mut self, class: Class) -> &mut BTreeMap<u64, EventId> {
        match class {
            Class::Normal => &mut self.queue,
            Class::Work => &mut self.work,
        }
    }
    fn unschedule(&mut self, id: EventId) {
        if let Some((class, pos)) = self.events.get_mut(id).and_then(|e| e.scheduled.take()) {
            self.list(class).remove(&pos);
        }
    }
    fn enqueue(&mut self, id: EventId, class: Class) {
        self.event_seq += 1;
        let pos = self.event_seq;
        if let Some(e) = self.events.get_mut(id) {
            e.scheduled = Some((class, pos));
            self.list(class).insert(pos, id);
        }
    }
    /// Are there events which cannot wait?
    fn busy(&self) -> bool {
        !self.queue.is_empty() || !self.work.is_empty()
    }
}

impl Core {
    /// Return memory which was needed just for reading of the configuration, or for a dropped
    /// one. It is done once for everything that follows immediately, as the allocator goes
    /// through all free blocks.
    pub(crate) fn trim_after_configuration(&mut self) {
        let at = Some(self.now() + Trim::DELAY);
        self.evloop.trim = Trim { at, ..Trim::default() };
    }
    /// Something has dropped `count` objects. When there are many of them, together with
    /// others dropped recently, their memory is returned to the system in a while. Returning
    /// it is expensive, so there is one time for all protocols, interfaces and the like
    /// which end together.
    pub fn many_released(&mut self, count: usize) {
        let (now, trim) = (self.now(), &mut self.evloop.trim);
        trim.released = trim.released.saturating_add(count);
        if trim.released >= Trim::MANY {
            trim.released = 0;
            trim.at.get_or_insert(now + Trim::DELAY);
        }
    }
    /// Nothing is waiting except for timers and sockets.
    pub fn is_idle(&self) -> bool {
        self.deferred.is_empty() && !self.evloop.busy()
    }

    /// Cached monotonic time (`current_time()`).
    pub fn now(&self) -> Btime {
        self.evloop.now
    }
    /// Cached wall clock time (`current_real_time()`).
    pub fn now_real(&self) -> Btime {
        let read = || Btime::now_real() - (Btime::now_mono() - self.evloop.now);
        let t = self.evloop.now_real.get().unwrap_or_else(read);
        self.evloop.now_real.set(Some(t));
        t
    }

    /// Create an inactive timer. `recurrent` is the period or zero;
    /// `randomize` is the upper bound of a random delay added to every period.
    /// It is not added by an explicit start.
    pub fn timer_new(&mut self, owner: Owner, recurrent: Btime, randomize: Btime, hook: Hook) -> TimerId {
        let id = self.evloop.timers.insert(Timer { owner, hook, expires: Btime(0), recurrent, randomize });
        self.note_owned(owner, Owned::Timer(id));
        id
    }
    pub fn timer_free(&mut self, id: TimerId) {
        self.timer_stop(id);
        self.evloop.timers.remove(id);
    }
    /// Start or restart to expire at the given time (`tm_set`).
    pub fn timer_set(&mut self, id: TimerId, when: Btime) {
        // Zero would mean an inactive timer.
        let when = when.max(Btime(1));
        if let Some(t) = self.evloop.timers.get_mut(id) {
            let old = std::mem::replace(&mut t.expires, when);
            if old == when {
                // Restarted several times by one hook
                return;
            }
            self.evloop.heap.remove(&(old, id));
            self.evloop.heap.insert((when, id));
        }
    }
    /// Start or restart to expire after the given time (`tm_start`). A timer
    /// started with zero from a timer hook is run in the same iteration.
    pub fn timer_start(&mut self, id: TimerId, after: Btime) {
        let when = self.now() + after.max(Btime(0));
        self.timer_set(id, when)
    }
    /// Start unless it would expire sooner already (`tm_set_min`).
    pub fn timer_set_min(&mut self, id: TimerId, when: Btime) {
        if !self.timer_active(id) || when < self.timer_expires(id) {
            self.timer_set(id, when)
        }
    }
    /// Postpone, never shorten (`tm_set_max`).
    pub fn timer_set_max(&mut self, id: TimerId, when: Btime) {
        if when > self.timer_expires(id) {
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
        if let Some(t) = self.evloop.timers.get_mut(id) {
            t.recurrent = recurrent;
        }
    }
    pub fn timer_active(&self, id: TimerId) -> bool {
        self.timer_expires(id).0 != 0
    }
    /// Time of expiration, zero when inactive.
    pub fn timer_expires(&self, id: TimerId) -> Btime {
        self.evloop.timers.get(id).map_or(Btime(0), |t| t.expires)
    }
    /// Time to expiration, zero when inactive or due.
    pub fn timer_remains(&self, id: TimerId) -> Btime {
        (self.timer_expires(id) - self.now()).max(Btime(0))
    }

    pub fn event_new(&mut self, owner: Owner, hook: Hook) -> EventId {
        let id = self.evloop.events.insert(Event { owner, hook, scheduled: None });
        self.note_owned(owner, Owned::Event(id));
        id
    }
    pub fn event_free(&mut self, id: EventId) {
        self.evloop.unschedule(id);
        self.evloop.events.remove(id);
    }
    /// Run the event once later in this or the next iteration (`ev_schedule`).
    /// An already scheduled event is moved to the end of the queue. Events
    /// scheduled by event hooks wait for the next iteration.
    pub fn event_schedule(&mut self, id: EventId) {
        self.evloop.unschedule(id);
        self.evloop.enqueue(id, Class::Normal);
    }
    /// As [`Core::event_schedule`], for long running background work
    /// (`ev_schedule_work`). Does nothing when the event is scheduled already.
    pub fn event_schedule_work(&mut self, id: EventId) {
        if !self.event_active(id) {
            self.evloop.enqueue(id, Class::Work);
        }
    }
    /// Cancel a scheduled event (`ev_postpone`).
    pub fn event_postpone(&mut self, id: EventId) {
        self.evloop.unschedule(id);
    }
    pub fn event_active(&self, id: EventId) -> bool {
        self.evloop.events.get(id).is_some_and(|e| e.scheduled.is_some())
    }

    /// Update cached time from the system clocks.
    pub fn update_time(&mut self) {
        let now = Btime::now_mono();
        if now < self.evloop.now {
            crate::log_err!("Monotonic clock is broken");
        }
        self.evloop.now = now;
        self.evloop.now_real.set(None);
    }

    /// Has this iteration of the main loop taken long? Work which may go on later should leave
    /// the rest to the next one, so that others have their turn. Reads the clock.
    pub fn is_turn_over(&self) -> bool {
        const TURN: Btime = Btime::millis(20);
        Btime::now_mono() - self.evloop.woken > TURN
    }

    /// Handle for waking the main loop from other threads.
    ///
    /// # Panics
    /// When the process has no free descriptor.
    pub fn waker(&mut self) -> Waker {
        self.evloop
            .waker
            .get_or_insert_with(|| Waker::new().unwrap_or_else(|e| crate::die!("Cannot create eventfd: {e}")))
            .clone()
    }

    /// Free everything what belongs to a protocol: timers, events, sockets, mailboxes, locks,
    /// requests for BFD sessions and registrations for messages.
    pub fn free_owned(&mut self, pid: ProtoId) {
        self.evloop.mail.free_owned(Owner::Proto(pid));
        let mut list = self.evloop.owned.remove(&pid).unwrap_or_default().list;
        list.retain(|x| self.is_owner(pid, *x));
        list.sort_by_key(Owned::kind);
        for x in list {
            match x {
                Owned::Timer(i) => self.timer_free(i),
                Owned::Event(i) => self.event_free(i),
                Owned::Sock(i) => self.sk_close(i),
                Owned::Lock(i) => self.olock_release(i),
                Owned::Bfd(i) => self.bfd_release(i),
                Owned::Bus(i) => self.bus.remove(i),
            }
        }
    }
    /// Registrations of a protocol for messages. Some of them may not exist any more.
    pub(crate) fn owned_registrations(&self, pid: ProtoId) -> Vec<Registration> {
        let list = self.evloop.owned.get(&pid).map_or(&[][..], |b| &b.list);
        list.iter().filter_map(|x| if let Owned::Bus(i) = x { Some(*i) } else { None }).collect()
    }
    fn is_owner(&self, pid: ProtoId, x: Owned) -> bool {
        let owner = match x {
            Owned::Timer(i) => self.evloop.timers.get(i).map(|t| t.owner),
            Owned::Event(i) => self.evloop.events.get(i).map(|e| e.owner),
            Owned::Sock(i) => self.socks.get(i).map(|s| s.owner),
            Owned::Lock(i) => self.locks.arena.get(i).map(|l| l.owner),
            Owned::Bfd(i) => self.bfd.requests.get(i).map(|r| r.owner),
            Owned::Bus(i) => return self.bus.contains(i),
        };
        owner == Some(Owner::Proto(pid))
    }
    pub(crate) fn note_owned(&mut self, owner: Owner, x: Owned) {
        let Owner::Proto(pid) = owner else { return };
        let b = self.evloop.owned.entry(pid).or_default();
        b.list.push(x);
        if b.list.len() > 2 * b.checked + 16 {
            let mut list = std::mem::take(&mut b.list);
            list.retain(|x| self.is_owner(pid, *x));
            self.evloop.owned.insert(pid, Belongings { checked: list.len(), list });
        }
    }
    pub(crate) fn note_socket_owner(&mut self, owner: Owner, id: SockId) {
        self.note_owned(owner, Owned::Sock(id));
    }

    /// Call a hook with everything that belongs to it.
    pub(crate) fn run_hook(&mut self, kind: &'static str, owner: Owner, f: impl FnOnce(&mut Core)) {
        self.monitor_event(kind, owner);
        f(self);
        self.run_deferred();
    }

    /// Run events scheduled before the call, at most `limit` of them. Returns whether there
    /// was any.
    pub(crate) fn run_events(&mut self, class: Class, limit: usize) -> bool {
        let last = self.evloop.event_seq;
        for i in 0..limit {
            let first = self.evloop.list(class).first_key_value().map(|(k, v)| (*k, *v));
            let Some((_, id)) = first.filter(|(pos, _)| *pos <= last) else { return i > 0 };
            self.evloop.unschedule(id);
            let e = &self.evloop.events[id];
            let (owner, hook) = (e.owner, e.hook.clone());
            self.run_hook("event", owner, |core| hook(core));
        }
        true
    }

    /// Run hooks of all timers which are due (`timers_fire`). Returns whether there was any.
    fn fire_timers(&mut self) -> bool {
        let mut is_any = false;
        let base = self.now();
        while let Some((when, id)) = self.evloop.heap.first().copied().filter(|(when, _)| *when <= base) {
            let t = &self.evloop.timers[id];
            let (owner, hook) = (t.owner, t.hook.clone());
            if t.recurrent > Btime(0) {
                // Missed periods are skipped.
                let mut next = when + t.recurrent;
                if next <= base {
                    next = base + t.recurrent;
                }
                if t.randomize > Btime(0) {
                    next += Btime(random_upto(t.randomize.0 as u64) as i64);
                }
                self.timer_set(id, next);
            } else {
                self.timer_stop(id);
            }
            self.run_hook("timer", owner, |core| hook(core));
            is_any = true;
        }
        is_any
    }

    /// Consume a pending reload just before confirmation or undo stops blocking it.
    /// A later SIGHUP must remain available for normal signal dispatch.
    pub(crate) fn ignore_blocked_reload(&mut self) {
        if !self.params.signals || self.conf.shutting_down {
            return;
        }
        let Some(reason) = self.config_commit_pending() else { return };
        if signal::take(Request::Configure) {
            self.evloop.signal_handled = true;
            crate::sysdep::log_ignored_reload(self.config_generation(), reason);
        }
    }

    /// Handle one request delivered by signals if none was served earlier in this iteration.
    fn run_signals(&mut self) -> bool {
        type Handler = fn(&mut Core);
        let handlers: [(Request, Handler); 3] = [
            (Request::Shutdown, Core::async_shutdown),
            (Request::Configure, Core::async_config),
            (Request::Dump, Core::async_dump),
        ];
        // Tests run many loops in one process, signals are for the daemon only.
        if !self.params.signals {
            return false;
        }
        for (req, f) in handlers {
            if signal::take(req) {
                self.run_hook("signal", Owner::Core, f);
                return true;
            }
        }
        false
    }

    /// The main loop (`io_loop`); returns after [`Core::request_exit`].
    pub fn run(&mut self) {
        while !self.exit {
            self.run_once(Btime::INFINITY);
        }
    }

    /// One iteration, waiting for at most `max_wait`; the building block of
    /// [`Core::run`] and of tests.
    pub fn run_once(&mut self, max_wait: Btime) {
        // A pending shutdown must displace a queued change before the last
        // obstacle can be removed. Also check for a later signal before HUP.
        self.evloop.signal_handled = self.params.signals && signal::take(Request::Shutdown);
        let commit = if self.evloop.signal_handled { self.accept_shutdown(false) } else { None };
        self.run_deferred();
        if let Some(commit) = commit {
            self.run_hook("signal", Owner::Core, commit);
            if self.exit {
                self.monitor_close_event();
                return;
            }
        }
        // Many iterations serve just one message, so clocks are read only after some work.
        self.update_time();
        let has_events = self.run_events(Class::Normal, usize::MAX) | self.run_events(Class::Work, WORK_EVENTS_MAX);
        if has_events {
            self.update_time();
        }
        let has_timers = self.fire_timers();
        self.monitor_close_event();
        if self.exit || self.evloop.signal_handled || self.run_signals() {
            return;
        }

        if self.krt_flush() | has_timers {
            self.update_time();
        }
        let now = self.now();
        if self.evloop.trim.is_due(now, now - self.evloop.woken) {
            crate::sys::proc::release_memory();
        }
        let busy = self.evloop.busy();
        let mut wait = if busy { Btime(0) } else { max_wait.clamp(Btime(0), MAX_WAIT) };
        for when in [self.evloop.heap.first().map(|t| t.0), self.evloop.trim.at].into_iter().flatten() {
            wait = wait.min((when - now).max(Btime(0)));
        }
        self.sk_poll(wait, busy);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    type Log = Rc<RefCell<Vec<String>>>;

    fn note(log: &Log, text: &str) -> Hook {
        let (log, text) = (log.clone(), text.to_owned());
        Rc::new(move |_: &mut Core| log.borrow_mut().push(text.clone()))
    }
    fn setup() -> (Core, Log) {
        (Core::new(vec![]), Log::default())
    }
    fn take(log: &Log) -> Vec<String> {
        std::mem::take(&mut log.borrow_mut())
    }

    /// Memory is returned once, some time after the last larger piece of work.
    #[test]
    fn unused_memory() {
        let mut t = Trim::default();
        let ms = Btime::millis;
        let mut due = |now: i64, worked: i64| t.is_due(ms(now), ms(worked));
        assert!(!due(0, 19) && !due(5000, 0));
        assert!(!due(5001, 1) && !due(5090, 19) && !due(5095, 1));
        assert!(!due(5194, 5) && due(5195, 0) && !due(5196, 0) && !due(60_000, 14));
        assert!(!due(60_100, 1) && due(60_200, 0));
    }

    /// Memory is returned once after the end of many small protocols, or of large ones.
    #[test]
    fn memory_of_dropped_objects() {
        let (mut core, _) = setup();
        core.many_released(Trim::MANY - 1);
        assert_eq!(core.evloop.trim.at, None);
        core.many_released(1);
        let at = Some(core.now() + Trim::DELAY);
        assert_eq!(core.evloop.trim.at, at);
        core.evloop.now += Btime::millis(500);
        core.many_released(usize::MAX);
        assert_eq!(core.evloop.trim.at, at);
        core.evloop.trim.at = None;
        core.many_released(Trim::MANY - 1);
        assert_eq!(core.evloop.trim.at, None);
        core.many_released(usize::MAX);
        assert_eq!(core.evloop.trim.at, Some(core.now() + Trim::DELAY));
    }

    #[test]
    fn events_run_in_order_of_scheduling() {
        let (mut core, log) = setup();
        let ev: Vec<_> = ["a", "b", "c"].map(|n| core.event_new(Owner::Core, note(&log, n))).into();
        ev.iter().for_each(|e| core.event_schedule(*e));
        // Scheduling again moves the event to the end.
        core.event_schedule(ev[0]);
        core.event_postpone(ev[2]);
        assert!(!core.event_active(ev[2]));
        core.run_once(Btime(0));
        assert_eq!(take(&log), ["b", "a"]);
        core.run_once(Btime(0));
        assert!(take(&log).is_empty());
        core.event_schedule(ev[1]);
        core.event_free(ev[1]);
        core.run_once(Btime(0));
        core.event_schedule(ev[1]);
        assert!(take(&log).is_empty());
    }

    /// Everything of one protocol is freed, and nothing of others.
    #[test]
    fn belongings_of_protocols() {
        let (mut core, log) = setup();
        let [a, b] = [1, 2].map(|i| crate::testutil::add_proto(&mut core, &crate::testutil::DUMMY, &format!("p{i}"), |id| Box::new(Nothing { id })));
        let mut kept = vec![];
        for i in 0..200 {
            let owner = Owner::Proto(if i % 2 == 0 { a } else { b });
            let (t, e) = (core.timer_new(owner, Btime(0), Btime(0), note(&log, "t")), core.event_new(owner, note(&log, "e")));
            // Most of them are freed soon, and their places are used again by others.
            if i % 10 < 8 {
                core.timer_free(t);
                core.event_free(e);
            } else {
                core.timer_start(t, Btime(0));
                core.event_schedule(e);
                kept.push((owner, t, e));
            }
        }
        assert!(core.evloop.owned[&a].list.len() < 100, "freed ones are forgotten");
        for (pid, name) in [(a, "p1"), (b, "p2")] {
            let addr = bird_lib::IpAddr::parse("10.0.0.1").unwrap();
            let spec = crate::locks::LockSpec {
                ty: crate::locks::LockType::Udp,
                addr,
                addr_local: bird_lib::IpAddr::NONE,
                port: 1,
                inst: 0,
                iface: None,
                vrf: None,
            };
            core.olock_acquire(Owner::Proto(pid), spec, note(&log, &format!("locked by {name}")));
            core.bus_subscribe(pid, name, Rc::new(|_, _| {}));
            core.bfd_request(crate::bfd::BfdRequest {
                owner: Owner::Proto(pid),
                addr,
                local: addr,
                iface: None,
                vrf: None,
                opts: Default::default(),
                status: Default::default(),
                session: None,
                hook: Rc::new(|_, _| {}),
            });
        }
        core.bus_leave(b, Some("p1"));
        core.free_owned(a);
        for (owner, t, e) in &kept {
            let is_other = *owner == Owner::Proto(b);
            assert_eq!((core.timer_active(*t), core.event_active(*e)), (is_other, is_other));
        }
        assert_eq!((core.evloop.timers.len(), core.evloop.events.len()), (20, 20));
        assert_eq!((core.locks.arena.len(), core.bfd.requests.len()), (1, 1));
        core.run_deferred();
        assert_eq!(take(&log), ["locked by p2"], "the lock went to the other protocol");
        assert!(core.bus_has_subscribers("p2") && !core.bus_has_subscribers("p1"));
        core.run_once(Btime(0));
        assert_eq!(take(&log).len(), 40);
        core.free_owned(b);
        core.free_owned(b);
        assert_eq!(core.evloop.timers.len(), 0);
        assert!(core.locks.arena.is_empty() && core.bfd.requests.is_empty() && !core.bus_has_subscribers("p2"));
    }
    struct Nothing {
        id: ProtoId,
    }
    impl Proto for Nothing {
        crate::proto_common!();
    }

    #[test]
    fn event_scheduled_from_an_event_waits() {
        let (mut core, log) = setup();
        let id = Rc::new(std::cell::Cell::new(EventId::NONE));
        let (l, i) = (log.clone(), id.clone());
        id.set(core.event_new(
            Owner::Core,
            Rc::new(move |core: &mut Core| {
                l.borrow_mut().push("x".into());
                core.event_schedule(i.get());
                let l = l.clone();
                core.defer(move |_| l.borrow_mut().push("deferred".into()));
            }),
        ));
        core.event_schedule(id.get());
        // There is an event, so the loop must not wait.
        let start = std::time::Instant::now();
        for _ in 0..3 {
            core.run_once(Btime::INFINITY);
        }
        assert!(start.elapsed().as_millis() < 1000);
        assert_eq!(take(&log), ["x", "deferred", "x", "deferred", "x", "deferred"]);
    }

    #[test]
    fn work_events_are_limited() {
        let (mut core, log) = setup();
        let ev: Vec<_> = (0..25).map(|i| core.event_new(Owner::Core, note(&log, &i.to_string()))).collect();
        ev.iter().for_each(|e| core.event_schedule_work(*e));
        // No effect, the event keeps its place.
        core.event_schedule_work(ev[0]);
        core.run_once(Btime(0));
        assert_eq!(take(&log), (0..10).map(|i| i.to_string()).collect::<Vec<_>>());
        // An event of the other kind has precedence and moves between lists.
        core.event_schedule(ev[24]);
        core.run_once(Btime(0));
        let mut want = vec!["24".to_owned()];
        want.extend((10..20).map(|i| i.to_string()));
        assert_eq!(take(&log), want);
        core.run_once(Btime(0));
        assert_eq!(take(&log), ["20", "21", "22", "23"]);
    }

    #[test]
    fn timers_fire_in_order_of_time() {
        let (mut core, log) = setup();
        let t: Vec<_> = ["a", "b", "c", "d"]
            .map(|n| core.timer_new(Owner::Core, Btime(0), Btime(0), note(&log, n)))
            .into();
        core.timer_start(t[0], Btime::millis(300));
        core.timer_start(t[1], Btime::millis(200));
        core.timer_start(t[2], Btime::millis(250));
        core.timer_start(t[3], Btime::millis(-5));
        core.timer_stop(t[2]);
        assert!(core.timer_active(t[0]) && !core.timer_active(t[2]));
        core.run_once(Btime(0));
        assert_eq!(take(&log), ["d"]);
        let stop = core.timer_new(Owner::Core, Btime(0), Btime(0), Rc::new(Core::request_exit));
        core.timer_start(stop, Btime::millis(300));
        let start = std::time::Instant::now();
        core.run();
        assert!((200..3000).contains(&start.elapsed().as_millis()));
        assert_eq!(take(&log), ["b", "a"]);
    }

    #[test]
    fn timer_limits() {
        let (mut core, log) = setup();
        let t = core.timer_new(Owner::Core, Btime(0), Btime(0), note(&log, "t"));
        let now = core.now();
        core.timer_set_min(t, now + Btime::secs(5));
        core.timer_set_min(t, now + Btime::secs(9));
        assert_eq!(core.timer_remains(t), Btime::secs(5));
        core.timer_set_max(t, now + Btime::secs(3));
        assert_eq!(core.timer_remains(t), Btime::secs(5));
        core.timer_set_max(t, now + Btime::secs(7));
        core.timer_start_max(t, Btime::secs(6));
        assert_eq!(core.timer_expires(t), now + Btime::secs(7));
        core.timer_free(t);
        core.timer_start(t, Btime(0));
        core.run_once(Btime(0));
        assert!(!core.timer_active(t) && take(&log).is_empty());
    }

    #[test]
    fn recurrent_timer_skips_missed_periods() {
        let (mut core, log) = setup();
        let t = core.timer_new(Owner::Core, Btime::millis(10), Btime(0), note(&log, "t"));
        core.timer_start(t, Btime(0));
        std::thread::sleep(std::time::Duration::from_millis(55));
        core.run_once(Btime(0));
        assert_eq!(take(&log), ["t"]);
        let r = core.timer_remains(t);
        assert!(r > Btime(0) && r <= Btime::millis(10), "{r}");
        // Randomization only prolongs the period.
        let t = core.timer_new(Owner::Core, Btime::secs(10), Btime::secs(5), note(&log, "r"));
        core.timer_start(t, Btime(0));
        core.run_once(Btime(0));
        let r = core.timer_remains(t);
        assert!(r > Btime::millis(9900) && r <= Btime::secs(15), "{r}");
    }

    #[test]
    fn timer_started_with_zero_from_a_timer_runs_at_once() {
        let (mut core, log) = setup();
        let t2 = core.timer_new(Owner::Core, Btime(0), Btime(0), note(&log, "second"));
        let t1 = core.timer_new(
            Owner::Core,
            Btime(0),
            Btime(0),
            Rc::new(move |core: &mut Core| core.timer_start(t2, Btime(0))),
        );
        core.timer_start(t1, Btime(0));
        core.run_once(Btime(0));
        assert_eq!(take(&log), ["second"]);
    }

    #[test]
    fn objects_of_a_protocol_are_freed() {
        let (mut core, log) = setup();
        let own = Owner::Proto(ProtoId::NONE);
        let t = core.timer_new(own, Btime(0), Btime(0), note(&log, "t"));
        let e = core.event_new(own, note(&log, "e"));
        let kept = core.event_new(Owner::Core, note(&log, "kept"));
        let (id, mb) = core.mailbox_new(own, |_, _: u32| panic!());
        core.timer_start(t, Btime(0));
        core.event_schedule(e);
        core.event_schedule(kept);
        assert!(mb.send(1));
        core.free_owned(ProtoId::NONE);
        assert!(!mb.send(2));
        core.mailbox_free(id);
        core.run_once(Btime(0));
        assert_eq!(take(&log), ["kept"]);
    }
}
