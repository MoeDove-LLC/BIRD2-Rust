//! Requests of protocols for BFD sessions (`nest/bfd.h`). The sessions are
//! handled by the BFD protocol, which gets requests from [`BfdRegistry`].
//!
//! A protocol asks for a session by [`Core::bfd_request`] and hears about its
//! state through [`BfdRequest::hook`]. Requests do not depend on any instance of
//! the BFD protocol. Those which no instance wants to handle are in the state
//! `AdminDown` and wait for a new instance.

use crate::arena::{Arena, Id};
use crate::evloop::{Owned, Owner};
use crate::iface::Iface;
use crate::password::Password;
use crate::proto::ProtoId;
use crate::Core;
use bird_lib::{Btime, IpAddr};
use hashbrown::hash_map::{Entry, HashMap};
use std::rc::Rc;

/// [`BfdOptions::mode`]: loss of the session triggers a graceful restart
/// (`BGP_BFD_GRACEFUL`).
pub const BFD_MODE_GRACEFUL: u8 = 2;

/// Options of a session. `None` means the default of the BFD interface.
#[derive(Clone, PartialEq, Debug, Default)]
pub struct BfdOptions {
    pub min_rx_int: Option<Btime>,
    pub min_tx_int: Option<Btime>,
    pub idle_tx_int: Option<Btime>,
    pub multiplier: Option<u8>,
    pub passive: Option<bool>,
    /// Protocol-specific mode, such as graceful for BGP.
    pub mode: u8,
    pub auth_type: Option<u8>,
    pub passwords: Option<Rc<Vec<Password>>>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
#[repr(u8)]
pub enum BfdState {
    AdminDown = 0,
    #[default]
    Down = 1,
    Init = 2,
    Up = 3,
}

/// State reported to the requesting protocol.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct BfdStatus {
    pub state: BfdState,
    pub old_state: BfdState,
    pub diag: u8,
    /// The session went from up to down for another reason than the neighbor
    /// having disabled it. The BFD protocol passes just the latter condition to
    /// [`Core::bfd_notify`].
    pub down: bool,
}

impl BfdStatus {
    const UNHANDLED: BfdStatus =
        BfdStatus { state: BfdState::AdminDown, old_state: BfdState::AdminDown, diag: 0, down: false };
}

pub type BfdHook = Rc<dyn Fn(&mut Core, BfdStatus)>;
/// Hook of the BFD protocol, called through the deferred queue.
pub type BfdHandler = Rc<dyn Fn(&mut Core, BfdEvent)>;

pub struct BfdRequest {
    pub owner: Owner,
    pub addr: IpAddr,
    pub local: IpAddr,
    pub iface: Option<Rc<Iface>>,
    pub vrf: Option<Rc<Iface>>,
    pub opts: BfdOptions,
    pub status: BfdStatus,
    /// Session of the BFD protocol: instance and its private number. Set by
    /// [`Core::bfd_accept`].
    pub session: Option<BfdSessionId>,
    pub hook: BfdHook,
}
pub type BfdRequestId = Id<BfdRequest>;
pub type BfdSessionId = (ProtoId, u32);

/// What the BFD protocol has to look at.
#[derive(Clone, Copy, Debug)]
pub enum BfdEvent {
    /// Request without a session. The instance may take it by [`Core::bfd_accept`].
    Added(BfdRequestId),
    /// Options of a request with a session of the instance have changed.
    Updated(BfdRequestId),
    /// Removed request with its former session, which belongs to the instance.
    Removed(BfdRequestId, BfdSessionId),
}

#[derive(Default)]
pub struct BfdRegistry {
    pub requests: Arena<BfdRequest>,
    /// Instances of the BFD protocol in the order they are asked.
    handlers: Vec<(ProtoId, BfdHandler)>,
    /// Instances going down, which still tell neighbors that their sessions have ended.
    pub leaving: Vec<ProtoId>,
    paths: HashMap<PathKey, Path>,
}

/// Requests with the same key have a common session.
#[derive(Clone, PartialEq, Eq, Hash)]
struct PathKey {
    addr: IpAddr,
    /// Zero for a direct session, of which there is one per link, whatever its local
    /// address is.
    local: IpAddr,
    /// Interfaces by their addresses in memory, zero for none. Requests keep them alive.
    iface: usize,
    vrf: usize,
}

/// Path with a session. It is found without a search among requests, as there may be one
/// for each of many static routes.
struct Path {
    /// Number of requests with the session.
    users: usize,
    state: BfdState,
    diag: u8,
}

impl PathKey {
    fn of(r: &BfdRequest) -> PathKey {
        let id = |i: &Option<Rc<Iface>>| i.as_ref().map_or(0, |i| Rc::as_ptr(i) as usize);
        let local = if r.iface.is_some() { IpAddr::NONE } else { r.local };
        // The interface determines the VRF.
        let vrf = if r.iface.is_some() { 0 } else { id(&r.vrf) };
        PathKey { addr: r.addr, local, iface: id(&r.iface), vrf }
    }
}

impl BfdRegistry {
    /// All instances which may have sessions.
    pub fn instances(&self) -> impl Iterator<Item = ProtoId> + '_ {
        self.handlers.iter().map(|h| h.0).chain(self.leaving.iter().copied())
    }
    /// A request has lost its session.
    fn leave_path(&mut self, r: PathKey) {
        if let Entry::Occupied(mut e) = self.paths.entry(r) {
            e.get_mut().users -= 1;
            if e.get().users == 0 {
                e.remove();
            }
        }
    }
}

/// Interface for protocols using BFD.
impl Core {
    /// Request a session (`bfd_request_session`). The state in the request is
    /// known right away when another request for the same session exists, so
    /// replacing a request by a new one does not look like a failure.
    pub fn bfd_request(&mut self, mut req: BfdRequest) -> BfdRequestId {
        req.session = None;
        req.status = match self.bfd.paths.get(&PathKey::of(&req)) {
            Some(p) => BfdStatus { state: p.state, diag: p.diag, ..BfdStatus::default() },
            None if self.bfd.handlers.is_empty() => BfdStatus::UNHANDLED,
            None => BfdStatus::default(),
        };
        let owner = req.owner;
        let id = self.bfd.requests.insert(req);
        self.note_owned(owner, Owned::Bfd(id));
        self.bfd_submit(id);
        id
    }
    /// Change options of a session (`bfd_update_request`).
    pub fn bfd_update_request(&mut self, id: BfdRequestId, opts: BfdOptions) {
        let Some(r) = self.bfd.requests.get_mut(id) else { return };
        if r.opts != opts {
            r.opts = opts;
            if let Some(s) = r.session {
                self.bfd_send_event(s.0, BfdEvent::Updated(id));
            }
        }
    }
    /// Cancel a request; a stale identifier is ignored.
    pub fn bfd_release(&mut self, id: BfdRequestId) {
        let Some(r) = self.bfd.requests.remove(id) else { return };
        if let Some(s) = r.session {
            self.bfd.leave_path(PathKey::of(&r));
            self.bfd_send_event(s.0, BfdEvent::Removed(id, s));
        }
    }
}

/// Interface for the BFD protocol.
impl Core {
    /// Register an instance and offer it all waiting requests.
    pub fn bfd_add_handler(&mut self, pid: ProtoId, hook: BfdHandler) {
        self.bfd.handlers.push((pid, hook));
        self.bfd_offer_waiting();
    }
    /// Offer requests without a session again, as some instance may accept more
    /// than before.
    pub fn bfd_offer_waiting(&mut self) {
        let waiting = |r: &BfdRequest| r.session.is_none();
        let list: Vec<_> = self.bfd.requests.iter().filter(|(_, r)| waiting(r)).map(|(id, _)| id).collect();
        list.into_iter().for_each(|id| self.bfd_submit(id));
    }
    /// An instance takes a request for its session, which has the given state. That is not
    /// a failure of the path even if the request was up elsewhere.
    pub fn bfd_accept(&mut self, id: BfdRequestId, session: BfdSessionId, state: BfdState, diag: u8) {
        let Some(r) = self.bfd.requests.get_mut(id).filter(|r| r.session.is_none()) else { return };
        r.session = Some(session);
        let path = self.bfd.paths.entry(PathKey::of(r)).or_insert(Path { users: 0, state, diag });
        path.users += 1;
        self.bfd_notify(id, BfdStatus { state, diag, ..BfdStatus::default() });
    }
    /// The instance handling a request does not accept it any more. All instances
    /// are asked again.
    pub fn bfd_decline(&mut self, id: BfdRequestId) {
        if let Some(r) = self.bfd.requests.get_mut(id) {
            if r.session.take().is_some() {
                let key = PathKey::of(r);
                self.bfd.leave_path(key);
            }
            self.bfd_submit(id);
        }
    }
    /// Unregister an instance and offer its requests to others.
    pub fn bfd_remove_handler(&mut self, pid: ProtoId) {
        self.bfd.handlers.retain(|h| h.0 != pid);
        let ours = |r: &BfdRequest| r.session.is_some_and(|s| s.0 == pid);
        let list: Vec<_> = self.bfd.requests.iter().filter(|(_, r)| ours(r)).map(|(id, _)| id).collect();
        list.into_iter().for_each(|id| self.bfd_decline(id));
    }
    /// Report a new state of a request; does nothing when it is the same
    /// (`bfd_request_notify`).
    pub fn bfd_notify(&mut self, id: BfdRequestId, st: BfdStatus) {
        let Some(r) = self.bfd.requests.get_mut(id) else { return };
        let old_state = r.status.state;
        if st.state == old_state {
            return;
        }
        let down = st.down && old_state == BfdState::Up && st.state == BfdState::Down;
        let status = BfdStatus { old_state, down, ..st };
        r.status = status;
        let path = if r.session.is_some() { self.bfd.paths.get_mut(&PathKey::of(r)) } else { None };
        if let Some(p) = path {
            (p.state, p.diag) = (st.state, st.diag);
        }
        self.defer(move |core| {
            if let Some(hook) = core.bfd.requests.get(id).map(|r| r.hook.clone()) {
                hook(core, status)
            }
        });
    }

    /// Ask instances one after another until one of them takes the request.
    fn bfd_submit(&mut self, id: BfdRequestId) {
        self.defer(move |core| {
            for (_, hook) in core.bfd.handlers.clone() {
                if core.bfd.requests.get(id).is_none_or(|r| r.session.is_some()) {
                    return;
                }
                hook(core, BfdEvent::Added(id));
            }
            if core.bfd.requests.get(id).is_some_and(|r| r.session.is_none()) {
                core.bfd_notify(id, BfdStatus::UNHANDLED);
            }
        });
    }
    fn bfd_send_event(&mut self, pid: ProtoId, ev: BfdEvent) {
        self.defer(move |core| {
            let hook = core.bfd.handlers.iter().find(|h| h.0 == pid).map(|h| h.1.clone());
            if let Some(hook) = hook {
                hook(core, ev)
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    type Log = Rc<RefCell<Vec<(u8, BfdState, bool)>>>;

    #[test]
    fn declined_requests_are_offered_again() {
        let mut core = Core::default();
        let log = Log::default();
        let accepts = Rc::new(std::cell::Cell::new(true));
        let (a2, pid) = (accepts.clone(), ProtoId::NONE);
        let hook: BfdHandler = Rc::new(move |core, ev| {
            if let (BfdEvent::Added(id), true) = (ev, a2.get()) {
                core.bfd_accept(id, (pid, 1), BfdState::Up, 0);
            }
        });
        core.bfd_add_handler(pid, hook);
        let id = request(&mut core, 1, "10.0.0.1", &log);
        core.run_deferred();
        accepts.set(false);
        core.bfd_decline(id);
        core.run_deferred();
        assert!(core.bfd.requests[id].session.is_none());
        accepts.set(true);
        core.bfd_offer_waiting();
        core.run_deferred();
        assert_eq!(core.bfd.requests[id].session, Some((pid, 1)));
        let states = [BfdState::Up, BfdState::AdminDown, BfdState::Up];
        assert_eq!(log.take(), states.map(|s| (1, s, false)));
    }

    fn request(core: &mut Core, name: u8, addr: &str, log: &Log) -> BfdRequestId {
        let log = log.clone();
        core.bfd_request(BfdRequest {
            owner: Owner::Core,
            addr: IpAddr::parse(addr).unwrap(),
            local: IpAddr::NONE,
            iface: None,
            vrf: None,
            opts: BfdOptions::default(),
            status: BfdStatus::default(),
            session: None,
            hook: Rc::new(move |_, st| log.borrow_mut().push((name, st.state, st.down))),
        })
    }
    /// Instance accepting requests for one address, whose session has the given
    /// state.
    fn handler(pid: ProtoId, addr: &str, state: BfdState, events: &Rc<RefCell<Vec<String>>>) -> BfdHandler {
        let (addr, events) = (IpAddr::parse(addr).unwrap(), events.clone());
        Rc::new(move |core, ev| match ev {
            BfdEvent::Added(id) if core.bfd.requests[id].addr == addr => {
                core.bfd_accept(id, (pid, 1), state, 0);
            }
            BfdEvent::Added(_) => {}
            BfdEvent::Updated(_) => events.borrow_mut().push("updated".into()),
            BfdEvent::Removed(_, s) => events.borrow_mut().push(format!("removed {}", s.1)),
        })
    }

    #[test]
    fn requests_and_instances() {
        let mut core = Core::default();
        let (log, events) = (Log::default(), Rc::default());
        let a = request(&mut core, 1, "10.0.0.1", &log);
        assert_eq!(core.bfd.requests[a].status.state, BfdState::AdminDown);
        core.run_deferred();
        assert_eq!(log.take(), []);

        // It does not have to refer to an existing protocol.
        let p = ProtoId::NONE;
        core.bfd_add_handler(p, handler(p, "10.0.0.1", BfdState::Up, &events));
        core.run_deferred();
        assert_eq!(log.take(), [(1, BfdState::Up, false)]);

        // The state of the existing session is known immediately.
        let b = request(&mut core, 2, "10.0.0.1", &log);
        assert_eq!(core.bfd.requests[b].status.state, BfdState::Up);
        let c = request(&mut core, 3, "10.0.0.2", &log);
        assert_eq!(core.bfd.requests[c].status.state, BfdState::Down);
        core.run_deferred();
        assert_eq!(log.take(), [(3, BfdState::AdminDown, false)]);

        let down = |down| BfdStatus { state: BfdState::Down, down, ..BfdStatus::default() };
        core.bfd_notify(a, down(true));
        core.bfd_notify(a, down(true));
        core.bfd_notify(b, down(false));
        core.run_deferred();
        assert_eq!(log.take(), [(1, BfdState::Down, true), (2, BfdState::Down, false)]);

        core.bfd_update_request(a, BfdOptions::default());
        core.bfd_update_request(a, BfdOptions { multiplier: Some(3), ..BfdOptions::default() });
        core.bfd_release(a);
        core.run_deferred();
        assert_eq!(events.take(), ["updated", "removed 1"]);

        core.bfd_remove_handler(p);
        core.run_deferred();
        assert_eq!(log.take(), [(2, BfdState::AdminDown, false)]);
        assert!(core.bfd.requests[b].session.is_none());
    }
}
