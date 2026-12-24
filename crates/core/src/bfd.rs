//! Requests of protocols for BFD sessions (`nest/bfd.h`). The sessions are
//! handled by the BFD protocol, which gets requests from [`BfdRegistry`].
//!
//! A protocol asks for a session by [`Core::bfd_request`] and hears about its
//! state through [`BfdRequest::hook`]. Requests do not depend on any instance of
//! the BFD protocol. Those which no instance wants to handle are in the state
//! `AdminDown` and wait for a new instance.

use crate::arena::{Arena, Id};
use crate::evloop::Owner;
use crate::iface::{same_iface, Iface};
use crate::password::Password;
use crate::proto::ProtoId;
use crate::Core;
use bird_lib::{Btime, IpAddr};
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
    /// Echo function interval, not in BIRD 2.20.
    pub echo_int: Option<Btime>,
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
    /// Session of the BFD protocol: instance and its private number. Set by the
    /// instance when it accepts the request.
    pub session: Option<BfdSessionId>,
    pub hook: BfdHook,
}
pub type BfdRequestId = Id<BfdRequest>;
pub type BfdSessionId = (ProtoId, u32);

/// What the BFD protocol has to look at.
#[derive(Clone, Copy, Debug)]
pub enum BfdEvent {
    /// Request without a session. The instance may take it by setting
    /// [`BfdRequest::session`], and should report its state by
    /// [`Core::bfd_notify`] at once.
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
}

/// Interface for protocols using BFD.
impl Core {
    /// Request a session (`bfd_request_session`). The state in the request is
    /// known right away when another request for the same session exists, so
    /// replacing a request by a new one does not look like a failure.
    pub fn bfd_request(&mut self, mut req: BfdRequest) -> BfdRequestId {
        let is_same = |r: &&BfdRequest| {
            r.session.is_some()
                && r.addr == req.addr
                && same_iface(r.iface.as_ref(), req.iface.as_ref())
                && same_iface(r.vrf.as_ref(), req.vrf.as_ref())
                // There is one session per link, but any number over more hops.
                && (r.iface.is_some() || r.local == req.local)
        };
        req.session = None;
        req.status = match self.bfd.requests.iter().map(|(_, r)| r).find(is_same) {
            Some(r) => BfdStatus { down: false, ..r.status },
            None if self.bfd.handlers.is_empty() => BfdStatus::UNHANDLED,
            None => BfdStatus::default(),
        };
        let id = self.bfd.requests.insert(req);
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
        if let Some(s) = self.bfd.requests.remove(id).and_then(|r| r.session) {
            self.bfd_send_event(s.0, BfdEvent::Removed(id, s));
        }
    }
    /// Cancel all requests of a protocol, and forget it if it is the BFD protocol.
    pub(crate) fn bfd_release_owned(&mut self, pid: ProtoId) {
        let owned = |r: &BfdRequest| r.owner == Owner::Proto(pid);
        let list: Vec<_> = self.bfd.requests.iter().filter(|(_, r)| owned(r)).map(|(id, _)| id).collect();
        list.into_iter().for_each(|id| self.bfd_release(id));
        self.bfd_remove_handler(pid);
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
    /// The instance handling a request does not accept it any more. All instances
    /// are asked again.
    pub fn bfd_decline(&mut self, id: BfdRequestId) {
        if let Some(r) = self.bfd.requests.get_mut(id) {
            r.session = None;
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
                core.bfd.requests[id].session = Some((pid, 1));
                core.bfd_notify(id, BfdStatus { state: BfdState::Up, ..BfdStatus::default() });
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
                core.bfd.requests[id].session = Some((pid, 1));
                core.bfd_notify(id, BfdStatus { state, down: true, ..BfdStatus::default() });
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
