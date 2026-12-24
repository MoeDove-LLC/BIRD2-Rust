//! Requests of protocols for BFD sessions (`nest/bfd.h`). The sessions are
//! handled by the BFD protocol, which gets requests from [`BfdRegistry`].

use crate::arena::{Arena, Id};
use crate::evloop::Owner;
use crate::iface::Iface;
use crate::password::Password;
use crate::Core;
use bird_lib::{Btime, IpAddr};
use std::rc::Rc;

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

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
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
    /// The session went from up to down.
    pub down: bool,
}

pub type BfdHook = Rc<dyn Fn(&mut Core, BfdStatus)>;

pub struct BfdRequest {
    pub owner: Owner,
    pub addr: IpAddr,
    pub local: IpAddr,
    pub iface: Option<Rc<Iface>>,
    pub vrf: Option<Rc<Iface>>,
    pub opts: BfdOptions,
    pub status: BfdStatus,
    /// Session of the BFD protocol: instance and its private number.
    pub session: Option<(crate::proto::ProtoId, u32)>,
    pub hook: BfdHook,
}
pub type BfdRequestId = Id<BfdRequest>;

/// What the BFD protocol has to look at.
#[derive(Clone, Copy, Debug)]
pub enum BfdEvent {
    Added(BfdRequestId),
    Updated(BfdRequestId),
    /// Removed request with its former session.
    Removed(BfdRequestId, Option<(crate::proto::ProtoId, u32)>),
}

#[derive(Default)]
pub struct BfdRegistry {
    pub requests: Arena<BfdRequest>,
    /// Called for every event through the deferred queue, set by the BFD
    /// protocol. Several instances may exist and are asked in order.
    pub handlers: Vec<(crate::proto::ProtoId, Rc<dyn Fn(&mut Core, BfdEvent)>)>,
}

#[allow(unused_variables)]
impl Core {
    pub fn bfd_request(&mut self, req: BfdRequest) -> BfdRequestId {
        todo!()
    }
    pub fn bfd_update_request(&mut self, id: BfdRequestId, opts: BfdOptions) {
        todo!()
    }
    pub fn bfd_release(&mut self, id: BfdRequestId) {
        todo!()
    }
    /// Report a new state of a request; called by the BFD protocol.
    pub fn bfd_notify(&mut self, id: BfdRequestId, st: BfdStatus) {
        todo!()
    }
}
