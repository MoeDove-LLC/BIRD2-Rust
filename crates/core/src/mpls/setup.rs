//! What the kernel can do with labels, and from which interfaces it has to accept them.
//!
//! A protocol `kernel` with an MPLS channel says the former ([`Core::mpls_serve`]) and cares for the
//! latter. Protocols whose neighbors send packets with labels name their interfaces by
//! [`Core::mpls_use_iface`]. Labels must not be accepted from others (RFC 8402 8.1): who can send
//! them gets to any VPN.

use crate::conf::ProtoConfig;
use crate::evloop::Hook;
use crate::iface::Iface;
use crate::proto::{PState, ProtoClassId, ProtoId, ProtoSlot};
use crate::Core;
use bird_lib::NetType;
use smallvec::SmallVec;
use std::rc::Rc;

/// What the kernel can do with labels
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct MplsKernel {
    /// There is a module for MPLS.
    pub present: bool,
    /// The first label which is too large for a route, or would be so after `mpls setup` has done
    /// what it can. While it is zero, routers must not announce labels: packets with them would be
    /// lost.
    pub limit: u32,
    /// Next hops of label routes may have weights. Otherwise they are repeated.
    pub weights: bool,
    /// Label routes may have an MTU.
    pub mtu: bool,
    /// Packets which this router sends to itself with labels are accepted from `lo`.
    pub loopback: bool,
    /// The protocol has begun, and installs label routes at once.
    pub is_ready: bool,
}

/// What a protocol `kernel` is told by its hook
#[derive(Clone)]
pub enum MplsNotice {
    /// Somebody has begun or ceased to use labels on the interface.
    Iface(Rc<Iface>),
    /// Somebody begins to take labels from a range, and has to hear whether the kernel accepts them before
    /// neighbors get any.
    Range,
    /// Neighbors have new labels now. Routes of the previous daemon have to be removed at once, as
    /// others may get their labels after the hook.
    Relabelled,
}
pub type MplsHook = Rc<dyn Fn(&mut Core, &MplsNotice)>;

#[derive(Default)]
pub struct MplsSetup {
    kernel: Option<Server>,
    /// Interfaces with protocols which use labels there
    used: Vec<(Rc<Iface>, Users)>,
    watchers: Vec<(ProtoId, Hook)>,
}
type Users = SmallVec<[ProtoId; 2]>;
struct Server {
    pid: ProtoId,
    state: MplsKernel,
    hook: MplsHook,
}

impl Core {
    /// `None` when no protocol `kernel` installs label routes. It is known before any protocol
    /// starts.
    pub fn mpls_kernel(&self) -> Option<MplsKernel> {
        self.mpls_setup.kernel.as_ref().map(|k| k.state)
    }
    /// May this router announce labels? Not while the kernel would drop packets with them. Nobody knows that when
    /// no protocol `kernel` installs label routes.
    pub fn mpls_can_forward(&self) -> bool {
        self.mpls_kernel().is_none_or(|k| k.limit > 0)
    }
    /// Call a hook when the answer of [`Core::mpls_kernel`] has changed, until the protocol goes down.
    /// A protocol has just one, the last. It takes the time between two scans until a change made by the
    /// administrator is noticed.
    pub fn mpls_watch_kernel(&mut self, pid: ProtoId, hook: Hook) {
        self.mpls_setup.watchers.retain(|w| w.0 != pid);
        self.mpls_setup.watchers.push((pid, hook));
    }
    /// The answer of [`Core::mpls_kernel`] is `None` just for a moment, as protocol `kernel` for label routes is
    /// restarting, or another one takes its place.
    pub fn mpls_kernel_restarts(&self) -> bool {
        let has_labels =
            |c: &Rc<ProtoConfig>| c.class.id == ProtoClassId::Kernel && c.channel(NetType::Mpls).is_some();
        let is_coming = |p: &ProtoSlot| {
            let cf = if p.reconfiguring { p.cf_new.as_ref() } else { Some(&p.cf) };
            // One which is up without an answer has another table, which Linux does not have for labels.
            !p.disabled && p.state != PState::Up && cf.is_some_and(has_labels)
        };
        // During a reconfiguration, old protocols end before new ones are there.
        let mut configs = self.config.iter().flat_map(|c| &c.protos);
        let is_new = |c: &Rc<ProtoConfig>| !c.disabled && !self.protos.contains(c.proto.get());
        self.mpls_kernel().is_none()
            && (self.protos_iter().any(is_coming) || configs.any(|c| is_new(c) && has_labels(c)))
    }
    /// The protocol needs, or does not need any more, that packets with labels are accepted from an
    /// interface. All of its wishes end with it. When the interface is deleted, one stays for
    /// another interface of the same name.
    pub fn mpls_use_iface(&mut self, pid: ProtoId, i: &Rc<Iface>, on: bool) {
        let list = &mut self.mpls_setup.used;
        let at = list.iter().position(|(x, _)| Rc::ptr_eq(x, i));
        let has = at.is_some_and(|at| list[at].1.contains(&pid));
        if has == on {
            return;
        }
        match at {
            Some(at) if on => list[at].1.push(pid),
            Some(at) => list[at].1.retain(|p| *p != pid),
            None => list.push((i.clone(), SmallVec::from_iter([pid]))),
        }
        list.retain(|(_, users)| !users.is_empty());
        self.mpls_tell_server(MplsNotice::Iface(i.clone()));
    }
    /// Interfaces from which labels have to be accepted, with those who want it
    pub fn mpls_used_ifaces(&self) -> impl Iterator<Item = (&Rc<Iface>, &[ProtoId])> {
        self.mpls_setup.used.iter().map(|(i, users)| (i, &users[..]))
    }
    /// Why a protocol must not announce labels below `end` yet: the kernel would drop packets which have them.
    /// Without a protocol `kernel` for labels, nothing is known, and there is no obstacle.
    pub fn mpls_obstacle(&self, end: u32) -> Option<String> {
        match self.mpls_kernel()?.limit {
            0 => Some("Kernel has no MPLS".into()),
            limit if limit < end => Some(format!("Kernel accepts only labels below {limit}")),
            _ => None,
        }
    }

    /// For protocol `kernel`: it installs label routes from now on.
    pub fn mpls_serve(&mut self, pid: ProtoId, state: MplsKernel, hook: MplsHook) {
        self.mpls_set_server(Some(Server { pid, state, hook }));
    }
    /// For the same protocol: something has changed.
    pub fn mpls_kernel_changed(&mut self, pid: ProtoId, state: MplsKernel) {
        let server = self.mpls_setup.kernel.as_mut().filter(|k| k.pid == pid);
        if server.is_some_and(|k| std::mem::replace(&mut k.state, state) != state) {
            self.mpls_call_watchers();
        }
    }
    pub fn mpls_serve_no_more(&mut self, pid: ProtoId) {
        if self.mpls_setup.kernel.as_ref().is_some_and(|k| k.pid == pid) {
            self.mpls_set_server(None);
        }
    }
    /// For one which begins, but cannot install label routes. Others may wait for it, see [`Core::mpls_kernel_restarts`].
    pub fn mpls_serve_nobody(&mut self) {
        if self.mpls_kernel().is_none() {
            self.mpls_call_watchers();
        }
    }
    fn mpls_set_server(&mut self, new: Option<Server>) {
        let old = self.mpls_kernel();
        self.mpls_setup.kernel = new;
        if self.mpls_kernel() != old {
            self.mpls_call_watchers();
        }
    }
    fn mpls_call_watchers(&mut self) {
        let watchers: Vec<_> = self.mpls_setup.watchers.iter().map(|w| w.0).collect();
        for pid in watchers {
            self.defer_for(pid, move |core| {
                // It may have gone down meanwhile.
                let watcher = core.mpls_setup.watchers.iter().find(|w| w.0 == pid);
                if let Some(hook) = watcher.map(|w| w.1.clone()) {
                    hook(core);
                }
            });
        }
    }
    pub(super) fn mpls_tell_server(&mut self, notice: MplsNotice) {
        if let Some(k) = &self.mpls_setup.kernel {
            let hook = k.hook.clone();
            self.defer_for(k.pid, move |core| hook(core, &notice));
        }
    }
    /// The recovery is over. Must not be called from a hook of a protocol.
    pub(crate) fn mpls_tell_relabelled(&mut self) {
        if let Some(hook) = self.mpls_setup.kernel.as_ref().map(|k| k.hook.clone()) {
            hook(self, &MplsNotice::Relabelled);
        }
    }
    /// The protocol is down.
    pub(crate) fn mpls_leave(&mut self, pid: ProtoId) {
        self.mpls_setup.watchers.retain(|w| w.0 != pid);
        let is_user = |(_, users): &&(Rc<Iface>, Users)| users.contains(&pid);
        let used: Vec<_> = self.mpls_setup.used.iter().filter(is_user).map(|(i, _)| i.clone()).collect();
        used.iter().for_each(|i| self.mpls_use_iface(pid, i, false));
    }
}
