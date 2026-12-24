//! Object locks: exclusive access to ports and protocols on interfaces
//! (`nest/locks.c`).
//!
//! A conflict may come from a wrong configuration, but also from a protocol
//! being shut down after a reconfiguration while its successor starts already.

use crate::dump::Dump;
use crate::arena::{Arena, Id};
use crate::evloop::{Hook, Owner};
use crate::iface::{same_iface, Iface};
use crate::proto::ProtoId;
use crate::Core;
use bird_lib::IpAddr;
use std::fmt::Write;
use std::rc::Rc;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LockType {
    Udp,
    Tcp,
    Ip,
}

/// Identification of a locked object.
#[derive(Clone)]
pub struct LockSpec {
    pub ty: LockType,
    pub addr: IpAddr,
    /// `NONE` matches any.
    pub addr_local: IpAddr,
    pub port: u16,
    pub inst: u32,
    pub iface: Option<Rc<Iface>>,
    /// Used when the interface is unknown.
    pub vrf: Option<Rc<Iface>>,
}

impl LockSpec {
    /// `olock_same`. Not transitive, as an unspecified local address conflicts
    /// with any other.
    fn conflicts(&self, o: &LockSpec) -> bool {
        self.ty == o.ty
            && self.port == o.port
            && self.inst == o.inst
            && self.addr == o.addr
            && self.addr_local.equal_wildcard(o.addr_local)
            && same_iface(self.iface.as_ref(), o.iface.as_ref())
            && same_iface(self.vrf.as_ref(), o.vrf.as_ref())
    }
}

pub struct ObjectLock {
    pub owner: Owner,
    pub spec: LockSpec,
    pub locked: bool,
    pub(crate) hook: Hook,
}
pub type LockId = Id<ObjectLock>;

#[derive(Default)]
pub struct Locks {
    pub(crate) arena: Arena<ObjectLock>,
    /// In order of requests.
    pub(crate) queue: Vec<LockId>,
    /// Number of requests which were not granted.
    waiting: usize,
}

impl Core {
    /// Ask for a lock; the hook is called later, when it is acquired.
    pub fn olock_acquire(&mut self, owner: Owner, spec: LockSpec, hook: Hook) -> LockId {
        let id = self.locks.arena.insert(ObjectLock { owner, spec, locked: false, hook });
        self.locks.queue.push(id);
        self.locks.waiting += 1;
        // It cannot help the others.
        self.olock_grant(self.locks.queue.len() - 1);
        id
    }
    /// Release a lock or cancel a request; a stale identifier is ignored.
    pub fn olock_release(&mut self, id: LockId) {
        if let Some(l) = self.locks.arena.remove(id) {
            self.locks.queue.retain(|x| *x != id);
            self.locks.waiting -= !l.locked as usize;
            self.olock_grant(0);
        }
    }
    /// Release everything held or wanted by a protocol.
    pub(crate) fn olock_release_owned(&mut self, pid: ProtoId) {
        let owned = |id: &LockId| self.locks.arena[*id].owner == Owner::Proto(pid);
        let list: Vec<_> = self.locks.queue.iter().copied().filter(owned).collect();
        list.into_iter().for_each(|id| self.olock_release(id));
    }
    /// Grant every request from a position on which conflicts with no lock and no earlier
    /// request.
    fn olock_grant(&mut self, first: usize) {
        let Locks { arena, queue, waiting } = &mut self.locks;
        if *waiting == 0 {
            return;
        }
        let mut granted = vec![];
        for (pos, id) in queue.iter().enumerate().skip(first) {
            let l = &arena[*id];
            if !l.locked && !queue[..pos].iter().any(|x| arena[*x].spec.conflicts(&l.spec)) {
                granted.push(*id);
            }
        }
        *waiting -= granted.len();
        for id in granted {
            self.locks.arena[id].locked = true;
            self.defer(move |core| {
                // The lock may have been released meanwhile.
                if let Some(hook) = core.locks.arena.get(id).map(|l| l.hook.clone()) {
                    hook(core)
                }
            });
        }
    }
    /// State of locks for `dump resources`.
    pub fn olock_dump_all(&self, out: &mut Dump<'_>) {
        out.push_str("Object locks:\n");
        for l in self.locks.queue.iter().map(|id| &self.locks.arena[*id]) {
            let s = &l.spec;
            let _ = writeln!(
                out,
                "({:?}:{}:{}:{}:{}:{}) [{}]",
                s.ty,
                s.iface.as_ref().map_or("?", |i| &i.name),
                s.addr,
                s.addr_local,
                s.port,
                s.inst,
                if l.locked { "locked" } else { "waiting" }
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    fn spec(local: &str, port: u16) -> LockSpec {
        LockSpec {
            ty: LockType::Tcp,
            addr: IpAddr::parse("10.0.0.1").unwrap(),
            addr_local: if local.is_empty() { IpAddr::NONE } else { IpAddr::parse(local).unwrap() },
            port,
            inst: 0,
            iface: None,
            vrf: None,
        }
    }
    struct Test {
        core: Core,
        log: Rc<RefCell<Vec<&'static str>>>,
    }
    impl Test {
        fn acquire(&mut self, name: &'static str, s: LockSpec) -> LockId {
            let log = self.log.clone();
            self.core.olock_acquire(Owner::Core, s, Rc::new(move |_| log.borrow_mut().push(name)))
        }
        fn granted(&mut self) -> Vec<&'static str> {
            assert!(self.log.borrow().is_empty(), "the hook was called at once");
            self.core.run_deferred();
            self.log.take()
        }
    }

    #[test]
    fn waiting_in_order() {
        let mut t = Test { core: Core::default(), log: Default::default() };
        let a = t.acquire("a", spec("", 1));
        let b = t.acquire("b", spec("", 1));
        t.acquire("c", spec("", 1));
        t.acquire("d", spec("", 2));
        assert_eq!(t.granted(), ["a", "d"]);
        t.core.olock_release(a);
        assert_eq!(t.granted(), ["b"]);
        t.core.olock_release(b);
        t.core.olock_release(b);
        assert_eq!(t.granted(), ["c"]);
    }

    #[test]
    fn wildcard_waits_for_all() {
        let mut t = Test { core: Core::default(), log: Default::default() };
        let a = t.acquire("a", spec("10.0.0.2", 1));
        let b = t.acquire("b", spec("10.0.0.3", 1));
        let any = t.acquire("any", spec("", 1));
        t.acquire("late", spec("10.0.0.2", 1));
        assert_eq!(t.granted(), ["a", "b"]);
        // Upstream grants the wildcard lock here already.
        t.core.olock_release(a);
        assert!(t.granted().is_empty());
        t.core.olock_release(b);
        assert_eq!(t.granted(), ["any"]);
        t.core.olock_release(any);
        assert_eq!(t.granted(), ["late"]);
    }

    #[test]
    fn released_before_hook() {
        let mut t = Test { core: Core::default(), log: Default::default() };
        let a = t.acquire("a", spec("", 1));
        t.acquire("b", spec("", 1));
        t.core.olock_release(a);
        assert_eq!(t.granted(), ["b"]);
    }
}
