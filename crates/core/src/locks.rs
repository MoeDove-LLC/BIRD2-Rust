//! Object locks: exclusive access to ports and protocols on interfaces
//! (`nest/locks.c`).
//!
//! A conflict may come from a wrong configuration, but also from a protocol
//! being shut down after a reconfiguration while its successor starts already.

use crate::dump::Dump;
use crate::arena::{Arena, Id};
use crate::evloop::{Hook, Owned, Owner};
use crate::iface::Iface;
use crate::Core;
use bird_lib::IpAddr;
use hashbrown::{DefaultHashBuilder, HashTable};
use smallvec::SmallVec;
use std::fmt::Write;
use std::hash::{BuildHasher, Hash};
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
    /// `olock_same` for requests with the same key. Not transitive, as an unspecified local
    /// address conflicts with any other.
    fn conflicts(&self, o: &LockSpec) -> bool {
        self.addr_local.equal_wildcard(o.addr_local)
    }
    /// Everything except for the local address
    fn key(&self) -> impl PartialEq + Hash {
        let place = |i: &Option<Rc<Iface>>| i.as_ref().map(Rc::as_ptr);
        (self.ty as u8, self.addr, self.port, self.inst, place(&self.iface), place(&self.vrf))
    }
}

pub struct ObjectLock {
    pub owner: Owner,
    pub spec: LockSpec,
    pub locked: bool,
    pub(crate) hook: Hook,
    /// Position among all requests
    seq: u64,
}
pub type LockId = Id<ObjectLock>;

#[derive(Default)]
pub struct Locks {
    pub(crate) arena: Arena<ObjectLock>,
    /// By the key of the specification. There may be thousands of protocols, each of them with
    /// a lock of its own.
    table: HashTable<LockId>,
    hasher: DefaultHashBuilder,
    last_seq: u64,
}

impl Locks {
    fn insert(&mut self, id: LockId) {
        let Locks { arena, table, hasher, .. } = self;
        let hash = |id: &LockId| hasher.hash_one(arena[*id].spec.key());
        table.insert_unique(hash(&id), id, hash);
    }
    fn remove(&mut self, id: LockId) -> Option<ObjectLock> {
        let l = self.arena.remove(id)?;
        if let Ok(e) = self.table.find_entry(self.hasher.hash_one(l.spec.key()), |x| *x == id) {
            e.remove();
        }
        Some(l)
    }
    /// Requests with the same key in their order
    fn rivals(&self, spec: &LockSpec) -> SmallVec<[LockId; 4]> {
        let key = spec.key();
        let found = self.table.iter_hash(self.hasher.hash_one(&key)).copied();
        let mut list: SmallVec<[LockId; 4]> = found.filter(|id| self.arena[*id].spec.key() == key).collect();
        list.sort_unstable_by_key(|id| self.arena[*id].seq);
        list
    }
}

impl Core {
    /// Ask for a lock; the hook is called later, when it is acquired.
    pub fn olock_acquire(&mut self, owner: Owner, spec: LockSpec, hook: Hook) -> LockId {
        self.locks.last_seq += 1;
        let seq = self.locks.last_seq;
        let id = self.locks.arena.insert(ObjectLock { owner, spec: spec.clone(), locked: false, hook, seq });
        self.locks.insert(id);
        self.note_owned(owner, Owned::Lock(id));
        self.olock_grant(&spec);
        id
    }
    /// Release a lock or cancel a request; a stale identifier is ignored.
    pub fn olock_release(&mut self, id: LockId) {
        if let Some(l) = self.locks.remove(id) {
            self.olock_grant(&l.spec);
        }
    }
    /// Call the hook once more, as it could not open its socket. When the lock was not granted yet,
    /// that is the reason, and the hook is called later anyway.
    pub fn olock_retry(&mut self, id: LockId) {
        if self.locks.arena.get(id).is_some_and(|l| l.locked) {
            self.olock_call(id);
        }
    }
    fn olock_call(&mut self, id: LockId) {
        self.defer(move |core| {
            // The lock may have been released meanwhile.
            if let Some(hook) = core.locks.arena.get(id).map(|l| l.hook.clone()) {
                hook(core)
            }
        });
    }
    /// Grant every request with the key of the given one which conflicts with no lock and no
    /// earlier request.
    fn olock_grant(&mut self, spec: &LockSpec) {
        let list = self.locks.rivals(spec);
        let get = |id: &LockId| &self.locks.arena[*id];
        let is_free = |(pos, id): &(usize, LockId)| {
            !get(id).locked && !list[..*pos].iter().any(|x| get(x).spec.conflicts(&get(id).spec))
        };
        let granted: SmallVec<[LockId; 4]> = list.iter().copied().enumerate().filter(is_free).map(|(_, id)| id).collect();
        for id in granted {
            self.locks.arena[id].locked = true;
            self.olock_call(id);
        }
    }
    /// State of locks for `dump resources`.
    pub fn olock_dump_all(&self, out: &mut Dump<'_>) {
        out.push_str("Object locks:\n");
        let mut list: Vec<_> = self.locks.arena.iter().map(|(_, l)| l).collect();
        list.sort_by_key(|l| l.seq);
        for l in list {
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
        t.core.olock_retry(a);
        t.core.olock_retry(b);
        assert_eq!(t.granted(), ["a"]);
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

    /// Requests are granted as if every one was compared with all earlier ones.
    #[test]
    fn many_objects() {
        let mut core = Core::default();
        let ifaces = ["a", "b"].map(|n| Some(core.if_get_by_name(n)));
        let granted: Rc<RefCell<Vec<u32>>> = Default::default();
        let mut seed = 5u64;
        let mut random = |n: u64| {
            seed = seed.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
            (seed >> 33) % n
        };
        let conflicts = |a: &LockSpec, b: &LockSpec| {
            let (x, y) = (a.iface.as_ref().map(|i| i.name.clone()), b.iface.as_ref().map(|i| i.name.clone()));
            (a.ty, a.addr, a.port, a.inst, x) == (b.ty, b.addr, b.port, b.inst, y)
                && (a.addr_local == b.addr_local || a.addr_local.is_zero() || b.addr_local.is_zero())
        };
        // Number, identifier, specification and whether it was granted
        let mut model: Vec<(u32, LockId, LockSpec, bool)> = vec![];
        for number in 0..4000 {
            if model.len() > 60 || !model.is_empty() && random(3) == 0 {
                let (_, id, _, _) = model.remove(random(model.len() as u64) as usize);
                core.olock_release(id);
            } else {
                let mut s = spec(["", "10.0.0.2", "10.0.0.3"][random(3) as usize], random(3) as u16);
                s.ty = [LockType::Udp, LockType::Tcp, LockType::Ip][random(3) as usize];
                s.inst = random(2) as u32;
                s.iface = [None, ifaces[0].clone(), ifaces[1].clone()][random(3) as usize].clone();
                let log = granted.clone();
                let id = core.olock_acquire(Owner::Core, s.clone(), Rc::new(move |_| log.borrow_mut().push(number)));
                model.push((number, id, s, false));
            }
            let mut want = vec![];
            for i in 0..model.len() {
                if !model[i].3 && !model[..i].iter().any(|m| conflicts(&m.2, &model[i].2)) {
                    model[i].3 = true;
                    want.push(model[i].0);
                }
            }
            core.run_deferred();
            assert_eq!(granted.take(), want);
        }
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
