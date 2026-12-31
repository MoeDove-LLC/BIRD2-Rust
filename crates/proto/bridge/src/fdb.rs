//! Forwarding entries which should be in the kernel, and what is known to be there.
//!
//! For a remote address, the bridge has an entry which leads to the tunnel device,
//! and that device has another database with the address of the remote end. Flooded
//! frames go to all ports of the bridge anyway, so there are only entries of the
//! tunnel device for them, one for each destination.
//!
//! Entries wanted by routes are kept here instead of being looked up in the table,
//! which gives the same result for notifications and scans.

use bird_core::prelude::*;
use bird_core::sys::netlink::bridge::{Fdb, FdbKind, FdbOp};
use hashbrown::{HashMap, HashSet};

/// Entry in the database of the bridge, or of a tunnel device.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct Entry {
    pub mac: MacAddr,
    pub vid: u16,
    /// Index of the interface.
    pub port: u32,
    pub tunnel: Option<Tunnel>,
}
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Tunnel {
    /// `None` for entries of others which use next hop objects.
    pub dst: Option<IpAddr>,
    /// Network identifier used towards `dst`. When not given, it is the one of the
    /// device, or zero when the device has none.
    pub vni: u32,
    /// Network identifier of frames for which the entry is used.
    pub src_vni: u32,
}

impl Entry {
    /// The kernel omits VNIs equal to the device defaults, and the VLAN
    /// of a tunnel entry must be inferred from the source VNI.
    pub fn from_tunnel(f: &Fdb, device_vni: u32, vid: u16) -> Self {
        let tunnel =
            Tunnel { dst: f.dst, vni: f.vni.unwrap_or(device_vni), src_vni: f.src_vni.unwrap_or(device_vni) };
        Entry { mac: f.mac, vid, port: f.ifindex, tunnel: Some(tunnel) }
    }

    pub fn is_untagged_master(&self) -> bool {
        self.tunnel.is_none() && self.vid == 0 && !self.mac.is_zero()
    }
    pub fn learned_elsewhere(&self, f: &Fdb) -> bool {
        f.kind == FdbKind::Dynamic && f.ifindex != self.port
    }
    fn is_flood(&self) -> bool {
        self.mac.is_zero()
    }
    fn key(&self) -> Key {
        match self.tunnel {
            None => Key::Bridge(self.mac, self.vid),
            Some(_) if self.is_flood() => Key::Flood(self.clone()),
            Some(_) => Key::Tunnel(self.mac, self.vid),
        }
    }
    /// Entries of tunnel devices for one address may be in different places.
    fn place(&self) -> Option<(u32, u32)> {
        self.tunnel.map(|t| (self.port, t.src_vni))
    }
    pub fn to_kernel(&self) -> Fdb {
        let some = |vni: u32| Some(vni).filter(|v| *v != 0);
        Fdb {
            mac: self.mac,
            vid: self.vid,
            ifindex: self.port,
            master: None,
            own: self.tunnel.is_some(),
            kind: FdbKind::External,
            dst: self.tunnel.and_then(|t| t.dst),
            vni: self.tunnel.and_then(|t| some(t.vni)),
            src_vni: self.tunnel.and_then(|t| some(t.src_vni)),
            nh_id: None,
        }
    }
}

/// An entry with the information whether it has to wait for its VLAN, which is
/// configured by this protocol.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Wanted {
    pub entry: Entry,
    pub needs_vlan: bool,
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
enum Key {
    Bridge(MacAddr, u16),
    Tunnel(MacAddr, u16),
    Flood(Entry),
}

/// Access to the kernel.
pub trait Kernel {
    /// Send a request. Returns `false` for a failure, which was already logged. When a new
    /// entry is refused later, [`Database::refused`] is called with the entry and with `old`,
    /// the replaced one.
    fn send(&mut self, op: FdbOp, e: &Entry, old: Option<&Entry>) -> bool;
    /// Is the VLAN configured on the port as requested by its owner?
    fn has_vlan(&self, port: u32, vid: u16) -> bool;
    fn trace(&mut self, e: &Entry, what: &str);
    /// The entry waits for its VLAN.
    fn trace_ignored(&mut self, e: &Entry, what: &str);
}

/// A wanted entry.
struct Slot {
    entry: Entry,
    /// Routes which want the entry; there may be more only for flooding.
    users: u32,
    /// Those of them which need the VLAN.
    waiting: u32,
    installed: Option<Entry>,
    /// Found by the present scan.
    seen: Seen,
}

impl Slot {
    fn is_allowed(&self, k: &dyn Kernel) -> bool {
        self.waiting < self.users || k.has_vlan(self.entry.port, self.entry.vid)
    }
    fn update(&mut self, k: &mut dyn Kernel) {
        if !self.is_allowed(k) {
            k.trace_ignored(&self.entry, "update");
            self.remove(k);
        } else if self.installed.as_ref() != Some(&self.entry) {
            k.trace(&self.entry, if self.installed.is_some() { "updating" } else { "installing" });
            self.install(k);
        }
    }
    fn install(&mut self, k: &mut dyn Kernel) {
        let old = self.installed.take();
        let op = match &old {
            _ if self.entry.is_flood() => FdbOp::Append,
            Some(old) if old.place() == self.entry.place() => FdbOp::Replace,
            Some(old) => {
                k.send(FdbOp::Delete, old, None);
                FdbOp::Add
            }
            None => FdbOp::Add,
        };
        let replaced = old.filter(|_| op == FdbOp::Replace);
        self.installed = match k.send(op, &self.entry, replaced.as_ref()) {
            true => Some(self.entry.clone()),
            false => replaced,
        };
    }
    fn remove(&mut self, k: &mut dyn Kernel) {
        if let Some(old) = self.installed.take() {
            k.trace(&old, "deleting");
            k.send(FdbOp::Delete, &old, None);
        }
    }
    fn withdraw(mut self, k: &mut dyn Kernel) {
        if self.installed.is_none() && !self.is_allowed(k) {
            k.trace_ignored(&self.entry, "withdraw");
        }
        self.remove(k);
    }
    /// Only a previous installation or an exact match during initial sync
    /// establishes ownership. A different port or destination may be in use by
    /// another control plane, even if the external-learning flag is set.
    fn found(&mut self, k: &mut dyn Kernel, e: &Entry, managed: bool, initial: bool) {
        if self.entry.place() != e.place() || self.seen == Seen::Conflict {
            return;
        }
        let ours = self.installed.as_ref() == Some(e);
        let adopt = initial && self.entry == *e && self.is_allowed(k);
        if managed && (ours || adopt) {
            self.installed = Some(e.clone());
            self.seen = Seen::Owned;
            k.trace(e, "seen");
        } else {
            self.installed = None;
            self.seen = Seen::Conflict;
            k.trace(e, "in use");
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Seen {
    Missing,
    Owned,
    Conflict,
}

/// Where the entry for an address leads to. There are few such places in comparison with
/// the number of addresses, so these share them.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
struct Target {
    port: u32,
    tunnel: Option<Tunnel>,
}

/// What is in the kernel for an address.
#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Missing,
    Installed,
    /// An older entry, kept by [`Addresses::others`].
    Other,
}

/// Small form of [`Slot`] for an address, which has one user.
struct Stored {
    target: Rc<Target>,
    needs_vlan: bool,
    state: State,
    seen: Seen,
}

/// Address, VLAN and the database: that of the bridge or of the tunnel device.
type Location = (MacAddr, u16, bool);

/// Wanted entries for addresses.
#[derive(Default)]
struct Addresses {
    /// Entries in both databases, as they are mostly together.
    list: HashMap<(MacAddr, u16), [Option<Stored>; 2]>,
    others: HashMap<Location, Entry>,
    targets: HashSet<Rc<Target>>,
    /// Unused targets are removed when there are so many of them.
    max_targets: usize,
}

fn to_slot(others: &mut HashMap<Location, Entry>, p: Location, s: &Stored) -> Slot {
    let entry = Entry { mac: p.0, vid: p.1, port: s.target.port, tunnel: s.target.tunnel };
    let installed = match s.state {
        State::Missing => None,
        State::Installed => Some(entry.clone()),
        State::Other => others.remove(&p),
    };
    Slot { entry, users: 1, waiting: s.needs_vlan.into(), installed, seen: s.seen }
}
/// Store the state of a slot whose target has not changed.
fn from_slot(others: &mut HashMap<Location, Entry>, p: Location, s: &mut Stored, slot: Slot) {
    s.seen = slot.seen;
    s.state = match slot.installed {
        None => State::Missing,
        Some(e) if e == slot.entry => State::Installed,
        Some(e) => {
            others.insert(p, e);
            State::Other
        }
    };
}

impl Addresses {
    fn get(&self, p: Location) -> Option<&Stored> {
        self.list.get(&(p.0, p.1))?[usize::from(p.2)].as_ref()
    }
    /// Note that a scan has found the right entry, which is usual. Returns `false` when
    /// it is not so simple.
    fn confirm(&mut self, k: &dyn Kernel, e: &Entry) -> bool {
        let pair = self.list.get_mut(&(e.mac, e.vid));
        let Some(s) = pair.and_then(|p| p[usize::from(e.tunnel.is_some())].as_mut()) else { return false };
        let is_right = s.seen == Seen::Missing
            && s.state == State::Installed
            && (s.target.port, s.target.tunnel) == (e.port, e.tunnel)
            && (!s.needs_vlan || k.has_vlan(e.port, e.vid));
        if is_right {
            s.seen = Seen::Owned;
        }
        is_right
    }
    /// Work with the slot of an address, `None` when nothing is wanted there.
    fn with<R>(&mut self, p: Location, f: impl FnOnce(&mut Slot) -> R) -> Option<R> {
        let s = self.list.get_mut(&(p.0, p.1))?[usize::from(p.2)].as_mut()?;
        let mut slot = to_slot(&mut self.others, p, s);
        let r = f(&mut slot);
        from_slot(&mut self.others, p, s, slot);
        Some(r)
    }
    fn for_all(&mut self, mut f: impl FnMut(&mut Slot, bool)) {
        for ((mac, vid), pair) in &mut self.list {
            let conflict = pair.iter().flatten().any(|s| s.seen == Seen::Conflict);
            for (is_tunnel, s) in [false, true].into_iter().zip(pair) {
                let Some(s) = s else { continue };
                let p = (*mac, *vid, is_tunnel);
                let mut slot = to_slot(&mut self.others, p, s);
                f(&mut slot, conflict);
                from_slot(&mut self.others, p, s, slot);
            }
        }
    }
    fn target(&mut self, t: Target) -> Rc<Target> {
        if let Some(t) = self.targets.get(&t) {
            return t.clone();
        }
        if self.targets.len() >= self.max_targets {
            self.targets.retain(|t| Rc::strong_count(t) > 1);
            self.max_targets = self.targets.len() * 2 + 64;
        }
        let t = Rc::new(t);
        self.targets.insert(t.clone());
        t
    }
    /// Set the wanted entry. What is in the kernel does not change yet.
    fn set(&mut self, p: Location, w: Wanted) {
        let target = self.target(Target { port: w.entry.port, tunnel: w.entry.tunnel });
        let needs_vlan = w.needs_vlan;
        let slot = &mut self.list.entry((p.0, p.1)).or_default()[usize::from(p.2)];
        let Some(s) = slot else {
            *slot = Some(Stored { target, needs_vlan, state: State::Missing, seen: Seen::Missing });
            return;
        };
        if s.target != target {
            let mut changed = to_slot(&mut self.others, p, s);
            changed.entry = w.entry;
            s.target = target;
            from_slot(&mut self.others, p, s, changed);
        }
        s.needs_vlan = needs_vlan;
    }
    fn remove(&mut self, p: Location) -> Option<Slot> {
        let pair = self.list.get_mut(&(p.0, p.1))?;
        let s = pair[usize::from(p.2)].take()?;
        if pair.iter().all(Option::is_none) {
            self.list.remove(&(p.0, p.1));
            if self.list.is_empty() {
                self.list = HashMap::new();
            }
        }
        Some(to_slot(&mut self.others, p, &s))
    }
}

#[derive(Default)]
pub struct Database {
    addresses: Addresses,
    /// Destinations of flooded frames.
    slots: HashMap<Entry, Slot>,
    /// What is wanted by routes to destinations of flooded frames, by VLAN and source.
    floods: HashMap<(u16, u32), Wanted>,
    /// VLANs of wanted entries of tunnel devices by their places, during a scan.
    vlans: HashMap<(u32, u32), Vec<u16>>,
    /// The first scan was done. Nothing is changed in the kernel before.
    pub synced: bool,
}

impl Database {
    /// Program a remote address from the tunnel out. A bridge entry pointing
    /// at a tunnel controlled by somebody else could forward to the wrong peer.
    pub fn set_route(
        &mut self,
        k: &mut dyn Kernel,
        mac: MacAddr,
        vid: u16,
        bridge: Option<Wanted>,
        tunnel: Option<Wanted>,
    ) {
        if tunnel.is_none() {
            self.set(k, mac, vid, false, bridge);
            return self.set(k, mac, vid, true, None);
        }
        let unavailable = |s: &Stored| s.state != State::Installed;
        self.set(k, mac, vid, true, tunnel);
        if self.synced && self.addresses.get((mac, vid, true)).is_some_and(unavailable) {
            if let Some(bridge) = bridge {
                self.addresses.set((mac, vid, false), bridge);
                self.addresses.with((mac, vid, false), |s| s.remove(k));
            }
            return;
        }
        self.set(k, mac, vid, false, bridge);
        if self.synced && self.addresses.get((mac, vid, false)).is_some_and(unavailable) {
            self.addresses.with((mac, vid, true), |s| s.remove(k));
        }
    }

    /// Set the entry for an address.
    fn set(&mut self, k: &mut dyn Kernel, mac: MacAddr, vid: u16, is_tunnel: bool, new: Option<Wanted>) {
        let p = (mac, vid, is_tunnel);
        let Some(new) = new else {
            if let Some(slot) = self.addresses.remove(p).filter(|_| self.synced) {
                slot.withdraw(k);
            }
            return;
        };
        self.addresses.set(p, new);
        if self.synced {
            self.addresses.with(p, |s| s.update(k));
        }
    }

    /// Set the destination of flooded frames given by a route from the source.
    pub fn set_flood(&mut self, k: &mut dyn Kernel, vid: u16, source: u32, new: Option<Wanted>) {
        let old = match &new {
            Some(w) => self.floods.insert((vid, source), w.clone()),
            None => self.floods.remove(&(vid, source)),
        };
        if old == new {
            return;
        }
        // The new destination goes first, so that there is always one.
        if let Some(Wanted { entry, needs_vlan }) = new {
            let slot = self.slots.entry(entry.clone()).or_insert_with(|| Slot {
                entry,
                users: 0,
                waiting: 0,
                installed: None,
                seen: Seen::Missing,
            });
            slot.users += 1;
            slot.waiting += u32::from(needs_vlan);
            if self.synced {
                slot.update(k);
            }
        }
        let Some(old) = old else { return };
        let Some(slot) = self.slots.get_mut(&old.entry) else { return };
        slot.users -= 1;
        slot.waiting -= u32::from(old.needs_vlan);
        if slot.users == 0 {
            if let Some(slot) = self.slots.remove(&old.entry).filter(|_| self.synced) {
                slot.withdraw(k);
            }
        } else if slot.installed.is_some() {
            slot.update(k);
        }
    }

    /// The kernel has refused an entry, so `old` is still there. Something else may be wanted
    /// meanwhile. The next scan tries it again.
    pub fn refused(&mut self, k: &mut dyn Kernel, e: &Entry, old: Option<Entry>) {
        let correct = |s: &mut Slot| {
            if s.installed.as_ref() == Some(e) {
                s.installed = old.clone();
            }
        };
        if self.with_slot(&e.key(), correct).is_none() {
            if let Some(old) = old {
                k.send(FdbOp::Delete, &old, None);
            }
        }
    }

    /// Work with the slot of a key, `None` when nothing is wanted there.
    fn with_slot<R>(&mut self, key: &Key, f: impl FnOnce(&mut Slot) -> R) -> Option<R> {
        match key {
            Key::Bridge(mac, vid) => self.addresses.with((*mac, *vid, false), f),
            Key::Tunnel(mac, vid) => self.addresses.with((*mac, *vid, true), f),
            Key::Flood(e) => self.slots.get_mut(e).map(f),
        }
    }

    /// Return the destination port when the tagged entry could conflict
    /// with an untagged write. Most copies are of an installed master.
    pub fn copy_target(&self, f: &Fdb) -> Option<u32> {
        let s = self.addresses.get((f.mac, 0, false))?;
        let ours = f.kind == FdbKind::External && s.state == State::Installed && s.target.port == f.ifindex;
        (!ours).then_some(s.target.port)
    }

    /// A return to the port may have installed this copy again.
    pub fn uses_copy(&mut self, e: &Entry) -> bool {
        self.addresses.with((e.mac, 0, false), |s| {
            s.seen == Seen::Owned && s.installed.as_ref().is_some_and(|master| master.port == e.port)
        }) == Some(true)
    }

    /// A master write without a VLAN also replaces entries on the port's
    /// VLANs. Only the copies of a known master can move with it.
    pub fn check_copy(&mut self, mac: MacAddr, port: u32, kind: FdbKind) {
        self.addresses.with((mac, 0, false), |s| {
            let same_port = s.installed.as_ref().is_some_and(|e| e.port == port);
            if same_port && kind == FdbKind::External {
                return;
            }
            // An already correct master needs no write. Deleting it later
            // cannot remove a VLAN entry on another port.
            if !same_port && s.seen == Seen::Owned && s.installed.as_ref() == Some(&s.entry) {
                return;
            }
            if s.seen == Seen::Missing || same_port {
                s.installed = None;
            }
            s.seen = Seen::Conflict;
        });
    }

    /// Begin a scan, or begin again.
    pub fn scan_begin(&mut self) {
        self.vlans.clear();
        let mut add = |vid: u16, port: u32, t: &Option<Tunnel>| {
            let Some(t) = t else { return };
            let list = self.vlans.entry((port, t.src_vni)).or_default();
            if !list.contains(&vid) {
                list.push(vid);
            }
        };
        for ((_, vid), pair) in &mut self.addresses.list {
            for s in pair.iter_mut().flatten() {
                s.seen = Seen::Missing;
                add(*vid, s.target.port, &s.target.tunnel);
            }
        }
        for s in self.slots.values_mut() {
            s.seen = Seen::Missing;
            add(s.entry.vid, s.entry.port, &s.entry.tunnel);
        }
    }
    /// VLAN for which a route wants an entry of a tunnel device. The kernel does not tell
    /// that, as the device knows network identifiers only.
    pub fn vlan_of(&self, e: &Entry) -> Option<u16> {
        let vlans = self.vlans.get(&e.place()?)?.iter().copied();
        vlans.into_iter().find(|vid| match e.is_flood() {
            true => self.slots.contains_key(&Entry { vid: *vid, ..e.clone() }),
            false => self.addresses.get((e.mac, *vid, true)).is_some(),
        })
    }
    /// Match the physical location, including the source VNI. Managed entries
    /// still have to match the exact target before they can be adopted.
    pub fn scan(&mut self, k: &mut dyn Kernel, e: &Entry, managed: bool, withdrawn: bool) {
        if managed && self.addresses.confirm(k, e) {
            return k.trace(e, "seen");
        }
        let initial = !self.synced;
        let mut remove = managed && withdrawn;
        self.with_slot(&e.key(), |s| {
            // The route may have returned or moved while the delete was pending.
            if remove && s.entry.place() == e.place() {
                if s.seen != Seen::Conflict {
                    s.installed = Some(e.clone());
                }
                remove = false;
            }
            s.found(k, e, managed, initial);
        });
        if remove {
            k.send(FdbOp::Delete, e, None);
        }
    }

    pub fn scan_end(&mut self, k: &mut dyn Kernel) {
        self.vlans = HashMap::new();
        let mut check = |s: &mut Slot, conflict| {
            match s.seen {
                Seen::Conflict => return,
                Seen::Missing => s.installed = None,
                Seen::Owned => {}
            }
            if conflict {
                s.remove(k);
            } else {
                s.update(k);
            }
        };
        self.addresses.for_all(&mut check);
        self.slots.values_mut().for_each(|s| check(s, false));
        self.synced = true;
    }

    /// Remove everything from the kernel.
    pub fn flush(&mut self, k: &mut dyn Kernel) {
        self.addresses.for_all(|s, _| s.remove(k));
        self.slots.values_mut().for_each(|s| s.remove(k));
        self.clear();
    }
    /// Forget everything; the next scan starts from the beginning.
    pub fn clear(&mut self) {
        *self = Database::default();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// Behaves as Linux does.
    #[derive(Default)]
    struct Fake {
        /// Address, VLAN, port, tunnel.
        entries: Vec<Entry>,
        vlans: BTreeSet<(u32, u16)>,
        log: Vec<String>,
        /// The next change fails, at once or later.
        broken: Option<When>,
        refused: Option<(Entry, Option<Entry>)>,
    }
    #[derive(PartialEq)]
    enum When {
        Now,
        Later,
    }
    impl Fake {
        fn find(&self, e: &Entry) -> Option<usize> {
            self.entries.iter().position(|x| match e.is_flood() {
                true => x == e,
                false => x.mac == e.mac && x.place() == e.place() && (x.tunnel.is_some() || x.vid == e.vid),
            })
        }
        fn log(&mut self) -> Vec<String> {
            std::mem::take(&mut self.log)
        }
        fn show(&self) -> Vec<String> {
            let mut v: Vec<String> = self.entries.iter().map(show).collect();
            v.sort();
            v
        }
    }
    fn show(e: &Entry) -> String {
        let tunnel = e.tunnel.map(|t| format!(" {} {}/{}", t.dst.unwrap(), t.src_vni, t.vni));
        format!("{}@{} p{}{}", e.mac.0[5], e.vid, e.port, tunnel.unwrap_or_default())
    }
    impl Kernel for Fake {
        fn send(&mut self, op: FdbOp, e: &Entry, old: Option<&Entry>) -> bool {
            if let Some(when) = self.broken.take_if(|_| op != FdbOp::Delete) {
                self.refused = (when == When::Later).then(|| (e.clone(), old.cloned()));
                return self.refused.is_some();
            }
            let pos = self.find(e);
            match (op, pos) {
                (FdbOp::Delete, Some(i)) if self.entries[i].port == e.port => {
                    self.entries.remove(i);
                }
                (FdbOp::Delete, _) => {}
                (FdbOp::Replace, Some(i)) => self.entries[i] = e.clone(),
                (FdbOp::Add | FdbOp::Append, Some(_)) => panic!("{e:?} is already there"),
                (_, None) => self.entries.push(e.clone()),
            }
            true
        }
        fn has_vlan(&self, port: u32, vid: u16) -> bool {
            self.vlans.contains(&(port, vid))
        }
        fn trace(&mut self, e: &Entry, what: &str) {
            self.log.push(format!("{} {what}", show(e)));
        }
        fn trace_ignored(&mut self, e: &Entry, what: &str) {
            self.log.push(format!("{} {what} ignored", show(e)));
        }
    }

    fn entry(mac: u8, port: u32, dst: Option<u8>) -> Entry {
        let tunnel =
            dst.map(|d| Tunnel { dst: IpAddr::parse(&format!("192.0.2.{d}")), vni: 100, src_vni: 7 });
        Entry { mac: MacAddr([0, 0, 0, 0, 0, mac]), vid: 10, port, tunnel }
    }
    fn wanted(entry: Entry, needs_vlan: bool) -> Option<Wanted> {
        Some(Wanted { entry, needs_vlan })
    }
    fn set(db: &mut Database, k: &mut Fake, e: Entry, needs_vlan: bool) {
        db.set(k, e.mac, e.vid, e.tunnel.is_some(), wanted(e, needs_vlan));
    }
    fn unset(db: &mut Database, k: &mut Fake, e: Entry) {
        db.set(k, e.mac, e.vid, e.tunnel.is_some(), None);
    }
    fn scan(db: &mut Database, k: &mut Fake) {
        db.scan_begin();
        for e in k.entries.clone() {
            db.scan(k, &e, true, false);
        }
        db.scan_end(k);
    }

    #[test]
    fn addresses() {
        let (mut db, mut k) = (Database::default(), Fake::default());
        set(&mut db, &mut k, entry(1, 4, None), false);
        assert_eq!(k.log(), [""; 0], "nothing is done before the first scan");
        scan(&mut db, &mut k);
        assert_eq!(k.log(), ["1@10 p4 installing"]);
        scan(&mut db, &mut k);
        assert_eq!(k.log(), ["1@10 p4 seen"]);
        // To another port, and the same again.
        set(&mut db, &mut k, entry(1, 5, None), false);
        set(&mut db, &mut k, entry(1, 5, None), false);
        set(&mut db, &mut k, entry(1, 5, Some(1)), false);
        assert_eq!(k.log(), ["1@10 p5 updating", "1@10 p5 192.0.2.1 7/100 installing"]);
        assert_eq!(k.show(), ["1@10 p5", "1@10 p5 192.0.2.1 7/100"]);
        // Replaced in one place, moved to another device.
        set(&mut db, &mut k, entry(1, 5, Some(2)), false);
        set(&mut db, &mut k, entry(1, 6, Some(2)), false);
        assert_eq!(k.show(), ["1@10 p5", "1@10 p6 192.0.2.2 7/100"]);
        k.log();
        unset(&mut db, &mut k, entry(1, 5, None));
        db.flush(&mut k);
        assert_eq!(k.log(), ["1@10 p5 deleting", "1@10 p6 192.0.2.2 7/100 deleting"]);
        assert_eq!(k.show(), [""; 0]);
        assert!(!db.synced);
    }

    #[test]
    fn preserve_other_tunnel_destinations_until_the_key_is_free() {
        let (mut db, mut k) = (Database::default(), Fake::default());
        set(&mut db, &mut k, entry(1, 5, Some(1)), false);
        scan(&mut db, &mut k);
        k.entries[0].tunnel.as_mut().unwrap().vni = 5;
        k.entries.push(entry(1, 6, Some(1)));
        scan(&mut db, &mut k);
        assert_eq!(k.show(), ["1@10 p5 192.0.2.1 7/5", "1@10 p6 192.0.2.1 7/100"]);
        k.entries.remove(0);
        scan(&mut db, &mut k);
        assert_eq!(k.show(), ["1@10 p5 192.0.2.1 7/100", "1@10 p6 192.0.2.1 7/100"]);
        db.flush(&mut k);
        assert_eq!(k.show(), ["1@10 p6 192.0.2.1 7/100"]);
    }

    #[test]
    fn failures_are_tried_again() {
        let (mut db, mut k) = (Database::default(), Fake::default());
        scan(&mut db, &mut k);
        k.broken = Some(When::Now);
        set(&mut db, &mut k, entry(1, 5, Some(1)), false);
        assert_eq!(k.show(), [""; 0]);
        scan(&mut db, &mut k);
        assert_eq!(k.show(), ["1@10 p5 192.0.2.1 7/100"]);
        k.broken = Some(When::Now);
        set(&mut db, &mut k, entry(1, 5, Some(2)), false);
        assert_eq!(k.show(), ["1@10 p5 192.0.2.1 7/100"]);
        // The old entry is removed although the new one was not installed.
        k.log();
        unset(&mut db, &mut k, entry(1, 5, Some(2)));
        assert_eq!(k.log(), ["1@10 p5 192.0.2.1 7/100 deleting"]);
        assert_eq!(k.show(), [""; 0]);
    }

    /// The failure is known after some other changes.
    #[test]
    fn late_failures() {
        let first = || {
            let (mut db, mut k) = (Database::default(), Fake::default());
            scan(&mut db, &mut k);
            set(&mut db, &mut k, entry(1, 5, Some(1)), false);
            k.broken = Some(When::Later);
            set(&mut db, &mut k, entry(1, 5, Some(2)), false);
            let refused = k.refused.take().unwrap();
            assert_eq!(k.show(), ["1@10 p5 192.0.2.1 7/100"]);
            (db, k, refused)
        };
        // Nothing has changed, the old entry is removed.
        let (mut db, mut k, (e, old)) = first();
        db.refused(&mut k, &e, old);
        unset(&mut db, &mut k, entry(1, 5, Some(2)));
        assert_eq!(k.show(), [""; 0]);
        // The entry was not wanted any more, so another one was removed.
        let (mut db, mut k, (e, old)) = first();
        unset(&mut db, &mut k, entry(1, 5, Some(2)));
        k.entries.push(entry(1, 5, Some(1)));
        db.refused(&mut k, &e, old);
        assert_eq!(k.show(), [""; 0]);
        // Another one has replaced it meanwhile.
        let (mut db, mut k, (e, old)) = first();
        set(&mut db, &mut k, entry(1, 5, Some(3)), false);
        db.refused(&mut k, &e, old);
        assert_eq!(k.show(), ["1@10 p5 192.0.2.3 7/100"]);
        k.log();
        set(&mut db, &mut k, entry(1, 5, Some(3)), false);
        assert_eq!(k.log(), [""; 0]);
        // A new one, which is not there and is wanted again.
        let (mut db, mut k) = (Database::default(), Fake::default());
        scan(&mut db, &mut k);
        k.broken = Some(When::Later);
        db.set_flood(&mut k, 10, 1, wanted(entry(0, 5, Some(1)), false));
        let (e, old) = k.refused.take().unwrap();
        db.refused(&mut k, &e, old);
        scan(&mut db, &mut k);
        assert_eq!(k.show(), ["0@10 p5 192.0.2.1 7/100"]);
    }

    #[test]
    fn flooding() {
        let (mut db, mut k) = (Database::default(), Fake::default());
        scan(&mut db, &mut k);
        let to = |d| entry(0, 5, Some(d));
        db.set_flood(&mut k, 10, 1, wanted(to(1), false));
        db.set_flood(&mut k, 10, 2, wanted(to(1), false));
        db.set_flood(&mut k, 10, 3, wanted(to(3), false));
        assert_eq!(k.show(), ["0@10 p5 192.0.2.1 7/100", "0@10 p5 192.0.2.3 7/100"]);
        // The entry is there as long as one route wants it.
        db.set_flood(&mut k, 10, 1, None);
        assert_eq!(k.show(), ["0@10 p5 192.0.2.1 7/100", "0@10 p5 192.0.2.3 7/100"]);
        k.log();
        db.set_flood(&mut k, 10, 2, wanted(to(2), false));
        assert_eq!(k.log(), ["0@10 p5 192.0.2.2 7/100 installing", "0@10 p5 192.0.2.1 7/100 deleting"]);
        scan(&mut db, &mut k);
        assert!(k.log().iter().all(|l| l.ends_with(" seen")));
        db.set_flood(&mut k, 10, 2, None);
        db.set_flood(&mut k, 10, 3, None);
        assert_eq!(k.show(), [""; 0]);
    }

    #[test]
    fn entries_wait_for_vlans() {
        let (mut db, mut k) = (Database::default(), Fake::default());
        scan(&mut db, &mut k);
        set(&mut db, &mut k, entry(1, 5, None), true);
        unset(&mut db, &mut k, entry(1, 5, None));
        assert_eq!(k.log(), ["1@10 p5 update ignored", "1@10 p5 withdraw ignored"]);
        set(&mut db, &mut k, entry(1, 5, None), true);
        db.set_flood(&mut k, 10, 1, wanted(entry(0, 5, Some(1)), true));
        scan(&mut db, &mut k);
        assert_eq!(k.show(), [""; 0]);
        k.vlans.insert((5, 10));
        scan(&mut db, &mut k);
        assert_eq!(k.show(), ["0@10 p5 192.0.2.1 7/100", "1@10 p5"]);
        // One of two routes does not need the VLAN.
        db.set_flood(&mut k, 10, 2, wanted(entry(0, 5, Some(1)), false));
        k.vlans.clear();
        scan(&mut db, &mut k);
        assert_eq!(k.show(), ["0@10 p5 192.0.2.1 7/100"]);
        db.set_flood(&mut k, 10, 2, None);
        assert_eq!(k.show(), [""; 0]);
    }
}
