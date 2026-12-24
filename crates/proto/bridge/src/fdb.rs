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
use std::collections::HashMap;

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
pub enum Key {
    Bridge(MacAddr, u16),
    Tunnel(MacAddr, u16),
    Flood(Entry),
}

/// Access to the kernel.
pub trait Kernel {
    /// Returns `false` for a failure, which was already logged.
    fn send(&mut self, op: FdbOp, e: &Entry) -> bool;
    /// Is the VLAN configured on the port as requested by its owner?
    fn has_vlan(&self, port: u32, vid: u16) -> bool;
    fn trace(&mut self, e: &Entry, what: &str);
    /// The entry waits for its VLAN.
    fn trace_ignored(&mut self, e: &Entry, what: &str);
}

struct Slot {
    entry: Entry,
    /// Routes which want the entry; there may be more only for flooding.
    users: u32,
    /// Those of them which need the VLAN.
    waiting: u32,
    installed: Option<Entry>,
    seen: bool,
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
                k.send(FdbOp::Delete, old);
                FdbOp::Add
            }
            None => FdbOp::Add,
        };
        self.installed = match k.send(op, &self.entry) {
            true => Some(self.entry.clone()),
            false => old.filter(|_| op == FdbOp::Replace),
        };
    }
    fn remove(&mut self, k: &mut dyn Kernel) {
        if let Some(old) = self.installed.take() {
            k.trace(&old, "deleting");
            k.send(FdbOp::Delete, &old);
        }
    }
    fn withdraw(mut self, k: &mut dyn Kernel) {
        if self.installed.is_none() && !self.is_allowed(k) {
            k.trace_ignored(&self.entry, "withdraw");
        }
        self.remove(k);
    }
}

#[derive(Default)]
pub struct Database {
    slots: HashMap<Key, Slot>,
    /// What is wanted by routes to destinations of flooded frames, by VLAN and source.
    floods: HashMap<(u16, u32), Wanted>,
    /// VLANs of wanted entries of tunnel devices by their places, during a scan.
    vlans: HashMap<(u32, u32), Vec<u16>>,
    /// The first scan was done. Nothing is changed in the kernel before.
    pub synced: bool,
}

impl Database {
    /// Set the entry for an address.
    pub fn set(&mut self, k: &mut dyn Kernel, key: Key, new: Option<Wanted>) {
        let Some(Wanted { entry, needs_vlan }) = new else {
            if let Some(slot) = self.slots.remove(&key).filter(|_| self.synced) {
                slot.withdraw(k);
            }
            return;
        };
        let slot = self.slots.entry(key).or_insert_with(|| Slot {
            entry: entry.clone(),
            users: 1,
            waiting: 0,
            installed: None,
            seen: false,
        });
        (slot.entry, slot.waiting) = (entry, needs_vlan.into());
        if self.synced {
            slot.update(k);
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
            let slot = self.slots.entry(entry.key()).or_insert_with(|| Slot {
                entry,
                users: 0,
                waiting: 0,
                installed: None,
                seen: false,
            });
            slot.users += 1;
            slot.waiting += u32::from(needs_vlan);
            if self.synced {
                slot.update(k);
            }
        }
        let Some(old) = old else { return };
        let key = old.entry.key();
        let Some(slot) = self.slots.get_mut(&key) else { return };
        slot.users -= 1;
        slot.waiting -= u32::from(old.needs_vlan);
        if slot.users == 0 {
            if let Some(slot) = self.slots.remove(&key).filter(|_| self.synced) {
                slot.withdraw(k);
            }
        } else if slot.installed.is_some() {
            slot.update(k);
        }
    }

    pub fn scan_begin(&mut self) {
        self.vlans.clear();
        for s in self.slots.values_mut() {
            s.seen = false;
            if let Some(place) = s.entry.place() {
                let list = self.vlans.entry(place).or_default();
                if !list.contains(&s.entry.vid) {
                    list.push(s.entry.vid);
                }
            }
        }
    }
    /// VLAN for which a route wants an entry of a tunnel device. The kernel does not tell
    /// that, as the device knows network identifiers only.
    pub fn vlan_of(&self, e: &Entry) -> Option<u16> {
        let vlans = self.vlans.get(&e.place()?)?.iter().copied();
        vlans.into_iter().find(|vid| self.slots.contains_key(&Entry { vid: *vid, ..e.clone() }.key()))
    }
    /// Compare an entry marked as ours with what should be there.
    pub fn scan(&mut self, k: &mut dyn Kernel, e: &Entry) {
        let mut slot = self.slots.get_mut(&e.key());
        let Some(s) = slot.as_mut().filter(|s| s.is_allowed(k) && s.entry.place() == e.place()) else {
            k.trace(e, "deleting");
            k.send(FdbOp::Delete, e);
            if let Some(s) = slot.filter(|s| s.installed.as_ref() == Some(e)) {
                s.installed = None;
            }
            return;
        };
        if std::mem::replace(&mut s.seen, true) {
            k.trace(e, "already seen");
            return;
        }
        s.installed = Some(e.clone());
        if s.entry == *e {
            k.trace(e, "seen");
        } else {
            k.trace(&s.entry, "updating");
            s.install(k);
        }
    }
    /// Install what was not found by the scan.
    pub fn scan_end(&mut self, k: &mut dyn Kernel) {
        self.vlans = HashMap::new();
        for s in self.slots.values_mut().filter(|s| !s.seen) {
            s.installed = None;
            if s.is_allowed(k) {
                k.trace(&s.entry, "installing");
                s.install(k);
            }
        }
        self.synced = true;
    }

    /// Remove everything from the kernel.
    pub fn flush(&mut self, k: &mut dyn Kernel) {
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
        /// The next change fails.
        broken: bool,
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
        fn send(&mut self, op: FdbOp, e: &Entry) -> bool {
            if op != FdbOp::Delete && std::mem::take(&mut self.broken) {
                return false;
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
        db.set(k, e.key(), wanted(e, needs_vlan));
    }
    fn unset(db: &mut Database, k: &mut Fake, e: Entry) {
        db.set(k, e.key(), None);
    }
    fn scan(db: &mut Database, k: &mut Fake) {
        db.scan_begin();
        for e in k.entries.clone() {
            db.scan(k, &e);
        }
        db.scan_end(k);
    }

    #[test]
    fn addresses() {
        let (mut db, mut k) = (Database::default(), Fake::default());
        set(&mut db, &mut k, entry(1, 4, None), false);
        assert_eq!(k.log(), [""; 0], "nothing is done before the first scan");
        k.entries.push(entry(9, 4, None));
        scan(&mut db, &mut k);
        assert_eq!(k.log(), ["9@10 p4 deleting", "1@10 p4 installing"]);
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
    fn changes_by_others_are_repaired() {
        let (mut db, mut k) = (Database::default(), Fake::default());
        set(&mut db, &mut k, entry(1, 5, Some(1)), false);
        scan(&mut db, &mut k);
        k.log();
        k.entries[0].tunnel.as_mut().unwrap().vni = 5;
        k.entries.push(entry(1, 6, Some(1)));
        scan(&mut db, &mut k);
        assert_eq!(k.log(), ["1@10 p5 192.0.2.1 7/100 updating", "1@10 p6 192.0.2.1 7/100 deleting"]);
        k.entries.clear();
        scan(&mut db, &mut k);
        assert_eq!(k.show(), ["1@10 p5 192.0.2.1 7/100"]);
    }

    #[test]
    fn failures_are_tried_again() {
        let (mut db, mut k) = (Database::default(), Fake::default());
        scan(&mut db, &mut k);
        k.broken = true;
        set(&mut db, &mut k, entry(1, 5, Some(1)), false);
        assert_eq!(k.show(), [""; 0]);
        scan(&mut db, &mut k);
        assert_eq!(k.show(), ["1@10 p5 192.0.2.1 7/100"]);
        k.broken = true;
        set(&mut db, &mut k, entry(1, 5, Some(2)), false);
        assert_eq!(k.show(), ["1@10 p5 192.0.2.1 7/100"]);
        // The old entry is removed although the new one was not installed.
        k.log();
        unset(&mut db, &mut k, entry(1, 5, Some(2)));
        assert_eq!(k.log(), ["1@10 p5 192.0.2.1 7/100 deleting"]);
        assert_eq!(k.show(), [""; 0]);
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
