//! Build a snapshot on the synchronous dump socket. Nothing in an interrupted
//! attempt may mark a route fresh, claim an installed entry or cause a write.

use super::*;
use bird_core::sys::netlink::bridge::{dump_fdb, Fdb};

/// The much more numerous bridge entries do not need tunnel metadata.
struct Address {
    mac: MacAddr,
    vid: u16,
    port: u32,
    kind: FdbKind,
}

impl Address {
    fn entry(&self, generation: u64) -> Entry {
        Entry { mac: self.mac, vid: self.vid, port: self.port, generation, tunnel: None }
    }
}

#[derive(Default)]
struct Snapshot {
    addresses: Vec<Address>,
    tunnels: Vec<Fdb>,
    copies: Vec<(Option<(u32, u64)>, Address)>,
}

impl Snapshot {
    // A failed lookup can precede the first evidence of a learned move.
    // Only retain learning ports for MACs with an outstanding withdrawal.
    fn confirm_moves(&self, pending: &mut HashMap<Entry, Withdrawal>) {
        let mut ports: HashMap<_, _> = pending
            .iter()
            .filter(|(e, w)| **w != Withdrawal::Moved && e.is_untagged_master())
            .map(|(e, _)| (e.mac, None))
            .collect();
        if ports.is_empty() {
            return;
        }
        for a in &self.addresses {
            if a.vid == 0 && a.kind == FdbKind::Dynamic {
                if let Some(port) = ports.get_mut(&a.mac) {
                    *port = Some(a.port);
                }
            }
        }
        for (e, w) in pending {
            if *w != Withdrawal::Moved
                && e.is_untagged_master()
                && ports.get(&e.mac).copied().flatten().is_some_and(|port| port != e.port)
            {
                *w = Withdrawal::Moved;
            }
        }
    }

    fn collect(&mut self, bridge: &Bridge, core: &Core, event: Option<Event>) {
        match event {
            // The dump hook starts every attempt with None.
            None => {
                self.addresses.clear();
                self.tunnels.clear();
                self.copies.clear();
            }
            Some(Event::Fdb { new: true, fdb: f }) if f.master.is_none_or(|m| m == bridge.index()) => {
                if f.own {
                    if f.kind.is_external() {
                        self.tunnels.push(f);
                    }
                } else {
                    let address = Address { mac: f.mac, vid: f.vid, port: f.ifindex, kind: f.kind };
                    if bridge.is_vlan_valid(f.vid) {
                        self.addresses.push(address);
                    } else if f.vid != 0 && f.kind.is_external() {
                        let generation =
                            core.if_find_by_index(f.ifindex).map_or(0, |i| i.attachment_generation());
                        let target = bridge.db.copy_target(&f, generation);
                        let pending = &bridge.withdrawals;
                        let key = address.entry(generation);
                        if target.is_some()
                            || pending.contains_key(&key)
                            || pending.contains_key(&Entry { vid: 0, ..key })
                        {
                            self.copies.push((target, address));
                        }
                    }
                }
            }
            Some(_) => {}
        }
    }
}

impl Bridge {
    pub(super) fn rescan(&self, core: &mut Core) {
        let delay = OVERRUN_DELAY.max(Btime(self.scan_cost.0.saturating_mul(SCAN_REST)));
        self.scan_within(core, delay);
    }

    pub(super) fn scan(&mut self, core: &mut Core) {
        let req = dump_fdb(self.index());
        self.scan_with(core, |core, hook| core.krt_dump_again(&req, hook).unwrap_or(false));
    }

    pub(super) fn scan_with(
        &mut self,
        core: &mut Core,
        dump: impl FnOnce(&mut Core, &mut dyn FnMut(&mut Core, Option<Event>)) -> bool,
    ) {
        self.scan_with_readers(core, dump, Self::read_vlans);
    }

    pub(super) fn scan_with_readers(
        &mut self,
        core: &mut Core,
        dump: impl FnOnce(&mut Core, &mut dyn FnMut(&mut Core, Option<Event>)) -> bool,
        read_vlans: impl FnOnce(&mut Self, &mut Core) -> bool,
    ) {
        let Some(ch) = self.main.filter(|_| self.ready) else { return };
        trace!(core, self.id, D_EVENTS, "Scanning bridge table");
        let start = Btime::now_mono();
        self.finish_requests(core);
        let mut snapshot = Snapshot::default();
        let complete_fdb = dump(core, &mut |core, event| snapshot.collect(self, core, event));
        let has_vlans = self.config().vlan_filtering;
        let check_copies = complete_fdb && !snapshot.copies.is_empty();
        let complete_vlans = !(has_vlans || check_copies) || read_vlans(self, core);
        self.membership_read = check_copies.then_some((core.if_generation(), complete_vlans));
        if has_vlans && complete_vlans {
            self.add_vlans(core, complete_fdb);
        }
        if !complete_fdb || !complete_vlans {
            if has_vlans && complete_fdb {
                let (db, mut k) = self.kernel(core);
                k.mode = WriteMode::Snapshot;
                db.repair_local(&mut k, snapshot.addresses.iter().map(|a| (a.mac, a.vid)));
            }
            self.scan_cost = Btime::now_mono() - start;
            return self.rescan(core);
        }
        self.reconcile(core, ch, snapshot);
        if std::mem::take(&mut self.reloading) {
            core.channel_set_import_pending(ch, false);
        }
        let restored = !has_vlans || self.remove_vlans(core);
        self.scan_cost = Btime::now_mono() - start;
        if !restored || !self.withdrawals.is_empty() {
            self.rescan(core);
        }
    }

    /// Recheck one group of occupants in dump order, then free slots whose
    /// deletes were missed. Leave new candidates in place for the next pass.
    fn revisit(&self, core: &mut Core, ch: ChannelId, addresses: &mut Vec<Address>, imports_only: bool) {
        let occupant = |r: &Rte| !imports_only || r.is_imported();
        let mut port = Port::default();
        addresses.retain(|a| {
            if a.kind.is_external() {
                return true;
            }
            let n = NetAddr::Eth { mac: a.mac, vid: a.vid };
            if !learned(core, self.id, ch, &n).is_some_and(occupant) {
                return true;
            }
            if port.index != a.port {
                port = self.find_port(core, a.port);
            }
            if let Some(i) = &port.iface {
                self.import(core, a.mac, a.vid, a.kind, i);
            }
            false
        });
        core.rt_discard_stale(ch, |r, _| occupant(r));
    }

    fn reconcile(&mut self, core: &mut Core, ch: ChannelId, mut snapshot: Snapshot) {
        snapshot.confirm_moves(&mut self.withdrawals);
        let t = core.channels[ch].table;
        core.rt_refresh_begin(t, ch);
        let c = &core.channels[ch];
        let (imports, received) = (c.needs_import_pass(), c.needs_receive_pass());
        if imports {
            self.revisit(core, ch, &mut snapshot.addresses, true);
        }
        if received {
            self.revisit(core, ch, &mut snapshot.addresses, false);
        }
        let is_first = !self.db.synced;
        // Only a complete snapshot can retire a failed withdrawal. Failures
        // during this reconciliation go into the next attempt.
        let mut withdrawals = std::mem::take(&mut self.withdrawals);
        // Keep all outstanding work on a port whose mapping is uncertain,
        // including withdrawals not seen in this dump.
        let failed = &self.vlans.failed_ports;
        if !failed.is_empty() {
            self.withdrawals.extend(withdrawals.extract_if(|e, _| failed.contains_key(&e.port)));
        }
        self.db.scan_begin();
        let mut port = Port::default();
        for a in snapshot.addresses {
            if port.index != a.port {
                port = self.find_port(core, a.port);
            }
            if a.kind.is_external() {
                let entry = a.entry(port.iface.as_ref().map_or(0, |i| i.attachment_generation()));
                let withdrawn = withdrawals.remove(&entry).is_some_and(|w| w != Withdrawal::Moved);
                let (db, mut k) = self.kernel(core);
                k.mode = WriteMode::Snapshot;
                db.scan(&mut k, &entry, a.kind == FdbKind::External && port.iface.is_some(), withdrawn);
            } else if let Some(i) = &port.iface {
                self.import(core, a.mac, a.vid, a.kind, i);
            }
        }
        // An exact initial master may have been adopted above. Never import
        // a VLAN copy or let dump order decide which entries we own.
        let mut old_copies = HashMap::<_, Vec<u16>>::new();
        for (target, a) in snapshot.copies {
            let generation = self.find_port(core, a.port).iface.map_or(0, |i| i.attachment_generation());
            // A failed explicit delete can outlive the untagged route.
            // Recheck it only after the master has been reconciled.
            if a.kind == FdbKind::External && !withdrawals.is_empty() {
                let e = a.entry(generation);
                let pending = withdrawals.contains_key(&e)
                    || withdrawals.get(&Entry { vid: 0, ..e.clone() }) == Some(&Withdrawal::Moved);
                if pending && self.vlans.is_member(a.port, generation, a.vid) && !self.db.uses_copy(&e) {
                    let (_, mut k) = self.kernel(core);
                    k.mode = WriteMode::Snapshot;
                    k.send(FdbOp::Delete, &e, None);
                    continue;
                }
            }
            let Some((target, target_generation)) = target else { continue };
            if self.vlans.is_member(target, target_generation, a.vid) {
                self.db.check_copy(a.mac, a.port, generation, a.kind);
            } else if a.kind == FdbKind::External && self.vlans.is_member(a.port, generation, a.vid) {
                old_copies.entry((a.mac, a.port, generation)).or_default().push(a.vid);
            }
        }
        let by_vni = self.config().vlan_filtering.then(|| self.vlans.by_vni());
        for f in snapshot.tunnels {
            if port.index != f.ifindex {
                port = self.find_port(core, f.ifindex);
            }
            let (Some(vni), Some(i)) = (port.vni, &port.iface) else { continue };
            let generation = i.attachment_generation();
            let mut e = Entry::from_tunnel(&f, vni, generation, 0);
            let withdrawn = withdrawals.remove(&e);
            if let Some(by_vni) = &by_vni {
                let mapped = || by_vni.get(&(e.port, f.src_vni.unwrap_or(vni))).copied();
                let vid = self.db.vlan_of(&e).or_else(mapped).or(withdrawn.map(Withdrawal::vid));
                let Some(vid) = vid else { continue };
                e.vid = vid;
            }
            let (db, mut k) = self.kernel(core);
            k.mode = WriteMode::Snapshot;
            db.scan(&mut k, &e, f.kind == FdbKind::External, withdrawn.is_some());
        }
        trace!(core, self.id, D_EVENTS, "Pruning bridge table");
        let (db, mut k) = self.kernel(core);
        k.mode = WriteMode::Snapshot;
        k.old_copies = old_copies;
        db.scan_end(&mut k);
        core.rt_refresh_end(t, ch);
        if is_first {
            trace!(core, self.id, D_EVENTS, "Synced");
        }
    }
}
