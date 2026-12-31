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

#[derive(Default)]
struct Snapshot {
    addresses: Vec<Address>,
    tunnels: Vec<Fdb>,
}

impl Snapshot {
    fn collect(&mut self, bridge: &Bridge, event: Option<Event>) {
        match event {
            // The dump hook starts every attempt with None.
            None => {
                self.addresses.clear();
                self.tunnels.clear();
            }
            Some(Event::Fdb { new: true, fdb: f }) if f.master.is_none_or(|m| m == bridge.index()) => {
                if f.own {
                    if f.kind.is_external() {
                        self.tunnels.push(f);
                    }
                } else if bridge.is_vlan_valid(f.vid) {
                    self.addresses.push(Address { mac: f.mac, vid: f.vid, port: f.ifindex, kind: f.kind });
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
        let Some(ch) = self.main.filter(|_| self.ready) else { return };
        trace!(core, self.id, D_EVENTS, "Scanning bridge table");
        let start = Btime::now_mono();
        self.finish_requests(core);
        let mut snapshot = Snapshot::default();
        let complete = dump(core, &mut |_, event| snapshot.collect(self, event));
        let has_vlans = self.config().vlan_filtering;
        if !complete || (has_vlans && !self.read_vlans(core)) {
            self.scan_cost = Btime::now_mono() - start;
            return self.rescan(core);
        }
        if has_vlans {
            self.add_vlans(core);
        }
        self.reconcile(core, ch, snapshot);
        if std::mem::take(&mut self.reloading) {
            core.channel_set_import_pending(ch, false);
        }
        if has_vlans {
            self.remove_vlans(core);
        }
        self.scan_cost = Btime::now_mono() - start;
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
        self.db.scan_begin();
        let mut port = Port::default();
        for a in snapshot.addresses {
            if port.index != a.port {
                port = self.find_port(core, a.port);
            }
            if a.kind.is_external() {
                let entry = Entry { mac: a.mac, vid: a.vid, port: a.port, tunnel: None };
                let (db, mut k) = self.kernel(core);
                db.scan(&mut k, &entry, a.kind == FdbKind::External && port.iface.is_some());
            } else if let Some(i) = &port.iface {
                self.import(core, a.mac, a.vid, a.kind, i);
            }
        }
        let by_vni = self.vlans.by_vni();
        for f in snapshot.tunnels {
            if port.index != f.ifindex {
                port = self.find_port(core, f.ifindex);
            }
            let Some(vni) = port.vni else { continue };
            let mut e = Entry::from_tunnel(&f, vni, 0);
            if self.config().vlan_filtering {
                let mapped = || by_vni.get(&(e.port, f.src_vni.unwrap_or(vni))).copied();
                let Some(vid) = self.db.vlan_of(&e).or_else(mapped) else { continue };
                e.vid = vid;
            }
            let (db, mut k) = self.kernel(core);
            db.scan(&mut k, &e, f.kind == FdbKind::External);
        }
        trace!(core, self.id, D_EVENTS, "Pruning bridge table");
        let (db, mut k) = self.kernel(core);
        k.from_snapshot = true;
        db.scan_end(&mut k);
        core.rt_refresh_end(t, ch);
        if is_first {
            trace!(core, self.id, D_EVENTS, "Synced");
        }
    }
}
