//! VLANs of tunnel ports, which are configured as other protocols request it.
//!
//! A port with a request is *managed*: VLANs nobody has asked for are removed from
//! it. After the last request was withdrawn, all changes are taken back.

use bird_core::prelude::*;
use bird_core::sys::netlink::bridge::{PortVlans, VlanState, VLAN_PVID, VLAN_UNTAGGED};
use std::collections::{BTreeMap, HashMap, HashSet};

#[derive(Default)]
struct Vlan {
    /// Owners and network identifiers. The first request is valid.
    requests: Vec<(ProtoId, u32)>,
    kernel: VlanState,
    /// State before the first change made here.
    original: Option<VlanState>,
}

impl Vlan {
    fn network(&self, device_vni: u32) -> Option<u32> {
        let flags = self.kernel.member?;
        if device_vni == 0 {
            self.kernel.vni
        } else {
            (flags & VLAN_PVID != 0).then_some(device_vni)
        }
    }

    fn wanted(&self, device_vni: u32) -> Option<VlanState> {
        self.requests.first().map(|(_, vni)| match device_vni {
            0 => VlanState { member: Some(0), vni: Some(*vni) },
            // A device with one identifier gets frames without a tag.
            _ => VlanState { member: Some(VLAN_PVID | VLAN_UNTAGGED), vni: None },
        })
    }
}

#[derive(Default)]
struct Port {
    generation: u64,
    /// Network identifier of the device, zero when there may be more of them.
    vni: u32,
    vlans: BTreeMap<u16, Vlan>,
}

impl Port {
    fn is_managed(&self) -> bool {
        self.vlans.values().any(|v| !v.requests.is_empty())
    }
}

#[derive(Default)]
pub struct Vlans {
    ports: BTreeMap<u32, Port>,
    /// A complete VLAN dump can observe detachment ahead of Device.
    pub detached: HashMap<u32, u64>,
    /// A failed read leaves the ledger intact, but cannot authorize a write.
    pub read_complete: bool,
    /// A multi-step write may have changed only part of this port's mapping.
    /// Wait for the next complete read before using it again.
    pub failed_ports: HashMap<u32, u64>,
}

/// Change of a VLAN to be made in the kernel.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Change {
    pub port: u32,
    pub generation: u64,
    pub vid: u16,
    pub old: VlanState,
    pub new: VlanState,
    /// Only a preparation for another change.
    pub is_partial: bool,
}

/// Another protocol has a different request for the same VLAN.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Conflict {
    pub owner: ProtoId,
    pub vni: u32,
}

impl Vlans {
    /// Returns whether something has changed.
    pub fn request(
        &mut self,
        port: u32,
        generation: u64,
        vid: u16,
        owner: ProtoId,
        vni: u32,
    ) -> Result<bool, Conflict> {
        let p = self.ports.entry(port).or_default();
        if p.generation != generation {
            *p = Port { generation, ..Port::default() };
        }
        let list = &mut p.vlans.entry(vid).or_default().requests;
        match list.iter_mut().find(|r| r.0 == owner) {
            Some(r) if r.1 == vni => return Ok(false),
            Some(r) => r.1 = vni,
            None => list.push((owner, vni)),
        }
        match list.first() {
            Some(first) if first.0 != owner && first.1 != vni => {
                Err(Conflict { owner: first.0, vni: first.1 })
            }
            _ => Ok(true),
        }
    }
    /// Withdraw one or all requests of the owner on this attachment.
    pub fn withdraw(&mut self, port: u32, generation: u64, owner: ProtoId, vlan: Option<u16>) -> bool {
        let Some(p) = self.ports.get_mut(&port).filter(|p| p.generation == generation) else { return false };
        let mut is_changed = false;
        for (vid, v) in &mut p.vlans {
            if vlan.is_none_or(|x| x == *vid) {
                let count = v.requests.len();
                v.requests.retain(|r| r.0 != owner);
                is_changed |= v.requests.len() != count;
            }
        }
        is_changed
    }

    pub fn withdraw_all(&mut self) {
        self.ports.values_mut().flat_map(|p| p.vlans.values_mut()).for_each(|v| v.requests.clear());
    }

    /// A port may have no VLANs. Only a change of attachment invalidates
    /// its requests and the original values we still owe it.
    pub fn scanned(&mut self, ports: Vec<PortVlans>, identify: impl Fn(u32) -> Option<(u64, u32)>) {
        self.read_complete = true;
        self.failed_ports.clear();
        self.ports.retain(|i, port| {
            let Some((generation, vni)) = identify(*i) else { return false };
            if port.generation != generation {
                return false;
            }
            port.vni = vni;
            port.vlans.values_mut().for_each(|v| v.kernel = VlanState::default());
            true
        });
        for p in ports {
            let Some((generation, vni)) = identify(p.ifindex) else { continue };
            let port =
                self.ports.entry(p.ifindex).or_insert_with(|| Port { generation, vni, ..Port::default() });
            for v in p.vlans {
                let flags = v.flags & (VLAN_PVID | VLAN_UNTAGGED);
                port.vlans.entry(v.vid).or_default().kernel.member = Some(flags);
            }
            for t in p.tunnels {
                port.vlans.entry(t.vid).or_default().kernel.vni = Some(t.vni);
            }
        }
        for port in self.ports.values_mut() {
            let managed = port.is_managed();
            port.vlans.retain(|_, v| {
                // A failed reply may still have left the requested state.
                if !managed && v.original == Some(v.kernel) {
                    v.original = None;
                }
                v.kernel != VlanState::default() || !v.requests.is_empty() || v.original.is_some()
            });
        }
        self.ports.retain(|_, p| !p.vlans.is_empty());
    }

    /// Without a complete FDB, only fill empty slots. Do not move an identifier,
    /// replace a PVID, or decide a conflict between requests in this pass.
    pub fn repairs(&self) -> Vec<Change> {
        let mut changes = vec![];
        for (&port, p) in self.ports.iter().filter(|(_, p)| p.vni == 0 && p.is_managed()) {
            let mut busy: HashSet<_> = p.vlans.values().filter_map(|v| v.kernel.vni).collect();
            let mut wanted = HashSet::new();
            for v in p.vlans.values() {
                for &(_, id) in &v.requests {
                    if !wanted.insert(id) {
                        busy.insert(id);
                    }
                }
            }
            for (&vid, v) in &p.vlans {
                let old = v.kernel;
                if old.vni.is_some() || old.member.unwrap_or(0) != 0 || v.requests.len() != 1 {
                    continue;
                }
                let Some(new) = v.wanted(0).filter(|s| s.vni.is_some_and(|id| !busy.contains(&id))) else {
                    continue;
                };
                changes.push(Change { port, generation: p.generation, vid, old, new, is_partial: false });
            }
        }
        changes
    }

    /// Changes of requested VLANs. A network identifier may belong to one VLAN only,
    /// so it is taken from the previous one first.
    pub fn additions(&self) -> Vec<Change> {
        let (mut first, mut second) = (vec![], vec![]);
        for (port, p) in self.ports.iter().filter(|(_, p)| p.is_managed()) {
            let wanted = |v: &Vlan| v.wanted(p.vni).filter(|w| *w != v.kernel);
            let taken: HashSet<u32> = p.vlans.values().filter_map(|v| wanted(v)?.vni).collect();
            for (vid, v) in &p.vlans {
                let mut old = v.kernel;
                let new = wanted(v);
                let (port, vid) = (*port, *vid);
                if new.map_or(old.vni.is_some_and(|x| taken.contains(&x)), |n| {
                    n.vni != old.vni && old.vni.is_some()
                }) {
                    let free = VlanState { vni: None, ..old };
                    first.push(Change {
                        port,
                        generation: p.generation,
                        vid,
                        old,
                        new: free,
                        is_partial: true,
                    });
                    old = free;
                }
                if let Some(new) = new {
                    second.push(Change { port, generation: p.generation, vid, old, new, is_partial: false });
                }
            }
        }
        first.extend(second);
        first
    }
    /// Changes for VLANs which are not requested.
    pub fn removals(&self) -> Vec<Change> {
        let (mut first, mut second) = (vec![], vec![]);
        for (&port, p) in &self.ports {
            let is_managed = p.is_managed();
            let mut taken = HashSet::new();
            if !is_managed {
                taken.extend(p.vlans.values().filter_map(|v| v.original?.vni));
            }
            for (&vid, v) in p.vlans.iter().filter(|(_, v)| v.requests.is_empty()) {
                let new = if is_managed { VlanState::default() } else { v.original.unwrap_or(v.kernel) };
                let mut old = v.kernel;
                let generation = p.generation;
                // Restoring a permutation needs the same free slots as installing it.
                // Only release identifiers on VLANs we changed.
                if new.vni != old.vni && old.vni.is_some_and(|id| taken.contains(&id)) {
                    let free = VlanState { vni: None, ..old };
                    first.push(Change { port, generation, vid, old, new: free, is_partial: free != new });
                    old = free;
                }
                if new != old {
                    second.push(Change { port, generation, vid, old, new, is_partial: false });
                }
            }
        }
        first.extend(second);
        first
    }
    /// A change was made. After a failure, the state is not known until it is read.
    pub fn done(&mut self, c: &Change, is_ok: bool) {
        let Some(port) = self.ports.get_mut(&c.port).filter(|p| p.generation == c.generation) else { return };
        let is_managed = port.is_managed();
        let Some(v) = port.vlans.get_mut(&c.vid) else { return };
        if is_ok {
            v.kernel = c.new;
        } else {
            self.failed_ports.insert(c.port, c.generation);
        }
        if is_managed {
            v.original.get_or_insert(c.old);
        } else if is_ok && !c.is_partial {
            v.original = None;
        }
    }

    pub fn is_port(&self, i: &Iface, bridge: u32) -> bool {
        bridge != 0
            && i.master_index.get() == bridge
            && self.detached.get(&i.index.get()).is_none_or(|g| *g != i.attachment_generation())
    }

    pub fn is_confirmed(&self, port: u32) -> bool {
        self.read_complete && !self.failed_ports.contains_key(&port)
    }

    /// Actual memberships, including those not requested by EVPN.
    pub fn members(
        &self,
        port: u32,
        generation: u64,
        limit: usize,
    ) -> Option<impl Iterator<Item = u16> + '_> {
        if !self.is_confirmed(port) || self.detached.get(&port) == Some(&generation) {
            return None;
        }
        let port = self.ports.get(&port);
        if port.is_some_and(|p| p.generation != generation || p.vlans.len() > limit) {
            return None;
        }
        Some(
            port.into_iter()
                .flat_map(|p| p.vlans.iter().filter_map(|(vid, v)| v.kernel.member.map(|_| *vid))),
        )
    }
    pub fn is_member(&self, port: u32, generation: u64, vid: u16) -> bool {
        self.ports
            .get(&port)
            .filter(|p| p.generation == generation)
            .and_then(|p| p.vlans.get(&vid))
            .is_some_and(|v| v.kernel.member.is_some())
    }

    /// A withdrawn request may still own a destination on its old mapping.
    pub fn mapped(&self, port: u32, generation: u64, vid: u16, src_vni: u32) -> bool {
        let Some(p) = self.ports.get(&port).filter(|p| p.generation == generation) else { return false };
        self.is_confirmed(port) && p.vlans.get(&vid).is_some_and(|v| v.network(p.vni) == Some(src_vni))
    }

    /// The VLAN is configured as requested.
    pub fn is_active(&self, port: u32, generation: u64, vid: u16, src_vni: Option<u32>) -> bool {
        if !self.is_confirmed(port) {
            return false;
        }
        let Some(p) = self.ports.get(&port).filter(|p| p.generation == generation) else { return false };
        p.vlans.get(&vid).is_some_and(|v| {
            v.wanted(p.vni) == Some(v.kernel) && src_vni.is_none_or(|id| v.network(p.vni) == Some(id))
        })
    }
    /// VLANs of tunnels, found by port and network identifier.
    pub fn by_vni(&self) -> HashMap<(u32, u32), u16> {
        let mut map = HashMap::new();
        for (port, p) in &self.ports {
            if !self.is_confirmed(*port) {
                continue;
            }
            for (vid, v) in &p.vlans {
                map.extend(v.network(p.vni).map(|vni| ((*port, vni), *vid)));
            }
        }
        map
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bird_core::sys::netlink::bridge::{VlanInfo, VlanTunnel};

    const PORT: u32 = 4;
    const UNTAGGED: u16 = VLAN_PVID | VLAN_UNTAGGED;

    /// VLANs of the port: flags and network identifier.
    struct World {
        vlans: Vlans,
        kernel: BTreeMap<u16, (u16, Option<u32>)>,
        device_vni: u32,
        /// Owners of requests.
        protos: Vec<ProtoId>,
    }
    impl World {
        fn new(kernel: &[(u16, u16, Option<u32>)], device_vni: u32) -> World {
            let kernel = kernel.iter().map(|k| (k.0, (k.1, k.2))).collect();
            let mut lab = bird_testkit::Lab::new(&[&bird_proto_static::STATIC]);
            lab.configure(&"protocol static { ipv4; }".repeat(4));
            World { vlans: Vlans::default(), kernel, device_vni, protos: lab.core.proto_order.clone() }
        }
        fn apply(&mut self, list: Vec<Change>) -> Vec<(u16, bool)> {
            for c in &list {
                let now = self.kernel.get(&c.vid).copied();
                assert_eq!((now.map(|k| k.0), now.and_then(|k| k.1)), (c.old.member, c.old.vni));
                let other =
                    self.kernel.iter().any(|(vid, k)| *vid != c.vid && k.1.is_some() && k.1 == c.new.vni);
                assert!(!other, "the network identifier is used twice");
                match c.new.member {
                    Some(f) => self.kernel.insert(c.vid, (f, c.new.vni)),
                    None => self.kernel.remove(&c.vid),
                };
                self.vlans.done(c, true);
            }
            list.iter().map(|c| (c.vid, c.is_partial)).collect()
        }
        fn read(&mut self) {
            let mut p = PortVlans { ifindex: PORT, ..Default::default() };
            for (vid, (flags, vni)) in &self.kernel {
                p.vlans.push(VlanInfo { vid: *vid, flags: *flags });
                p.tunnels.extend(vni.map(|vni| VlanTunnel { vid: *vid, vni, flags: 0 }));
            }
            let vni = self.device_vni;
            self.vlans.scanned(vec![p], |_| Some((1, vni)));
        }
        fn scan(&mut self) -> [Vec<(u16, bool)>; 2] {
            self.read();
            let list = self.vlans.additions();
            let added = self.apply(list);
            let list = self.vlans.removals();
            [added, self.apply(list)]
        }
        fn request(&mut self, owner: usize, vid: u16, vni: u32) -> Result<bool, Conflict> {
            self.vlans.request(PORT, 1, vid, self.protos[owner], vni)
        }
        fn show(&self) -> Vec<(u16, u16, Option<u32>)> {
            self.kernel.iter().map(|(vid, k)| (*vid, k.0, k.1)).collect()
        }
    }

    #[test]
    fn incomplete_fdb_allows_only_uncontested_missing_mappings() {
        let mut w = World::new(&[(1, UNTAGGED, None), (2, 0, Some(200)), (3, 0, None)], 0);
        for (vid, vni) in [(1, 101), (2, 202), (3, 303), (4, 200), (5, 505), (6, 505), (7, 707)] {
            w.request(1, vid, vni).unwrap();
        }
        w.read();
        assert_eq!(w.apply(w.vlans.repairs()), [(3, false), (7, false)]);
        assert_eq!(w.show(), [(1, UNTAGGED, None), (2, 0, Some(200)), (3, 0, Some(303)), (7, 0, Some(707))]);
        w.vlans.withdraw_all();
        assert!(w.vlans.repairs().is_empty());
        w.scan();
        assert_eq!(w.show(), [(1, UNTAGGED, None), (2, 0, Some(200)), (3, 0, None)]);
    }

    #[test]
    fn requests_and_cleanup() {
        let before = [(1, UNTAGGED, None), (7, 0, None)];
        let mut w = World::new(&before, 0);
        assert_eq!(w.scan(), [vec![], vec![]]);
        assert_eq!(w.request(1, 10, 100), Ok(true));
        assert_eq!(w.request(1, 10, 100), Ok(false));
        assert_eq!(w.request(1, 7, 70), Ok(true));
        assert!(!w.vlans.is_active(PORT, 1, 10, None));
        assert_eq!(w.scan(), [vec![(7, false), (10, false)], vec![(1, false)]]);
        assert_eq!(w.show(), [(7, 0, Some(70)), (10, 0, Some(100))]);
        assert!(w.vlans.is_active(PORT, 1, 10, None) && !w.vlans.is_active(PORT, 1, 1, None));
        assert_eq!(w.vlans.by_vni(), [((PORT, 70), 7), ((PORT, 100), 10)].into());
        assert_eq!(w.scan(), [vec![], vec![]]);
        // Somebody else changes the port.
        w.kernel.insert(10, (UNTAGGED, None));
        w.kernel.insert(11, (0, None));
        w.scan();
        assert_eq!(w.show(), [(7, 0, Some(70)), (10, 0, Some(100))]);

        assert!(w.vlans.withdraw(PORT, 1, w.protos[1], Some(7)));
        assert!(!w.vlans.withdraw(PORT, 1, w.protos[1], Some(7)));
        w.scan();
        assert_eq!(w.show(), [(10, 0, Some(100))]);
        // The port is left as it was, and other VLANs are not touched any more.
        assert!(w.vlans.withdraw(PORT, 1, w.protos[1], None));
        w.scan();
        assert_eq!(w.show(), [(1, UNTAGGED, None), (7, 0, None), (11, 0, None)]);
        w.kernel.insert(20, (0, None));
        assert_eq!(w.scan(), [vec![], vec![]]);
    }

    #[test]
    fn restoring_swapped_identifiers_survives_a_failure_at_each_step() {
        let before = [(10, 0, Some(2020)), (20, 0, Some(1010))];
        for failure in 0..4 {
            let mut w = World::new(&before, 0);
            w.request(1, 10, 1010).unwrap();
            w.request(2, 20, 2020).unwrap();
            w.scan();
            w.vlans.withdraw_all();
            w.read();
            let changes = w.vlans.removals();
            assert_eq!(
                changes.iter().map(|c| (c.vid, c.is_partial)).collect::<Vec<_>>(),
                [(10, true), (20, true), (10, false), (20, false)]
            );
            w.apply(changes[..failure].to_vec());
            w.vlans.done(&changes[failure], false);
            assert!(!w.vlans.is_confirmed(PORT));
            w.scan();
            assert_eq!(w.show(), before);
            assert_eq!(w.scan(), [vec![], vec![]]);
        }
    }

    #[test]
    fn a_matching_readback_completes_a_failed_restore() {
        let mut w = World::new(&[(10, 0, Some(2020))], 0);
        w.request(1, 10, 1010).unwrap();
        w.scan();
        w.vlans.withdraw_all();
        let change = w.vlans.removals().pop().unwrap();
        w.vlans.done(&change, false);
        w.kernel.insert(10, (0, Some(2020)));
        assert_eq!(w.scan(), [vec![], vec![]]);
        w.kernel.insert(10, (0, Some(9010)));
        assert_eq!(w.scan(), [vec![], vec![]]);
    }

    #[test]
    fn network_identifiers_are_moved() {
        let mut w = World::new(&[], 0);
        w.request(1, 10, 100).unwrap();
        w.request(1, 20, 200).unwrap();
        w.scan();
        w.request(1, 10, 200).unwrap();
        w.request(1, 20, 100).unwrap();
        assert_eq!(w.scan()[0], [(10, true), (20, true), (10, false), (20, false)]);
        assert_eq!(w.show(), [(10, 0, Some(200)), (20, 0, Some(100))]);
        assert_eq!(w.vlans.by_vni(), [((PORT, 200), 10), ((PORT, 100), 20)].into());
        // From a VLAN which is not needed any more
        w.vlans.withdraw(PORT, 1, w.protos[1], Some(10));
        w.request(1, 30, 200).unwrap();
        assert_eq!(w.scan(), [vec![(10, true), (30, false)], vec![(10, false)]]);
        assert_eq!(w.show(), [(20, 0, Some(100)), (30, 0, Some(200))]);
    }

    #[test]
    fn conflicts() {
        let mut w = World::new(&[], 0);
        assert_eq!(w.request(1, 10, 100), Ok(true));
        assert_eq!(w.request(2, 10, 200), Err(Conflict { owner: w.protos[1], vni: 100 }));
        assert_eq!(w.request(3, 10, 100), Ok(true));
        w.scan();
        assert_eq!(w.show(), [(10, 0, Some(100))]);
        w.vlans.withdraw(PORT, 1, w.protos[1], None);
        w.scan();
        assert_eq!(w.show(), [(10, 0, Some(200))]);
    }

    #[test]
    fn device_with_one_network() {
        let mut w = World::new(&[(1, UNTAGGED, None)], 100);
        w.scan();
        assert_eq!(w.vlans.by_vni(), [((PORT, 100), 1)].into());
        w.request(1, 10, 100).unwrap();
        w.scan();
        assert_eq!(w.show(), [(10, UNTAGGED, None)]);
        assert!(w.vlans.is_active(PORT, 1, 10, None));
        assert_eq!(w.vlans.by_vni(), [((PORT, 100), 10)].into());
        // The same port temporarily lost all VLANs.
        w.vlans.scanned(vec![], |_| Some((1, 100)));
        assert!(!w.vlans.is_active(PORT, 1, 10, None));
        w.kernel = [(1, (UNTAGGED, None))].into();
        w.scan();
        assert_eq!(w.show(), [(10, UNTAGGED, None)]);
    }
}
