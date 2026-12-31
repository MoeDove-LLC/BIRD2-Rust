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
}

/// Change of a VLAN to be made in the kernel.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Change {
    pub port: u32,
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
    pub fn request(&mut self, port: u32, vid: u16, owner: ProtoId, vni: u32) -> Result<bool, Conflict> {
        let list = &mut self.ports.entry(port).or_default().vlans.entry(vid).or_default().requests;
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
    /// Withdraw a request, or all requests of the owner.
    pub fn withdraw(&mut self, owner: ProtoId, vlan: Option<(u32, u16)>) -> bool {
        let mut is_changed = false;
        for (port, p) in &mut self.ports {
            for (vid, v) in &mut p.vlans {
                if vlan.is_none_or(|x| x == (*port, *vid)) {
                    let count = v.requests.len();
                    v.requests.retain(|r| r.0 != owner);
                    is_changed |= v.requests.len() != count;
                }
            }
        }
        is_changed
    }

    pub fn withdraw_all(&mut self) {
        self.ports.values_mut().flat_map(|p| p.vlans.values_mut()).for_each(|v| v.requests.clear());
    }

    /// The state read from the kernel. The function returns the network identifier of
    /// a device, or zero.
    pub fn scanned(&mut self, ports: Vec<PortVlans>, device_vni: impl Fn(u32) -> u32) {
        let mut ports: HashMap<u32, PortVlans> = ports.into_iter().map(|p| (p.ifindex, p)).collect();
        for (i, port) in &mut self.ports {
            port.vni = device_vni(*i);
            port.vlans.values_mut().for_each(|v| v.kernel = VlanState::default());
            if !ports.contains_key(i) {
                port.vlans.values_mut().for_each(|v| v.original = None);
            }
        }
        for (i, p) in ports.drain() {
            let port = self.ports.entry(i).or_default();
            port.vni = device_vni(i);
            for v in p.vlans {
                let flags = v.flags & (VLAN_PVID | VLAN_UNTAGGED);
                port.vlans.entry(v.vid).or_default().kernel.member = Some(flags);
            }
            for t in p.tunnels {
                port.vlans.entry(t.vid).or_default().kernel.vni = Some(t.vni);
            }
        }
        for port in self.ports.values_mut() {
            port.vlans.retain(|_, v| {
                v.kernel != VlanState::default() || !v.requests.is_empty() || v.original.is_some()
            });
        }
        self.ports.retain(|_, p| !p.vlans.is_empty());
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
                    first.push(Change { port, vid, old, new: free, is_partial: true });
                    old = free;
                }
                if let Some(new) = new {
                    second.push(Change { port, vid, old, new, is_partial: false });
                }
            }
        }
        first.extend(second);
        first
    }
    /// Changes for VLANs which are not requested.
    pub fn removals(&self) -> Vec<Change> {
        let mut list = vec![];
        for (port, p) in &self.ports {
            let is_managed = p.is_managed();
            for (vid, v) in p.vlans.iter().filter(|(_, v)| v.requests.is_empty()) {
                let new = if is_managed { VlanState::default() } else { v.original.unwrap_or(v.kernel) };
                if new != v.kernel {
                    list.push(Change { port: *port, vid: *vid, old: v.kernel, new, is_partial: false });
                }
            }
        }
        list
    }
    /// A change was made. After a failure, the state is not known until it is read.
    pub fn done(&mut self, c: &Change, is_ok: bool) {
        let Some(port) = self.ports.get_mut(&c.port) else { return };
        let is_managed = port.is_managed();
        let Some(v) = port.vlans.get_mut(&c.vid) else { return };
        if is_ok {
            v.kernel = c.new;
        }
        if !is_managed {
            v.original = None;
        } else if v.original.is_none() {
            v.original = Some(c.old);
        }
    }

    /// Actual memberships, including those not requested by EVPN.
    pub fn members(&self, port: u32, limit: usize) -> Option<impl Iterator<Item = u16> + '_> {
        let port = self.ports.get(&port);
        if port.is_some_and(|p| p.vlans.len() > limit) {
            return None;
        }
        Some(
            port.into_iter()
                .flat_map(|p| p.vlans.iter().filter_map(|(vid, v)| v.kernel.member.map(|_| *vid))),
        )
    }
    pub fn is_member(&self, port: u32, vid: u16) -> bool {
        self.ports.get(&port).and_then(|p| p.vlans.get(&vid)).is_some_and(|v| v.kernel.member.is_some())
    }

    /// The VLAN is configured as requested.
    pub fn is_active(&self, port: u32, vid: u16) -> bool {
        let Some(p) = self.ports.get(&port) else { return false };
        p.vlans.get(&vid).is_some_and(|v| v.wanted(p.vni) == Some(v.kernel))
    }
    /// VLANs of tunnels, found by port and network identifier.
    pub fn by_vni(&self) -> HashMap<(u32, u32), u16> {
        let mut map = HashMap::new();
        for (port, p) in &self.ports {
            for (vid, v) in &p.vlans {
                let is_untagged = v.kernel.member.is_some_and(|f| f & VLAN_PVID != 0);
                let vni = if p.vni != 0 { is_untagged.then_some(p.vni) } else { v.kernel.vni };
                map.extend(vni.map(|vni| ((*port, vni), *vid)));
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
        fn scan(&mut self) -> [Vec<(u16, bool)>; 2] {
            let mut p = PortVlans { ifindex: PORT, ..Default::default() };
            for (vid, (flags, vni)) in &self.kernel {
                p.vlans.push(VlanInfo { vid: *vid, flags: *flags });
                p.tunnels.extend(vni.map(|vni| VlanTunnel { vid: *vid, vni, flags: 0 }));
            }
            let vni = self.device_vni;
            self.vlans.scanned(vec![p], |_| vni);
            let list = self.vlans.additions();
            let added = self.apply(list);
            let list = self.vlans.removals();
            [added, self.apply(list)]
        }
        fn request(&mut self, owner: usize, vid: u16, vni: u32) -> Result<bool, Conflict> {
            self.vlans.request(PORT, vid, self.protos[owner], vni)
        }
        fn show(&self) -> Vec<(u16, u16, Option<u32>)> {
            self.kernel.iter().map(|(vid, k)| (*vid, k.0, k.1)).collect()
        }
    }

    #[test]
    fn requests_and_cleanup() {
        let before = [(1, UNTAGGED, None), (7, 0, None)];
        let mut w = World::new(&before, 0);
        assert_eq!(w.scan(), [vec![], vec![]]);
        assert_eq!(w.request(1, 10, 100), Ok(true));
        assert_eq!(w.request(1, 10, 100), Ok(false));
        assert_eq!(w.request(1, 7, 70), Ok(true));
        assert!(!w.vlans.is_active(PORT, 10));
        assert_eq!(w.scan(), [vec![(7, false), (10, false)], vec![(1, false)]]);
        assert_eq!(w.show(), [(7, 0, Some(70)), (10, 0, Some(100))]);
        assert!(w.vlans.is_active(PORT, 10) && !w.vlans.is_active(PORT, 1));
        assert_eq!(w.vlans.by_vni(), [((PORT, 70), 7), ((PORT, 100), 10)].into());
        assert_eq!(w.scan(), [vec![], vec![]]);
        // Somebody else changes the port.
        w.kernel.insert(10, (UNTAGGED, None));
        w.kernel.insert(11, (0, None));
        w.scan();
        assert_eq!(w.show(), [(7, 0, Some(70)), (10, 0, Some(100))]);

        assert!(w.vlans.withdraw(w.protos[1], Some((PORT, 7))));
        assert!(!w.vlans.withdraw(w.protos[1], Some((PORT, 7))));
        w.scan();
        assert_eq!(w.show(), [(10, 0, Some(100))]);
        // The port is left as it was, and other VLANs are not touched any more.
        assert!(w.vlans.withdraw(w.protos[1], None));
        w.scan();
        assert_eq!(w.show(), [(1, UNTAGGED, None), (7, 0, None), (11, 0, None)]);
        w.kernel.insert(20, (0, None));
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
        w.vlans.withdraw(w.protos[1], Some((PORT, 10)));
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
        w.vlans.withdraw(w.protos[1], None);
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
        assert!(w.vlans.is_active(PORT, 10));
        assert_eq!(w.vlans.by_vni(), [((PORT, 100), 10)].into());
        // The device was created again.
        w.vlans.scanned(vec![], |_| 100);
        assert!(!w.vlans.is_active(PORT, 10));
        w.kernel = [(1, (UNTAGGED, None))].into();
        w.scan();
        assert_eq!(w.show(), [(10, UNTAGGED, None)]);
    }
}
