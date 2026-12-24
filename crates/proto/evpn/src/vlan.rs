//! Broadcast domains of an instance and their identification on both sides.

use crate::config::EvpnConfig;
use std::collections::HashMap;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Vlan {
    /// Identification in EVPN routes.
    pub tag: u32,
    /// Identification in the tunnel.
    pub vni: u32,
    /// Identification in ethernet, zero for no VLAN.
    pub vid: u16,
}

#[derive(Default)]
pub struct VlanMap {
    list: Vec<Vlan>,
    by_tag: HashMap<u32, usize>,
    by_vid: HashMap<u16, usize>,
}

impl VlanMap {
    /// VLANs in the order of the configuration, the root one first when it exists.
    pub fn new(c: &EvpnConfig, root: Option<Vlan>) -> VlanMap {
        let vlans = c.vlans.iter().flat_map(|v| {
            // Checked by the parser to fit.
            (0..v.count).map(|i| Vlan { tag: v.tag + i, vni: v.vni + i, vid: (v.vid + i) as u16 })
        });
        let list: Vec<Vlan> = root.into_iter().chain(vlans).collect();
        let by_tag = list.iter().enumerate().map(|(i, v)| (v.tag, i)).collect();
        let by_vid = list.iter().enumerate().map(|(i, v)| (v.vid, i)).collect();
        VlanMap { list, by_tag, by_vid }
    }
    pub fn iter(&self) -> impl Iterator<Item = Vlan> + use<'_> {
        self.list.iter().copied()
    }
    pub fn by_tag(&self, tag: u32) -> Option<Vlan> {
        self.by_tag.get(&tag).map(|i| self.list[*i])
    }
    pub fn by_vid(&self, vid: u16) -> Option<Vlan> {
        self.by_vid.get(&vid).map(|i| self.list[*i])
    }
    /// Those which are not in the other map in the same form.
    pub fn without(&self, other: &VlanMap) -> Vec<Vlan> {
        self.iter().filter(|v| other.by_tag(v.tag) != Some(*v)).collect()
    }
}
