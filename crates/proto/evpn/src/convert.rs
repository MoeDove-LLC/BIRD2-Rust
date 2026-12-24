//! Attributes of routes on both sides.

use crate::vlan::Vlan;
use bird_core::prelude::*;
use bird_core::sets;
use bird_proto_bgp::attrs::{
    label_stack, pmsi_endpoint, pmsi_ingress_replication, pmsi_label, pmsi_type, set_label_stack,
    PMSI_INGRESS_REPLICATION,
};
use bird_vpn::*;

/// Extended community with an encapsulation (RFC 9012 4.1): type and VXLAN.
const EC_ENCAP: u64 = 0x030c;
const ENCAP_VXLAN: u16 = 8;
/// The kernel accepts no more labels.
const MAX_LABELS: usize = 8;

/// What routes of this router have in common.
pub struct Announcer<'a> {
    pub router: IpAddr,
    pub targets: &'a [u64],
    pub preference: u16,
}

impl Announcer<'_> {
    fn route(&self, other: Option<u64>) -> Rta {
        let mut a = Rta::new(Rts::Evpn, Scope::Universe, Rtd::None);
        a.pref = self.preference;
        let next_hop = self.router.octets();
        a.eattrs.set_data(EA_BGP_NEXT_HOP, BAF_TRANSITIVE, EaType::IpAddress, &next_hop);
        let encap = EC_ENCAP << 48 | u64::from(ENCAP_VXLAN);
        let list = std::iter::once(encap).chain(self.targets.iter().copied()).chain(other);
        let communities = EaVal::from(sets::from_iter(list));
        let flags = BAF_OPTIONAL | BAF_TRANSITIVE;
        a.eattrs.set(Eattr::new(EA_BGP_EXT_COMMUNITY, flags, EaType::EcSet, communities));
        a
    }
    /// Route for a local address (`evpn_announce_mac`).
    pub fn mac(&self, v: Vlan, mobility: Mobility) -> Rta {
        let mut a = self.route(mobility.community());
        set_label_stack(&mut a.eattrs, &[v.vni]);
        a.eattrs.set_int(EA_MPLS_LABEL, 0, EaType::Int, v.vni);
        a
    }
    /// Route which attracts traffic to many destinations (`evpn_announce_imet`).
    pub fn imet(&self, v: Vlan) -> Rta {
        let mut a = self.route(None);
        let tunnel = EaVal::from(pmsi_ingress_replication(self.router, v.vni));
        let flags = BAF_OPTIONAL | BAF_TRANSITIVE;
        a.eattrs.set(Eattr::new(EA_BGP_PMSI_TUNNEL, flags, EaType::Opaque, tunnel));
        a
    }
}

/// Converts routes of other routers.
pub struct Receiver<'a> {
    pub device: &'a Rc<Iface>,
    /// Accept routes without a specified encapsulation.
    pub is_default: bool,
}

impl Receiver<'_> {
    /// Next hop and labels are missing.
    fn route(&self, n: &NetAddr, a: &Rta, v: Vlan) -> Result<Rta, String> {
        if !self.is_supported(communities(a)) {
            return Err(format!("No matching encapsulation found for {n}"));
        }
        let mut new = Rta {
            eattrs: a.eattrs.clone(),
            igp_metric: a.igp_metric,
            ..Rta::new(Rts::Evpn, Scope::Universe, Rtd::Unicast)
        };
        for id in [EA_BGP_NEXT_HOP, EA_BGP_MPLS_LABEL_STACK, EA_BGP_PMSI_TUNNEL] {
            new.eattrs.remove(id);
        }
        // Protocol bridge takes it for the VNI on this side.
        new.eattrs.set_int(EA_MPLS_LABEL, 0, EaType::Int, v.vni);
        Ok(new)
    }
    fn next_hop(&self, gw: IpAddr, labels: &[u32]) -> Nexthops {
        let labels = labels.iter().copied().take(MAX_LABELS).collect();
        [Nexthop { gw, iface: Some(self.device.clone()), labels, ..Nexthop::default() }].into_iter().collect()
    }
    /// `evpn_receive_mac`
    pub fn mac(&self, n: &NetAddr, a: &Rta, v: Vlan) -> Result<Rta, String> {
        let gw = a.eattrs.find(EA_BGP_NEXT_HOP).map(|e| e.val.ip());
        let gw = gw.ok_or_else(|| format!("Missing NEXT_HOP attribute in {n}"))?;
        let stack = a.eattrs.get_data(EA_BGP_MPLS_LABEL_STACK);
        let stack = stack.ok_or_else(|| format!("Missing MPLS label stack in {n}"))?;
        let mut new = self.route(n, a, v)?;
        new.nh = self.next_hop(gw, &label_stack(stack));
        Ok(new)
    }
    /// `evpn_receive_imet`
    pub fn imet(&self, n: &NetAddr, a: &Rta, v: Vlan) -> Result<Rta, String> {
        let tunnel = a.eattrs.get_data(EA_BGP_PMSI_TUNNEL);
        let tunnel = tunnel.ok_or_else(|| format!("Missing PMSI_TUNNEL attribute in {n}"))?;
        match pmsi_type(tunnel) {
            PMSI_INGRESS_REPLICATION => {}
            other => return Err(format!("Unsupported PMSI_TUNNEL type {other} in {n}")),
        }
        let gw = pmsi_endpoint(tunnel);
        if gw.is_zero() {
            return Err(format!("Missing endpoint of PMSI_TUNNEL in {n}"));
        }
        let mut new = self.route(n, a, v)?;
        new.nh = self.next_hop(gw, &[pmsi_label(tunnel)]);
        Ok(new)
    }
    /// `evpn_match_encap_by_ext_comms`
    fn is_supported(&self, communities: &[u8]) -> bool {
        let mut types = sets::iter::<u64>(communities).filter(|ec| ec >> 48 == EC_ENCAP).peekable();
        match types.peek() {
            Some(_) => types.any(|ec| ec as u16 == ENCAP_VXLAN),
            None => self.is_default,
        }
    }
}

pub fn communities(a: &Rta) -> &[u8] {
    a.eattrs.get_data(EA_BGP_EXT_COMMUNITY).map_or(&[], |d| d)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encapsulations() {
        let mut core = Core::new(vec![]);
        let device = core.if_get_by_name("vx0");
        let check = |is_default, list: &[u64]| {
            Receiver { device: &device, is_default }.is_supported(&sets::from_iter(list.iter().copied()))
        };
        let (other, vxlan) = (0x0002_0001_0000_0005, 0x030c_0000_0000_0008);
        // Its type has the same low octet.
        let unknown = 0x030c_0000_0000_0108;
        for is_default in [false, true] {
            assert_eq!(check(is_default, &[other]), is_default);
            assert!(check(is_default, &[other, unknown, vxlan]));
            assert!(!check(is_default, &[unknown]));
        }
    }
}
