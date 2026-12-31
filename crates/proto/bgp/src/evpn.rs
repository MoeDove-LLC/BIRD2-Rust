//! Checks of received EVPN routes which concern their NLRI and attributes together.

use crate::attrs::{bgp_ea, BA_EXT_COMMUNITY};
use crate::nlri::OwnAttrs;
use crate::prefix_sid::is_srv6_service;
use bird_core::lib::evpn::EvpnNet;
use bird_core::prelude::*;
use bird_core::sets;

/// Extended community EVPN Router's MAC, RFC 9135 8.1.
const EC_ROUTER_MAC: u64 = 0x0603;

/// An IP prefix route has to say how to forward packets: by a label, a VNI or an SRv6 SID, or by an overlay
/// index, which is a gateway, a segment or a MAC address. Others are treated as withdrawn, RFC 9136 3.1
/// and 3.2.
pub fn check_ip_prefix(n: &EvpnNet, own: Option<&OwnAttrs>, attrs: &EaList) -> Result<(), String> {
    if !matches!(n, EvpnNet::Prefix { .. }) {
        return Ok(());
    }
    let own = own.unwrap_or(&OwnAttrs::NONE);
    if !own.gateway.is_zero() {
        // The MAC address is ignored then.
        return if own.esi.is_zero() { Ok(()) } else { Err("both gateway and ESI".into()) };
    }
    let communities = attrs.get_data(bgp_ea(BA_EXT_COMMUNITY)).map_or(&[][..], |l| l);
    let list = sets::iter::<u64>(communities).filter(|ec| ec >> 48 == EC_ROUTER_MAC);
    let macs: Vec<_> = list.map(|ec| MacAddr(std::array::from_fn(|i| ec.to_be_bytes()[i + 2]))).collect();
    if let Some(mac) = macs.iter().find(|mac| !mac.is_unicast()) {
        return Err(format!("invalid MAC address {mac} of the router"));
    }
    let has_label = own.labels.iter().flatten().any(|l| *l != 0) || is_srv6_service(attrs);
    if own.esi.is_zero() && !has_label && macs.iter().all(|mac| mac.is_zero()) {
        return Err("neither label nor overlay index".into());
    }
    Ok(())
}
