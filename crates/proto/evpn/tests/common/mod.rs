//! Routes of other routers for tests.

use bird_core::lib::evpn::EvpnNet;
use bird_core::prelude::*;
use bird_core::sets;
use bird_proto_bgp::attrs::{pmsi_ingress_replication, set_label_stack};
use bird_testkit::Lab;
use bird_vpn::*;

pub const VXLAN: u64 = 0x030c_0000_0000_0008;
pub const TARGET: u64 = 0x0002_0001_0000_0001;

pub fn ip(s: &str) -> IpAddr {
    let a: std::net::Ipv4Addr = s.parse().unwrap();
    Ip4(a.into()).into()
}
pub fn mac(i: u8) -> MacAddr {
    MacAddr([2, 0, 0, 0, 0, i])
}
pub fn rd(i: u64) -> Rd {
    Rd(7 << 32 | i)
}

/// A route of another router as BGP would import it.
#[derive(Clone)]
pub struct Remote {
    pub net: EvpnNet,
    pub router: IpAddr,
    pub communities: Vec<u64>,
    pub label: Option<u32>,
    pub metric: u32,
    /// The session is down for a long time, RFC 9494.
    pub is_stale: bool,
}
impl Remote {
    pub fn mac(i: u64, tag: u32, host: u8, addr: Option<&str>) -> Remote {
        let net = EvpnNet::Mac { rd: rd(i), tag, mac: mac(host), ip: addr.map(ip) };
        Remote::new(net, i)
    }
    pub fn imet(i: u64, tag: u32) -> Remote {
        let router = ip(&format!("192.0.2.{i}"));
        Remote::new(EvpnNet::Imet { rd: rd(i), tag, rtr: router }, i)
    }
    pub fn new(net: EvpnNet, i: u64) -> Remote {
        let router = ip(&format!("192.0.2.{i}"));
        let communities = vec![TARGET, VXLAN];
        Remote { net, router, communities, label: Some(200), metric: 10, is_stale: false }
    }
    pub fn moved(mut self, seq: u32) -> Remote {
        self.communities.push(0x0600 << 48 | u64::from(seq));
        self
    }
    pub fn attrs(&self) -> Rta {
        let mut a = Rta::new(Rts::Bgp, Scope::Universe, Rtd::Unicast);
        a.igp_metric = self.metric;
        a.nh.push(Nexthop { gw: self.router, ..Nexthop::default() });
        let e = &mut a.eattrs;
        e.set_data(EA_BGP_NEXT_HOP, BAF_TRANSITIVE, EaType::IpAddress, &self.router.octets());
        let list = EaVal::from(sets::from_iter(self.communities.iter().copied()));
        e.set(Eattr::new(EA_BGP_EXT_COMMUNITY, BAF_OPTIONAL | BAF_TRANSITIVE, EaType::EcSet, list));
        if self.is_stale {
            let list = sets::from_iter([COMM_LLGR_STALE]);
            e.set_data(EA_BGP_COMMUNITY, BAF_OPTIONAL | BAF_TRANSITIVE, EaType::IntSet, &list);
        }
        match (&self.net, self.label) {
            (_, None) => {}
            (EvpnNet::Imet { rtr, .. }, Some(label)) => {
                let tunnel = EaVal::from(pmsi_ingress_replication(*rtr, label));
                e.set(Eattr::new(EA_BGP_PMSI_TUNNEL, BAF_OPTIONAL | BAF_TRANSITIVE, EaType::Opaque, tunnel));
            }
            (_, Some(label)) => set_label_stack(e, &[label]),
        }
        a
    }
}

/// Import or withdraw a route through the protocol `others`.
pub fn update(l: &mut Lab, net: &EvpnNet, a: Option<Rta>) {
    let pid = *l.core.proto_order.iter().find(|p| l.core.protos[**p].name[..] == *"others").unwrap();
    l.run(|core| core.rte_update_main(pid, &NetAddr::Evpn(Rc::new(net.clone())), a));
    l.settle();
}
pub fn add(l: &mut Lab, r: &Remote) {
    update(l, &r.net, Some(r.attrs()));
}

/// Protocol whose channel is used for these routes.
pub const OTHERS: &str = "protocol static others { evpn { table ev; }; }";

/// How the address is announced by the protocol `e`.
pub fn own_mac(core: &Core, host: u8) -> Option<Mobility> {
    let (_, t) = core.tables.iter().find(|(_, t)| t.name[..] == *"ev")?;
    let is_host = |n: &NetAddr| matches!(n, NetAddr::Evpn(n) if matches!(**n, EvpnNet::Mac { mac: m, .. } if m == mac(host)));
    let mut routes = t.fib.iter().filter(|n| is_host(&n.addr)).flat_map(|n| n.routes.iter());
    let r = routes.find(|r| r.src.proto_name.borrow()[..] == *"e")?;
    Some(Mobility::new(r.attrs.eattrs.get_data(EA_BGP_EXT_COMMUNITY)?))
}
