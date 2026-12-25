//! Virtual links.
//!
//! Each of them has its own socket for sending, because the source address is a
//! part of authentication and because traffic class may be different. Packets are
//! received by sockets of interfaces in the transit area.

use super::*;
use bird_core::lib::ip::{IP4_MIN_MTU, IP6_MIN_MTU};

impl OspfProto {
    /// `ospf_iface_new_vlink`
    pub fn vlink_new(&mut self, core: &mut Core, cf: &Rc<OspfIfaceConfig>) {
        let (Some(oa), Some(voa)) = (self.backbone(), self.find_area(cf.voa)) else { return };
        let (vid, area) = (RouterId(cf.vid), RouterId(cf.voa));
        ptrace!(self, core, D_EVENTS, "Adding vlink to {vid} via area {area}");

        let id = self.last_vlink_id;
        self.last_vlink_id += 1;
        let mut i = OspfIface::new(cf.clone(), oa, format!("vlink{id}"), IfaceType::Vlink);
        i.iface_id = id.wrapping_add(VLINK_ID_OFFSET);
        (i.voa, i.vid) = (voa, cf.vid);
        // It is calculated later
        i.cost = 0;
        i.priority = 0;
        i.tx_length = if self.ospf2 { IP4_MIN_MTU } else { IP6_MIN_MTU };
        i.update_tx_hdrlen(self.ospf2);
        i.flood_queue_size = i.tx_length as usize / 24;
        let ifa = self.ifaces.insert(i);
        self.iface_list.push(ifa);
        self.rt.has_new_ifaces = true;
        let hello = self.iface_timer(core, ifa, cf.helloint, |p, core, ifa| {
            p.send_hello(core, ifa, HelloKind::Hello, None)
        });
        self.ifaces[ifa].hello_timer = Some(hello);
    }

    /// Open the socket of a virtual link which goes up (`ospf_open_vlink_sk`).
    pub(super) fn vlink_open(&mut self, core: &mut Core, ifa: IfaceId) -> bool {
        let Some(saddr) = self.vlink_source(core, ifa) else {
            log_rl!(&mut self.log_pkt, Err, "{}: No address for {}", self.name, self.ifaces[ifa].name);
            return false;
        };
        let i = &self.ifaces[ifa];
        let mut par = SockParams::new(SkType::Ip);
        par.af = Some(if self.ospf2 { Af::Ip4 } else { Af::Ip6 });
        par.dport = OSPF_PROTO;
        par.saddr = saddr;
        par.vrf = core.protos[self.id].vrf.clone();
        par.tos = Some(i.cf.tx_tos);
        par.priority = Some(i.cf.tx_priority);
        par.hooks.err = proto_err(self.id, move |p: &mut OspfProto, _, _, err| {
            log_err!("{}: Vlink socket error: {}", p.name, strerror(err));
        });
        match open_socket(core, Owner::Proto(self.id), par, ToAll::None) {
            Ok(sk) => {
                self.ifaces[ifa].sk = Some(sk);
                true
            }
            Err(e) => {
                sk_log_error(&self.name, &e);
                log_err!("{}: Cannot open virtual link socket", self.name);
                false
            }
        }
    }

    /// Own address for a virtual link: that of the interface it goes through, which
    /// has to be a global one in OSPFv3. When the interface does not have any, use
    /// another one of the transit area, or that of any device.
    fn vlink_source(&self, core: &Core, ifa: IfaceId) -> Option<IpAddr> {
        let i = &self.ifaces[ifa];
        if self.ospf2 {
            return Some(i.ip()).filter(|a| !a.is_zero2());
        }
        let global = |dev: &Rc<Iface>| {
            let addrs = dev.addrs.borrow();
            let a = addrs.iter().find(|a| a.prefix.net_type() == NetType::Ip6 && a.scope > Scope::Link);
            a.map(|a| a.ip)
        };
        let of_iface = |x: &OspfIface| x.iface.as_ref().and_then(global);
        let transit = i.vifa.and_then(|v| of_iface(&self.ifaces[v]));
        let in_area = || self.iface_list.iter().map(|x| &self.ifaces[*x]).filter(|x| x.oa == i.voa).find_map(of_iface);
        let vrf = core.protos[self.id].vrf.as_ref();
        let any = || core.ifaces.list.iter().filter(|d| d.is_up() && d.in_vrf(vrf)).find_map(global);
        transit.or_else(in_area).or_else(any)
    }
}
