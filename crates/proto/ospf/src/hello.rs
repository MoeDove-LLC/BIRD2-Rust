//! Hello packets (`hello.c`).

use crate::config::{AuthType, IfaceType};
use crate::iface::{IfaceEvent, IfaceId, IfaceState, OspfIface};
use crate::neighbor::{NeighEvent, NeighId};
use crate::packet::{push_u16, push_u32, Packet, PacketType, Reject};
use crate::proto::OspfProto;
use crate::*;

const HELLO2_OPTIONS: u32 = OPT_E | OPT_N | OPT_L_V2;
const HELLO3_OPTIONS: u32 = OPT_V6 | OPT_E | OPT_N | OPT_R | OPT_AF | OPT_L_V3 | OPT_AT;

/// Limit for one interface. Others are ignored, as anybody can send packets with any number of
/// router IDs and fill the memory. A hello packet has a place for 364 neighbors on Ethernet, so
/// there would be no adjacency with more of them anyway.
const MAX_NEIGHBORS: usize = 4096;

/// Why a hello packet is sent (`OHS_*`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HelloKind {
    /// Regular one.
    Hello,
    /// To configured neighbors which do not respond.
    Poll,
    /// Without neighbors, to end adjacencies.
    Shutdown,
}

/// Fields of a received packet.
struct Hello {
    iface_id: u32,
    helloint: u32,
    deadint: u32,
    dr: u32,
    bdr: u32,
    options: u32,
    priority: u8,
    /// Whether we are among neighbors.
    is_twoway: bool,
}

impl OspfProto {
    /// Send a hello packet to all neighbors, or just to one as a response to its
    /// packet (`ospf_send_hello`).
    pub fn send_hello(&mut self, core: &mut Core, ifa: IfaceId, kind: HelloKind, to: Option<NeighId>) {
        let i = &self.ifaces[ifa];
        if i.state <= IfaceState::Loop || i.stub {
            return;
        }
        let (ty, vip) = (i.ty, i.vip);
        let mut pkt = self.build_hello(ifa, kind);
        ptrace!(self, core, D_PACKETS, "HELLO packet sent via {}", self.ifaces[ifa].name);
        match ty {
            IfaceType::Bcast | IfaceType::Ptp => self.send_to_all(core, ifa, &mut pkt),
            IfaceType::Vlink => self.send_to(core, ifa, &mut pkt, vip),
            IfaceType::Nbma | IfaceType::Ptmp => {
                let targets = match to {
                    Some(n) => vec![self.neighbors[n].ip],
                    None => self.hello_targets(&self.ifaces[ifa], kind),
                };
                for ip in targets {
                    self.send_to(core, ifa, &mut pkt, ip);
                }
            }
        }
    }

    fn build_hello(&mut self, ifa: IfaceId, kind: HelloKind) -> Vec<u8> {
        let i = &self.ifaces[ifa];
        let mut b = self.pkt_new(ifa, PacketType::Hello);
        let options = self.areas[i.oa].options;
        if self.ospf2 {
            let without_mask = i.is_vlink() || i.ty == IfaceType::Ptp && !i.ptp_netmask;
            let pxlen = i.addr.as_ref().filter(|_| !without_mask).map_or(0, |a| a.prefix.pxlen());
            push_u32(&mut b, Ip4::mkmask(pxlen).0);
            push_u16(&mut b, i.helloint as u16);
            b.extend_from_slice(&[(options & HELLO2_OPTIONS) as u8, i.priority]);
            push_u32(&mut b, i.deadint);
            push_u32(&mut b, i.drip.to_ip4().0);
            push_u32(&mut b, i.bdrip.to_ip4().0);
        } else {
            let auth = if i.autype == AuthType::Crypt { OPT_AT } else { 0 };
            push_u32(&mut b, i.iface_id);
            push_u32(&mut b, (options | auth) & HELLO3_OPTIONS | (i.priority as u32) << 24);
            push_u16(&mut b, i.helloint as u16);
            push_u16(&mut b, i.deadint as u16);
            push_u32(&mut b, i.drid);
            push_u32(&mut b, i.bdrid);
        }
        if kind == HelloKind::Shutdown {
            return b;
        }
        let max = self.pkt_maxsize(ifa).saturating_sub(b.len()) / 4;
        if i.neighbors.len() > max {
            log_warn!("{}: Too many neighbors on {}", self.name, i.name);
        }
        for n in i.neighbors.iter().take(max) {
            push_u32(&mut b, self.neighbors[*n].rid);
        }
        b
    }

    /// Destinations of hello packets on non-broadcast networks (RFC 2328 9.5.1).
    fn hello_targets(&self, i: &OspfIface, kind: HelloKind) -> Vec<IpAddr> {
        let neighbors = i.neighbors.iter().map(|n| &self.neighbors[*n]);
        let missing = i.nbma.iter().filter(|nb| !nb.found);
        if i.ty == IfaceType::Ptmp {
            let mut list: Vec<_> = neighbors.map(|n| n.ip).chain(missing.map(|nb| nb.ip)).collect();
            // If there is no other target, send it to the other end.
            let opposite = i.addr.as_ref().map_or(IpAddr::NONE, |a| a.opposite);
            if list.is_empty() && i.nbma.is_empty() && !i.strictnbma && !opposite.is_zero() {
                list.push(opposite);
            }
            return list;
        }
        let to_all = i.state > IfaceState::DrOther;
        let me_eligible = i.priority > 0;
        if kind == HelloKind::Poll {
            return missing.filter(|nb| to_all || me_eligible && nb.eligible).map(|nb| nb.ip).collect();
        }
        let is_target = |n: &&neighbor::OspfNeighbor| {
            to_all || me_eligible && n.priority > 0 || n.rid == i.drid || n.rid == i.bdrid
        };
        neighbors.filter(is_target).map(|n| n.ip).collect()
    }

    /// `ospf_receive_hello`. Returns the neighbor which sent it, unless the packet
    /// was dropped.
    pub fn receive_hello(
        &mut self,
        core: &mut Core,
        ifa: IfaceId,
        n: Option<NeighId>,
        pkt: &Packet<'_>,
    ) -> Option<NeighId> {
        // RFC 2328 10.5
        let rid = RouterId(pkt.rid);
        ptrace!(
            self,
            core,
            D_PACKETS,
            "HELLO packet received from nbr {rid} on {}",
            self.ifaces[ifa].name
        );
        let result = self
            .parse_hello(ifa, pkt)
            .and_then(|h| Ok((self.hello_neighbor(core, ifa, n, pkt, &h)?, h)));
        match result {
            Ok((n, h)) => {
                self.process_hello(core, ifa, n, &h);
                Some(n)
            }
            Err(Reject(dsc, val)) => {
                let (proto, name) = (&self.name, &self.ifaces[ifa].name);
                log_rl!(
                    &mut self.log_pkt,
                    Remote,
                    "{proto}: Bad HELLO packet from nbr {rid} on {name} - {dsc} ({val})"
                );
                None
            }
        }
    }

    /// Decode the packet and check that it is consistent with the interface.
    fn parse_hello(&self, ifa: IfaceId, pkt: &Packet<'_>) -> Result<Hello, Reject> {
        let i = &self.ifaces[ifa];
        let b = pkt.body();
        if b.len() < 20 {
            return Err(Reject("too short", pkt.data.len() as u32));
        }
        let u32_at = |at: usize| bytes::get_u32(&b[at..]);
        let u16_at = |at: usize| bytes::get_u16(&b[at..]) as u32;
        let neighbors = b[20..].chunks_exact(4);
        let is_twoway = neighbors.clone().any(|x| bytes::get_u32(x) == self.router_id);
        let (dr, bdr) = (u32_at(12), u32_at(16));

        let h = if self.ospf2 {
            let mask = Ip4(u32_at(0));
            let Some(pxlen) = mask.masklen() else { return Err(Reject("prefix garbled", mask.0)) };
            let is_checked = !matches!(i.ty, IfaceType::Vlink | IfaceType::Ptp);
            if is_checked && i.addr.as_ref().is_some_and(|a| a.prefix.pxlen() != pxlen) {
                return Err(Reject("prefix length mismatch", pxlen as u32));
            }
            let (options, priority) = (b[6] as u32, b[7]);
            Hello { iface_id: 0, helloint: u16_at(4), deadint: u32_at(8), dr, bdr, options, priority, is_twoway }
        } else {
            let options = u32_at(4);
            Hello {
                iface_id: u32_at(0),
                helloint: u16_at(8),
                deadint: u16_at(10),
                dr,
                bdr,
                options: options & 0x00ff_ffff,
                priority: (options >> 24) as u8,
                is_twoway,
            }
        };

        if h.helloint != i.helloint {
            return Err(Reject("hello interval mismatch", h.helloint));
        }
        if h.deadint != i.deadint {
            return Err(Reject("dead interval mismatch", h.deadint));
        }
        // Check whether bits E, N match
        let options = self.areas[i.oa].options;
        if (h.options ^ options) & (OPT_E | OPT_N) != 0 {
            return Err(Reject("area type mismatch", h.options));
        }
        // RFC 5838 2.4 - AF-bit check unless on IPv6 unicast
        if options & OPT_AF != 0 && options & OPT_V6 == 0 && h.options & OPT_AF == 0 {
            return Err(Reject("AF-bit mismatch", h.options));
        }
        Ok(h)
    }

    /// Check an existing neighbor, or create a new one.
    fn hello_neighbor(
        &mut self,
        core: &mut Core,
        ifa: IfaceId,
        n: Option<NeighId>,
        pkt: &Packet<'_>,
        h: &Hello,
    ) -> Result<NeighId, Reject> {
        if let Some(n) = n {
            if self.neighbors[n].rid == pkt.rid {
                self.update_address(core, n, pkt.src);
                self.update_auth_option(core, n, h.options);
                return Ok(n);
            }
            // Neighbor identified by the address, its router ID may change.
            let (old, name) = (RouterId(self.neighbors[n].rid), &self.ifaces[ifa].name);
            let new = RouterId(pkt.rid);
            ptrace!(self, core, D_EVENTS, "Neighbor {old} on {name} changed Router ID to {new}");
            self.neigh_sm(core, n, NeighEvent::KillNbr);
        }

        let i = &mut self.ifaces[ifa];
        if i.neighbors.len() >= MAX_NEIGHBORS {
            return Err(Reject("too many neighbors", MAX_NEIGHBORS as u32));
        }
        if matches!(i.ty, IfaceType::Nbma | IfaceType::Ptmp) {
            match i.nbma.iter_mut().find(|nb| nb.ip == pkt.src) {
                Some(nb) if i.ty == IfaceType::Nbma && nb.eligible != (h.priority > 0) => {
                    return Err(Reject("eligibility mismatch", h.priority as u32));
                }
                Some(nb) => nb.found = true,
                None if i.strictnbma => return Err(Reject("new neighbor denied", 0)),
                None => {}
            }
        }
        let (rid, ip) = (RouterId(pkt.rid), pkt.src);
        ptrace!(self, core, D_EVENTS, "New neighbor {rid} on {}, IP address {ip}", self.ifaces[ifa].name);
        let n = self.neighbor_new(core, ifa, pkt.rid, pkt.src);
        let options = if self.ospf2 { 0 } else { h.options & OPT_AT };
        let x = &mut self.neighbors[n];
        (x.dr, x.bdr, x.priority, x.iface_id) = (h.dr, h.bdr, h.priority, h.iface_id);
        x.options = options;
        self.neigh_update_bfd(core, n);
        Ok(n)
    }

    /// Neighbor identified by its router ID may change its address.
    fn update_address(&mut self, core: &mut Core, n: NeighId, ip: IpAddr) {
        let x = &mut self.neighbors[n];
        if x.ip == ip {
            return;
        }
        let old = std::mem::replace(&mut x.ip, ip);
        let (rid, name) = (RouterId(x.rid), &self.ifaces[x.ifa].name);
        ptrace!(self, core, D_EVENTS, "Neighbor {rid} on {name} changed IP address to {ip}");
        self.ls_neighbor_changed(core, n, old);
        self.neigh_restart_bfd(core, n);
        // It is the gateway of routes.
        self.schedule_rtcalc(core);
    }

    /// Flag of the authentication trailer (RFC 7166).
    fn update_auth_option(&mut self, core: &Core, n: NeighId, options: u32) {
        let x = &mut self.neighbors[n];
        if self.ospf2 || (options ^ x.options) & OPT_AT == 0 {
            return;
        }
        x.options ^= OPT_AT;
        let what = if options & OPT_AT != 0 { "enabled" } else { "disabled" };
        let (rid, name) = (RouterId(x.rid), &self.ifaces[x.ifa].name);
        ptrace!(self, core, D_EVENTS, "Neighbor {rid} on {name} {what} authentication");
    }

    fn process_hello(&mut self, core: &mut Core, ifa: IfaceId, n: NeighId, h: &Hello) {
        let ospf2 = self.ospf2;
        let x = &mut self.neighbors[n];
        let id = x.election_id(ospf2);
        let old = (x.priority, x.dr == id, x.bdr == id);
        let old_iface_id = x.iface_id;
        (x.dr, x.bdr, x.priority, x.iface_id) = (h.dr, h.bdr, h.priority, h.iface_id);

        // Update inactivity timer
        self.neigh_sm(core, n, NeighEvent::HelloReceived);

        // RFC 2328 9.5.1 - non-eligible routers reply to hello on NBMA nets
        let i = &self.ifaces[ifa];
        if i.ty == IfaceType::Nbma && i.priority == 0 && h.priority > 0 {
            self.send_hello(core, ifa, HelloKind::Hello, Some(n));
        }
        if !h.is_twoway {
            self.neigh_sm(core, n, NeighEvent::OneWayReceived);
            return;
        }
        self.neigh_sm(core, n, NeighEvent::TwoWayReceived);

        let i = &mut self.ifaces[ifa];
        if h.iface_id != old_iface_id {
            // If the neighbor is DR, also update the cached interface ID.
            if i.drid == self.neighbors[n].rid {
                i.dr_iface_id = h.iface_id;
            }
            // RFC 5340 4.4.3 Event 4 - change of neighbor's interface ID
            let oa = i.oa;
            self.notify_rt_lsa(oa);
            // Missed in RFC 5340 4.4.3 Event 4 - (Px-)Net-LSA uses iface_id to ref Link-LSAs
            self.notify_net_lsa(ifa);
        }

        let i = &self.ifaces[ifa];
        if i.state == IfaceState::Waiting {
            // The neighbor is declaring itself DR (and there is no BDR) or as BDR.
            let is_seen = h.dr == id && h.bdr == 0 || h.bdr == id;
            if self.reclaim_dr(ifa, h.dr, h.bdr) || is_seen {
                self.iface_sm(core, ifa, IfaceEvent::BackupSeen);
            }
        } else if i.state >= IfaceState::DrOther && old != (h.priority, h.dr == id, h.bdr == id) {
            // The neighbor changed priority or started/stopped declaring itself as DR/BDR.
            self.iface_sm(core, ifa, IfaceEvent::NeighborChange);
        }
    }
}
