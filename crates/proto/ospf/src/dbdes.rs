//! Database description packets (`dbdes.c`).

use crate::config::AuthType;
use crate::iface::IfaceId;
use crate::lsa::{lsa_compare, LsaHeader, LsaScope, LsaType};
use crate::lsdb::{LsaId, LsaKey};
use crate::lsupd::dump_lsahdr;
use crate::neighbor::{NeighEvent, NeighId, NeighState};
use crate::packet::{push_u16, push_u32, Packet, PacketType, Reject};
use crate::proto::OspfProto;
use crate::*;
use std::cmp::Ordering;

const OPTIONS2: u32 = OPT_E | OPT_L_V2 | OPT_O;
const OPTIONS3: u32 = OPT_V6 | OPT_E | OPT_R | OPT_AF | OPT_L_V3 | OPT_AT;

/// Flags: initialize, more, master.
pub const I: u8 = 4;
pub const M: u8 = 2;
pub const MS: u8 = 1;
pub const IMMS: u8 = I | M | MS;

/// Content of a sent packet. It is encoded for each transmission, because
/// authentication may have been changed.
#[derive(Clone, Debug)]
pub struct Dbdes {
    options: u32,
    imms: u8,
    ddseq: u32,
    lsas: Vec<[u8; LsaHeader::LEN]>,
}

/// Fields of a received packet.
struct Received<'a> {
    mtu: u16,
    options: u32,
    imms: u8,
    ddseq: u32,
    lsas: &'a [u8],
}
impl<'a> Received<'a> {
    fn decode(b: &'a [u8], ospf2: bool) -> Option<Received<'a>> {
        if ospf2 {
            let (h, lsas) = b.split_at_checked(8)?;
            let ddseq = bytes::get_u32(&h[4..]);
            Some(Received { mtu: bytes::get_u16(h), options: h[2] as u32, imms: h[3], ddseq, lsas })
        } else {
            let (h, lsas) = b.split_at_checked(12)?;
            let ddseq = bytes::get_u32(&h[8..]);
            Some(Received { mtu: bytes::get_u16(&h[4..]), options: bytes::get_u32(h), imms: h[7], ddseq, lsas })
        }
    }
}

/// Headers of LSAs in the body of a packet, an incomplete one is ignored.
pub fn lsa_headers(b: &[u8]) -> impl Iterator<Item = LsaHeader> + '_ {
    b.chunks_exact(LsaHeader::LEN).filter_map(LsaHeader::decode)
}

impl OspfProto {
    fn dump_dbdes(&self, core: &Core, pkt: &[u8]) {
        self.dump_common(core, pkt);
        let Some(d) = Received::decode(&pkt[self.pkt_hdrlen()..], self.ospf2) else { return };
        let flag = |f, text| if d.imms & f != 0 { text } else { "" };
        ptrace!(self, core, D_PACKETS, "    mtu      {}", d.mtu);
        ptrace!(self, core, D_PACKETS, "    imms     {}{}{}", flag(I, "I "), flag(M, "M "), flag(MS, "MS"));
        ptrace!(self, core, D_PACKETS, "    ddseq    {}", d.ddseq);
        lsa_headers(d.lsas).for_each(|h| dump_lsahdr(self, core, &h));
    }

    /// MTU announced to neighbors, zero when it is not relevant.
    fn dbdes_mtu(&self, ifa: IfaceId) -> u16 {
        let i = &self.ifaces[ifa];
        let mtu = i.iface.as_ref().filter(|_| !i.is_vlink()).map_or(0, |f| f.mtu.get());
        u16::try_from(mtu).unwrap_or(u16::MAX)
    }

    /// Next packet (`ospf_prepare_dbdes`).
    fn prepare_dbdes(&mut self, now: Btime, n: NeighId) {
        let ifa = self.neighbors[n].ifa;
        let space = self.pkt_maxsize(ifa).saturating_sub(self.pkt_hdrlen() + if self.ospf2 { 8 } else { 12 });
        let max = (space / LsaHeader::LEN).max(1);
        let mut lsas = vec![];

        let x = &self.neighbors[n];
        let mut more = x.myimms & M != 0;
        let mut cursor = x.db_cursor;
        if more && x.myimms & I == 0 {
            while lsas.len() < max {
                let Some(en) = self.lsdb.next(&mut cursor) else {
                    more = false;
                    break;
                };
                let e = &self.lsdb[en];
                if !e.is_max_age() && self.lsa_wanted(en, n) {
                    lsas.push(e.header(now).to_bytes());
                }
            }
        }
        let options = self.areas[self.ifaces[ifa].oa].options;
        let x = &mut self.neighbors[n];
        x.db_cursor = cursor;
        if !more {
            x.myimms &= !M;
        }
        x.last_dbdes = Some(Dbdes { options, imms: x.myimms, ddseq: x.dds, lsas });
    }

    /// Whether the neighbor should get an LSA at all.
    pub fn lsa_wanted(&self, en: LsaId, n: NeighId) -> bool {
        let e = &self.lsdb[en];
        let x = &self.neighbors[n];
        self.flooding_allowed(e.ty, e.domain, &self.ifaces[x.ifa]) && self.lsa_is_acceptable(e.ty, x.options)
    }

    fn do_send_dbdes(&mut self, core: &mut Core, n: NeighId) {
        let x = &self.neighbors[n];
        let Some(d) = &x.last_dbdes else { return };
        let mut b = self.pkt_new(x.ifa, PacketType::Dbdes);
        // It may have changed since the packet was sent for the first time. The neighbor would refuse
        // the old one again and again.
        let mtu = self.dbdes_mtu(x.ifa);
        if self.ospf2 {
            push_u16(&mut b, mtu);
            b.extend_from_slice(&[(d.options & OPTIONS2) as u8, d.imms]);
        } else {
            let auth = if self.ifaces[x.ifa].autype == AuthType::Crypt { OPT_AT } else { 0 };
            push_u32(&mut b, (d.options | auth) & OPTIONS3);
            push_u16(&mut b, mtu);
            b.extend_from_slice(&[0, d.imms]);
        }
        push_u32(&mut b, d.ddseq);
        d.lsas.iter().for_each(|h| b.extend_from_slice(h));

        if self.packets_traced(core) {
            let (rid, name) = self.neigh_name(n);
            ptrace!(self, core, D_PACKETS, "DBDES packet sent to nbr {rid} on {name}");
            self.dump_dbdes(core, &b);
        }
        self.send_to_nbr(core, n, &mut b);
    }

    /// Transmit database description packet as described in 10.8 of RFC 2328
    /// (`ospf_send_dbdes`).
    ///
    /// Reception of each packet is acknowledged in the sequence number of another.
    /// We keep the last one, and when the neighbor does not reply, we send it again.
    pub fn send_dbdes(&mut self, core: &mut Core, n: NeighId) {
        let oa = self.ifaces[self.neighbors[n].ifa].oa;
        if self.areas[oa].rt_lsa.is_none() && !self.gr_recovery {
            return;
        }
        self.prepare_dbdes(core.now(), n);
        self.do_send_dbdes(core, n);
    }

    /// `ospf_rxmt_dbdes`
    pub fn rxmt_dbdes(&mut self, core: &mut Core, n: NeighId) {
        if self.neighbors[n].last_dbdes.is_none() {
            log_warn!("{}: No DBDES packet for retransmit", self.name);
            self.neigh_sm(core, n, NeighEvent::SeqNumberMismatch);
            return;
        }
        self.do_send_dbdes(core, n);
    }

    /// Request LSAs which are newer than ours (`ospf_process_dbdes`). Returns false
    /// when the exchange was broken by an invalid one.
    fn process_dbdes(&mut self, core: &mut Core, n: NeighId, lsas: &[u8]) -> bool {
        let ifa = self.neighbors[n].ifa;
        for lsa in lsa_headers(lsas) {
            let (ty, domain) = self.lsa_type_domain(lsa.type_raw as u32, lsa.id, ifa);
            if let Some(dsc) = self.dbdes_lsa_error(ifa, ty) {
                self.log_bad_lsa(n, "LSA", ty, lsa.id, lsa.rt, "DBDES", dsc);
                self.neigh_sm(core, n, NeighEvent::SeqNumberMismatch);
                return false;
            }
            // RFC 3623 2.2 (2) special case - check for my router-LSA (GR recovery)
            if ty == LsaType::RT && lsa.rt == self.router_id {
                self.neighbors[n].got_my_rt_lsa = true;
            }
            let key = LsaKey { domain, ty, id: lsa.id, rt: lsa.rt };
            let old = self.lsdb.find(key).map(|en| self.lsdb[en].header(core.now()));
            if old.is_none_or(|old| lsa_compare(&lsa, &old) == Ordering::Greater) {
                let x = &mut self.neighbors[n];
                x.requests.insert(key, lsa);
                if !core.timer_active(x.lsrq_timer) {
                    core.timer_start(x.lsrq_timer, Btime::ZERO);
                }
            }
        }
        true
    }

    /// RFC 2328 10.6 and RFC 5340 4.2.2
    fn dbdes_lsa_error(&self, ifa: IfaceId, ty: LsaType) -> Option<&'static str> {
        let is_ext = self.areas[self.ifaces[ifa].oa].is_ext();
        match ty.scope() {
            _ if ty == LsaType::default() => Some("LSA of unknown type"),
            LsaScope::As if !is_ext => Some("LSA with AS scope in stub area"),
            // Errata 3746 to RFC 2328 - rt-summary-LSAs forbidden in stub areas
            _ if !is_ext && ty == LsaType::SUM_RT => Some("rt-summary-LSA in stub area"),
            // Not explicitly mentioned in RFC 5340 4.2.2 but makes sense
            LsaScope::Reserved => Some("LSA with invalid scope"),
            _ => None,
        }
    }

    /// `ospf_receive_dbdes`
    pub fn receive_dbdes(&mut self, core: &mut Core, n: NeighId, pkt: &Packet<'_>) {
        // RFC 2328 10.6
        let Some(d) = Received::decode(pkt.body(), self.ospf2) else {
            return self.log_bad_packet(n, pkt.ty, Reject("too short", pkt.data.len() as u32));
        };
        let (rid, name) = self.neigh_name(n);
        ptrace!(self, core, D_PACKETS, "DBDES packet received from nbr {rid} on {name}");
        if self.packets_traced(core) {
            self.dump_dbdes(core, pkt.data);
        }
        self.neigh_sm(core, n, NeighEvent::HelloReceived);

        // Reject packets with non-matching MTU
        let mtu = self.dbdes_mtu(self.neighbors[n].ifa);
        if d.mtu != mtu && d.mtu != 0 && mtu != 0 {
            let (rid, name) = (RouterId(self.neighbors[n].rid), &self.ifaces[self.neighbors[n].ifa].name);
            log_rl!(
                &mut self.log_pkt,
                Remote,
                "{}: MTU mismatch with nbr {rid} on {name} (remote {}, local {mtu})",
                self.name,
                d.mtu
            );
            return;
        }

        if self.neighbors[n].state == NeighState::Init {
            self.neigh_sm(core, n, NeighEvent::TwoWayReceived);
            if self.neighbors[n].state != NeighState::ExStart {
                return;
            }
        }
        let is_empty = d.lsas.is_empty();
        let result = match self.neighbors[n].state {
            NeighState::Down | NeighState::Attempt | NeighState::Init | NeighState::TwoWay => {
                ptrace!(self, core, D_PACKETS, "DBDES packet ignored - lesser state than ExStart");
                return;
            }
            NeighState::ExStart => {
                if !self.negotiate_dbdes(core, n, &d, is_empty) {
                    return;
                }
                self.exchange_dbdes(core, n, &d)
            }
            NeighState::Exchange if !self.is_duplicate_dbdes(n, &d) => self.exchange_dbdes(core, n, &d),
            NeighState::Loading | NeighState::Full if !self.is_duplicate_dbdes(n, &d) => {
                Err(Reject("too late for DD exchange", self.neighbors[n].state as u32))
            }
            NeighState::Exchange | NeighState::Loading | NeighState::Full => {
                ptrace!(self, core, D_PACKETS, "DBDES packet is duplicate");
                // Slave should retransmit DBDES packet
                if self.neighbors[n].myimms & MS == 0 {
                    self.rxmt_dbdes(core, n);
                }
                Ok(())
            }
        };
        if let Err(e) = result {
            self.log_bad_packet(n, pkt.ty, e);
            self.neigh_sm(core, n, NeighEvent::SeqNumberMismatch);
        }
    }

    fn is_duplicate_dbdes(&self, n: NeighId, d: &Received<'_>) -> bool {
        let x = &self.neighbors[n];
        (d.imms, d.options, d.ddseq) == (x.imms, x.options, x.ddr)
    }

    /// Negotiation of the master in the state ExStart. Returns true when the packet
    /// is also the first one of the exchange.
    fn negotiate_dbdes(&mut self, core: &mut Core, n: NeighId, d: &Received<'_>, is_empty: bool) -> bool {
        let myid = self.router_id;
        let x = &mut self.neighbors[n];
        if d.imms & IMMS == IMMS && x.rid > myid && is_empty {
            // I'm slave!
            (x.dds, x.ddr) = (d.ddseq, d.ddseq);
            x.options = d.options;
            x.myimms &= !MS;
            x.imms = d.imms;
            core.timer_stop(x.dbdes_timer);
            self.neigh_sm(core, n, NeighEvent::NegotiationDone);
            self.send_dbdes(core, n);
            return false;
        }
        if d.imms & (I | MS) == 0 && x.rid < myid && x.dds == d.ddseq {
            // I'm master!
            x.options = d.options;
            // It will be set correctly later.
            x.ddr = d.ddseq.wrapping_sub(1);
            x.imms = d.imms;
            self.neigh_sm(core, n, NeighEvent::NegotiationDone);
            return true;
        }
        false
    }

    /// Next packet in the state Exchange.
    fn exchange_dbdes(&mut self, core: &mut Core, n: NeighId, d: &Received<'_>) -> Result<(), Reject> {
        let x = &mut self.neighbors[n];
        if (d.imms ^ x.imms) & MS != 0 {
            return Err(Reject("MS-bit mismatch", d.imms as u32));
        }
        if d.imms & I != 0 {
            return Err(Reject("I-bit mismatch", d.imms as u32));
        }
        if d.options != x.options {
            return Err(Reject("options mismatch", d.options));
        }
        let is_master = x.myimms & MS != 0;
        let expected = if is_master { x.dds } else { x.dds.wrapping_add(1) };
        x.ddr = d.ddseq;
        x.imms = d.imms;
        if d.ddseq != expected {
            return Err(Reject("DD sequence number mismatch", d.ddseq));
        }
        x.dds = if is_master { x.dds.wrapping_add(1) } else { d.ddseq };
        if !self.process_dbdes(core, n, d.lsas) {
            return Ok(());
        }

        let is_done = |p: &OspfProto| (p.neighbors[n].myimms | p.neighbors[n].imms) & M == 0;
        let i = &self.ifaces[self.neighbors[n].ifa];
        let (rxmtint, deadint) = (Btime::secs(i.rxmtint as i64), Btime::secs(i.deadint as i64));
        let timer = self.neighbors[n].dbdes_timer;
        if !is_master {
            self.send_dbdes(core, n);
            if is_done(self) {
                // Use the timer to postpone freeing of the last packet.
                core.timer_start(timer, deadint);
                self.neigh_sm(core, n, NeighEvent::ExchangeDone);
            }
        } else if is_done(self) {
            core.timer_stop(timer);
            self.neighbors[n].last_dbdes = None;
            self.neigh_sm(core, n, NeighEvent::ExchangeDone);
        } else {
            self.send_dbdes(core, n);
            core.timer_start(timer, rxmtint);
        }
        Ok(())
    }

    /// Message about a packet from a known neighbor.
    pub fn log_bad_packet(&mut self, n: NeighId, ty: PacketType, e: Reject) {
        let x = &self.neighbors[n];
        let (rid, name) = (RouterId(x.rid), &self.ifaces[x.ifa].name);
        let (proto, ty, Reject(dsc, val)) = (&self.name, ty.name(), e);
        log_rl!(
            &mut self.log_pkt,
            Remote,
            "{proto}: Bad {ty} packet from nbr {rid} on {name} - {dsc} ({val})"
        );
    }
    /// Message about an LSA or a request in a packet.
    #[allow(clippy::too_many_arguments)]
    pub fn log_bad_lsa(&mut self, n: NeighId, what: &str, ty: LsaType, id: u32, rt: u32, pkt: &str, dsc: &str) {
        let x = &self.neighbors[n];
        let (rid, name) = (RouterId(x.rid), &self.ifaces[x.ifa].name);
        let (id, rt, proto) = (RouterId(id), RouterId(rt), &self.name);
        let ty = ty.0;
        log_rl!(
            &mut self.log_lsa,
            Remote,
            "{proto}: Bad {what} (Type: {ty:04x}, Id: {id}, Rt: {rt}) in {pkt}"
        );
        if self.log_lsa.drop == 0 {
            log_remote!("{proto}:   received from nbr {rid} on {name} - {dsc}");
        }
    }
}
