//! Link state acknowledgements (`lsack.c`).

use crate::dbdes::lsa_headers;
use crate::lsa::{lsa_compare, LsaHeader};
use crate::iface::IfaceId;
use crate::lsdb::LsaKey;
use crate::lsupd::dump_lsahdr;
use crate::neighbor::{NeighEvent, NeighId};
use crate::packet::{Packet, PacketType};
use crate::proto::OspfProto;
use crate::*;
use std::cmp::Ordering;

type RawHeader = [u8; LsaHeader::LEN];

impl OspfProto {
    fn dump_lsack(&self, core: &Core, pkt: &[u8]) {
        self.dump_common(core, pkt);
        lsa_headers(&pkt[self.pkt_hdrlen()..]).for_each(|h| dump_lsahdr(self, core, &h));
    }

    /// Number of acknowledgements in one packet.
    fn max_lsacks(&self, ifa: IfaceId) -> usize {
        (self.pkt_maxsize(ifa).saturating_sub(self.pkt_hdrlen()) / LsaHeader::LEN).max(1)
    }
    /// Packets with acknowledgements, RFC 2328 13.5.
    fn build_lsacks(&self, n: NeighId, acks: &[RawHeader]) -> Vec<Vec<u8>> {
        let ifa = self.neighbors[n].ifa;
        let max = self.max_lsacks(ifa);
        let build = |part: &[RawHeader]| {
            let mut b = self.pkt_new(ifa, PacketType::Lsack);
            part.iter().for_each(|h| b.extend_from_slice(h));
            b
        };
        acks.chunks(max).map(build).collect()
    }
    /// Acknowledge LSAs immediately to the neighbor.
    pub fn send_direct_acks(&mut self, core: &mut Core, n: NeighId, acks: &[RawHeader]) {
        for mut b in self.build_lsacks(n, acks) {
            if self.packets_traced(core) {
                let (rid, name) = self.neigh_name(n);
                ptrace!(self, core, D_PACKETS, "LSACK packet sent to nbr {rid} on {name}");
                self.dump_lsack(core, &b);
            }
            self.send_to_nbr(core, n, &mut b);
        }
    }
    /// Acknowledge LSAs of a neighbor to the whole network.
    pub fn send_delayed_acks(&mut self, core: &mut Core, n: NeighId) {
        let acks = std::mem::take(&mut self.neighbors[n].delayed_acks);
        self.send_acks_to_all(core, n, &acks);
    }
    fn send_acks_to_all(&mut self, core: &mut Core, n: NeighId, acks: &[RawHeader]) {
        let ifa = self.neighbors[n].ifa;
        for mut b in self.build_lsacks(n, acks) {
            if self.packets_traced(core) {
                ptrace!(self, core, D_PACKETS, "LSACK packet sent via {}", self.ifaces[ifa].name);
                self.dump_lsack(core, &b);
            }
            self.send_to_iface(core, ifa, &mut b);
        }
    }

    /// There is no reason to delay acknowledgements which fill a packet. Others wait for
    /// more of them, as packets with a few ones would be a needless work for neighbors.
    pub fn send_enough_acks(&mut self, core: &mut Core, n: NeighId) {
        let max = self.max_lsacks(self.neighbors[n].ifa);
        let acks = &mut self.neighbors[n].delayed_acks;
        if acks.len() >= max {
            let others = acks.split_off(acks.len() / max * max);
            let full = std::mem::replace(acks, others);
            self.send_acks_to_all(core, n, &full);
        }
    }

    /// Remove acknowledged LSAs from the retransmission list, RFC 2328 13.7
    /// (`ospf_receive_lsack`).
    pub fn receive_lsack(&mut self, core: &mut Core, n: NeighId, pkt: &Packet<'_>) {
        if self.packets_traced(core) {
            let (rid, name) = self.neigh_name(n);
            ptrace!(self, core, D_PACKETS, "LSACK packet received from nbr {rid} on {name}");
            self.dump_lsack(core, pkt.data);
        }
        // Not in RFC
        self.neigh_sm(core, n, NeighEvent::HelloReceived);

        let ifa = self.neighbors[n].ifa;
        for lsa in lsa_headers(pkt.body()) {
            let (ty, domain) = self.lsa_type_domain(lsa.type_raw as u32, lsa.id, ifa);
            let en = self.lsdb.find_any(LsaKey { domain, ty, id: lsa.id, rt: lsa.rt });
            let Some(en) = en else { continue };
            // Every newer instance is flooded at once, so this is the one which was sent.
            let sent = self.lsdb[en].header(core.now());
            if lsa_compare(&lsa, &sent) == Ordering::Equal {
                if self.lsa_acked(core, n, en) {
                    self.lsa_flushed(core, en);
                }
                continue;
            }
            if !self.lsdb[en].waiting.contains(n.index()) {
                continue;
            }
            let (rid, name) = self.neigh_name(n);
            let show = |h: &LsaHeader| format!("Seq: {:08x}, Age: {:>4}, Sum: {:04x}", h.sn, h.age, h.checksum);
            let (id, rt) = (RouterId(lsa.id), RouterId(lsa.rt));
            ptrace!(self, core, D_PACKETS, "Strange LSACK from nbr {rid} on {name}");
            ptrace!(self, core, D_PACKETS, "    Type: {:04x}, Id: {id}, Rt: {rt}", ty.0);
            ptrace!(self, core, D_PACKETS, "    I have: {}", show(&sent));
            ptrace!(self, core, D_PACKETS, "    It has: {}", show(&lsa));
        }
        self.resend_lsas(core, n);
        self.gr_acknowledged(core);
    }
}
