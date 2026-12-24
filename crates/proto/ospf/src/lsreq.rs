//! Link state requests (`lsreq.c`).

use crate::lsdb::LsaKey;
use crate::neighbor::{NeighEvent, NeighId};
use crate::packet::{push_u32, Packet, PacketType};
use crate::proto::OspfProto;
use crate::*;

/// Length of one request: type, link state ID, advertising router.
const REQUEST: usize = 12;

impl OspfProto {
    fn dump_lsreq(&self, core: &Core, pkt: &[u8]) {
        self.dump_common(core, pkt);
        for r in pkt[self.pkt_hdrlen()..].chunks_exact(REQUEST) {
            let [ty, id, rt] = [0, 4, 8].map(|at| bytes::get_u32(&r[at..]));
            let (id, rt) = (RouterId(id), RouterId(rt));
            ptrace!(self, core, D_PACKETS, "    LSR      Type: {ty:04x}, Id: {id}, Rt: {rt}");
        }
    }

    /// Request missing LSAs, RFC 2328 10.9 (`ospf_send_lsreq`).
    pub fn send_lsreq(&mut self, core: &mut Core, n: NeighId) {
        let ifa = self.neighbors[n].ifa;
        let max = (self.pkt_maxsize(ifa).saturating_sub(self.pkt_hdrlen()) / REQUEST).max(1);
        let mut b = self.pkt_new(ifa, PacketType::Lsreq);
        let mut last = 0;
        for (position, _, lsa) in self.neighbors[n].requests.iter().take(max) {
            push_u32(&mut b, lsa.etype(self.ospf2) as u32);
            push_u32(&mut b, lsa.id);
            push_u32(&mut b, lsa.rt);
            last = position;
        }
        self.neighbors[n].requests.marks[0] = last;

        if self.packets_traced(core) {
            let (rid, name) = self.neigh_name(n);
            ptrace!(self, core, D_PACKETS, "LSREQ packet sent to nbr {rid} on {name}");
            self.dump_lsreq(core, &b);
        }
        self.send_to_nbr(core, n, &mut b);
    }

    /// Send requested LSAs, RFC 2328 10.7 (`ospf_receive_lsreq`).
    pub fn receive_lsreq(&mut self, core: &mut Core, n: NeighId, pkt: &Packet<'_>) {
        if self.packets_traced(core) {
            let (rid, name) = self.neigh_name(n);
            ptrace!(self, core, D_PACKETS, "LSREQ packet received from nbr {rid} on {name}");
            self.dump_lsreq(core, pkt.data);
        }
        // Not in RFC
        self.neigh_sm(core, n, NeighEvent::HelloReceived);

        let ifa = self.neighbors[n].ifa;
        let mut entries = vec![];
        for r in pkt.body().chunks_exact(REQUEST) {
            let [raw, id, rt] = [0, 4, 8].map(|at| bytes::get_u32(&r[at..]));
            let (ty, domain) = self.lsa_type_domain(raw, id, ifa);
            let Some(en) = self.lsdb.find(LsaKey { domain, ty, id, rt }) else {
                self.log_bad_lsa(n, "LSR", ty, id, rt, "LSREQ", "LSA is missing");
                self.neigh_sm(core, n, NeighEvent::BadLsReq);
                return;
            };
            entries.push(en);
        }
        self.send_lsupd(core, &entries, n);
    }
}
