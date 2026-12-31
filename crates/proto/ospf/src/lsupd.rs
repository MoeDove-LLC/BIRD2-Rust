//! Link state updates and flooding (`lsupd.c`).

use crate::body::lsa_validate;
use crate::iface::{IfaceId, IfaceState, OspfIface};
use crate::lsa::*;
use crate::lsdb::{LsaId, LsaKey, LsdbSpan};
use crate::neighbor::{NeighEvent, NeighId, NeighState, Resend};
use crate::packet::{push_u32, Packet, PacketType, Reject};
use crate::proto::{AreaId, OspfProto};
use crate::*;
use std::cmp::Ordering;

/// Largest number of LSAs sent again without an acknowledgement. They fit to the
/// usual buffer of a socket.
const MAX_RESEND: usize = 2048;

/// `ospf_dump_lsahdr`
pub fn dump_lsahdr(p: &OspfProto, core: &Core, h: &LsaHeader) {
    ptrace!(
        p,
        core,
        D_PACKETS,
        "    LSA      Type: {:04x}, Id: {}, Rt: {}, Seq: {:08x}, Age: {}, Sum: {:04x}",
        h.etype(p.ospf2),
        RouterId(h.id),
        RouterId(h.rt),
        h.sn,
        h.age,
        h.checksum
    );
}

/// Received LSA which is newer than ours.
struct NewerLsa<'a> {
    key: LsaKey,
    /// Entry for the key, maybe without any LSA
    entry: Option<LsaId>,
    lsa: LsaHeader,
    /// The header as it was in the packet
    header: &'a [u8; LsaHeader::LEN],
    body: &'a [u8],
}

/// The first LSA to be sent does not fit to any packet.
struct TooLarge;

/// Take the first LSA from a packet.
fn split_lsa<'a>(rest: &mut &'a [u8], plen: usize) -> Result<(LsaHeader, &'a [u8]), Reject> {
    let too_short = || Reject("too short", plen as u32);
    let lsa = LsaHeader::decode(rest).ok_or_else(too_short)?;
    let len = lsa.length as usize;
    let (raw, next) = rest.split_at_checked(len).ok_or_else(too_short)?;
    if !len.is_multiple_of(4) || len <= LsaHeader::LEN {
        return Err(Reject("invalid LSA length", len as u32));
    }
    *rest = next;
    Ok((lsa, raw))
}

/// Retransmission lists and flooding rules.
impl OspfProto {
    /// `lsa_flooding_allowed`
    pub fn flooding_allowed(&self, ty: LsaType, domain: u32, i: &OspfIface) -> bool {
        // Handle inactive vlinks
        if i.state == IfaceState::Down {
            return false;
        }
        // RFC 5340 4.5.2 (Case 2)
        match ty.scope() {
            LsaScope::Link => i.iface_id == domain,
            LsaScope::Area => self.areas[i.oa].id == domain,
            LsaScope::As => !i.is_vlink() && self.areas[i.oa].is_ext(),
            LsaScope::Reserved => false,
        }
    }
    /// Whether a neighbor with the options accepts the type (`lsa_is_acceptable`).
    ///
    /// The option N is not checked for NSSA-LSAs, as it is only in hello packets.
    pub fn lsa_is_acceptable(&self, ty: LsaType, options: u32) -> bool {
        !self.ospf2 || !ty.is_opaque() || options & OPT_O != 0
    }

    /// Wait for an acknowledgement of an LSA (`ospf_lsa_lsrt_up`).
    fn lsa_sent(&mut self, core: &mut Core, en: LsaId, n: NeighId, is_changed: bool) {
        let Some(e) = self.lsdb.get_quietly(en) else { return };
        e.is_change_waiting |= is_changed;
        if !e.waiting.insert(n.index()) {
            return;
        }
        e.ret_count += 1;
        let x = &mut self.neighbors[n];
        x.unacked += 1;
        x.unacked_span.extend(en);
        if x.unacked == 1 {
            core.timer_start(x.lsrt_timer, Btime::secs(self.ifaces[x.ifa].rxmtint as i64));
        }
    }
    /// The neighbor has an LSA (`ospf_lsa_lsrt_down`). Returns whether it was
    /// waited for.
    pub fn lsa_acked(&mut self, core: &mut Core, n: NeighId, en: LsaId) -> bool {
        let Some(e) = self.lsdb.get_quietly(en) else { return false };
        if !e.waiting.remove(n.index()) {
            return false;
        }
        e.release();
        let x = &mut self.neighbors[n];
        if let Some(r) = x.resend.as_mut().filter(|r| r.next.is_behind(en)) {
            r.pending = r.pending.saturating_sub(1);
            r.window = MAX_RESEND.min(r.window + 1);
        }
        x.unacked -= 1;
        if x.unacked == 0 {
            x.unacked_span = LsdbSpan::default();
            core.timer_stop(x.lsrt_timer);
        }
        true
    }
    /// The neighbor does not have to send an LSA any more (`ospf_lsa_lsrq_down`).
    fn lsa_received(&mut self, core: &mut Core, n: NeighId, key: LsaKey) {
        let x = &mut self.neighbors[n];
        if x.requests.remove(key) && x.requests.is_empty() {
            core.timer_stop(x.lsrq_timer);
            if x.state == NeighState::Loading {
                self.neigh_sm(core, n, NeighEvent::LoadingDone);
            }
        }
    }
    /// LSAs being flushed are not in database descriptions, so they have to be sent
    /// (`ospf_add_flushed_to_lsrt`).
    pub fn add_flushed_to_rxmt(&mut self, core: &mut Core, n: NeighId) {
        let is_flushed = |e: &lsdb::LsaEntry| e.is_max_age() && e.has_body();
        let list = self.lsdb.iter().filter(|(_, e)| is_flushed(e)).map(|(en, _)| en);
        for en in list.collect::<Vec<_>>() {
            if self.lsa_wanted(en, n) {
                self.lsa_sent(core, en, n, true);
            }
        }
        // If we found any flushed LSA, we send them ASAP
        let timer = self.neighbors[n].lsrt_timer;
        if core.timer_active(timer) {
            core.timer_start(timer, Btime::ZERO);
        }
    }
}

/// Sending.
impl OspfProto {
    fn dump_lsupd(&self, core: &Core, pkt: &[u8]) {
        self.dump_common(core, pkt);
        let Some((count, mut rest)) = pkt[self.pkt_hdrlen()..].split_at_checked(4) else { return };
        for _ in 0..bytes::get_u32(count) {
            match split_lsa(&mut rest, pkt.len()) {
                Ok((lsa, _)) => dump_lsahdr(self, core, &lsa),
                Err(_) => {
                    ptrace!(self, core, D_PACKETS, "    LSA      invalid");
                    return;
                }
            }
        }
    }

    /// Longest packet which may be sent regardless of the MTU. Fixed buffers limit
    /// also sending.
    fn max_lsupd(&self, ifa: IfaceId) -> usize {
        let i = &self.ifaces[ifa];
        let limit = match i.cf.rx_buffer {
            0 => config::MAX_PKT_SIZE,
            size => size.max(i.tx_length),
        };
        limit.saturating_sub(i.tx_hdrlen) as usize
    }

    /// Packet with as many of the first LSAs as possible (`ospf_prepare_lsupd`).
    /// Returns also the number of processed LSAs, which is never zero, and nothing
    /// instead of the packet when none of them exists any more.
    fn build_lsupd(
        &self,
        now: Btime,
        ifa: IfaceId,
        list: &[LsaId],
    ) -> (Result<Option<Vec<u8>>, TooLarge>, usize) {
        let delay = self.ifaces[ifa].inftransdelay as u16;
        let max = self.pkt_maxsize(ifa);
        let mut b = self.pkt_new(ifa, PacketType::Lsupd);
        let count_at = b.len();
        push_u32(&mut b, 0);
        let (mut count, mut done) = (0, 0);
        for id in list {
            let Some(e) = self.lsdb.get(*id).filter(|e| e.has_body()) else {
                done += 1;
                continue;
            };
            let len = b.len() + LsaHeader::LEN + e.body.len();
            if len > max {
                if count > 0 {
                    break;
                }
                if len > self.max_lsupd(ifa) {
                    return (Err(TooLarge), done + 1);
                }
            }
            let lsa = e.header(now);
            let age = lsa.age.saturating_add(delay).min(LSA_MAXAGE);
            b.extend_from_slice(&LsaHeader { age, ..lsa }.to_bytes());
            b.extend_from_slice(&e.body);
            count += 1;
            done += 1;
        }
        bytes::put_u32(&mut b[count_at..], count);
        (Ok((count > 0).then_some(b)), done)
    }
    /// The LSA cannot be sent. It would stay in retransmission lists forever.
    fn report_too_large(&mut self, core: &mut Core, ifa: IfaceId, en: LsaId) {
        let e = &self.lsdb[en];
        log_rl!(
            &mut self.log_lsa,
            Err,
            "{}: LSA too large to send on {} (Type: {:04x}, Id: {}, Rt: {})",
            self.name,
            self.ifaces[ifa].name,
            e.ty.0,
            RouterId(e.lsa.id),
            RouterId(e.lsa.rt)
        );
        for n in self.ifaces[ifa].neighbors.clone() {
            self.lsa_acked(core, n, en);
        }
    }

    /// Send at least `min` of LSAs to all neighbors on an interface
    /// (`ospf_flood_lsupd`). Returns how many of them were sent; the rest would not
    /// fill a packet.
    fn flood_lsupd(&mut self, core: &mut Core, ifa: IfaceId, list: &[LsaId], min: usize) -> usize {
        let mut sent = 0;
        while sent < min {
            let (pkt, count) = self.build_lsupd(core.now(), ifa, &list[sent..]);
            sent += count;
            let mut b = match pkt {
                Ok(Some(b)) => b,
                Ok(None) => continue,
                Err(TooLarge) => {
                    self.report_too_large(core, ifa, list[sent - 1]);
                    continue;
                }
            };
            if self.packets_traced(core) {
                ptrace!(self, core, D_PACKETS, "LSUPD packet flooded via {}", self.ifaces[ifa].name);
                self.dump_lsupd(core, &b);
            }
            self.send_to_iface(core, ifa, &mut b);
        }
        sent
    }

    /// Send LSAs to one neighbor (`ospf_send_lsupd`).
    pub fn send_lsupd(&mut self, core: &mut Core, list: &[LsaId], n: NeighId) {
        let ifa = self.neighbors[n].ifa;
        let mut sent = 0;
        while sent < list.len() {
            let (pkt, count) = self.build_lsupd(core.now(), ifa, &list[sent..]);
            sent += count;
            let mut b = match pkt {
                Ok(Some(b)) => b,
                Ok(None) => continue,
                Err(TooLarge) => {
                    self.report_too_large(core, ifa, list[sent - 1]);
                    continue;
                }
            };
            if self.packets_traced(core) {
                let (rid, name) = self.neigh_name(n);
                ptrace!(self, core, D_PACKETS, "LSUPD packet sent to nbr {rid} on {name}");
                self.dump_lsupd(core, &b);
            }
            self.send_to_nbr(core, n, &mut b);
        }
    }

    /// Send LSAs from the retransmission list again (`ospf_rxmt_lsupd`), from its
    /// beginning. The original sends the same number of LSAs, but it waits for the
    /// timer before each part of them, so thousands of LSAs lost by a full buffer of
    /// the neighbor took minutes.
    pub fn rxmt_lsupd(&mut self, core: &mut Core, n: NeighId) {
        let window = 2 * self.ifaces[self.neighbors[n].ifa].flood_queue_size;
        let x = &mut self.neighbors[n];
        x.resend = Some(Resend { next: x.unacked_span.cursor(), since: core.now(), pending: 0, window });
        self.resend_lsas(core, n);
    }
    /// Continue as soon as the neighbor has acknowledged enough of the last part.
    pub fn resend_lsas(&mut self, core: &mut Core, n: NeighId) {
        let Some(x) = self.neighbors.get_mut(n) else { return };
        let Some(mut r) = x.resend else { return };
        if r.pending > r.window / 2 || x.state < NeighState::Exchange {
            return;
        }
        let mut list = vec![];
        while r.pending < r.window {
            let Some(en) = self.lsdb.next_in(x.unacked_span, &mut r.next) else { break };
            let e = &self.lsdb[en];
            if e.waiting.contains(n.index()) && e.inst_time <= r.since {
                list.push(en);
                r.pending += 1;
            }
        }
        x.resend = if list.is_empty() { None } else { Some(r) };
        if list.is_empty() {
            return;
        }
        let (timer, rxmtint) = (x.lsrt_timer, self.ifaces[x.ifa].rxmtint);
        core.timer_start(timer, Btime::secs(rxmtint as i64));
        self.send_lsupd(core, &list, n);
    }

    /// Put an LSA to the queue of an interface (`ospf_enqueue_lsa`).
    fn enqueue_lsa(&mut self, core: &mut Core, en: LsaId, ifa: IfaceId) {
        // Exception for local Grace-LSA, they are flooded synchronously
        let e = &self.lsdb[en];
        if e.ty == LsaType::GR && e.lsa.rt == self.router_id {
            self.flood_lsupd(core, ifa, &[en], 1);
            return;
        }
        if self.ifaces[ifa].flood_queue.len() >= self.ifaces[ifa].flood_queue_size {
            // If we already have full queue, we send some packets
            let mut queue = std::mem::take(&mut self.ifaces[ifa].flood_queue);
            let sent = self.flood_lsupd(core, ifa, &queue, queue.len().div_ceil(2));
            queue.drain(..sent).for_each(|en| self.lsa_release(en));
            self.ifaces[ifa].flood_queue = queue;
        }
        if let Some(e) = self.lsdb.get_quietly(en) {
            e.ret_count += 1;
        }
        self.ifaces[ifa].flood_queue.push(en);
        if !core.event_active(self.flood_event) {
            core.event_schedule(self.flood_event);
        }
    }
    /// Send all waiting LSAs (`ospf_flood_event`).
    pub fn flood_queued(&mut self, core: &mut Core) {
        for ifa in self.iface_list.clone() {
            let mut queue = std::mem::take(&mut self.ifaces[ifa].flood_queue);
            self.flood_lsupd(core, ifa, &queue, queue.len());
            queue.drain(..).for_each(|en| self.lsa_release(en));
            self.ifaces[ifa].flood_queue = queue;
        }
    }

    /// To be called when neighbors of an interface have changed.
    pub fn update_flood_list(&mut self) {
        let has_neighbors = |ifa: &IfaceId| !self.ifaces[*ifa].neighbors.is_empty();
        self.flood_list = self.iface_list.iter().copied().filter(has_neighbors).collect();
    }
    /// Send an LSA to neighbors, RFC 2328 13.3 (`ospf_flood_lsa`). `from` is the
    /// neighbor who sent it to us. Returns whether it was flooded back to the
    /// network it came from.
    pub fn flood_lsa(&mut self, core: &mut Core, en: LsaId, from: Option<NeighId>) -> bool {
        let e = &self.lsdb[en];
        let (key, lsa) = (e.key(), e.lsa);
        let is_changed = self.refreshed_lsa.take() != Some((en, lsa.sn));
        let from_ifa = from.map(|n| self.neighbors[n].ifa);
        let mut is_back = false;
        for pos in 0.. {
            let Some(ifa) = self.flood_list.get(pos).copied() else { break };
            let i = &self.ifaces[ifa];
            if i.stub || !self.flooding_allowed(key.ty, key.domain, i) {
                continue;
            }
            let mut is_used = false;
            for pos in 0.. {
                let Some(n) = self.ifaces[ifa].neighbors.get(pos).copied() else { break };
                if self.flood_to_neighbor(core, en, key, &lsa, n) && Some(n) != from {
                    // 13.3 (1d) - add LSA to the link state retransmission list
                    self.lsa_sent(core, en, n, is_changed);
                    is_used = true;
                }
            }
            // 13.3 (2)
            if !is_used {
                continue;
            }
            if let Some(from) = from.filter(|_| from_ifa == Some(ifa)) {
                let i = &self.ifaces[ifa];
                let rid = self.neighbors[from].rid;
                // 13.3 (3), (4)
                if rid == i.drid || rid == i.bdrid || i.state == IfaceState::Backup {
                    continue;
                }
                is_back = true;
            }
            // 13.3 (5) - finally flood the packet
            self.enqueue_lsa(core, en, ifa);
        }
        is_back
    }
    /// Whether a neighbor should get an LSA. It is also removed from the request
    /// list of the neighbor.
    fn flood_to_neighbor(&mut self, core: &mut Core, en: LsaId, key: LsaKey, lsa: &LsaHeader, n: NeighId) -> bool {
        let x = &self.neighbors[n];
        // 13.3 (1a)
        if x.state < NeighState::Exchange {
            return false;
        }
        let options = x.options;
        // 13.3 (1b)
        if x.state < NeighState::Full {
            if let Some(req) = x.requests.get(key) {
                let order = lsa_compare(lsa, req);
                // If same or newer, remove LSA from the link state request list
                if order != Ordering::Less {
                    self.lsa_received(core, n, key);
                }
                // It does not have to acknowledge an older one, either.
                if order == Ordering::Equal {
                    self.lsa_acked(core, n, en);
                }
                // If older or same, skip processing of this neighbor
                if order != Ordering::Greater {
                    return false;
                }
            }
        }
        // Check whether optional LSAs are supported by neighbor
        self.lsa_is_acceptable(key.ty, options)
    }
}

/// Reception.
impl OspfProto {
    /// `ospf_receive_lsupd`, RFC 2328 13.
    pub fn receive_lsupd(&mut self, core: &mut Core, n: NeighId, pkt: &Packet<'_>) {
        let plen = pkt.data.len();
        let Some((count, mut rest)) = pkt.body().split_at_checked(4) else {
            return self.log_bad_packet(n, pkt.ty, Reject("too short", plen as u32));
        };
        if self.packets_traced(core) {
            let (rid, name) = self.neigh_name(n);
            ptrace!(self, core, D_PACKETS, "LSUPD packet received from nbr {rid} on {name}");
            self.dump_lsupd(core, pkt.data);
        }
        // Questionable
        self.neigh_sm(core, n, NeighEvent::HelloReceived);

        let mut direct_acks = vec![];
        for _ in 0..bytes::get_u32(count) {
            let result =
                split_lsa(&mut rest, plen).and_then(|(_, raw)| self.receive_lsa(core, n, raw, &mut direct_acks));
            if let Err(e) = result {
                self.log_bad_packet(n, pkt.ty, e);
                // There is no defined error event for malformed LSUPD, we abuse BadLSReq
                self.neigh_sm(core, n, NeighEvent::BadLsReq);
                return;
            }
            // The LSA might have ended the adjacency by a change of a designated router.
            if self.neighbors.get(n).is_none_or(|x| x.state < NeighState::Exchange) {
                return;
            }
        }
        self.send_direct_acks(core, n, &direct_acks);
        self.send_enough_acks(core, n);
        self.resend_lsas(core, n);

        // Send enqueued LSAs immediately, do not wait for the event
        if core.event_active(self.flood_event) {
            core.event_postpone(self.flood_event);
            self.flood_queued(core);
        }

        // During loading, we should ask for another batch of LSAs. This is only
        // vaguely mentioned in RFC 2328. We send a new LSREQ if all requests sent in
        // the last packet were already answered.
        let x = &self.neighbors[n];
        if x.requests.is_request_done() {
            let (timer, rxmtint) = (x.lsrq_timer, self.ifaces[x.ifa].rxmtint);
            self.send_lsreq(core, n);
            core.timer_start(timer, Btime::secs(rxmtint as i64));
        }
    }

    /// Checks of an LSA which do not depend on the database.
    fn lsupd_lsa_error(&self, ifa: IfaceId, ty: LsaType, lsa: &LsaHeader, raw: &[u8]) -> Option<&'static str> {
        let is_ext = self.areas[self.ifaces[ifa].oa].is_ext();
        // RFC 2328 13. (1) - verify LSA checksum
        if lsa.checksum == 0 || !lsa_verify_checksum(raw) {
            Some("invalid checksum")
        // RFC 2328 13. (2)
        } else if ty == LsaType::default() {
            Some("unknown type")
        // RFC 5340 4.5.1 (2) and RFC 2328 13. (3)
        } else if !is_ext && ty.scope() == LsaScope::As {
            Some("AS scope in stub area")
        // Errata 3746 to RFC 2328 - rt-summary-LSAs forbidden in stub areas
        } else if !is_ext && ty == LsaType::SUM_RT {
            Some("rt-summary-LSA in stub area")
        // RFC 5340 4.5.1 (3)
        } else if ty.scope() == LsaScope::Reserved {
            Some("invalid scope")
        } else {
            None
        }
    }

    /// Process one LSA, given with its header.
    fn receive_lsa(
        &mut self,
        core: &mut Core,
        n: NeighId,
        raw: &[u8],
        direct_acks: &mut Vec<[u8; LsaHeader::LEN]>,
    ) -> Result<(), Reject> {
        let ifa = self.neighbors[n].ifa;
        let (Some(lsa), Some(header)) = (LsaHeader::decode(raw), raw.first_chunk::<{ LsaHeader::LEN }>()) else {
            return Err(Reject("too short", raw.len() as u32));
        };
        let body = &raw[LsaHeader::LEN..];
        let (ty, domain) = self.lsa_type_domain(lsa.type_raw as u32, lsa.id, ifa);
        if let Some(dsc) = self.lsupd_lsa_error(ifa, ty, &lsa, raw) {
            self.log_bad_lsa(n, "LSA", ty, lsa.id, lsa.rt, "LSUPD", dsc);
            return Ok(());
        }
        let key = LsaKey { domain, ty, id: lsa.id, rt: lsa.rt };
        // Find local copy of LSA in link state database
        let entry = self.lsdb.find_any(key);
        let new = NewerLsa { key, entry, lsa, header, body };
        let Some(en) = entry.filter(|en| self.lsdb[*en].has_body()) else {
            // 13. (4) - ignore maxage LSA if i have no local copy
            if lsa.age == LSA_MAXAGE && self.padj == 0 {
                // 13.5. - schedule ACKs (tbl 19, case 5)
                direct_acks.push(*header);
            } else {
                self.receive_newer_lsa(core, n, None, &new);
            }
            return Ok(());
        };
        let order = lsa_compare(&lsa, &self.lsdb[en].header(core.now()));
        // 13. (5) - received LSA is newer
        if order == Ordering::Greater {
            self.receive_newer_lsa(core, n, Some(en), &new);
            return Ok(());
        }
        // 13. (6) - received LSA is in Link state request list (but not newer)
        if self.neighbors[n].requests.get(key).is_some() {
            return Err(Reject("error in LSA database exchange", 0));
        }
        // 13. (7) - received LSA is same
        if order == Ordering::Equal {
            let i = &self.ifaces[ifa];
            let is_backup = i.state == IfaceState::Backup && self.neighbors[n].rid == i.drid;
            // Duplicate LSA, treat as implicit ACK; 13.5. - schedule ACKs (tbl 19, cases 3+4)
            if !self.lsa_acked(core, n, en) {
                direct_acks.push(*header);
            } else if is_backup {
                self.neighbors[n].delayed_acks.push(*header);
            }
            return Ok(());
        }
        // 13. (8) - received LSA is older. Seqnum is wrapping, wait until it is flushed
        let e = &self.lsdb[en];
        if e.is_max_age() && e.lsa.sn == LSA_MAXSEQNO {
            return Ok(());
        }
        // Send newer local copy back to neighbor, but not too often
        let now = core.now();
        if e.answered.is_zero() || now - e.answered >= MINLSARRIVAL {
            self.lsdb[en].answered = now;
            self.send_lsupd(core, &[en], n);
        }
        Ok(())
    }

    /// RFC 2328 13. (5), `en` is the older instance.
    fn receive_newer_lsa(&mut self, core: &mut Core, n: NeighId, en: Option<LsaId>, new: &NewerLsa<'_>) {
        let &NewerLsa { key, entry, ref lsa, header, body } = new;
        let ifa = self.neighbors[n].ifa;
        let oa = self.ifaces[ifa].oa;
        let is_own_net = |p: &Self| p.ospf2 && key.ty == LsaType::NET && p.is_own_address(oa, key.id);
        let is_own = !self.gr_recovery && (key.rt == self.router_id || is_own_net(self));
        // 13. (5a) - enforce minimum time between updates for received LSAs
        // We also use this to ratelimit reactions to received self-originated LSAs
        //
        // The end of an LSA does not wait. Where routers form a circle, an old instance may go round, and
        // its end behind it: each router would refuse the end, as it has just got the LSA, and pass
        // the old instance to the next one, which has forgotten it meanwhile.
        let is_end = lsa.age == LSA_MAXAGE && !is_own;
        if !is_end && en.is_some_and(|en| core.now() - self.lsdb[en].inst_time < MINLSARRIVAL) {
            ptrace!(self, core, D_EVENTS, "Skipping LSA received in less that MinLSArrival");
            return;
        }
        if !lsa_validate(key.ty, self.ospf2, body) {
            self.log_bad_lsa(n, "LSA", key.ty, key.id, key.rt, "LSUPD", "invalid body");
            // Some router far away may have originated it, and we would never get another one. The
            // adjacency does not have to wait for what is not needed for routes.
            if !key.ty.affects_routes() {
                self.lsa_received(core, n, key);
            }
            return;
        }
        let body: LsaBody = body.into();

        // 13. (5f) - handle self-originated LSAs, see also 13.4.
        if is_own {
            ptrace!(self, core, D_EVENTS, "Received unexpected self-originated LSA");
            self.advance_lsa(core, en, lsa, key, body);
            return;
        }

        // 13. (5c) - remove old LSA from all retransmission lists
        //
        // We only need to remove it from the retransmission list of the neighbor that
        // send us the new LSA. The old LSA is automatically replaced in
        // retransmission lists by the new LSA.
        if let Some(en) = en {
            self.lsa_acked(core, n, en);
        }

        // 13. (5d) - install new LSA into database
        let en = entry.unwrap_or_else(|| self.lsdb.insert(key));
        self.install_lsa(core, en, lsa, body);

        // RFC 5340 4.4.3 Events 6+7 - new Link LSA received
        if key.ty == LsaType::LINK {
            self.notify_net_lsa(ifa);
        }
        // RFC 3623 3.1 - entering graceful restart helper mode
        if key.ty == LsaType::GR {
            self.neigh_notify_grace_lsa(core, n, en);
        }
        // Link received pre-restart router LSA
        if self.gr_recovery && key.ty == LsaType::RT && key.rt == self.router_id {
            self.areas[oa].rt_lsa = Some(en);
        }

        // 13. (5b) - flood new LSA
        let from = self.neighbors.contains(n).then_some(n);
        let is_back = self.flood_lsa(core, en, from);

        // 13.5. - schedule ACKs (tbl 19, cases 1+2)
        let i = &self.ifaces[ifa];
        if let Some(x) = self.neighbors.get_mut(n).filter(|_| !is_back) {
            if i.state != IfaceState::Backup || x.rid == i.drid {
                x.delayed_acks.push(*header);
            }
        }
        self.lsa_flushed(core, en);
    }
    /// `ospf_addr_is_local`
    fn is_own_address(&self, oa: AreaId, ip: u32) -> bool {
        let ip = IpAddr::from_ip4(Ip4(ip));
        self.ifaces.iter().any(|(_, i)| i.oa == oa && i.addr.as_ref().is_some_and(|a| a.ip == ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testnet::*;

    /// An LSA may change once in MinLSArrival, but its end is accepted at once. Otherwise, old instances
    /// could go round in a circle of routers with their ends behind them.
    #[test]
    fn end_of_a_new_lsa() {
        let mut net = TestNet::v2(r#"area 0 { interface "eth1" { type ptp; }; };"#);
        let ifa = net.iface(1, IfaceState::Ptp);
        net.neighbor(ifa, r(2), "10.1.1.2", 0);
        let mut receive = |rt: u32, sn: i32, age: u16, metric: u32| {
            let body = ext2("172.16.0.0/16", metric).body(true);
            let length = (LsaHeader::LEN + body.len()) as u16;
            let id = ip("172.16.0.0").to_ip4().0;
            let ty = LsaType::EXT.to_v2() as u16;
            let mut h = LsaHeader { type_raw: ty, id, rt, sn, age, length, ..LsaHeader::default() };
            h.generate_checksum(&body);
            let raw = [&h.to_bytes()[..], &body].concat();
            net.with(|p, core| {
                let n = p.neighbors.ids()[0];
                assert!(p.receive_lsa(core, n, &raw, &mut vec![]).is_ok());
                let en = p.lsdb.iter().find(|(_, e)| e.ty == LsaType::EXT && e.lsa.rt == rt).unwrap().0;
                let known = (p.lsdb[en].lsa.sn, p.lsdb[en].is_max_age());
                // As if it had come just now, however long the test takes.
                p.lsdb[en].inst_time = core.now() + Btime::secs(1);
                known
            })
        };
        const FIRST: i32 = i32::MIN + 1;
        assert_eq!(receive(r(3), FIRST, 0, 1), (FIRST, false));
        assert_eq!(receive(r(3), FIRST + 1, 0, 2), (FIRST, false));
        assert_eq!(receive(r(3), FIRST, LSA_MAXAGE, 1), (FIRST, true));
        // Nobody has to confirm the end, so the LSA is forgotten already and a new one is accepted.
        assert_eq!(receive(r(3), FIRST + 1, 0, 2), (FIRST + 1, false));
        // Our reactions to our own LSAs are limited in any case.
        let own = receive(r(1), FIRST, 0, 1);
        assert_eq!(receive(r(1), i32::MAX - 1, LSA_MAXAGE, 1), own);
    }
}
