//! Received packets.

use crate::auth::{self, AuthError, Sequence};
use crate::config::{AuthType, TtlSecurity};
use crate::iface::IfaceId;
use crate::neighbor::NeighborId;
use crate::packet::{cmd, Block, Header, Masks, Refusal, RouteReader, UpdateHeader, BLOCK_LENGTH};
use crate::send::Destination;
use crate::table::Route;
use crate::Rip;
use bird_core::log::{log_rl_msg, Level};
use bird_core::prelude::*;

/// How much updates may be reordered on the way: by less than this number of packets and by
/// this time.
const REORDERED_UPDATES: u16 = 16;
pub(crate) const REORDERING_TIME: Btime = Btime::secs(5);

/// Requests for a table with fewer routes are not limited, the answer has just a few packets.
const LARGE_TABLE: usize = 100;

/// Accepted packet.
struct Packet<'a> {
    header: Header,
    masks: Masks,
    /// Data after headers and authentication.
    body: &'a [u8],
    /// Key and sequence number of authentication.
    sequence: Option<(u8, u32)>,
    has_other_form: bool,
}

enum Problem {
    Packet(Refusal),
    Auth(AuthError),
}
impl From<Refusal> for Problem {
    fn from(r: Refusal) -> Problem {
        Problem::Packet(r)
    }
}

impl Rip {
    /// `rip_rx_hook`
    pub(crate) fn receive(&mut self, core: &mut Core, id: IfaceId, data: &[u8], info: &RxInfo) {
        let Some(i) = self.ifaces.get(id) else { return };
        // Ignore packets for other interfaces and own packets.
        if info.lifindex != i.iface.index.get() || info.faddr == i.local {
            return;
        }
        let (addr, name) = (info.faddr, i.iface.name.clone());
        match self.check_packet(core, id, data, info) {
            Ok(pkt) => self.process_packet(core, id, info, &pkt),
            Err(Problem::Packet((why, value))) => self.log_packet(
                core,
                Level::Remote,
                format_args!("Bad packet from {addr} via {name} - {why} ({value})"),
            ),
            Err(Problem::Auth(AuthError::Refused(why, value))) => self.log_packet(
                core,
                Level::Auth,
                format_args!("Authentication failed for {addr} on {name} - {why} ({value})"),
            ),
            Err(Problem::Auth(AuthError::LowSequence { received, last })) => self.log_packet(
                core,
                Level::Auth,
                format_args!(
                    "Authentication failed for {addr} on {name} - lower sequence number (rcv {received}, old {last})"
                ),
            ),
        }
    }

    fn check_packet<'a>(
        &self,
        core: &Core,
        id: IfaceId,
        data: &'a [u8],
        info: &RxInfo,
    ) -> Result<Packet<'a>, Problem> {
        let refuse = |why, value| Err(Problem::Packet((why, value)));
        let i = &self.ifaces[id];
        if self.is_ng() && !info.faddr.is_link_local() {
            return refuse("wrong src address", 0);
        }
        // The neighbor is created later, when the packet is known to be valid.
        let Some((_, local)) = core
            .neigh_lookup_ifa(self.id, info.faddr, Some(&i.iface), NeighFlags::empty())
            .filter(|(scope, _)| i.is_link_up() && *scope > Scope::Host)
        else {
            return refuse("not from neighbor", 0);
        };
        if i.cf.ttl_security == TtlSecurity::On && info.ttl < 255 {
            return refuse("wrong TTL", info.ttl as u32);
        }
        // Diagnostic programs use other ports.
        if info.fport != i.cf.port && data.first() != Some(&cmd::REQUEST) {
            return refuse("wrong src port", info.fport.into());
        }
        if info.truncated {
            return refuse("truncated", data.len() as u32);
        }
        let header = Header::parse(data, i.cf.version_only.then_some(i.cf.version))?;
        let mut start = header.length();
        let (mut length, mut sequence, mut has_other_form) = (data.len(), None, false);
        if !self.is_ng() {
            let n = self.find_neighbor(id, info.faddr).map(|n| &self.neighbors[n]);
            let last = Sequence {
                last: &|key| self.sequences.last(info.lifindex, info.faddr, key),
                may_restart: n.is_none_or(|n| n.routes == 0),
            };
            let v = auth::check(&i.cf, data, start, &last, core.now_real()).map_err(Problem::Auth)?;
            (length, sequence, has_other_form) = (v.length, v.sequence, v.has_other_form);
            if i.cf.auth_type != AuthType::None {
                start += BLOCK_LENGTH;
            }
        }
        let body = data.get(start..length).unwrap_or_default();
        if !body.len().is_multiple_of(BLOCK_LENGTH) {
            return refuse("invalid length", length as u32);
        }
        if header.update.is_some() != i.cf.demand_circuit {
            return refuse("demand circuit mode mismatch", header.update.is_some().into());
        }
        let masks = if header.version == 1 {
            Masks::V1
        } else {
            // A peer prefix describes the remote endpoint, not a local subnet.
            let subnet = local.filter(|a| a.ip.is_ip4() && a.prefix.pxlen() > 0 && !a.has(IfFlags::IA_PEER));
            Masks::V2(subnet.map(|a| (a.ip.to_ip4(), a.prefix.pxlen())))
        };
        Ok(Packet { header, masks, body, sequence, has_other_form })
    }

    fn process_packet(&mut self, core: &mut Core, id: IfaceId, info: &RxInfo, pkt: &Packet<'_>) {
        if info.fport != self.ifaces[id].cf.port {
            return self.receive_query(core, id, info, pkt);
        }
        let is_new = self.find_neighbor(id, info.faddr).is_none();
        let Some(from) = self.get_neighbor(core, id, info.faddr) else { return };
        self.neighbors[from].last_seen = core.now();
        if is_new && pkt.has_other_form {
            // We understand it, but the original does not understand hashed keys.
            log_warn!(
                "{}: {} on {} uses long keys in another way than `authentication long keys` says, it may refuse our packets",
                self.name(core),
                info.faddr,
                self.ifaces[id].iface.name
            );
        }
        if let Some((key, seq)) = pkt.sequence {
            self.sequences.set(info.lifindex, info.faddr, key, seq);
        }
        self.update_bfd(core, from);
        if let Some(update) = pkt.header.update {
            if pkt.header.command == cmd::UPDATE_RESPONSE && self.is_old_update(core, from, update.seq) {
                return;
            }
            if is_new && !self.ifaces[id].cf.passive {
                let has_table = match pkt.header.command {
                    // It gets an answer.
                    cmd::UPDATE_REQUEST => true,
                    // Nothing else was sent since then, or it is still being repeated.
                    cmd::UPDATE_ACK => {
                        let i = &self.ifaces[id];
                        let is_abandoned = i.session.as_ref().is_some_and(|s| s.is_abandoned());
                        update.flush && i.seq.wrapping_sub(update.seq) <= 1 && !is_abandoned
                    }
                    _ => false,
                };
                self.greet_neighbor(core, id, from, has_table);
            }
            self.neighbor_heard(core, id, from);
            match pkt.header.command {
                cmd::UPDATE_ACK => self.receive_ack(core, id, from, update.seq),
                cmd::UPDATE_RESPONSE => self.receive_update(core, id, from, update),
                _ => {}
            }
            if !self.neighbors[from].has_sent_table {
                self.await_tables(core, id);
            }
            if pkt.header.command == cmd::UPDATE_ACK {
                return;
            }
        }
        match pkt.header.command {
            cmd::REQUEST | cmd::UPDATE_REQUEST => self.receive_request(core, id, from, pkt),
            cmd::RESPONSE | cmd::UPDATE_RESPONSE => self.receive_response(core, id, from, pkt),
            other => {
                let (addr, name) = (info.faddr, self.ifaces[id].iface.name.clone());
                self.log_packet(
                    core,
                    Level::Remote,
                    format_args!("Bad packet from {addr} via {name} - unknown command ({other})"),
                );
            }
        }
    }

    /// `rip_receive_request`
    fn receive_request(&mut self, core: &mut Core, id: IfaceId, from: NeighborId, pkt: &Packet<'_>) {
        let i = &self.ifaces[id];
        let addr = self.neighbors[from].addr;
        trace!(core, self.id, D_PACKETS, "Request received from {addr} on {}", i.iface.name);
        let to = Destination { addr, port: i.cf.port, only: Some(from) };
        self.answer_request(core, id, to, pkt);
    }
    /// Request from another port than the usual one. It is not from a neighbor
    /// but from a diagnostic program (RFC 2453, section 3.9.1).
    fn receive_query(&mut self, core: &mut Core, id: IfaceId, info: &RxInfo, pkt: &Packet<'_>) {
        let i = &self.ifaces[id];
        trace!(core, self.id, D_PACKETS, "Request received from {} on {}", info.faddr, i.iface.name);
        if !i.cf.passive && !self.answers.limit(core.now()) {
            let to = Destination { addr: info.faddr, port: info.fport, only: None };
            self.answer_request(core, id, to, pkt);
        }
    }
    fn answer_request(&mut self, core: &mut Core, id: IfaceId, to: Destination, pkt: &Packet<'_>) {
        let (ng, infinity) = (self.is_ng(), self.conf().infinity);
        let mut blocks = Block::parse_all(pkt.body, ng);
        let Some(first) = blocks.next() else { return };
        let is_single = pkt.body.len() == BLOCK_LENGTH;
        let i = &self.ifaces[id];
        if is_single && first.is_whole_table(infinity) {
            if i.session.as_ref().is_some_and(|s| s.is_unheard()) {
                // Do not wait for the next repetition, which may be far away. It is on its way to
                // those who ask too often.
                let everybody = i.everybody();
                if self.ifaces[id].repetitions.limit(core.now()) {
                    self.repeat_soon(core, id);
                } else {
                    self.send_table(core, id, everybody, None);
                }
            } else if let Some(s) = &i.session {
                // Regular updates, which would replace the answer, do not come on demand
                // circuits. Therefore, it is sent later there.
                let is_owed = i.cf.demand_circuit && !i.cf.passive && !s.is_whole_for(to.only);
                let owed_to = to.only.filter(|_| is_owed).and_then(|n| self.neighbors.get_mut(n));
                let what = if owed_to.is_some() { "Postponing" } else { "Skipping" };
                owed_to.into_iter().for_each(|n| n.needs_table = true);
                let name = &i.iface.name;
                trace!(core, self.id, D_EVENTS, "{what} request from {} on {name}, TX is busy", to.addr);
            } else if i.cf.demand_circuit && i.has_waiting_changes(core.now()) {
                // Changes for all go first, then the answer.
                to.only.and_then(|n| self.neighbors.get_mut(n)).into_iter().for_each(|n| n.needs_table = true);
            } else if !i.cf.passive {
                // Packets on demand circuits wait for acknowledgments, which is a limit, too.
                let is_large = self.table.len() >= LARGE_TABLE;
                let is_limited = is_large && to.only.is_some() && !i.cf.demand_circuit;
                if is_limited && self.ifaces[id].tables.limit(core.now()) {
                    self.hurry_update(core, id);
                } else {
                    self.send_table(core, id, to, None);
                }
            }
        } else if pkt.header.command == cmd::REQUEST && !i.cf.passive && first.is_route() {
            let is_from_port = to.only.is_some();
            if is_from_port && self.answers.limit(core.now()) {
                return;
            }
            self.send_answer(core, id, (to.addr, to.port), pkt.masks, Block::parse_all(pkt.body, ng));
        }
    }

    /// Was an update on a demand circuit delayed or duplicated on the way? It must not replace
    /// what was received later, as the neighbor would not send that again. The last one may
    /// come again when the acknowledgement was lost; there is nothing newer to be replaced.
    ///
    /// A neighbor which was restarted begins with another number, and packets from the time
    /// before may still come. A request does not tell about a new start, it may be old too. The
    /// original always begins with zero. When this is close to its last number, it is refused for
    /// a while, but such an update is repeated, as it is not acknowledged.
    pub(crate) fn is_old_update(&mut self, core: &Core, from: NeighborId, seq: u16) -> bool {
        let (n, now) = (&mut self.neighbors[from], core.now());
        let is_recent = |at: Btime| now < at + REORDERING_TIME;
        let is_next = n.last_update.is_none_or(|(last, _)| seq.wrapping_sub(last) < REORDERED_UPDATES);
        if !is_next {
            // The last packet before a restart, which makes neighbors forget all routes, may
            // come after the first ones of the new start.
            let near = |number: u16| seq.wrapping_sub(number).wrapping_add(REORDERED_UPDATES) < 2 * REORDERED_UPDATES;
            if n.last_update.is_some_and(|(last, at)| near(last) && is_recent(at))
                || n.previous_update.is_some_and(|(number, at)| near(number) && is_recent(at))
            {
                trace!(core, self.id, D_PACKETS, "Old response from {} ignored", n.addr);
                return true;
            }
            n.previous_update = n.last_update.map(|(last, _)| (last, now));
            // After a restart, nobody answers what was sent before.
            n.unanswered_since = n.unanswered_since.map(|_| now);
        }
        n.last_update = Some((seq, now));
        false
    }
    /// Update on a demand circuit has to be acknowledged.
    fn receive_update(&mut self, core: &mut Core, id: IfaceId, from: NeighborId, update: UpdateHeader) {
        let addr = self.neighbors[from].addr;
        self.send_ack(core, id, addr, update);
        if update.flush {
            let expires = core.now() + self.ifaces[id].cf.timeout_time;
            self.flush_routes(from, expires);
            let n = &mut self.neighbors[from];
            if !std::mem::replace(&mut n.has_sent_table, true) {
                n.unanswered_since = None;
            }
            // This answers the request.
            if self.unheard_neighbors(id).is_empty() {
                self.ifaces[id].request = None;
            }
        } else if !self.neighbors[from].has_sent_table && self.ifaces[id].is_active() {
            // The beginning was missed.
            self.request_from(core, id, addr);
        }
    }
    /// `rip_receive_response`
    fn receive_response(&mut self, core: &mut Core, id: IfaceId, from: NeighborId, pkt: &Packet<'_>) {
        let (addr, ng) = (self.neighbors[from].addr, self.is_ng());
        let i = &self.ifaces[id];
        let (cf, iface) = (i.cf.clone(), i.iface.clone());
        trace!(core, self.id, D_PACKETS, "Response received from {addr} on {}", iface.name);

        let is_kept = pkt.header.update.is_some();
        let expires = if is_kept { Btime::INFINITY } else { core.now() + cf.timeout_time };
        let infinity = self.conf().infinity;
        let mut reader =
            RouteReader { masks: pkt.masks, check_zero: cf.check_zero, infinity, next_hop: IpAddr::NONE };
        let ecmp = self.conf().ecmp;
        for b in Block::parse_all(pkt.body, ng) {
            let r = match reader.read(&b) {
                None => continue,
                Some(Ok(r)) => r,
                Some(Err((net, why))) => {
                    let name = &core.protos[self.id].name;
                    log_rl_msg(
                        &mut self.log_rte,
                        Level::Remote,
                        format_args!("{name}: Ignoring route {net} received from {addr} - {why}"),
                    );
                    continue;
                }
            };
            let metric = r.metric + cf.metric;
            if metric >= infinity {
                self.withdraw_route(core, &r.net, from, ecmp);
                continue;
            }
            let is_third_party = !r.next_hop.is_zero()
                && core
                    .neigh_lookup(self.id, r.next_hop, Some(&iface), NeighFlags::empty())
                    .is_some_and(|(scope, _)| scope > Scope::Host);
            let next_hop = if is_third_party { r.next_hop } else { addr };
            let new = Route { from, next_hop, metric, tag: r.tag, expires, is_kept };
            self.update_route(core, &r.net, new, ecmp);
        }
    }
}
