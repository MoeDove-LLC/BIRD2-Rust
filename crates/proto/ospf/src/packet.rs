//! Common parts of packets: header, authentication, reception and sending
//! (`packet.c`).
//!
//! A packet is built as a vector without the trailer of cryptographic
//! authentication. That is appended for each transmission, as sequence numbers
//! differ.

use crate::config::{AuthType, IfaceType};
use crate::iface::{IfaceId, IfaceState};
use crate::neighbor::{NeighId, NeighState};
use crate::proto::OspfProto;
use crate::*;
use bird_core::lib::checksum::ipsum;
use bird_core::lib::mac::{mac_compute, secret_eq, MacAlg, HMAC_MAGIC};
use bird_core::password::{password_find, password_find_by_id, Password};

#[cfg(test)]
use crate::tests::transmit;
#[cfg(not(test))]
fn transmit(core: &mut Core, sk: SockId, pkt: &[u8], dst: IpAddr) -> SkSend {
    core.sk_send_to(sk, pkt, dst, 0)
}

/// Header without authentication data of OSPFv2.
const HEADER: usize = 16;
const AUTH2: usize = 8;
/// Authentication trailer of OSPFv3 without the code (RFC 7166).
pub const AUTH3: usize = 16;
const AUTH3_HMAC: u16 = 1;
/// Cryptographic protocol ID appended to keys (RFC 7166 5.1).
const AUTH3_CRYPTO_ID: u16 = 1;
/// Packets with options are long enough to contain them.
const MIN_OPTS_LENGTH3: usize = HEADER + 8;
pub(crate) const CHECKSUM: usize = 12;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
#[repr(u8)]
pub enum PacketType {
    Hello = 1,
    Dbdes = 2,
    Lsreq = 3,
    Lsupd = 4,
    Lsack = 5,
}
impl PacketType {
    const ALL: [PacketType; 5] =
        [PacketType::Hello, PacketType::Dbdes, PacketType::Lsreq, PacketType::Lsupd, PacketType::Lsack];

    fn from_wire(t: u8) -> Option<PacketType> {
        Self::ALL.into_iter().find(|x| *x as u8 == t)
    }
    pub fn name(self) -> &'static str {
        ["HELLO", "DBDES", "LSREQ", "LSUPD", "LSACK"][self as usize - 1]
    }
}

/// Reason to drop a packet, with a value for the message.
pub struct Reject(pub &'static str, pub u32);

/// Received packet whose header is valid.
pub struct Packet<'a> {
    pub ty: PacketType,
    /// Router ID of the sender.
    pub rid: u32,
    pub src: IpAddr,
    /// The packet according to the length in its header.
    pub data: &'a [u8],
    /// Offset of the content behind the header.
    hdrlen: usize,
}
impl Packet<'_> {
    pub fn body(&self) -> &[u8] {
        &self.data[self.hdrlen..]
    }
}

/// Appending of fields to packets.
pub fn push_u16(b: &mut Vec<u8>, v: u16) {
    b.extend_from_slice(&v.to_be_bytes());
}
pub fn push_u32(b: &mut Vec<u8>, v: u32) {
    b.extend_from_slice(&v.to_be_bytes());
}

/// Cryptographic sequence numbers of OSPFv2 are common for all packets.
fn csn_index(ospf2: bool, ty: PacketType) -> usize {
    if ospf2 { 0 } else { ty as usize - 1 }
}

/// Content which replaces the code for its computation: the key for keyed hashes,
/// padding for HMAC (RFC 5709 3.3).
fn auth2_tail(alg: MacAlg, key: &[u8]) -> Vec<u8> {
    let len = alg.length();
    if alg.is_hmac() {
        return HMAC_MAGIC.to_be_bytes().into_iter().cycle().take(len).collect();
    }
    let mut tail = key.to_vec();
    tail.resize(len, 0);
    tail
}
/// The same for OSPFv3: the source address and padding (RFC 7166 4.5).
fn auth3_tail(alg: MacAlg, src: IpAddr) -> Vec<u8> {
    let mut tail = src.to_ip6().octets().to_vec();
    tail.extend(HMAC_MAGIC.to_be_bytes().into_iter().cycle().take(alg.length().saturating_sub(16)));
    tail
}
fn auth3_key(pass: &Password) -> Vec<u8> {
    [&pass.key[..], &AUTH3_CRYPTO_ID.to_be_bytes()].concat()
}
/// Plain password in its field.
fn simple_key(pass: &Password) -> [u8; AUTH2] {
    std::array::from_fn(|i| pass.key.get(i).copied().unwrap_or(0))
}

/// Checksum of a packet of OSPFv3 including the pseudo-header. Zero is returned for
/// a valid packet with its checksum.
pub(crate) fn checksum3(src: IpAddr, dst: IpAddr, pkt: &[u8]) -> u16 {
    let mut pseudo = [0; 8];
    bytes::put_u32(&mut pseudo, pkt.len() as u32);
    pseudo[7] = OSPF_PROTO as u8;
    ipsum(&[&src.to_ip6().octets(), &dst.to_ip6().octets(), &pseudo, pkt])
}

/// Sizes of packets.
impl OspfProto {
    /// Length of the header including authentication data (`ospf_pkt_hdrlen`).
    pub fn pkt_hdrlen(&self) -> usize {
        HEADER + if self.ospf2 { AUTH2 } else { 0 }
    }
    /// `ospf_pkt_maxsize`
    pub fn pkt_maxsize(&self, ifa: IfaceId) -> usize {
        let i = &self.ifaces[ifa];
        i.tx_length.saturating_sub(i.tx_hdrlen) as usize
    }
    pub fn packets_traced(&self, core: &Core) -> bool {
        core.protos[self.id].debug & D_PACKETS != 0
    }
    /// `ospf_dump_common`
    pub fn dump_common(&self, core: &Core, pkt: &[u8]) {
        ptrace!(self, core, D_PACKETS, "    length   {}", pkt.len());
        ptrace!(self, core, D_PACKETS, "    router   {}", RouterId(bytes::get_u32(&pkt[4..])));
    }
}

/// Sending.
impl OspfProto {
    /// Start of a new packet (`ospf_pkt_fill_hdr`).
    pub fn pkt_new(&self, ifa: IfaceId, ty: PacketType) -> Vec<u8> {
        let i = &self.ifaces[ifa];
        let mut b = Vec::with_capacity((i.tx_length + 64) as usize);
        b.extend_from_slice(&[if self.ospf2 { 2 } else { 3 }, ty as u8, 0, 0]);
        push_u32(&mut b, self.router_id);
        push_u32(&mut b, self.areas[i.oa].id);
        b.extend_from_slice(&[0, 0, i.instance_id, if self.ospf2 { i.autype as u8 } else { 0 }]);
        b.resize(self.pkt_hdrlen(), 0);
        b
    }

    /// Finish a packet and send it (`ospf_send_to`).
    pub fn send_to(&mut self, core: &mut Core, ifa: IfaceId, pkt: &mut Vec<u8>, dst: IpAddr) {
        let Some(sk) = self.ifaces[ifa].sk else { return };
        let len = pkt.len();
        bytes::put_u16(&mut pkt[2..], len as u16);
        let is_ready = if self.ospf2 {
            self.finalize2(core, ifa, pkt)
        } else {
            let src = core.socks[sk].par.saddr;
            self.finalize3(core, ifa, pkt, src, dst)
        };
        if !is_ready {
            log_rl!(&mut self.log_pkt, Err, "{}: No suitable password found for authentication", self.name);
        } else if transmit(core, sk, pkt, dst) == SkSend::Sleep {
            log_warn!("OSPF: TX queue full on {}", self.ifaces[ifa].name);
        }
        pkt.truncate(len);
    }

    /// Fill authentication data. Returns false when there is no valid password.
    fn finalize2(&mut self, core: &Core, ifa: IfaceId, pkt: &mut Vec<u8>) -> bool {
        let i = &mut self.ifaces[ifa];
        let now_real = core.now_real();
        // Nonzero authentication data in packets without authentication do not work
        // with Mikrotik.
        pkt[CHECKSUM..CHECKSUM + 2].fill(0);
        pkt[HEADER..HEADER + AUTH2].fill(0);

        if i.autype != AuthType::Crypt {
            let sum = ipsum(&[&pkt[..HEADER], &pkt[HEADER + AUTH2..]]);
            bytes::put_u16(&mut pkt[CHECKSUM..], sum);
            if i.autype == AuthType::Simple {
                let Some(pass) = password_find(&i.passwords, true, now_real) else { return false };
                pkt[HEADER..HEADER + AUTH2].copy_from_slice(&simple_key(pass));
            }
            return true;
        }

        let Some(pass) = password_find(&i.passwords, false, now_real) else { return false };
        let alg = pass.alg.unwrap_or(MacAlg::Md5);
        // There must be a sufficient delay between sending a packet and an increase
        // of the sequence number, because the network may reorder packets.
        let now = core.now();
        if i.csn == 0 {
            i.csn = (now_real.to_s() as u32).max(self.last_csn);
        } else if now - i.csn_use > Btime::secs(1) {
            i.csn += 1;
        }
        i.csn_use = now;
        self.last_csn = i.csn;

        pkt[HEADER + 2] = pass.id as u8;
        pkt[HEADER + 3] = alg.length() as u8;
        bytes::put_u32(&mut pkt[HEADER + 4..], i.csn);
        let mac = mac_compute(alg, &pass.key, &[pkt, &auth2_tail(alg, &pass.key)]);
        pkt.extend_from_slice(&mac);
        true
    }

    /// Append the authentication trailer, or fill the checksum.
    fn finalize3(&mut self, core: &Core, ifa: IfaceId, pkt: &mut Vec<u8>, src: IpAddr, dst: IpAddr) -> bool {
        let i = &self.ifaces[ifa];
        pkt[CHECKSUM..CHECKSUM + 2].fill(0);
        if i.autype != AuthType::Crypt {
            let sum = checksum3(src, dst, pkt);
            bytes::put_u16(&mut pkt[CHECKSUM..], sum);
            return true;
        }
        let Some(pass) = password_find(&i.passwords, false, core.now_real()) else { return false };
        let alg = pass.alg.unwrap_or(MacAlg::HmacSha256);
        self.csn64 += 1;

        push_u16(pkt, AUTH3_HMAC);
        push_u16(pkt, (AUTH3 + alg.length()) as u16);
        push_u16(pkt, 0);
        push_u16(pkt, pass.id as u16);
        pkt.extend_from_slice(&self.csn64.to_be_bytes());
        let mac = mac_compute(alg, &auth3_key(pass), &[pkt, &auth3_tail(alg, src)]);
        pkt.extend_from_slice(&mac);
        true
    }

    /// On point-to-point networks, everything is sent to AllSPFRouters (RFC 2328 8.1),
    /// because the address of the neighbor might not be reachable over the link.
    pub fn send_to_nbr(&mut self, core: &mut Core, n: NeighId, pkt: &mut Vec<u8>) {
        let ifa = self.neighbors[n].ifa;
        let i = &self.ifaces[ifa];
        let dst = if i.ty == IfaceType::Ptp { i.all_routers } else { self.neighbors[n].ip };
        self.send_to(core, ifa, pkt, dst);
    }
    pub fn send_to_all(&mut self, core: &mut Core, ifa: IfaceId, pkt: &mut Vec<u8>) {
        self.send_to(core, ifa, pkt, self.ifaces[ifa].all_routers);
    }
    fn send_to_designated(&mut self, core: &mut Core, ifa: IfaceId, pkt: &mut Vec<u8>) {
        let i = &self.ifaces[ifa];
        if !i.des_routers.is_zero() {
            return self.send_to(core, ifa, pkt, i.des_routers);
        }
        // Real broadcast
        for ip in [i.drip, i.bdrip] {
            if !ip.is_zero2() {
                self.send_to(core, ifa, pkt, ip);
            }
        }
    }
    fn send_to_adjacent(&mut self, core: &mut Core, ifa: IfaceId, pkt: &mut Vec<u8>) {
        for pos in 0..self.ifaces[ifa].neighbors.len() {
            let n = self.ifaces[ifa].neighbors[pos];
            if self.neighbors[n].state >= NeighState::Exchange {
                self.send_to_nbr(core, n, pkt);
            }
        }
    }
    /// Send a packet to relevant neighbors on an interface (`ospf_send_to_iface`).
    ///
    /// On broadcast networks, the destination is either AllSPFRouters or
    /// AllDRouters. On point-to-point networks, it is always AllSPFRouters. On
    /// non-broadcast networks, packets are sent as unicast to every adjacent
    /// neighbor.
    pub fn send_to_iface(&mut self, core: &mut Core, ifa: IfaceId, pkt: &mut Vec<u8>) {
        let i = &self.ifaces[ifa];
        match i.ty {
            IfaceType::Bcast if !matches!(i.state, IfaceState::Dr | IfaceState::Backup) => {
                self.send_to_designated(core, ifa, pkt)
            }
            IfaceType::Bcast | IfaceType::Ptp => self.send_to_all(core, ifa, pkt),
            IfaceType::Nbma | IfaceType::Ptmp | IfaceType::Vlink => self.send_to_adjacent(core, ifa, pkt),
        }
    }
}

/// Reception.
impl OspfProto {
    /// Packet from a socket (`ospf_rx_hook`). Generic checks are done before it is
    /// passed to handlers of types.
    pub fn rx(&mut self, core: &mut Core, ifa: IfaceId, sk: SockId, data: &[u8], info: &RxInfo) {
        let Some(i) = self.ifaces.get(ifa) else { return };
        let is_from_iface = i.iface.as_ref().is_some_and(|f| f.index.get() == info.lifindex);
        if !is_from_iface || i.state <= IfaceState::Loop {
            return;
        }
        // Initially, the packet is associated with the interface of the socket.
        let mut ifa = ifa;
        match self.rx_check(core, &mut ifa, sk, data, info) {
            Ok(Some(pkt)) => self.rx_dispatch(core, ifa, data, &pkt),
            Ok(None) => {}
            Err(Reject(dsc, val)) => {
                let name = &self.ifaces[ifa].name;
                log_rl!(
                    &mut self.log_pkt,
                    Remote,
                    "{}: Bad packet from {} via {name} - {dsc} ({val})",
                    self.name,
                    info.faddr
                );
            }
        }
    }

    /// Check the header and find the interface. Returns nothing for packets which
    /// are not for us.
    fn rx_check<'a>(
        &mut self,
        core: &mut Core,
        ifa: &mut IfaceId,
        sk: SockId,
        data: &'a [u8],
        info: &RxInfo,
    ) -> Result<Option<Packet<'a>>, Reject> {
        let i = &self.ifaces[*ifa];
        let Some(addr) = &i.addr else { return Ok(None) };
        let src_local = ip_is_local(info.faddr, addr);
        let dst_local = info.laddr == addr.ip;
        let dst_mcast = info.laddr == i.all_routers || info.laddr == i.des_routers;

        if self.ospf2 {
            // Packets with strange combinations of addresses might be for other
            // interfaces with a different prefix on the same device, so they are not
            // logged.
            if !(dst_mcast && src_local || !dst_mcast && dst_local) {
                return Ok(None);
            }
            if i.cf.real_bcast && info.faddr == addr.ip {
                return Ok(None);
            }
        } else if dst_mcast && !src_local {
            log_rl!(
                &mut self.log_pkt,
                Warn,
                "{}: Multicast packet received from non-link-local {} via {}",
                self.name,
                info.faddr,
                i.name
            );
        }

        let hdrlen = self.pkt_hdrlen();
        if data.len() < HEADER {
            return Err(Reject("too short", data.len() as u32));
        }
        if data[0] != if self.ospf2 { 2 } else { 3 } {
            return Err(Reject("version mismatch", data[0] as u32));
        }
        let plen = bytes::get_u16(&data[2..]) as usize;
        if plen < hdrlen || !plen.is_multiple_of(4) {
            return Err(Reject("invalid length", plen as u32));
        }
        if info.truncated {
            // Expand a dynamic buffer.
            let size = (plen + 256).next_multiple_of(1024);
            if i.cf.rx_buffer == 0 && size > core.socks[sk].par.rbsize {
                core.sk_set_rbsize(sk, size);
            }
            return Err(Reject("truncated", plen as u32));
        }
        if plen > data.len() {
            return Err(Reject("length mismatch", plen as u32));
        }
        let pkt = &data[..plen];
        let autype = data[HEADER - 1];
        if self.ospf2
            && autype != AuthType::Crypt as u8
            && ipsum(&[&pkt[..HEADER], &pkt[hdrlen..]]) != 0
        {
            return Err(Reject("invalid checksum", bytes::get_u16(&pkt[CHECKSUM..]) as u32));
        }

        let rid = bytes::get_u32(&data[4..]);
        let area = bytes::get_u32(&data[8..]);
        let instance_id = data[14];
        if area == self.areas[i.oa].id {
            if instance_id != i.instance_id {
                return Ok(None);
            }
            if self.ospf2 && !src_local {
                return Err(Reject("strange source address", 0));
            }
        } else if area == 0 && !dst_mcast {
            match self.rx_find_vlink(*ifa, rid, instance_id) {
                Some(v) => *ifa = v,
                None => return Ok(None),
            }
        } else if instance_id != i.instance_id {
            return Ok(None);
        } else {
            return Err(Reject("area mismatch", area));
        }

        let i = &self.ifaces[*ifa];
        if i.stub || (info.laddr == i.des_routers && !i.sk_dr) {
            return Ok(None);
        }
        // Checks must be done after the dispatch of instances.
        if !self.ospf2 && i.autype != AuthType::Crypt && checksum3(info.faddr, info.laddr, pkt) != 0 {
            // Silent like the system, as it may be a packet with authentication.
            ptrace!(self, core, D_PACKETS, "Packet with invalid checksum ignored on {}", i.name);
            return Ok(None);
        }
        if i.check_ttl && info.ttl < 255 {
            return Err(Reject("wrong TTL", info.ttl as u32));
        }
        if rid == self.router_id {
            return Err(Reject("my own router ID", 0));
        }
        if rid == 0 {
            return Err(Reject("zero router ID", 0));
        }
        let Some(ty) = PacketType::from_wire(data[1]) else {
            return Err(Reject("invalid packet type", data[1] as u32));
        };
        Ok(Some(Packet { ty, rid, src: info.faddr, data: pkt, hdrlen }))
    }

    /// Virtual link through an interface, for a packet with the ID of the backbone.
    ///
    /// When there is none, it is either a misconfigured vlink; NBMA or PtMP with a
    /// misconfigured area ID, or a packet for some other instance. That is possible
    /// even if the instance ID is the same, because it may be also a vlink packet in
    /// the other instance, which is a different namespace.
    fn rx_find_vlink(&self, ifa: IfaceId, rid: u32, instance_id: u8) -> Option<IfaceId> {
        let oa = self.ifaces[ifa].oa;
        if self.area_list.len() < 2 || !self.areas[oa].is_ext() {
            return None;
        }
        let is_wanted = |id: &IfaceId| {
            let v = &self.ifaces[*id];
            v.is_vlink() && v.voa == oa && v.instance_id == instance_id && v.vid == rid
        };
        let v = self.iface_list.iter().copied().find(is_wanted)?;
        (self.ifaces[v].state == IfaceState::Ptp).then_some(v)
    }

    /// In OSPFv2, neighbors are identified by either address or router ID, based on
    /// the network type.
    pub fn neigh_by_address(&self, ifa: IfaceId) -> bool {
        self.ospf2 && !matches!(self.ifaces[ifa].ty, IfaceType::Ptp | IfaceType::Vlink)
    }

    fn rx_dispatch(&mut self, core: &mut Core, ifa: IfaceId, data: &[u8], pkt: &Packet<'_>) {
        let n = if self.neigh_by_address(ifa) {
            self.find_neigh_by_ip(ifa, pkt.src)
        } else {
            self.find_neigh(ifa, pkt.rid)
        };
        let name = &self.ifaces[ifa].name;
        match n.map(|n| self.neighbors[n].state) {
            None if pkt.ty != PacketType::Hello => {
                ptrace!(
                    self,
                    core,
                    D_PACKETS,
                    "Non-HELLO packet received from unknown nbr {} on {name}, src {}",
                    RouterId(pkt.rid),
                    pkt.src
                );
                return;
            }
            // Before the authentication, which changes sequence numbers.
            Some(s) if pkt.ty > PacketType::Dbdes && s < NeighState::Exchange => {
                let ty = pkt.ty.name();
                ptrace!(self, core, D_PACKETS, "{ty} packet ignored - lesser state than Exchange");
                return;
            }
            _ => {}
        }

        let auth = if self.ospf2 {
            self.check_auth2(core, n, ifa, data, pkt)
        } else {
            self.check_auth3(core, n, ifa, data, pkt)
        };
        let csn = match auth {
            Ok(csn) => csn,
            Err(e) => return self.log_auth_error(ifa, n, pkt, e),
        };
        let idx = csn_index(self.ospf2, pkt.ty);
        if let (Some(n), Some(csn)) = (n, csn) {
            self.neighbors[n].csn[idx] = Some(csn);
        }
        match (pkt.ty, n) {
            (PacketType::Hello, _) => {
                // The number belongs also to a neighbor just created.
                let n = self.receive_hello(core, ifa, n, pkt);
                if let (Some(n), Some(_)) = (n.and_then(|n| self.neighbors.get_mut(n)), csn) {
                    n.csn[idx] = csn;
                }
            }
            (_, None) => {}
            (PacketType::Dbdes, Some(n)) => self.receive_dbdes(core, n, pkt),
            (PacketType::Lsreq, Some(n)) => self.receive_lsreq(core, n, pkt),
            (PacketType::Lsupd, Some(n)) => self.receive_lsupd(core, n, pkt),
            (PacketType::Lsack, Some(n)) => self.receive_lsack(core, n, pkt),
        }
    }

    fn log_auth_error(&mut self, ifa: IfaceId, n: Option<NeighId>, pkt: &Packet<'_>, e: AuthError) {
        let rid = RouterId(n.map_or(pkt.rid, |n| self.neighbors[n].rid));
        let (proto, name) = (&self.name, &self.ifaces[ifa].name);
        match e {
            AuthError::Invalid(dsc, val) => log_rl!(
                &mut self.log_pkt,
                Auth,
                "{proto}: Authentication failed for nbr {rid} on {name} - {dsc} ({val})"
            ),
            // Both new and old numbers are reported.
            AuthError::Csn { new, old } => log_rl!(
                &mut self.log_pkt,
                Auth,
                "{proto}: Authentication failed for nbr {rid} on {name} - lower sequence number (rcv {new}, old {old})"
            ),
        }
    }

    /// Returns the cryptographic sequence number (`ospf_pkt_checkauth2`). `data` are
    /// all received data.
    fn check_auth2(
        &self,
        core: &Core,
        n: Option<NeighId>,
        ifa: IfaceId,
        data: &[u8],
        pkt: &Packet<'_>,
    ) -> Result<Option<u64>, AuthError> {
        use AuthError::{Csn, Invalid};
        let i = &self.ifaces[ifa];
        let now_real = core.now_real();
        let autype = data[HEADER - 1];
        let auth = &data[HEADER..HEADER + AUTH2];
        if autype != i.autype as u8 {
            return Err(Invalid("authentication method mismatch", autype as u32));
        }
        match i.autype {
            AuthType::None => return Ok(None),
            AuthType::Simple => {
                let pass = password_find(&i.passwords, true, now_real);
                let pass = pass.ok_or(Invalid("no password found", 0))?;
                return if secret_eq(&simple_key(pass), auth) {
                    Ok(None)
                } else {
                    Err(Invalid("wrong password", pass.id))
                };
            }
            AuthType::Crypt => {}
        }

        let (key_id, len) = (auth[2] as u32, auth[3] as usize);
        let pass = password_find_by_id(&i.passwords, key_id, now_real);
        let pass = pass.ok_or(Invalid("no suitable password found", key_id))?;
        let alg = pass.alg.unwrap_or(MacAlg::Md5);
        let plen = pkt.data.len();
        let Some(mac) = data.get(plen..plen + len) else {
            return Err(Invalid("packet length mismatch", data.len() as u32));
        };
        if len != alg.length() {
            return Err(Invalid("wrong authentication length", len as u32));
        }
        let new = bytes::get_u32(&auth[4..]) as u64;
        match n.and_then(|n| self.neighbors[n].csn[0]) {
            Some(old) if new < old => return Err(Csn { new, old }),
            _ => {}
        }
        let code = mac_compute(alg, &pass.key, &[pkt.data, &auth2_tail(alg, &pass.key)]);
        if !secret_eq(&code, mac) {
            return Err(Invalid("wrong authentication code", pass.id));
        }
        Ok(Some(new))
    }

    /// `ospf_pkt_checkauth3`
    fn check_auth3(
        &self,
        core: &Core,
        n: Option<NeighId>,
        ifa: IfaceId,
        data: &[u8],
        pkt: &Packet<'_>,
    ) -> Result<Option<u64>, AuthError> {
        use AuthError::{Csn, Invalid};
        let i = &self.ifaces[ifa];
        // When authentication is not enabled, ignore the trailer. This is different
        // from OSPFv2, but it is necessary in order to support migration modes.
        if i.autype != AuthType::Crypt {
            return Ok(None);
        }

        let plen = pkt.data.len();
        let opts = match pkt.ty {
            PacketType::Hello | PacketType::Dbdes if plen < MIN_OPTS_LENGTH3 => {
                return Err(Invalid("too short", plen as u32));
            }
            PacketType::Hello => bytes::get_u32(&data[HEADER + 4..]),
            PacketType::Dbdes => bytes::get_u32(&data[HEADER..]),
            // Other packets do not have options and never LLS data.
            _ => n.map_or(0, |n| self.neighbors[n].options) & OPT_AT,
        };
        if opts & OPT_AT == 0 {
            return Err(Invalid("missing authentication trailer", 0));
        }
        let mismatch = Invalid("packet length mismatch", data.len() as u32);
        let mut start = plen;
        if opts & OPT_L_V3 != 0 {
            let Some(lls) = data.get(start..start + 4) else { return Err(mismatch) };
            // RFC 5613 2.2 - the length is in 32-bit words!
            let len = bytes::get_u16(&lls[2..]) as usize * 4;
            if len < 4 {
                return Err(Invalid("LLS data too short", len as u32));
            }
            start += len;
        }
        let Some(auth) = data.get(start..start + AUTH3) else { return Err(mismatch) };
        let auth_type = bytes::get_u16(auth);
        if auth_type != AUTH3_HMAC {
            return Err(Invalid("authentication method mismatch", auth_type as u32));
        }
        let len = bytes::get_u16(&auth[2..]) as usize;
        if start + len > data.len() {
            return Err(mismatch);
        }
        let key_id = bytes::get_u16(&auth[6..]) as u32;
        let pass = password_find_by_id(&i.passwords, key_id, core.now_real());
        let pass = pass.ok_or(Invalid("no suitable password found", key_id))?;
        let alg = pass.alg.unwrap_or(MacAlg::HmacSha256);
        if len != AUTH3 + alg.length() {
            return Err(Invalid("wrong authentication length", len as u32));
        }
        let new = bytes::get_u64(&auth[8..]);
        match n.and_then(|n| self.neighbors[n].csn[csn_index(false, pkt.ty)]) {
            Some(old) if new <= old => return Err(Csn { new, old }),
            _ => {}
        }
        let (covered, mac) = data[..start + len].split_at(start + AUTH3);
        let code = mac_compute(alg, &auth3_key(pass), &[covered, &auth3_tail(alg, pkt.src)]);
        if !secret_eq(&code, mac) {
            return Err(Invalid("wrong authentication code", pass.id));
        }
        Ok(Some(new))
    }
}

#[derive(Clone, Copy)]
enum AuthError {
    Invalid(&'static str, u32),
    Csn { new: u64, old: u64 },
}

/// `ospf_ipa_local`
pub fn ip_is_local(ip: IpAddr, a: &Ifa) -> bool {
    a.prefix.contains(ip) || a.flags.get().contains(IfFlags::IA_HOST)
}
