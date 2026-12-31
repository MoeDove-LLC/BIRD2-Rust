//! Forwarding database, VLANs and tunnels of Linux bridges, for protocol
//! `bridge`.

use super::link::{dump_links_with, link_header, LINK_HEADER};
use super::msg::{get_u16, get_u32, split_header, ParseError, ParseResult, Request};
use bird_lib::{IpAddr, MacAddr};

/// Size of `struct ndmsg`.
const NEIGH_HEADER: usize = 12;

const NDA_NH_ID: u16 = 13;
const NTF_STICKY: u8 = 1 << 6;
const IFLA_BRIDGE_VLAN_INFO: u16 = 2;
const IFLA_BRIDGE_VLAN_TUNNEL_INFO: u16 = 3;
const IFLA_BRIDGE_VLAN_TUNNEL_ID: u16 = 1;
const IFLA_BRIDGE_VLAN_TUNNEL_VID: u16 = 2;
const IFLA_BRIDGE_VLAN_TUNNEL_FLAGS: u16 = 3;
const RANGE_BEGIN: u16 = 1 << 3;
const RANGE_END: u16 = 1 << 4;

/// Who created an entry of the forwarding database (`KBR_SRC_*`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FdbKind {
    /// Marked as learned externally. Several control planes may set this flag.
    External,
    /// External, with properties this daemon never programs.
    Foreign,
    /// Address of a local interface.
    Local,
    Static,
    /// Learned from traffic.
    Dynamic,
}
impl FdbKind {
    pub fn is_external(self) -> bool {
        matches!(self, Self::External | Self::Foreign)
    }
}

/// Entry of the forwarding database of a bridge or of a VXLAN device.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Fdb {
    /// All zeros for flooded traffic in databases of VXLAN devices.
    pub mac: MacAddr,
    /// Zero for no VLAN.
    pub vid: u16,
    /// The bridge port or the VXLAN device.
    pub ifindex: u32,
    /// Bridge, when reported.
    pub master: Option<u32>,
    /// The entry belongs to the device itself (`NTF_SELF`), not to its bridge.
    pub own: bool,
    pub kind: FdbKind,
    /// Remote end of a tunnel.
    pub dst: Option<IpAddr>,
    /// Network identifier to be used towards `dst`.
    pub vni: Option<u32>,
    /// Network identifier the entry belongs to.
    pub src_vni: Option<u32>,
    /// Next hop object used instead of `dst`.
    pub nh_id: Option<u32>,
}

/// Operation of a request (`NL_OP_*`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum FdbOp {
    Add,
    Replace,
    /// Add another destination, for flooded traffic.
    Append,
    Delete,
}

/// Request to dump entries of a bridge and its ports
/// (`nl_request_dump_neigh`).
pub fn dump_fdb(bridge: u32) -> Request {
    let mut h = [0; NEIGH_HEADER];
    h[0] = libc::AF_BRIDGE as u8;
    let mut r = Request::new(libc::RTM_GETNEIGH, libc::NLM_F_DUMP, &h);
    if bridge != 0 {
        r.attr_u32(libc::NDA_MASTER, bridge);
    }
    r
}

impl Fdb {
    /// Read one unicast entry. VXLAN indexes lookups by the source VNI,
    /// encoded as NDA_VNI for GETNEIGH. A master lookup is bridge-wide.
    pub fn lookup(&self, bridge: u32) -> Request {
        let mut h = [0; NEIGH_HEADER];
        h[0] = libc::AF_BRIDGE as u8;
        let index = if self.own { self.ifindex } else { bridge };
        h[4..8].copy_from_slice(&index.to_ne_bytes());
        h[10] = libc::NTF_SELF;
        let mut r = Request::new(libc::RTM_GETNEIGH, 0, &h);
        r.attr(libc::NDA_LLADDR, &self.mac.0);
        if self.own {
            if let Some(vni) = self.src_vni {
                r.attr_u32(libc::NDA_VNI, vni);
            }
        } else if self.vid != 0 {
            r.attr_u16(libc::NDA_VLAN, self.vid);
        }
        r
    }

    /// `nl_send_fdb`. The kind of the entry is always `External`.
    pub fn request(&self, op: FdbOp) -> Request {
        let (ty, flags) = match op {
            FdbOp::Add => (libc::RTM_NEWNEIGH, libc::NLM_F_CREATE | libc::NLM_F_EXCL),
            FdbOp::Replace => (libc::RTM_NEWNEIGH, libc::NLM_F_CREATE | libc::NLM_F_REPLACE),
            FdbOp::Append => (libc::RTM_NEWNEIGH, libc::NLM_F_CREATE | libc::NLM_F_APPEND),
            FdbOp::Delete => (libc::RTM_DELNEIGH, 0),
        };
        let state = libc::NUD_NOARP | if self.own { libc::NUD_PERMANENT } else { 0 };
        let mut h = [0; NEIGH_HEADER];
        h[0] = libc::AF_BRIDGE as u8;
        h[4..8].copy_from_slice(&self.ifindex.to_ne_bytes());
        h[8..10].copy_from_slice(&state.to_ne_bytes());
        h[10] = libc::NTF_EXT_LEARNED | if self.own { libc::NTF_SELF } else { libc::NTF_MASTER };

        let mut r = Request::new(ty, flags | libc::NLM_F_ACK, &h);
        r.attr(libc::NDA_LLADDR, &self.mac.0);
        if self.vid != 0 {
            r.attr_u16(libc::NDA_VLAN, self.vid);
        }
        if self.own {
            if let Some(a) = self.dst {
                r.attr_ip(libc::NDA_DST, a);
            }
            for (ty, v) in
                [(libc::NDA_VNI, self.vni), (libc::NDA_SRC_VNI, self.src_vni), (NDA_NH_ID, self.nh_id)]
            {
                if let Some(v) = v {
                    r.attr_u32(ty, v);
                }
            }
        }
        r
    }

    /// Translate a neighbor message (`nl_parse_fdb`). Returns `None` for
    /// entries of ARP and similar, and for multicast addresses.
    pub fn parse(data: &[u8]) -> ParseResult<Option<Fdb>> {
        let (h, attrs) = split_header(data, NEIGH_HEADER)?;
        if h[0] as i32 != libc::AF_BRIDGE {
            return Ok(None);
        }
        let (state, flags) = (get_u16(h, 8).unwrap_or(0), h[10]);
        let mut foreign = flags & (NTF_STICKY | libc::NTF_ROUTER) != 0;
        let mut mac = None;
        let mut fdb = Fdb {
            mac: MacAddr::NONE,
            vid: 0,
            ifindex: get_u32(h, 4).unwrap_or(0),
            master: None,
            own: flags & libc::NTF_SELF != 0,
            kind: if flags & libc::NTF_EXT_LEARNED != 0 {
                FdbKind::External
            } else if state & libc::NUD_PERMANENT != 0 {
                FdbKind::Local
            } else if state & libc::NUD_NOARP != 0 {
                FdbKind::Static
            } else {
                FdbKind::Dynamic
            },
            dst: None,
            vni: None,
            src_vni: None,
            nh_id: None,
        };
        for a in attrs {
            let a = a?;
            match a.ty {
                libc::NDA_LLADDR => mac = Some(a.mac()?),
                libc::NDA_VLAN => fdb.vid = a.u16()?,
                libc::NDA_MASTER => fdb.master = Some(a.u32()?),
                libc::NDA_DST => fdb.dst = Some(a.ip()?),
                libc::NDA_VNI => fdb.vni = Some(a.u32()?),
                libc::NDA_SRC_VNI => fdb.src_vni = Some(a.u32()?),
                NDA_NH_ID => fdb.nh_id = Some(a.u32()?),
                libc::NDA_PORT | libc::NDA_IFINDEX => foreign = true,
                _ => {}
            }
        }
        let mac = mac.ok_or(ParseError::Malformed)?;
        // VXLAN entries programmed here are permanent. A static or dynamic
        // destination can have the same address, VNI and external flag.
        foreign |= fdb.own && state & libc::NUD_PERMANENT == 0;
        if fdb.kind == FdbKind::External && (foreign || fdb.nh_id.is_some()) {
            fdb.kind = FdbKind::Foreign;
        }
        Ok(mac.is_unicast().then_some(Fdb { mac, ..fdb }))
    }
}

/// Untagged frames received by the port belong to the VLAN.
pub const VLAN_PVID: u16 = 1 << 1;
/// Frames are sent from the port without a tag.
pub const VLAN_UNTAGGED: u16 = 1 << 2;

/// Membership of a port in a VLAN.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct VlanInfo {
    pub vid: u16,
    /// `BRIDGE_VLAN_INFO_*` without marks of ranges.
    pub flags: u16,
}
/// Mapping of a VLAN to a network identifier on a tunnel port.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct VlanTunnel {
    pub vid: u16,
    pub vni: u32,
    pub flags: u16,
}

/// All VLANs of one bridge port (`nl_parse_vlan`).
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct PortVlans {
    pub ifindex: u32,
    pub master: u32,
    pub vlans: Vec<VlanInfo>,
    pub tunnels: Vec<VlanTunnel>,
}

/// Request to dump VLANs of all bridge ports.
pub fn dump_vlans() -> Request {
    dump_links_with(libc::AF_BRIDGE, libc::RTEXT_FILTER_BRVLAN | libc::RTEXT_FILTER_SKIP_STATS)
}

impl PortVlans {
    /// Returns `None` for links which are not bridge ports.
    pub fn parse(data: &[u8]) -> ParseResult<Option<PortVlans>> {
        let (h, attrs) = split_header(data, LINK_HEADER)?;
        if h[0] as i32 != libc::AF_BRIDGE {
            return Ok(None);
        }
        let (mut master, mut spec) = (None, None);
        for a in attrs {
            let a = a?;
            match a.ty {
                libc::IFLA_MASTER => master = Some(a.u32()?),
                libc::IFLA_AF_SPEC => spec = Some(a.nested()),
                _ => {}
            }
        }
        let (Some(master), Some(spec)) = (master, spec) else { return Ok(None) };
        let mut port = PortVlans { ifindex: get_u32(h, 4).unwrap_or(0), master, ..Default::default() };
        // The attributes are repeated. Neighbouring VLANs may come as a range.
        let (mut start, mut tunnel_start) = (None, None);
        for a in spec {
            let a = a?;
            match a.ty {
                IFLA_BRIDGE_VLAN_INFO => {
                    let v = (a.data.len() == 4).then(|| get_u16(a.data, 0).zip(get_u16(a.data, 2)));
                    let (flags, vid) = v.flatten().ok_or(ParseError::Malformed)?;
                    let vlan = VlanInfo { vid, flags: flags & !(RANGE_BEGIN | RANGE_END) };
                    if let Some(first) = vlan_range(&mut start, vlan, flags)? {
                        if first.vid > vid || first.flags != vlan.flags {
                            return Err(ParseError::Malformed);
                        }
                        port.vlans.extend((first.vid..=vid).map(|vid| VlanInfo { vid, ..first }));
                    }
                }
                IFLA_BRIDGE_VLAN_TUNNEL_INFO => {
                    let mut t = VlanTunnel::parse(a.nested())?;
                    let flags = t.flags;
                    t.flags &= !(RANGE_BEGIN | RANGE_END);
                    if let Some(first) = vlan_range(&mut tunnel_start, t, flags)? {
                        if first.vid > t.vid
                            || first.flags != t.flags
                            || first.vni.checked_add(u32::from(t.vid - first.vid)) != Some(t.vni)
                        {
                            return Err(ParseError::Malformed);
                        }
                        port.tunnels.extend((first.vid..=t.vid).map(|vid| VlanTunnel {
                            vid,
                            vni: first.vni + u32::from(vid - first.vid),
                            ..first
                        }));
                    }
                }
                _ => {}
            }
        }
        if start.is_some() || tunnel_start.is_some() {
            return Err(ParseError::Malformed);
        }
        Ok(Some(port))
    }
}

/// A missing endpoint must not turn a partial dump into VLAN additions or removals.
fn vlan_range<T>(start: &mut Option<T>, current: T, flags: u16) -> ParseResult<Option<T>> {
    match (start.take(), flags & (RANGE_BEGIN | RANGE_END)) {
        (None, 0) => Ok(Some(current)),
        (None, RANGE_BEGIN) => {
            *start = Some(current);
            Ok(None)
        }
        (Some(first), RANGE_END) => Ok(Some(first)),
        _ => Err(ParseError::Malformed),
    }
}

impl VlanTunnel {
    fn parse(attrs: super::msg::Attrs<'_>) -> ParseResult<Self> {
        let (mut vid, mut vni, mut flags) = (None, None, 0);
        for a in attrs {
            let a = a?;
            match a.ty {
                IFLA_BRIDGE_VLAN_TUNNEL_ID => vni = Some(a.u32()?),
                IFLA_BRIDGE_VLAN_TUNNEL_VID => vid = Some(a.u16()?),
                IFLA_BRIDGE_VLAN_TUNNEL_FLAGS => flags = a.u16()?,
                _ => {}
            }
        }
        let (vid, vni) = vid.zip(vni).ok_or(ParseError::Malformed)?;
        Ok(VlanTunnel { vid, vni, flags })
    }
}

/// Requested state of one VLAN on a bridge port.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct VlanState {
    /// Combination of [`VLAN_PVID`] and [`VLAN_UNTAGGED`] for a member.
    pub member: Option<u16>,
    pub vni: Option<u32>,
}

/// Request with the information whether it may fail as the object is gone.
#[derive(Clone, Debug)]
pub struct VlanRequest {
    pub request: Request,
    pub ignore_missing: bool,
}

/// Requests which change a VLAN of a port from one state to another
/// (`kbr_update_vlan`). They have to be sent in the given order and the rest is
/// skipped after a failure.
pub fn update_vlan(ifindex: u32, vid: u16, old: VlanState, new: VlanState) -> Vec<VlanRequest> {
    let mut list = vec![];
    let mut add = |del: bool, request| list.push(VlanRequest { request, ignore_missing: del });
    if old.vni.is_some() && old.vni != new.vni {
        add(true, tunnel_request(ifindex, vid, old.vni.unwrap_or(0), true));
    }
    match new.member {
        None if old.member.is_some() => add(true, vlan_request(ifindex, vid, 0, true)),
        Some(flags) if old.member != Some(flags) => add(false, vlan_request(ifindex, vid, flags, false)),
        _ => {}
    }
    if let Some(vni) = new.vni.filter(|_| old.vni != new.vni) {
        add(false, tunnel_request(ifindex, vid, vni, false));
    }
    list
}

/// Request to change VLANs of a port (`nl_send_vlan`).
fn port_request(ifindex: u32, delete: bool, content: impl FnOnce(&mut Request)) -> Request {
    let (ty, flags) = if delete {
        (libc::RTM_DELLINK, 0)
    } else {
        (libc::RTM_SETLINK, libc::NLM_F_CREATE | libc::NLM_F_EXCL)
    };
    let mut r = Request::new(ty, flags | libc::NLM_F_ACK, &link_header(libc::AF_BRIDGE, ifindex));
    r.nest(libc::IFLA_AF_SPEC, content);
    r
}
fn vlan_request(ifindex: u32, vid: u16, flags: u16, delete: bool) -> Request {
    let ([a, b], [c, d]) = (flags.to_ne_bytes(), vid.to_ne_bytes());
    port_request(ifindex, delete, |r| {
        r.attr(IFLA_BRIDGE_VLAN_INFO, &[a, b, c, d]);
    })
}
fn tunnel_request(ifindex: u32, vid: u16, vni: u32, delete: bool) -> Request {
    port_request(ifindex, delete, |r| {
        r.nest(IFLA_BRIDGE_VLAN_TUNNEL_INFO, |r| {
            r.attr_u32(IFLA_BRIDGE_VLAN_TUNNEL_ID, vni);
            r.attr_u16(IFLA_BRIDGE_VLAN_TUNNEL_VID, vid);
            r.attr_u16(IFLA_BRIDGE_VLAN_TUNNEL_FLAGS, 0);
        });
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn payload(r: &mut Request) -> Vec<u8> {
        r.finish(0).unwrap()[16..].to_vec()
    }

    #[test]
    fn fdb_round_trip() {
        let mut f = Fdb {
            mac: MacAddr([2, 0, 0, 0, 0, 1]),
            vid: 10,
            ifindex: 5,
            master: None,
            own: false,
            kind: FdbKind::External,
            dst: None,
            vni: None,
            src_vni: None,
            nh_id: None,
        };
        assert_eq!(Fdb::parse(&payload(&mut f.request(FdbOp::Add))), Ok(Some(f.clone())));
        f.own = true;
        f.dst = IpAddr::parse("2001:db8::1");
        (f.vni, f.src_vni) = (Some(100), Some(200));
        assert_eq!(Fdb::parse(&payload(&mut f.request(FdbOp::Append))), Ok(Some(f.clone())));
        let mut bad_dst = f.request(FdbOp::Append);
        bad_dst.attr(libc::NDA_DST, &[42]);
        assert!(Fdb::parse(&payload(&mut bad_dst)).is_err());
        assert!(Fdb::parse(&payload(&mut f.request(FdbOp::Add))[..NEIGH_HEADER]).is_err());
        f.mac = MacAddr([1, 0, 0x5e, 0, 0, 1]);
        assert_eq!(Fdb::parse(&payload(&mut f.request(FdbOp::Append))), Ok(None));
        // Entry of the ARP table.
        let mut arp = payload(&mut f.request(FdbOp::Add));
        arp[0] = libc::AF_INET as u8;
        assert_eq!(Fdb::parse(&arp), Ok(None));
    }

    #[test]
    fn ranges_of_vlans() {
        let mut r = Request::new(libc::RTM_NEWLINK, 0, &link_header(libc::AF_BRIDGE, 4));
        let vlan = |r: &mut Request, flags: u16, vid: u16| {
            let mut b = flags.to_ne_bytes().to_vec();
            b.extend(vid.to_ne_bytes());
            r.attr(IFLA_BRIDGE_VLAN_INFO, &b);
        };
        let tunnel = |r: &mut Request, flags, vid, vni| {
            r.nest(IFLA_BRIDGE_VLAN_TUNNEL_INFO, |r| {
                r.attr_u32(IFLA_BRIDGE_VLAN_TUNNEL_ID, vni).attr_u16(IFLA_BRIDGE_VLAN_TUNNEL_VID, vid);
                r.attr_u16(IFLA_BRIDGE_VLAN_TUNNEL_FLAGS, flags);
            });
        };
        r.attr_u32(libc::IFLA_MASTER, 3).nest(libc::IFLA_AF_SPEC, |r| {
            vlan(r, 6, 1);
            vlan(r, RANGE_BEGIN, 10);
            vlan(r, RANGE_END, 12);
            tunnel(r, RANGE_BEGIN, 10, 1000);
            tunnel(r, RANGE_END, 12, 1002);
            tunnel(r, 0, 20, 5);
        });
        let p = PortVlans::parse(&payload(&mut r)).unwrap().unwrap();
        assert_eq!((p.ifindex, p.master), (4, 3));
        let v: Vec<_> = p.vlans.iter().map(|v| (v.vid, v.flags)).collect();
        assert_eq!(v, [(1, 6), (10, 0), (11, 0), (12, 0)]);
        let t: Vec<_> = p.tunnels.iter().map(|t| (t.vid, t.vni)).collect();
        assert_eq!(t, [(10, 1000), (11, 1001), (12, 1002), (20, 5)]);
        let mut r = Request::new(libc::RTM_NEWLINK, 0, &link_header(libc::AF_BRIDGE, 4));
        r.attr_u32(libc::IFLA_MASTER, 3).nest(libc::IFLA_AF_SPEC, |r| {
            vlan(r, RANGE_BEGIN, 10);
        });
        assert!(PortVlans::parse(&payload(&mut r)).is_err());
    }

    #[test]
    fn order_of_vlan_changes() {
        let state = |member, vni| VlanState { member, vni };
        let kinds = |old, new| {
            update_vlan(4, 10, old, new)
                .iter_mut()
                .map(|r| {
                    let p = payload(&mut r.request);
                    let tunnel = p[LINK_HEADER + 6] == IFLA_BRIDGE_VLAN_TUNNEL_INFO as u8;
                    (r.ignore_missing, tunnel)
                })
                .collect::<Vec<_>>()
        };
        let (tagged, pvid) = (Some(0), Some(VLAN_PVID | VLAN_UNTAGGED));
        assert_eq!(kinds(state(tagged, None), state(tagged, None)), []);
        assert_eq!(kinds(state(None, None), state(tagged, Some(1))), [(false, false), (false, true)]);
        assert_eq!(kinds(state(tagged, Some(1)), state(tagged, Some(2))), [(true, true), (false, true)]);
        assert_eq!(kinds(state(tagged, Some(1)), state(None, None)), [(true, true), (true, false)]);
        // Other flags do not affect the tunnel.
        assert_eq!(kinds(state(tagged, Some(1)), state(pvid, Some(1))), [(false, false)]);
    }
}
