//! Dump of tables in the format TABLE_DUMP_V2, RFC 6396 and RFC 8050
//! (`mrt_table_dump_step`).

use crate::file::DumpFile;
use bird_core::bgpwatch::{mrt_error, mrt_finish, mrt_record, MRT_HEADER};
use bird_core::fib::{Depth, FibCursor};
use bird_core::lib::bytes::{put_u16, PutBytes};
use bird_core::lib::patmatch::patmatch;
use bird_core::lib::time::format_real_time;
use bird_core::prelude::*;
use bird_proto_bgp::af::{AfDesc, Afi};
use bird_proto_bgp::attrs::{
    encode_attrs, label_stack, BAF_OPTIONAL, BA_MP_REACH_NLRI, EA_LABEL_STACK, EA_NEXT_HOP,
};
use bird_proto_bgp::config::LlnhFormat;
use bird_proto_bgp::nexthop::NextHop;
use bird_proto_bgp::nlri::{write_nlri, LabelField};
use bird_proto_bgp::proto::{BgpProto, SessionInfo};
use bird_proto_bgp::write::write_mrt_attrs;
use hashbrown::HashMap;
use std::borrow::Cow;
use std::io;
use std::sync::atomic::{AtomicU32, Ordering};

const MRT_TABLE_DUMP_V2: u16 = 13;
const MRT_PEER_INDEX_TABLE: u16 = 1;
const MRT_RIB_IPV4: u16 = 2;
const MRT_RIB_IPV6: u16 = 4;
const MRT_RIB_GENERIC: u16 = 6;

const PEER_TYPE_IPV6: u8 = 1;
const PEER_TYPE_32BIT_ASN: u8 = 2;

/// Routes and networks examined in one step.
const STEP_SIZE: usize = 2048;

/// Tables to be written.
#[derive(Clone, Default)]
pub enum Tables {
    /// Default tables for IPv4 and IPv6, `master4` and `master6`.
    #[default]
    Default,
    One(Rc<TableConfig>),
    Pattern(Rc<str>),
}

/// What to dump and where (`struct mrt_dump_data`).
#[derive(Clone)]
pub struct Options {
    pub tables: Tables,
    pub filter: FilterRef,
    pub filename: Rc<str>,
    pub always_add_path: bool,
    /// Networks belong to the multicast RIB.
    pub multicast: bool,
}

/// Address family for records of a table. `None` for tables without a form in MRT.
pub fn table_family(ty: NetType, multicast: bool) -> Option<&'static AfDesc> {
    let (unicast, other) = match ty {
        NetType::Ip4 => (Afi::IPV4, Afi::IPV4_MC),
        NetType::Ip6 => (Afi::IPV6, Afi::IPV6_MC),
        NetType::Vpn4 => (Afi::VPN4_MPLS, Afi::VPN4_MC),
        NetType::Vpn6 => (Afi::VPN6_MPLS, Afi::VPN6_MC),
        NetType::Flow4 => (Afi::FLOW4, Afi::FLOW4),
        NetType::Flow6 => (Afi::FLOW6, Afi::FLOW6),
        NetType::Evpn => (Afi::EVPN, Afi::EVPN),
        _ => return None,
    };
    if multicast { other } else { unicast }.desc()
}

/// Item of the index of peers.
#[derive(Clone, Copy, PartialEq)]
struct Peer {
    id: u32,
    asn: u32,
    ip: IpAddr,
}
impl Peer {
    /// The first item, for routes of other protocols.
    const FAKE: Peer = Peer { id: 0, asn: 0, ip: IpAddr::NONE };
}

/// Index of peers of one table.
#[derive(Default)]
struct Peers {
    list: Vec<Peer>,
    by_proto: HashMap<ProtoId, u16>,
}
impl Peers {
    fn new(core: &Core) -> io::Result<Peers> {
        // This is done for every table, and there may be a lot of both.
        let is_active = |s: &&ProtoSlot| s.class.id == ProtoClassId::Bgp && s.state != PState::Down;
        Self::collect(core.protos_iter().filter(is_active).filter_map(|s| {
            let p = core.proto_ref::<BgpProto>(s.id)?;
            Some((s.id, Peer { id: p.remote_id, asn: p.remote_as, ip: p.remote_ip }))
        }))
    }
    fn collect(iter: impl IntoIterator<Item = (ProtoId, Peer)>) -> io::Result<Peers> {
        let mut peers = Peers { list: vec![Peer::FAKE], by_proto: HashMap::new() };
        for (pid, peer) in iter {
            peers.add(pid, peer)?;
        }
        Ok(peers)
    }
    fn add(&mut self, pid: ProtoId, peer: Peer) -> io::Result<u16> {
        // The count, not just the individual index, must fit in two octets.
        if self.list.len() >= usize::from(u16::MAX) {
            return Err(io::Error::other("MRT peer count exceeds 65535"));
        }
        let index = self.list.len() as u16;
        self.list.push(peer);
        self.by_proto.insert(pid, index);
        Ok(index)
    }
    /// Return the index and whether the reader needs an updated peer table.
    fn find(&mut self, src: &RteSrc) -> io::Result<(u16, bool)> {
        if src.class.id != ProtoClassId::Bgp {
            return Ok((0, false));
        }
        let known = self.by_proto.get(&src.proto).copied();
        let Some(info) = SessionInfo::of(src) else {
            return known.map(|i| (i, false)).ok_or_else(|| io::Error::other("Missing BGP peer for MRT"));
        };
        let peer = Peer { id: info.remote_id, asn: info.remote_as, ip: info.remote_ip };
        match known {
            Some(i) if self.list[usize::from(i)] == peer => Ok((i, false)),
            _ => Ok((self.add(src.proto, peer)?, true)),
        }
    }
    /// `mrt_peer_table_dump`
    fn write(&self, out: &mut Vec<u8>, router_id: u32, table: &str, now: Btime) {
        let r = mrt_record(MRT_TABLE_DUMP_V2, MRT_PEER_INDEX_TABLE, now, |b| {
            b.p32(router_id);
            b.p16(table.len() as u16);
            b.put(table.as_bytes());
            b.p16(self.list.len() as u16);
            for p in &self.list {
                let is_ip4 = p.ip.is_ip4();
                b.p8(PEER_TYPE_32BIT_ASN | if is_ip4 { 0 } else { PEER_TYPE_IPV6 });
                b.p32(p.id);
                if is_ip4 {
                    b.p_ip4(p.ip.to_ip4());
                } else {
                    b.p_ip6(p.ip.to_ip6());
                }
                b.p32(p.asn);
            }
        });
        out.put(&r);
    }
}

/// Table being written.
struct Current {
    table: TableId,
    af: &'static AfDesc,
    file: DumpFile,
    cursor: FibCursor,
    peers: Peers,
    seqnum: u32,
    /// Difference between the real and the monotonic time.
    time_offset: Btime,
    /// Routes of the current network without and with path identifiers.
    entries: [Vec<Entry>; 2],
}

/// Dump in progress (`struct mrt_table_dump_state`).
pub struct TableDump {
    options: Options,
    /// Tables which are not finished in the reverse order. They are locked.
    tables: Vec<TableId>,
    current: Option<Current>,
    publishing: Option<DumpFile>,
    /// Number of the next record, common to all tables as they may share a file.
    seqnum: u32,
    /// Errors for the user.
    pub errors: Vec<String>,
}

impl TableDump {
    /// The dump has to be released by [`TableDump::free`].
    pub fn new(core: &mut Core, options: Options) -> TableDump {
        let mut tables = match &options.tables {
            Tables::One(t) => vec![t.table.get()],
            Tables::Pattern(pattern) => {
                let is_chosen = |t: &TableId| {
                    core.tables.get(*t).is_some_and(|t| {
                        !t.internal
                            && table_family(t.addr_type, false).is_some()
                            && patmatch(pattern, &t.name)
                    })
                };
                core.table_order.iter().copied().filter(is_chosen).collect()
            }
            Tables::Default => {
                let config = core.config.as_ref();
                let default = |ty: NetType| Some(config?.def_tables[ty as usize].as_ref()?.table.get());
                [NetType::Ip4, NetType::Ip6].into_iter().filter_map(default).collect()
            }
        };
        tables.retain(|t| core.tables.get(*t).is_some());
        tables.iter().for_each(|t| core.rt_lock_table(*t));
        tables.reverse();
        TableDump { options, tables, current: None, publishing: None, seqnum: 0, errors: vec![] }
    }
    pub(super) fn locked_tables(&self) -> &[TableId] {
        &self.tables
    }
    pub fn free(mut self, core: &mut Core) {
        // An unfinished file is removed.
        self.current = None;
        self.tables.iter().for_each(|t| core.rt_unlock_table(*t));
    }

    /// Do a part of the work. Returns `true` at the end.
    pub fn step(&mut self, core: &mut Core) -> bool {
        let mut rest = STEP_SIZE;
        while rest > 0 {
            if let Some(file) = &mut self.publishing {
                match file.publish() {
                    Ok(false) => return false,
                    Ok(true) => {
                        // The last table lock also keeps shutdown from interrupting an append.
                        self.publishing = None;
                        self.table_done(core);
                    }
                    Err(e) => {
                        let name = file.name();
                        self.errors.push(format!("Write to MRT file '{name}' failed: {}", mrt_error(&e)));
                        return true;
                    }
                }
            }
            let r = match &mut self.current {
                None => {
                    let Some(t) = self.tables.last().copied() else { return true };
                    match self.open(core, t) {
                        Ok(c) => self.current = Some(c),
                        Err(e) => {
                            // Other tables may have another file.
                            self.errors.push(e);
                            self.table_done(core);
                        }
                    }
                    continue;
                }
                Some(c) => c.dump(core, &self.options, &mut rest),
            };
            if matches!(r, Ok(false)) {
                continue;
            }
            let c = self.current.take().unwrap();
            if let Err(e) = r {
                let name = c.file.name();
                self.errors.push(format!("Write to MRT file '{name}' failed: {}", mrt_error(&e)));
                return true;
            }
            self.seqnum = c.seqnum;
            self.publishing = Some(c.file);
        }
        false
    }
    fn table_done(&mut self, core: &mut Core) {
        if let Some(t) = self.tables.pop() {
            core.rt_unlock_table(t);
        }
    }

    /// `mrt_open_file` and the beginning of a dump
    fn open(&self, core: &Core, table: TableId) -> Result<Current, String> {
        static UNIQUE: AtomicU32 = AtomicU32::new(0);
        let t = &core.tables[table];
        let Some(af) = table_family(t.addr_type, self.options.multicast) else {
            return Err(unsupported(&t.name, t.addr_type));
        };
        let now = core.now_real();
        let format = self.options.filename.replace("%N", &t.name);
        let Some(name) = format_real_time(&format, now) else {
            return Err(format!("Invalid filename '{}'", self.options.filename));
        };
        let unique = UNIQUE.fetch_add(1, Ordering::Relaxed);
        let file = DumpFile::open(&name, unique)
            .map_err(|e| format!("Unable to open MRT file '{name}': {}", mrt_error(&e)))?;
        let mut c = Current {
            table,
            af,
            file,
            cursor: FibCursor::default(),
            peers: Peers::new(core).map_err(|e| format!("Cannot dump table {}: {e}", t.name))?,
            seqnum: self.seqnum,
            time_offset: now - core.now(),
            entries: Default::default(),
        };
        c.write_peers(core);
        Ok(c)
    }
}

pub fn unsupported(name: &str, ty: NetType) -> String {
    format!("Table {name} cannot be dumped, MRT has no format for {} routes", ty.label())
}

/// Route which belongs to a record.
struct Entry {
    peer: u16,
    route: Rte,
}

impl Current {
    fn write_peers(&mut self, core: &Core) {
        let router_id = core.config.as_ref().map_or(0, |c| c.router_id.get());
        self.peers.write(self.file.buf(), router_id, &core.tables[self.table].name, core.now_real());
    }

    /// Write some networks. Returns `true` at the end of the table.
    fn dump(&mut self, core: &Core, o: &Options, rest: &mut usize) -> io::Result<bool> {
        let fib = &core.tables[self.table].fib;
        while *rest > 0 {
            let batch = fib.next_batch(&mut self.cursor, Depth::Attributes);
            if batch.is_empty() {
                return Ok(true);
            }
            for net in batch.iter().filter_map(|i| fib.slot(*i)) {
                *rest = rest.saturating_sub(1 + net.routes.len());
                self.dump_net(core, o, net)?;
            }
        }
        Ok(false)
    }

    /// Networks without routes chosen by the filter are left out.
    fn dump_net(&mut self, core: &Core, o: &Options, net: &Net) -> io::Result<()> {
        // Routes with a path identifier go to another record.
        let mut entries = std::mem::take(&mut self.entries);
        let mut has_new_peer = false;
        for r in net.routes.iter().filter(|r| !r.flags.contains(RteFlags::FILTERED)) {
            let add_path = o.always_add_path || r.src.bgp_path_id().is_some();
            let mut route = Cow::Borrowed(r);
            if core.f_run_shared(&o.filter, &net.addr, &mut route, false) != FilterResult::Accept {
                continue;
            }
            let (peer, is_new) = self.peers.find(&r.src)?;
            has_new_peer |= is_new;
            entries[usize::from(add_path)].push(Entry { peer, route: route.into_owned() });
        }
        if has_new_peer {
            // Readers use the last index. Old numbers have the same meaning.
            self.write_peers(core);
        }
        for (add_path, list) in [false, true].into_iter().zip(&mut entries) {
            let mut rest = list.as_slice();
            while !rest.is_empty() {
                let count = self.write_record(core, &net.addr, add_path, rest)?;
                self.file.write_some()?;
                rest = &rest[count..];
            }
            list.clear();
        }
        self.entries = entries;
        Ok(())
    }

    /// Write the next non-empty RIB record and return how many entries fit.
    fn write_record(
        &mut self,
        core: &Core,
        net: &NetAddr,
        add_path: bool,
        entries: &[Entry],
    ) -> io::Result<usize> {
        // The MRT body length is u32. Split sooner so an unusually large
        // prefix cannot require buffering almost 4 GiB before a flush.
        const MAX_BODY: u32 = 1 << 20;
        let afi = self.af.afi;
        let multicast = (afi == Afi::IPV4_MC || afi == Afi::IPV6_MC) as u16;
        let (subtype, is_generic) = match net {
            NetAddr::Ip4 { .. } => (MRT_RIB_IPV4 + multicast, false),
            NetAddr::Ip6 { .. } => (MRT_RIB_IPV6 + multicast, false),
            _ => (MRT_RIB_GENERIC, true),
        };
        let subtype = if add_path { subtype + 6 } else { subtype };
        let seqnum = self.seqnum;
        self.seqnum = seqnum.wrapping_add(1);

        let b = self.file.buf();
        let start = b.len();
        b.p32((core.now_real().0 / 1_000_000) as u32);
        b.p16(MRT_TABLE_DUMP_V2);
        b.p16(subtype);
        b.p32(0);
        debug_assert_eq!(b.len() - start, MRT_HEADER);
        b.p32(seqnum);
        if is_generic {
            b.put(&afi.to_bytes3());
        }
        let ea = &entries[0].route.attrs.eattrs;
        // The label is not optional there, C writes zero, too.
        let labels = self.af.mpls.then(|| ea.get_data(EA_LABEL_STACK).map_or(vec![0], |d| label_stack(d)));
        let labels = labels.as_deref().map_or(LabelField::None, LabelField::Stack);
        write_nlri(b, net, None, labels, ea, usize::MAX);
        let count_at = b.len();
        b.p16(0);
        let mut count = 0;
        // With MPLS the NLRI itself carries each route's label.
        let max = if self.af.mpls { 1 } else { usize::from(u16::MAX) };
        for e in entries.iter().take(max) {
            let entry = b.len();
            b.p16(e.peer);
            b.p32(((e.route.lastmod() + self.time_offset).0 / 1_000_000) as u32);
            if add_path {
                b.p32(e.route.src.bgp_path_id().unwrap_or(0));
            }
            let pos = b.len();
            b.p16(0);
            write_attrs(b, self.af, &e.route.attrs.eattrs);
            let len = u16::try_from(b.len() - pos - 2)
                .map_err(|_| io::Error::other(format!("Attribute list too long for {net}")))?;
            if count != 0 && b.len() - start - MRT_HEADER > MAX_BODY as usize {
                b.truncate(entry);
                break;
            }
            put_u16(&mut b[pos..], len);
            count += 1;
        }
        put_u16(&mut b[count_at..], count);
        mrt_finish(&mut b[start..]);
        Ok(usize::from(count))
    }
}

/// `mrt_rib_table_entry_bgp_attrs`
fn write_attrs(b: &mut Vec<u8>, af: &AfDesc, ea: &EaList) {
    if matches!(af.net, NetType::Ip4 | NetType::Ip6) {
        return write_mrt_attrs(b, ea, af.net == NetType::Ip4);
    }
    encode_attrs(b, ea, true, false);
    let Some(nh) = ea.get_data(EA_NEXT_HOP) else { return };
    // Shortened as in other records, but with a route distinguisher where the
    // address family uses it.
    b.put(&[BAF_OPTIONAL, BA_MP_REACH_NLRI, 0, 0]);
    let pos = b.len();
    NextHop::from_attr(nh).encode(b, af, LlnhFormat::Native);
    let len = b.len() - pos;
    b[pos - 2] = len as u8 + 1;
    b[pos - 1] = len as u8;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_count_includes_the_reserved_index_on_initial_and_late_addition() {
        let peer = |id| Peer { id, asn: 65001, ip: IpAddr::NONE };
        let peers = |n| Peers::collect((1..=n).map(|id| (ProtoId::NONE, peer(id))));
        assert!(peers(65535).is_err());
        let mut full = peers(65534).unwrap();
        assert!(full.add(ProtoId::NONE, peer(65535)).is_err());

        let mut bytes = vec![];
        full.write(&mut bytes, 1, "", Btime::ZERO);
        let size = u32::from_be_bytes(bytes[8..12].try_into().unwrap()) as usize;
        assert_eq!(size, bytes.len() - 12);
        let count = u16::from_be_bytes(bytes[18..20].try_into().unwrap());
        assert_eq!(count, 65535);
        let entries = &bytes[20..];
        assert_eq!(entries.len(), usize::from(count) * 25);
        for (i, entry) in entries.chunks_exact(25).enumerate() {
            assert_eq!(u32::from_be_bytes(entry[1..5].try_into().unwrap()), i as u32);
        }
    }

    #[test]
    fn a_changed_session_extends_the_index_without_rewriting_old_peers() {
        let mut l = bird_testkit::Lab::new(&[&bird_proto_bgp::BGP]);
        l.configure(
            "protocol bgp peer1 { disabled; local as 65001; neighbor 10.0.0.1 as 65002;
            ipv4 { import all; export none; }; }",
        );
        let id = l.proto("peer1").id;
        let info = l.core.proto_ref::<BgpProto>(id).unwrap().info.clone();
        let src = l.core.rt_get_source(id, 0);
        let mut peers = Peers::new(&l.core).unwrap();
        let mut previous = vec![];
        for index in 1..=2 {
            let mut session = (*info).clone();
            session.remote_id = u32::from(index);
            l.core.rt_publish_info(id, Rc::new(session));
            assert_eq!(peers.find(&src).unwrap(), (index, true));
            assert_eq!(peers.find(&src).unwrap(), (index, false));
            let mut bytes = vec![];
            peers.write(&mut bytes, 1, "", Btime::ZERO);
            assert!(bytes[20..].starts_with(&previous));
            previous = bytes.split_off(20);
        }
    }
}
