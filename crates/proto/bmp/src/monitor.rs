//! Monitored peers and export of their routes.
//!
//! A *view* of an address family of a peer, for example received routes before the
//! import filter, is a stream of messages Route Monitoring. A *monitor* is a
//! channel connected to a table, which provides routes for one or more streams.

use crate::message::{self, *};
use crate::Bmp;
use bird_core::bgpwatch::{BgpEvent, BgpMessage, BgpSession, BgpSessionChannel, TOPIC_BGP};
use bird_core::lib::patmatch::patmatch;
use bird_core::lib::Ip4;
use bird_core::prelude::*;
use bird_proto_bgp::af::Afi;
use bird_proto_bgp::attrs::*;
use bird_proto_bgp::nexthop::NextHop;
use bird_proto_bgp::proto::{BgpProto, MAX_EXT_MESSAGE_LENGTH};
use bird_proto_bgp::write::{create_end_mark, UpdateFormat};
use hashbrown::HashMap;
use std::any::Any;
use std::borrow::Cow;

/// A monitored neighbor (`struct bmp_peer`).
pub struct Peer {
    pub name: Rc<str>,
    pub id: Rc<PeerId>,
    /// Its streams: monitors and keys there.
    pub streams: Vec<(ChannelId, ChannelId)>,
    /// Channels of the session with their address families.
    pub channels: Vec<(ChannelId, Afi)>,
}

/// Where routes of a monitor come from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Source {
    /// Routes received by any session, from its import table or the main one.
    Received,
    /// Routes which the export filter of a BGP channel gets.
    Candidates,
    /// Export table of a BGP channel.
    Exported,
    /// Best routes.
    Best,
}

impl Source {
    fn route_format(self, format: UpdateFormat, attrs: Option<&EaList>) -> UpdateFormat {
        match self {
            Source::Exported => format,
            Source::Best | Source::Candidates | Source::Received => format.for_observation(attrs),
        }
    }
}

/// Progress of the initial synchronisation of a stream.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Sync {
    /// The next feed is for this stream.
    Waiting,
    Feeding,
    Done,
}

/// `struct bmp_stream`
pub struct Stream {
    pub header: RouteHeader,
    pub format: UpdateFormat,
    pub sync: Sync,
    /// Name for debugging messages.
    pub name: String,
    /// Protocol whose export is monitored.
    pub proto: ProtoId,
}

/// Channel of a table (`struct bmp_table`).
pub struct Monitor {
    pub table: TableId,
    pub source: Source,
    /// By channels of BGP. Received routes are distributed by it, other monitors
    /// have a single stream.
    pub streams: HashMap<ChannelId, Stream>,
    /// A feed is running or requested.
    is_feeding: bool,
    /// It has announced something already.
    has_begun: bool,
}

/// Message format of a view of an address family.
pub fn update_format(afi: Afi, ext_next_hop: bool, add_path: bool) -> Option<UpdateFormat> {
    let mut f = UpdateFormat::new(afi.desc()?);
    f.mp |= ext_next_hop;
    f.add_path = add_path;
    f.max_length = MAX_EXT_MESSAGE_LENGTH;
    Some(f)
}

/// Events wait in a queue, so a session may be over before anybody hears about its beginning,
/// as when a neighbor sends KEEPALIVE and NOTIFICATION together. Then its channels or their
/// tables of imported and exported routes do not exist any more.
fn has_ended(core: &Core, s: &BgpSession) -> bool {
    let tables = |c: &BgpSessionChannel| [Some(c.table), c.in_table, c.out_table];
    let is_gone = |t: TableId| core.tables.get(t).is_none();
    s.channels.iter().any(|c| core.channels.get(c.channel).is_none() || tables(c).into_iter().flatten().any(is_gone))
}

/// Peers.
impl Bmp {
    pub(crate) fn session_event(&mut self, core: &mut Core, event: &dyn Any) {
        match event.downcast_ref::<BgpEvent>() {
            Some(BgpEvent::Up(s)) => self.peer_up(core, s),
            Some(BgpEvent::Down(pid, reason)) => self.peer_down(core, *pid, DownReason::Bgp(reason)),
            None => {}
        }
    }
    /// The option `monitoring protocols` was changed.
    pub(crate) fn select_peers(&mut self, core: &mut Core) {
        if !self.conn.is_established() {
            return;
        }
        let pattern = self.config().protocols.clone();
        let others: Vec<_> =
            self.peers.iter().filter(|(_, p)| !patmatch(&pattern, &p.name)).map(|(pid, _)| *pid).collect();
        others.into_iter().for_each(|pid| self.peer_down(core, pid, DownReason::Deconfigured));
        // Sessions are announced once more, those already monitored are skipped.
        core.bus_leave(self.id, Some(TOPIC_BGP));
        self.subscribe(core, TOPIC_BGP, Bmp::session_event);
    }

    /// `bmp_peer_up_`
    fn peer_up(&mut self, core: &mut Core, s: &BgpSession) {
        if self.peers.contains_key(&s.proto) || !patmatch(&self.config().protocols, &s.name) {
            return;
        }
        trace!(core, self.id, D_STATES, "Peer up for {}", s.name);
        let (ty, distinguisher) = match &s.vrf {
            None => (PEER_GLOBAL, 0),
            Some(vrf) => match self.config().distinguisher(vrf) {
                Some(rd) => (PEER_RD, rd.0),
                None => (PEER_LOCAL, local_distinguisher(vrf)),
            },
        };
        let (address, asn, id) = (s.peer.remote_ip, s.peer.remote_as, s.peer.remote_id);
        let id = Rc::new(PeerId { ty, distinguisher, address, asn, id });
        let ends = Ends {
            local_ip: s.peer.local_ip,
            local_port: s.peer.local_port,
            remote_port: s.peer.remote_port,
        };
        message::peer_up(&mut self.message, &id, &ends, &s.sent_open, &s.received_open, None);
        self.send(core);

        let channels = s.channels.iter().map(|c| (c.channel, Afi(c.afi))).collect();
        self.peers.insert(s.proto, Peer { name: s.name.clone(), id, streams: vec![], channels });
        if has_ended(core, s) {
            // The event about its end follows.
            return;
        }
        for c in &s.channels {
            self.add_views(core, s, c);
        }
    }
    fn add_views(&mut self, core: &mut Core, s: &BgpSession, c: &BgpSessionChannel) {
        let v = self.config().views;
        // The table has nothing from the new session, unless routes were kept
        // during a graceful restart.
        let is_empty = |core: &Core, t: Option<TableId>| {
            s.is_new
                && match t {
                    Some(t) => core.tables[t].fib.is_empty(),
                    None => core.channels.get(c.channel).is_none_or(|c| {
                        c.stats.imp_routes == 0 && c.stats.filt_routes == 0 && c.stats.damp_routes == 0
                    }),
                }
        };
        let as2 = if s.peer.as4 { 0 } else { FLAG_AS2 };
        if v.in_pre {
            match c.in_table {
                Some(t) => {
                    let is_empty = is_empty(core, Some(t));
                    self.add_view(core, s, c, Source::Received, t, 0, is_empty);
                }
                None => self.warn_missing(core, s, c, "import"),
            }
        }
        if v.in_post {
            let is_empty = is_empty(core, None);
            self.add_view(core, s, c, Source::Received, c.table, FLAG_POST_POLICY, is_empty);
        }
        if v.out_pre {
            self.add_view(core, s, c, Source::Candidates, c.table, FLAG_OUT, false);
        }
        if v.out_post {
            match c.out_table {
                Some(t) => {
                    let flags = FLAG_OUT | FLAG_POST_POLICY | as2;
                    self.add_view(core, s, c, Source::Exported, t, flags, false);
                }
                None => self.warn_missing(core, s, c, "export"),
            }
        }
    }
    /// Some routes are known only when they are kept by the BGP channel.
    fn warn_missing(&mut self, core: &Core, s: &BgpSession, c: &BgpSessionChannel, table: &'static str) {
        // Protocols spawned by a dynamic one have new names all the time.
        const MAX_WARNINGS: usize = 1000;
        let channel = format!("{}.{}", s.name, c.name);
        if self.warned.len() >= MAX_WARNINGS || self.warned.contains(&(channel.as_str().into(), table)) {
            return;
        }
        let name = &core.protos[self.id].name;
        let policy = if table == "import" { "pre_policy" } else { "post_policy" };
        log_warn!(
            "{name}: Routes of {channel} cannot be monitored in {policy} without the option {table} table"
        );
        self.warned.insert((channel.into(), table));
    }
    #[allow(clippy::too_many_arguments)]
    fn add_view(
        &mut self,
        core: &mut Core,
        s: &BgpSession,
        c: &BgpSessionChannel,
        source: Source,
        table: TableId,
        flags: u8,
        is_empty: bool,
    ) {
        let add_path = if flags & FLAG_OUT != 0 { c.add_path_tx } else { c.add_path_rx };
        let Some(mut format) = update_format(Afi(c.afi), c.ext_next_hop, add_path) else { return };
        format.as4 = flags & FLAG_AS2 == 0;
        let Some(peer) = self.peers.get(&s.proto) else { return };
        let stream = Stream {
            header: RouteHeader::new(&peer.id, flags),
            format,
            sync: if is_empty { Sync::Done } else { Sync::Waiting },
            name: format!("{}.{}", s.name, c.name),
            proto: s.proto,
        };
        if is_empty {
            // Before the first route.
            end_of_rib(&mut self.message, &stream, core.now_real());
        }
        let mode = match source {
            Source::Candidates => core.channels.get(c.channel).map_or(RaMode::Optimal, |c| c.ra_mode),
            _ => RaMode::Any,
        };
        let ch = self.add_stream(core, source, table, mode, c.channel, stream);
        if let Some(peer) = self.peers.get_mut(&s.proto) {
            peer.streams.push((ch, c.channel));
        }
        if is_empty {
            trace!(core, self.id, D_PACKETS, "Sending END-OF-RIB for {}.{}", s.name, c.name);
            self.send(core);
        }
    }

    /// `bmp_peer_down_`
    fn peer_down(&mut self, core: &mut Core, pid: ProtoId, reason: DownReason) {
        let Some(peer) = self.peers.remove(&pid) else { return };
        trace!(core, self.id, D_STATES, "Peer down for {}", peer.name);
        message::peer_down(&mut self.message, &peer.id, reason);
        self.send(core);
        for (ch, key) in peer.streams {
            self.remove_stream(core, ch, key);
        }
    }

    /// Pass a received message on.
    pub(crate) fn mirror(&mut self, core: &mut Core, item: &dyn Any) {
        let Some(m) = item.downcast_ref::<BgpMessage>().filter(|m| !m.is_sent) else { return };
        let Some(p) = self.peers.get(&m.proto) else { return };
        message::route_mirroring(&mut self.message, &p.id, m.time, &m.data);
        self.send(core);
    }
}

/// Unique value for a VRF or table without a route distinguisher: a hash of its
/// name (FNV-1a) in the form of a distinguisher of type 0.
pub fn local_distinguisher(name: &str) -> u64 {
    let hash = name
        .bytes()
        .fold(0xcbf2_9ce4_8422_2325, |h: u64, b| (h ^ u64::from(b)).wrapping_mul(0x0000_0100_0000_01b3));
    ((hash >> 48) ^ hash) & 0xffff_ffff_ffff
}

/// Monitors and their streams.
impl Bmp {
    /// Add a stream, with a new monitor when there is no suitable one.
    pub(crate) fn add_stream(
        &mut self,
        core: &mut Core,
        source: Source,
        table: TableId,
        ra_mode: RaMode,
        key: ChannelId,
        stream: Stream,
    ) -> ChannelId {
        let known = self.received.get(&table).filter(|_| source == Source::Received).copied();
        let ch = known.unwrap_or_else(|| {
            let ch = self.open_channel(core, source, table, ra_mode);
            if source == Source::Received {
                self.received.insert(table, ch);
            }
            // The feed is scheduled.
            let (streams, is_feeding, has_begun) = (HashMap::new(), true, false);
            self.monitors.insert(ch, Monitor { table, source, streams, is_feeding, has_begun });
            ch
        });
        if let Some(m) = self.monitors.get_mut(&ch) {
            if stream.sync == Sync::Waiting && !m.is_feeding {
                m.is_feeding = true;
                core.channel_request_feeding(ch);
            }
            m.streams.insert(key, stream);
        }
        ch
    }
    pub(crate) fn remove_stream(&mut self, core: &mut Core, ch: ChannelId, key: ChannelId) {
        let Some(m) = self.monitors.get_mut(&ch) else { return };
        m.streams.remove(&key);
        if m.streams.is_empty() {
            if m.source == Source::Received {
                self.received.remove(&m.table);
            }
            self.monitors.remove(&ch);
            self.close_channel(core, ch);
        }
    }

    /// `bmp_add_table`
    fn open_channel(&self, core: &mut Core, source: Source, table: TableId, ra_mode: RaMode) -> ChannelId {
        let t = &core.tables[table];
        let ch = core.proto_add_channel(
            self.id,
            &Rc::new(ChannelConfig {
                name: "monitor".into(),
                net_type: t.addr_type,
                table: Some(t.config.clone()),
                in_filter: FilterRef::Reject,
                out_filter: FilterRef::Accept,
                rx_limit: Limit::default(),
                in_limit: Limit::default(),
                out_limit: Limit::default(),
                ra_mode,
                preference: 0,
                debug: self.cf.debug,
                merge_limit: 0,
                in_keep_filtered: false,
                rpki_reload: false,
                rpki_interval: Btime::ZERO,
                bmp_hack: true,
                copy: false,
                damping: None,
                spec: None,
            }),
        );
        // Routes without a next hop belong to what was received, RFC 4271 9.1.2.
        core.channels[ch].rt.hears_unresolved = source == Source::Received;
        core.channel_pause_feeding(ch, self.is_paused);
        core.channel_open(ch);
        ch
    }
    /// `bmp_remove_table`
    pub(crate) fn close_channel(&self, core: &mut Core, ch: ChannelId) {
        let Some(c) = core.channels.get(ch) else { return };
        // It may be closed already with the whole protocol.
        if c.is_active() {
            core.channel_close(ch);
        }
        core.channel_set_state(ch, ChState::Down);
        core.proto_remove_channel(self.id, ch);
    }

    pub(crate) fn table_feed_begin(&mut self, ch: ChannelId) {
        let Some(m) = self.monitors.get_mut(&ch) else { return };
        m.has_begun = true;
        for s in m.streams.values_mut().filter(|s| s.sync == Sync::Waiting) {
            s.sync = Sync::Feeding;
        }
    }
    /// `bmp_feed_end`
    pub(crate) fn table_feed_end(&mut self, core: &mut Core, ch: ChannelId) {
        let Some(m) = self.monitors.get_mut(&ch) else { return };
        (m.has_begun, m.is_feeding) = (false, false);
        let mut finished = vec![];
        for (key, s) in &mut m.streams {
            if s.sync == Sync::Feeding {
                s.sync = Sync::Done;
                finished.push(*key);
            }
        }
        // Those added during the feed need another one.
        if m.streams.values().any(|s| s.sync == Sync::Waiting) {
            m.is_feeding = true;
            core.channel_request_feeding(ch);
        }
        for key in finished {
            let Some(s) = self.monitors.get(&ch).and_then(|m| m.streams.get(&key)) else { continue };
            trace!(core, self.id, D_PACKETS, "Sending END-OF-RIB for {}", s.name);
            end_of_rib(&mut self.message, s, core.now_real());
            self.send(core);
        }
    }
}

/// `bmp_route_monitor_end_of_rib`
fn end_of_rib(b: &mut Vec<u8>, s: &Stream, now: Btime) {
    s.header.message(b, now, |b| {
        create_end_mark(s.format.af.afi, b);
        true
    });
}

/// Routes.
impl Bmp {
    /// Does a route belong to any stream of the monitor (`bmp_preexport`)?
    pub(crate) fn is_monitored(&self, core: &mut Core, ch: ChannelId, n: &NetAddr, r: &Rte) -> bool {
        let Some(m) = self.monitors.get(&ch) else { return false };
        match m.source {
            // Not those passed by pipes from other tables.
            Source::Received => r.src.proto == r.sender_proto(core) && m.streams.contains_key(&r.sender(core)),
            Source::Candidates => m.streams.iter().next().is_some_and(|(key, s)| {
                let result = core.with_inst(s.proto, |p, core| p.preexport(core, *key, n, r));
                matches!(result, Some(PreExport::Accept | PreExport::Process))
            }),
            Source::Exported | Source::Best => true,
        }
    }

    /// `bmp_rt_notify`
    pub(crate) fn route_changed(
        &mut self,
        core: &mut Core,
        ch: ChannelId,
        n: &NetAddr,
        new: Option<&Rte>,
        old: Option<&Rte>,
    ) {
        let (Some(m), Some(route)) = (self.monitors.get(&ch), new.or(old)) else { return };
        let stream = match m.source {
            Source::Received => m.streams.get_key_value(&route.sender(core)),
            _ => m.streams.iter().next(),
        };
        let Some((key, s)) = stream else { return };
        // Feeds repeat routes for streams which do not have them.
        let is_repeated = matches!((new, old), (Some(new), Some(old)) if new.is_same_version(old));
        if is_repeated && s.sync != Sync::Feeding {
            return;
        }

        let attrs = new.and_then(|r| match m.source {
            Source::Received => Some(Cow::Borrowed(&r.attrs.eattrs)),
            Source::Candidates | Source::Best => Some(complete_attrs(&r.attrs, &s.format)),
            // Withdrawn from the neighbor too when the attributes are not valid.
            Source::Exported => {
                core.proto_ref::<BgpProto>(s.proto)?.exported_attrs(core, *key, n, r).ok().map(Cow::Owned)
            }
        });
        let path_id = match m.source {
            Source::Received => {
                // The previous session's routes can still be draining.
                let id = route.src.bgp_path_id();
                if id.is_some() != s.format.add_path {
                    return;
                }
                id.unwrap_or(0)
            }
            _ => route.src.global_id,
        };
        let time = core.now_real() - new.map_or(Btime::ZERO, |r| core.now() - r.lastmod());
        let mut write = |attrs: Option<&EaList>| {
            let format = m.source.route_format(s.format, attrs);
            s.header.message(&mut self.message, time, |b| format.write_route(b, n, path_id, attrs))
        };
        if !write(attrs.as_deref()) {
            log_warn!("{}: Cannot encode update for {n}", core.protos[self.id].name);
            // The station must not keep an old version.
            if attrs.is_none() || !write(None) {
                return;
            }
        }
        self.send(core);
    }
}

/// Add attributes which every announcement needs, for routes of other protocols.
/// The next hop is zero, as RFC 8671 5.2 asks for when it is not known.
fn complete_attrs<'a>(rta: &'a Rta, format: &UpdateFormat) -> Cow<'a, EaList> {
    let mut attrs = Cow::Borrowed(&rta.eattrs);
    let has = |attrs: &EaList, id| attrs.find(id).is_some();
    if !has(&attrs, bgp_ea(BA_ORIGIN)) {
        let is_bgp = rta.source == Rts::Bgp;
        set_int(attrs.to_mut(), BA_ORIGIN, 0, if is_bgp { ORIGIN_INCOMPLETE } else { ORIGIN_IGP });
    }
    if !has(&attrs, EA_AS_PATH) {
        set_data(attrs.to_mut(), BA_AS_PATH, 0, []);
    }
    if !has(&attrs, EA_NEXT_HOP) && !format.af.afi.is_flow() {
        let is_ip4 = matches!(format.af.net, NetType::Ip4 | NetType::Vpn4 | NetType::Evpn);
        let zero = if is_ip4 { IpAddr::from_ip4(Ip4(0)) } else { IpAddr::NONE };
        set_data(attrs.to_mut(), BA_NEXT_HOP, 0, NextHop::new(zero).to_attr());
    }
    if format.af.mpls && !has(&attrs, EA_LABEL_STACK) {
        set_label_stack(attrs.to_mut(), &[0]);
    }
    attrs
}

#[cfg(test)]
mod tests {
    use super::*;
    use bird_core::conf::{CommitResult, Reconfig};
    use bird_proto_bgp::proto::{Side, HEADER_LENGTH};

    fn ip(text: &str) -> IpAddr {
        IpAddr::parse(text).unwrap()
    }

    fn check_next_hop(body: &[u8], global: IpAddr, link: Option<IpAddr>) {
        assert_eq!(body[5], BA_MP_REACH_NLRI);
        assert_eq!(body[11], if link.is_some() { 32 } else { 16 });
        assert_eq!(&body[12..28], &global.octets());
        if let Some(a) = link {
            assert_eq!(&body[28..44], &a.octets());
        }
    }

    #[test]
    fn observed_ipv4_next_hop_format() {
        let base = update_format(Afi::IPV4, false, false).unwrap();
        let net = NetAddr::from_ipa(ip("192.0.2.0"), 24);
        let address = ip("198.51.100.1");
        let mapped = NextHop::decode(&address.octets(), false).unwrap();
        let mut route = Rta::new(Rts::Bgp, Scope::Universe, Rtd::Unicast);
        set_data(&mut route.eattrs, BA_NEXT_HOP, 0, mapped.to_attr());
        let attrs = complete_attrs(&route, &base);
        for source in [Source::Best, Source::Candidates, Source::Received] {
            let format = source.route_format(base, Some(&attrs));
            let mut body = vec![];
            assert!(format.write_route(&mut body, &net, 0, Some(&attrs)));
            check_next_hop(&body, address, None);
            assert!(!source.route_format(base, None).mp);
        }
        assert!(!Source::Exported.route_format(base, Some(&attrs)).mp);
        drop(attrs);
        set_data(&mut route.eattrs, BA_NEXT_HOP, 0, NextHop::new(address).to_attr());
        assert!(!Source::Best.route_format(base, Some(&route.eattrs)).mp);
        let negotiated = update_format(Afi::IPV4, true, false).unwrap();
        assert!(Source::Received.route_format(negotiated, Some(&route.eattrs)).mp);
    }

    fn address(ip: IpAddr, len: u8) -> IfaUpdate {
        let mut prefix = NetAddr::from_ipa(ip, len);
        prefix.normalize();
        let mut flags = IfFlags::empty();
        flags.set(IfFlags::IA_HOST, NetAddr::host(ip) == prefix);
        let scope = ip.host_scope().unwrap();
        IfaUpdate { prefix, ip, brd: IpAddr::NONE, opposite: IpAddr::NONE, scope, flags }
    }

    fn networks() -> [NetAddr; 2] {
        ["2001:db8:9::", "2001:db8:10::"].map(|n| NetAddr::from_ipa(ip(n), 64))
    }

    struct ExportFixture {
        core: Core,
        key: ChannelId,
        from: ChannelId,
        raw: Rte,
        lan: Rc<Iface>,
        router: IpAddr,
        link: IpAddr,
        chosen: IpAddr,
    }

    impl ExportFixture {
        fn new() -> Self {
            // Only the local channels and message buffer are used. No session or event loop.
            let mut core = Core::new(vec![&bird_proto_bgp::BGP, &crate::BMP]);
            let text = r#"router id 192.0.2.1;
                protocol bgp bgp2 {
                  disabled; local 2001:db8:2::1 as 65000; neighbor 2001:db8:2::2 as 65002;
                  direct; ipv6 multicast { import all; export none; };
                }
                protocol bgp bgp1 {
                  disabled; local 2001:db8:1::1 as 65000; neighbor 2001:db8:1::2 as 65001;
                  direct; interface "lan"; onlink; ipv6 multicast {
                    import none; export table; aigp;
                    export filter {
                      if preference >= 150 then bgp_next_hop = bgp_next_hop;
                      if preference != 100 then preference = 100;
                      accept;
                    };
                  };
                }
                protocol bmp watch {
                  disabled; station address ip 192.0.2.2 port 11019;
                  monitoring rib out post_policy;
                }"#;
            let cf = core.config_parse_str("test.conf", text).unwrap();
            assert!(cf.protos.iter().all(|p| p.disabled));
            assert_eq!(core.config_commit(cf, Reconfig::Hard, Btime::ZERO), CommitResult::Done);
            let dst = core.find_proto("bgp1").unwrap();
            let key = core.protos[dst].channels[0];
            let bgp = core.proto_ref::<BgpProto>(dst).unwrap();
            let (router, remote) = (bgp.local_ip, bgp.remote_ip);
            let link = ip("fe80::1");
            let lan = core.if_update(IfaceUpdate {
                name: "lan".into(),
                index: 1,
                flags: IfFlags::ADMIN_UP | IfFlags::LINK_UP | IfFlags::MULTICAST,
                mtu: 1500,
                master_index: 0,
                lladdr: MacAddr::default(),
                attrs: None,
            });
            // Keep both local addresses up while a separate subnet comes and goes.
            core.ifa_update(&lan, address(router, 128));
            core.ifa_update(&lan, address(link, 64));
            core.if_end_partial_update(&lan);
            core.run_deferred();
            let flags = NeighFlags::STICKY | NeighFlags::ONLINK;
            let neighbor = core.neigh_find(dst, remote, Some(&lan), flags).unwrap();
            core.protos[dst].state = PState::Up;
            core.with_proto(dst, |bgp: &mut BgpProto, _| {
                bgp.neigh = Some(neighbor);
                // Select the message size limit for exported_attrs().
                bgp.conn = Some(Side::Out);
                let c = &mut bgp.channels[0];
                c.active = true;
                c.next_hop_addr = router;
                c.link_addr = link;
            })
            .unwrap();
            core.channels[key].ra_mode = RaMode::Optimal;
            core.channel_open(key);
            core.channel_setup_out_table(key);
            core.channels[key].export_state = ExportState::Ready;
            let input = core.find_proto("bgp2").unwrap();
            core.rt_publish_info(input, core.proto_ref::<BgpProto>(input).unwrap().info.clone());
            let from = core.protos[input].channels[0];
            core.channel_disable_export(from);
            core.channel_open(from);
            let foreign = core.rt_get_source(input, 0);
            let chosen = ip("2001:db8:1::7");
            let mut raw = Rte::new(Rta::new(Rts::Bgp, Scope::Universe, Rtd::Blackhole), &foreign);
            set_data(&mut raw.attrs_mut().eattrs, BA_NEXT_HOP, 0, NextHop::new(chosen).to_attr());
            set_data(&mut raw.attrs_mut().eattrs, BA_AIGP, 0, aigp_set_metric(&[], 5));
            raw.attrs_mut().igp_metric = 20;
            Self { core, key, from, raw, lan, router, link, chosen }
        }

        fn subnet(&mut self, shared: bool) -> ExportState {
            let (core, key) = (&mut self.core, self.key);
            core.channels[key].export_state = ExportState::Ready;
            let a = address(ip("2001:db8:1::4"), 64);
            if shared {
                core.ifa_update(&self.lan, a);
            } else {
                core.ifa_delete(&self.lan, &a.prefix, a.ip);
            }
            core.if_end_partial_update(&self.lan);
            core.run_deferred();
            let bgp = core.proto_ref::<BgpProto>(core.channels[key].proto).unwrap();
            assert!(bgp.neigh.as_ref().unwrap().is_reachable());
            core.channels[key].export_state
        }

        // Change only the input preference to request another local projection.
        // The filter restores the same visible attributes on every pass.
        fn export(&mut self, n: &NetAddr, pref: u16, changed: bool) -> Rte {
            let (core, key) = (&mut self.core, self.key);
            let mut r = self.raw.clone();
            r.attrs_mut().pref = pref;
            let before = core.channels[key].stats.exp_updates_accepted;
            core.rte_update(self.from, n, Some(r), &self.raw.src);
            core.run_deferred();
            assert_eq!(core.channels[key].stats.exp_updates_accepted - before, u32::from(changed));
            let table = core.channels[key].out_table.unwrap();
            core.tables[table].fib.find(n).unwrap().best().unwrap().clone()
        }

        fn monitor(&mut self) -> (ProtoId, ChannelId) {
            let (core, key) = (&mut self.core, self.key);
            let dst = core.channels[key].proto;
            let bgp = core.proto_ref::<BgpProto>(dst).unwrap();
            let channel = &bgp.channels[0];
            let (address, asn) = (bgp.remote_ip, bgp.remote_as);
            let id = PeerId { ty: PEER_GLOBAL, distinguisher: 0, address, asn, id: 0 };
            let format = update_format(channel.afi, channel.ext_next_hop, channel.add_path_tx).unwrap();
            let stream = Stream {
                header: RouteHeader::new(&id, FLAG_OUT | FLAG_POST_POLICY),
                format,
                sync: Sync::Waiting,
                name: core.channels[key].name.clone(),
                proto: dst,
            };
            let watch = core.find_proto("watch").unwrap();
            let table = core.channels[key].out_table.unwrap();
            let ch = core
                .with_proto(watch, |bmp: &mut Bmp, core| {
                    let ch = bmp.add_stream(core, Source::Exported, table, RaMode::Any, key, stream);
                    bmp.feed_begin(core, ch, false);
                    ch
                })
                .unwrap();
            (watch, ch)
        }

        fn finish_feed(&mut self, watch: ProtoId, ch: ChannelId) {
            self.core
                .with_proto(watch, |bmp: &mut Bmp, core| {
                    bmp.feed_end(core, ch);
                    assert_eq!(bmp.monitors[&ch].streams[&self.key].sync, Sync::Done);
                })
                .unwrap();
            self.core.channels[ch].export_state = ExportState::Ready;
        }
    }

    #[test]
    fn monitored_exports_during_a_pending_refeed() {
        // BMP common header, per-peer header and BGP header.
        const BODY: usize = 6 + 42 + HEADER_LENGTH;
        let mut f = ExportFixture::new();
        let [net, other] = networks();
        assert_eq!(f.subnet(true), ExportState::Feeding);
        let r = f.export(&net, 100, true);
        let filtered = f.export(&other, 150, true);
        let (watch, ch) = f.monitor();
        let initial = |core: &mut Core, n: &NetAddr, r: &Rte, global, link| {
            core.with_proto(watch, |bmp: &mut Bmp, core| {
                bmp.rt_notify(core, ch, n, Some(r), None);
                check_next_hop(&bmp.message[BODY..], global, link);
            })
            .unwrap();
        };
        // Between two initial notifications, change the interface. Until the
        // BGP feed runs, the second record still describes the previous export.
        initial(&mut f.core, &other, &filtered, f.chosen, None);
        assert_eq!(f.subnet(false), ExportState::Feeding);
        initial(&mut f.core, &net, &r, f.router, Some(f.link));
        f.export(&net, 101, true);
        let bmp = f.core.proto_ref::<Bmp>(watch).unwrap();
        check_next_hop(&bmp.message[BODY..], f.router, None);
        f.finish_feed(watch, ch);
        for shared in [true, false, true] {
            // Repeat each interface update with a new input version.
            for (pref, explicit_pref, changed) in [(100, 151, true), (101, 150, false)] {
                let expected = if changed { ExportState::Feeding } else { ExportState::Ready };
                assert_eq!(f.subnet(shared), expected);
                assert_eq!(f.core.channels[ch].export_state, ExportState::Ready);
                let before = f.core.channels[ch].stats.exp_updates_accepted;
                f.export(&net, pref, changed);
                assert!(f.export(&other, explicit_pref, false).is_same_version(&filtered));
                assert_eq!(f.core.channels[ch].stats.exp_updates_accepted - before, u32::from(changed));
                if changed {
                    let bmp = f.core.proto_ref::<Bmp>(watch).unwrap();
                    check_next_hop(&bmp.message[BODY..], f.router, shared.then_some(f.link));
                }
            }
        }
        f.core.rte_update(f.from, &net, None, &f.raw.src);
        f.core.run_deferred();
        f.core
            .with_proto(watch, |bmp: &mut Bmp, core| {
                assert_eq!(bmp.message[BODY + 5], BA_MP_UNREACH_NLRI);
                bmp.remove_stream(core, ch, f.key);
            })
            .unwrap();
        assert_eq!(f.subnet(false), ExportState::Feeding);
        assert!(f.core.channels.get(ch).is_none());
    }

    #[test]
    fn exported_next_hop_policy() {
        let mut f = ExportFixture::new();
        let [net, other] = networks();
        let key = f.key;
        let dst = f.core.channels[key].proto;
        let (watch, ch) = f.monitor();
        // Rewriting the same address changes the selection even though the
        // filter's visible result is identical once the table clears fresh.
        let r = f.export(&net, 100, true);
        let unfiltered = f.export(&other, 100, true);
        assert!(Rc::ptr_eq(&r.attrs, &unfiltered.attrs));
        let filtered = f.export(&other, 150, true);
        assert!(f.export(&other, 100, true).is_same_version(&unfiltered));
        assert!(f.export(&other, 150, true).is_same_version(&filtered));
        let shown = f.core.cli_run("show route export table bgp1.ipv6_mc all");
        assert_eq!(shown.matches(&format!("BGP.next_hop: {}", f.chosen)).count(), 2, "{shown}");
        assert!(!shown.contains(&f.router.to_string()), "{shown}");
        // Compare the two records with the actual in-memory BGP queue.
        f.core
            .with_proto(dst, |bgp: &mut BgpProto, core| {
                let mut expected: HashMap<_, _> = [(&net, (&r, 25)), (&other, (&filtered, 5))].into();
                while let Some(bucket) = bgp.channels[0].tx.select() {
                    let (n, path) = bgp.channels[0].tx.peek(bucket).unwrap();
                    assert_eq!(path, 0);
                    let (record, metric) = expected.remove(&n).unwrap();
                    let observed = bgp.exported_attrs(core, key, &n, record).unwrap();
                    let q = &mut bgp.channels[0].tx;
                    let queued = q.take_attrs(bucket);
                    assert_eq!(aigp_metric(queued.get_data(EA_AIGP).unwrap()), Some(metric));
                    assert_eq!(observed, queued);
                    q.return_attrs(bucket, queued);
                    q.pop(bucket);
                }
                assert!(expected.is_empty());
            })
            .unwrap();

        f.finish_feed(watch, ch);
        // Reconfigure the option without running the feed. An old record must
        // keep its original metric or absence until replaced in the table.
        let enable = |core: &mut Core, enabled| {
            core.with_proto(dst, |bgp: &mut BgpProto, _| {
                Rc::make_mut(&mut bgp.channels[0].conf).aigp = enabled;
            })
            .unwrap();
        };
        let metric = |core: &Core, n: &NetAddr, r: &Rte| {
            let p = core.proto_ref::<BgpProto>(dst).unwrap();
            let a = p.exported_attrs(core, key, n, r).unwrap();
            a.get_data(EA_AIGP).and_then(|d| aigp_metric(d))
        };
        enable(&mut f.core, false);
        assert_eq!(metric(&f.core, &other, &filtered), Some(5));
        let before = f.core.channels[ch].stats.exp_updates_accepted;
        let removed = f.export(&other, 151, true);
        assert_eq!(f.core.channels[ch].stats.exp_updates_accepted - before, 1);
        let off = f.export(&net, 101, true);
        enable(&mut f.core, true);
        assert_eq!(metric(&f.core, &other, &removed), None);
        assert_eq!(metric(&f.core, &net, &off), None);
        let on = f.export(&net, 100, true);
        assert_eq!(metric(&f.core, &net, &on), Some(25));
        assert!(f.export(&other, 150, true).is_same_version(&filtered));

        // With equal output addresses, only a change to the metric merits a new
        // version. Without AIGP the same assignment must remain a no-op.
        set_data(&mut f.raw.attrs_mut().eattrs, BA_NEXT_HOP, 0, NextHop::new(f.router).to_attr());
        for has_metric in [true, false] {
            if !has_metric {
                f.raw.attrs_mut().eattrs.remove(EA_AIGP);
            }
            f.export(&net, 100, true);
            f.export(&net, 150, has_metric);
        }
    }
}
