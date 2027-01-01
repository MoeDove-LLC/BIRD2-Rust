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

#[test]
fn observed_ipv4_next_hop_format() {
    let base = update_format(Afi::IPV4, false, false).unwrap();
    let net = NetAddr::from_ipa(IpAddr::parse("192.0.2.0").unwrap(), 24);
    let address = IpAddr::parse("198.51.100.1").unwrap();
    let mapped = NextHop::decode(&address.octets(), false).unwrap();
    let mut route = Rta::new(Rts::Bgp, Scope::Universe, Rtd::Unicast);
    set_data(&mut route.eattrs, BA_NEXT_HOP, 0, mapped.to_attr());
    let attrs = complete_attrs(&route, &base);
    for source in [Source::Best, Source::Candidates, Source::Received] {
        let format = source.route_format(base, Some(&attrs));
        let mut body = vec![];
        assert!(format.write_route(&mut body, &net, 0, Some(&attrs)));
        assert_eq!(body[5], BA_MP_REACH_NLRI);
        assert_eq!(body[11], 16);
        assert_eq!(&body[12..28], &address.octets());
        assert!(!source.route_format(base, None).mp);
    }
    assert!(!Source::Exported.route_format(base, Some(&attrs)).mp);
    drop(attrs);
    set_data(&mut route.eattrs, BA_NEXT_HOP, 0, NextHop::new(address).to_attr());
    assert!(!Source::Best.route_format(base, Some(&route.eattrs)).mp);
    let negotiated = update_format(Afi::IPV4, true, false).unwrap();
    assert!(Source::Received.route_format(negotiated, Some(&route.eattrs)).mp);
}
