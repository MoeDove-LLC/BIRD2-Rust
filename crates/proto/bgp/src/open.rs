//! OPEN messages: capabilities announced to the neighbor, checks of what it has
//! sent, and resolution of collisions.

use crate::caps::{AfCaps, CapError, Caps, GRF_NOTIFICATION, GRF_RESTART, ROLE_UNDEFINED};
use crate::config::{bgp_channels, AddPath, BgpChannelConfig, BgpConfig, CapMode};
use crate::error::*;
use crate::proto::*;
use bird_core::prelude::*;

const BGP_VERSION: u8 = 4;
/// Number used instead of those which do not fit in 2 octets, RFC 6793.
const AS_TRANS: u16 = 23456;
/// Shortest OPEN, without optional parameters.
const OPEN_LENGTH: usize = HEADER_LENGTH + 10;
/// Optional parameter with capabilities.
const PARAM_CAPABILITIES: u8 = 2;
/// Reserved length and type of a parameter, which announce extended lengths of
/// parameters (RFC 9072).
const PARAM_EXTENDED: u8 = 255;

/// Times of a session in seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Times {
    hold: u32,
    keepalive: u32,
    send_hold: u32,
}
impl Times {
    /// Effective values for the hold time of the neighbor.
    fn new(cf: &BgpConfig, received_hold: u16) -> Times {
        let hold = cf.hold_time.min(received_hold.into());
        let scaled = cf.keepalive_time as u64 * hold as u64 / cf.hold_time.max(1) as u64;
        let keepalive = if cf.keepalive_time > 0 { scaled as u32 } else { hold / 3 };
        // It may be rounded down to zero.
        let keepalive = if hold > 0 { keepalive.max(1) } else { keepalive };
        Times { hold, keepalive, send_hold: cf.send_hold_time.effective(hold, cf.hold_time) }
    }
}

/// Type and value of an optional parameter
type Param<'a> = (u8, &'a [u8]);

/// Split optional parameters of OPEN to types and values
/// (`bgp_read_options`). `data` begins with their length. A wrong length ends the
/// list by `None`, as errors in parameters before it are more important.
fn split_params(data: &[u8]) -> Vec<Option<Param<'_>>> {
    let Some((mut list, is_extended)) = params_area(data) else { return vec![None] };
    let mut params = vec![];
    while !list.is_empty() {
        let next = split_param(list, is_extended);
        params.push(next.map(|(param, _)| param));
        list = next.map_or(&[], |(_, tail)| tail);
    }
    params
}
/// All optional parameters, and whether they have extended lengths.
fn params_area(data: &[u8]) -> Option<(&[u8], bool)> {
    let (&len, rest) = data.split_first()?;
    if len == 0 || rest.first() != Some(&PARAM_EXTENDED) {
        return Some((rest.get(..len as usize)?, false));
    }
    let (&[_, a, b], rest) = rest.split_first_chunk()?;
    Some((rest.get(..u16::from_be_bytes([a, b]) as usize)?, true))
}
/// The first parameter and what comes after it.
fn split_param(list: &[u8], is_extended: bool) -> Option<(Param<'_>, &[u8])> {
    let (ty, len, tail) = match *list {
        [ty, a, b, ref tail @ ..] if is_extended => (ty, u16::from_be_bytes([a, b]) as usize, tail),
        [ty, len, ref tail @ ..] if !is_extended => (ty, len as usize, tail),
        _ => return None,
    };
    let (value, tail) = tail.split_at_checked(len)?;
    Some(((ty, value), tail))
}

/// Append optional parameters with the capabilities.
fn put_capabilities(buf: &mut Vec<u8>, caps: &Caps) {
    let mut data = vec![];
    caps.encode(&mut data);
    let len = data.len();
    if len < 254 {
        buf.extend([len as u8 + 2, PARAM_CAPABILITIES, len as u8]);
    } else {
        let (total, len) = ((len as u16 + 3).to_be_bytes(), (len as u16).to_be_bytes());
        buf.extend([PARAM_EXTENDED, PARAM_EXTENDED, total[0], total[1]]);
        buf.extend([PARAM_CAPABILITIES, len[0], len[1]]);
    }
    buf.extend(data);
}

impl BgpProto {
    /// Capabilities to be announced (`bgp_prepare_capabilities`).
    pub(crate) fn prepare_caps(&mut self, core: &mut Core) -> Caps {
        let cf = &self.conf;
        let amnesia = Btime::secs(cf.error_amnesia_time.into());
        if self.no_caps_since.is_some_and(|t| core.now() - t >= amnesia) {
            self.no_caps_since = None;
        }
        if !cf.capabilities.is_on() || self.no_caps_since.is_some() {
            return Caps::default();
        }
        let is_recovery = core.protos[self.id].gr_recovery;
        let mut caps = Caps {
            announced: true,
            as4: cf.enable_as4.then_some(self.public_as),
            ext_messages: cf.enable_extended_messages,
            route_refresh: cf.enable_refresh,
            enhanced_refresh: cf.enable_refresh && cf.enable_enhanced_refresh,
            role: cf.local_role.map(|r| r as u8),
            gr_aware: cf.gr_mode.is_on(),
            llgr_aware: cf.llgr_mode.is_on(),
            ..Caps::default()
        };
        if cf.gr_mode.is_on() {
            caps.gr_time = cf.gr_time as u16;
            caps.gr_flags = if is_recovery { GRF_RESTART } else { 0 };
            caps.gr_flags |= if cf.gr_notification { GRF_NOTIFICATION } else { 0 };
        }
        if cf.enable_hostname && !self.hostname.is_empty() {
            caps.hostname = Some(self.hostname.clone());
            caps.domain = cf.domain.as_deref().map(String::from);
        }
        // R describes our restart. F needs independent evidence for
        // every path of the family, including its forwarding bindings.
        // We have no such record across sessions, so leave both GR and
        // LLGR forwarding flags clear (RFC 4724 §3, RFC 9494 §3).
        for c in &self.channels {
            let f = caps.family_mut(c.afi);
            f.ready = true;
            f.ext_next_hop = c.afi.supports_ext_next_hop() && c.conf.ext_next_hop;
            f.add_path = c.conf.add_path;
            f.labels = c.conf.multiple_labels.count();
            if c.conf.gr_able {
                f.gr_able = true;
            }
            if c.conf.llgr_able {
                (f.llgr_able, f.llgr_time) = (true, c.conf.llgr_time);
            }
        }
        caps.multiple_labels = caps.families.iter().any(|f| f.labels > 0);
        caps.families.sort_by_key(|f| f.afi);
        caps
    }

    /// Append the body of OPEN (`bgp_create_open`).
    pub(crate) fn create_open(&self, core: &Core, side: Side, buf: &mut Vec<u8>) {
        let (asn, hold, id) = (self.public_as, self.conf.hold_time, self.local_id);
        trace!(
            core,
            self.id,
            D_PACKETS,
            "Sending OPEN(ver={BGP_VERSION},as={asn},hold={hold},id={id:08x})"
        );
        let short_as = asn.try_into().ok().filter(|a| *a != u16::MAX).unwrap_or(AS_TRANS);
        buf.push(BGP_VERSION);
        buf.extend(short_as.to_be_bytes());
        buf.extend((hold as u16).to_be_bytes());
        buf.extend(id.to_be_bytes());
        match &self.conns[side].local_caps {
            caps if caps.announced => put_capabilities(buf, caps),
            _ => buf.push(0),
        }
    }

    /// `bgp_rx_open`
    pub(crate) fn rx_open(&mut self, core: &mut Core, side: Side, pkt: &[u8]) -> Result<(), BgpError> {
        if self.conns[side].state != ConnState::OpenSent {
            return Err(crate::conn::state_error(self.conns[side].state, crate::conn::MSG_OPEN));
        }
        if pkt.len() < OPEN_LENGTH {
            return Err(BgpError::with(ERR_HEADER, 2, &pkt[16..18]));
        }
        if pkt[19] != BGP_VERSION {
            return Err(BgpError::with(ERR_OPEN, 1, &[0, BGP_VERSION]));
        }
        let asn = u16::from_be_bytes([pkt[20], pkt[21]]);
        let hold = u16::from_be_bytes([pkt[22], pkt[23]]);
        let id = u32::from_be_bytes([pkt[24], pkt[25], pkt[26], pkt[27]]);
        trace!(core, self.id, D_PACKETS, "Got OPEN(as={asn},hold={hold},id={})", Ip4(id));
        self.conns[side].remote_open = Some(pkt.into());

        self.conns[side].remote_caps = self.read_params(core, side, &pkt[28..])?;
        let times = self.check_times(hold).ok_or_else(|| BgpError::with(ERR_OPEN, 6, &pkt[22..24]))?;
        // RFC 6286, 2.2: nonzero and unique within the AS.
        if id == 0 || (self.is_internal && id == self.local_id) {
            return Err(BgpError::local(ERR_OPEN, 3, &pkt[24..28]));
        }
        let channels = self.channels.iter().map(|c| c.conf.as_ref());
        let missing = self
            .missing_capabilities(side, &self.conf, channels)
            .filter(|_| self.conns[side].local_caps.announced);
        if let Some(missing) = missing {
            let mut data = vec![];
            missing.encode(&mut data);
            return Err(BgpError::with(ERR_OPEN, OPEN_CAPABILITY, &data));
        }
        let received_as = self.check_as(core, side, asn)?;
        self.check_role(side)?;
        self.resolve_collision(core, side, id, received_as)?;

        let c = &mut self.conns[side];
        c.received_as = received_as;
        (c.hold_time, c.keepalive_time, c.send_hold_time) = (times.hold, times.keepalive, times.send_hold);
        c.as4_session = c.local_caps.as4.is_some() && c.remote_caps.as4.is_some();
        c.ext_messages = c.local_caps.ext_messages && c.remote_caps.ext_messages;
        self.remote_id = id;
        let timers = c.timers;
        self.schedule(core, side, ConnPending::KEEPALIVE);
        crate::fsm::start_exact(core, timers.hold, times.hold);
        crate::fsm::start_exact(core, timers.send_hold, times.send_hold);
        self.set_state(core, side, ConnState::OpenConfirm);
        Ok(())
    }

    fn read_params(&self, core: &Core, side: Side, data: &[u8]) -> Result<Caps, BgpError> {
        let mut caps = Caps::default();
        for param in split_params(data) {
            let (ty, value) = param.ok_or(BgpError::new(ERR_OPEN, 0))?;
            if ty != PARAM_CAPABILITIES {
                let is_extended = data[0] > 0 && data[1] == PARAM_EXTENDED;
                let len = (value.len() as u16).to_be_bytes();
                let header = if is_extended { vec![ty, len[0], len[1]] } else { vec![ty, len[1]] };
                return Err(BgpError::with(ERR_OPEN, 4, &[&header, value].concat()));
            }
            // They are not used unless both sides announce them.
            if !self.conns[side].local_caps.announced {
                continue;
            }
            let name = &core.protos[self.id].name;
            caps.decode(value, &mut |w| log_warn!("{name}: {w}")).map_err(|e| match e {
                CapError::Malformed => BgpError::new(ERR_OPEN, 0),
                CapError::Role => BgpError::new(ERR_OPEN, 11),
            })?;
        }
        caps.finish();
        Ok(caps)
    }
    /// `None` when the times are not acceptable.
    fn check_times(&self, hold: u16) -> Option<Times> {
        let (cf, times) = (&self.conf, Times::new(&self.conf, hold));
        // RFC 4271, 4.2: zero or at least 3 seconds.
        let is_valid = !matches!(hold, 1 | 2);
        (is_valid && times.hold >= cf.min_hold_time && times.keepalive >= cf.min_keepalive_time)
            .then_some(times)
    }
    /// Does the neighbor support everything that is required
    /// (`bgp_check_capabilities`)?
    pub(crate) fn supports_config(&self, new: &ProtoConfig) -> bool {
        let cf = new.spec::<Rc<BgpConfig>>();
        Side::BOTH.into_iter().all(|side| {
            let conn = &self.conns[side];
            let negotiated = matches!(conn.state, ConnState::OpenConfirm | ConnState::Established);
            // Once our OPEN is fixed, no reply can enable a missing capability.
            if !conn.local_caps.announced && (negotiated || conn.state == ConnState::OpenSent) {
                return cf.capabilities == CapMode::Off || Self::can_work_without_caps(new);
            }
            let channels = bgp_channels(new).map(|(_, c)| c.as_ref());
            !negotiated || self.missing_capabilities(side, cf, channels).is_none()
        })
    }
    /// Capabilities which are required, but the neighbor does not have them, as we would
    /// announce them (RFC 5492 5).
    fn missing_capabilities<'a>(
        &self,
        side: Side,
        cf: &BgpConfig,
        channels: impl Iterator<Item = &'a BgpChannelConfig>,
    ) -> Option<Caps> {
        let conn = &self.conns[side];
        let (local, remote) = (&conn.local_caps, &conn.remote_caps);
        let mut missing = Caps {
            route_refresh: cf.require_refresh && !remote.route_refresh,
            enhanced_refresh: cf.require_enhanced_refresh && !remote.enhanced_refresh,
            as4: (cf.require_as4 && remote.as4.is_none()).then_some(self.public_as),
            ext_messages: cf.require_extended_messages && !remote.ext_messages,
            gr_aware: cf.require_gr && !remote.gr_aware,
            llgr_aware: cf.require_llgr && !remote.llgr_aware,
            ..Caps::default()
        };
        if cf.require_hostname && remote.hostname.is_none() {
            missing.hostname = Some(local.hostname.clone().unwrap_or_default());
            missing.domain = local.domain.clone();
        }
        if missing.gr_aware {
            (missing.gr_flags, missing.gr_time) = (local.gr_flags, local.gr_time);
        }
        let mut is_missing = missing != Caps::default();
        // Roles have an error code of their own.
        let mut active = 0;
        for c in channels {
            let (loc, rem) = (local.family(c.afi), remote.family(c.afi));
            let is_active = loc.ready && rem.ready;
            let has_paths =
                (rem.add_path.tx || !loc.add_path.rx) && (rem.add_path.rx || !loc.add_path.tx);
            let lacks_next_hop = is_active && c.require_ext_next_hop && !loc.ext_next_hop_with(&rem);
            let lacks_paths = is_active && c.require_add_path && !has_paths;
            let family = AfCaps {
                ready: !is_active && c.mandatory,
                ext_next_hop: lacks_next_hop,
                add_path: if lacks_paths { loc.add_path } else { AddPath::NONE },
                gr_able: missing.gr_aware && loc.gr_able,
                llgr_able: missing.llgr_aware && loc.llgr_able,
                ..loc
            };
            missing.families.push(family);
            is_missing |= family.ready || lacks_next_hop || lacks_paths;
            active += usize::from(is_active);
        }
        if active == 0 {
            // Any of them would be enough.
            missing.families.iter_mut().for_each(|f| f.ready = true);
        }
        (is_missing || active == 0).then_some(missing)
    }
    /// AS number of the neighbor.
    fn check_as(&self, core: &Core, side: Side, short: u16) -> Result<u32, BgpError> {
        let long = self.conns[side].remote_caps.as4;
        let asn = long.unwrap_or(short.into());
        if long.is_some() && asn != u32::from(short) && short != AS_TRANS {
            log_warn!("{}: Peer advertised inconsistent AS numbers", core.protos[self.id].name);
        }
        // An unspecified one must be external. Zero is reserved, RFC 7607.
        let is_external = asn != self.local_as && asn != 0;
        let is_ok = if self.remote_as != 0 { asn == self.remote_as } else { is_external };
        match (is_ok, long) {
            (true, _) => Ok(asn),
            (false, Some(_)) => Err(BgpError::with(ERR_OPEN, 2, &asn.to_be_bytes())),
            (false, None) => Err(BgpError::with(ERR_OPEN, 2, &short.to_be_bytes())),
        }
    }
    /// RFC 9234, 4.2
    fn check_role(&self, side: Side) -> Result<(), BgpError> {
        let is_ok = match (self.conf.local_role, self.conns[side].remote_caps.role) {
            (Some(local), Some(neighbor)) => local.matches(neighbor),
            (_, None) => !self.conf.require_roles,
            (None, _) => true,
        };
        let role = self.conns[side].remote_caps.role.unwrap_or(ROLE_UNDEFINED);
        is_ok.then_some(()).ok_or_else(|| BgpError::local(ERR_OPEN, 11, &[role]))
    }

    /// Look at the other connection. At most one may pass, RFC 4271, 6.8.
    ///
    /// The rules in the standard are confusing, but essentially the router with the
    /// higher ID is dominant, with the same ID it is the one with the higher AS
    /// number (RFC 6286), and the connection initiated by the dominant one is kept.
    fn resolve_collision(
        &mut self,
        core: &mut Core,
        side: Side,
        id: u32,
        received_as: u32,
    ) -> Result<(), BgpError> {
        let other = side.other();
        match self.conns[other].state {
            ConnState::Connect | ConnState::Active => {
                self.enter_idle(core, other);
                return Ok(());
            }
            ConnState::Idle | ConnState::OpenSent | ConnState::Close => return Ok(()),
            ConnState::OpenConfirm => {
                let is_dominant = (id, received_as) > (self.local_id, self.public_as);
                // The neighbor has initiated this connection.
                if is_dominant == (side == Side::In) {
                    trace!(
                        core,
                        self.id,
                        D_EVENTS,
                        "Connection collision, giving up the other connection"
                    );
                    self.error(core, other, BgpError::new(ERR_CEASE, CEASE_COLLISION));
                    return Ok(());
                }
            }
            ConnState::Established => {}
        }
        trace!(core, self.id, D_EVENTS, "Connection collision, giving up this connection");
        Err(BgpError::new(ERR_CEASE, CEASE_COLLISION))
    }

    /// The neighbor has refused our OPEN. Should we try it once more without
    /// capabilities, for implementations which do not know RFC 5492?
    pub(crate) fn falls_back(&mut self, core: &Core, side: Side, code: u8, subcode: u8) -> bool {
        if !self.conns[side].local_caps.announced {
            // It did not help.
            self.no_caps_since = None;
            return false;
        }
        // 2.7 means that the neighbor misses some of them, RFC 5492 3.
        let is_refusal = (code, subcode) == (ERR_OPEN, 4);
        if !is_refusal || !Self::can_work_without_caps(&self.cf) {
            return false;
        }
        log_info!("{}: Neighbor refuses capabilities, trying without them", core.protos[self.id].name);
        self.no_caps_since = Some(core.now());
        true
    }
    /// May this configuration fall back to an OPEN without capabilities?
    pub(crate) fn can_work_without_caps(config: &ProtoConfig) -> bool {
        let cf = config.spec::<Rc<BgpConfig>>();
        if cf.capabilities != CapMode::Auto
            || cf.require_refresh
            || cf.require_enhanced_refresh
            || cf.require_as4
            || cf.require_extended_messages
            || cf.require_hostname
            || cf.require_gr
            || cf.require_llgr
            || cf.require_roles
            || cf.remote_as > u16::MAX.into()
        {
            return false;
        }
        let mut ipv4 = false;
        for (_, c) in bgp_channels(config) {
            let basic = c.afi == crate::af::Afi::IPV4 && !c.require_ext_next_hop;
            if c.require_add_path || c.mandatory && !basic {
                return false;
            }
            ipv4 |= basic;
        }
        ipv4
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::SendHold;

    #[test]
    fn times() {
        let cf = |hold_time, keepalive_time, send_hold_time| BgpConfig {
            hold_time,
            keepalive_time,
            send_hold_time,
            ..BgpConfig::default()
        };
        let t = |cf: &BgpConfig, hold| {
            let t = Times::new(cf, hold);
            (t.hold, t.keepalive, t.send_hold)
        };
        let auto = cf(240, 0, SendHold::Double);
        assert_eq!(t(&auto, 90), (90, 30, 180));
        assert_eq!(t(&auto, 1000), (240, 80, 480));
        assert_eq!(t(&auto, 0), (0, 0, 0));
        // Everything is scaled.
        let set = cf(240, 60, SendHold::Time(480));
        assert_eq!(t(&set, 120), (120, 30, 240));
        assert_eq!(t(&set, 3), (3, 1, 6));
        // Always greater than the hold time, RFC 9687 4.4
        assert_eq!(t(&cf(240, 0, SendHold::Time(241)), 90), (90, 30, 91));
        assert_eq!(t(&cf(90, 0, SendHold::Time(90)), 90), (90, 30, 91));
        assert_eq!(t(&cf(240, 0, SendHold::Time(480)), 0), (0, 0, 0));
        assert_eq!(t(&cf(240, 0, SendHold::Time(0)), 90), (90, 30, 0));
        assert_eq!(t(&cf(0, 0, SendHold::Double), 90), (0, 0, 0));
        // At least 8 minutes, RFC 9687
        let standard = cf(600, 0, SendHold::Standard);
        assert_eq!(t(&standard, 90), (90, 30, 480));
        assert_eq!(t(&standard, 500), (500, 166, 1000));
        assert_eq!(t(&standard, 0), (0, 0, 0));
    }

    #[test]
    fn parameters() {
        assert_eq!(split_params(&[0]), []);
        assert_eq!(split_params(&[4, 2, 2, 7, 8]), [Some((2, &[7, 8][..]))]);
        assert_eq!(split_params(&[5, 2, 0, 1, 1, 9]), [Some((2, &[][..])), Some((1, &[9][..]))]);
        // Extended lengths, RFC 9072.
        assert_eq!(split_params(&[255, 255, 0, 4, 2, 0, 1, 9]), [Some((2, &[9][..]))]);
        assert_eq!(split_params(&[1, 255, 0, 0]), []);
        // Those before a wrong length are known.
        assert_eq!(split_params(&[5, 1, 1, 9, 2, 1]), [Some((1, &[9][..])), None]);
        for bad in [
            &[][..],
            &[1],
            &[3, 2, 2, 7],
            &[2, 2, 1],
            &[1, 2],
            &[255, 255, 0],
            &[255, 255, 0, 4, 2, 0, 2, 9],
            &[255, 255, 0, 2, 2, 0],
        ] {
            assert_eq!(split_params(bad), [None], "{bad:?}");
        }
    }

    #[test]
    fn encoded_capabilities() {
        let caps = |len: usize| {
            let hostname = Some("a".repeat(len));
            Caps { announced: true, route_refresh: true, hostname, ..Caps::default() }
        };
        for len in [10, 246, 247, 248, 249, 253] {
            let mut buf = vec![];
            put_capabilities(&mut buf, &caps(len));
            let [Some((PARAM_CAPABILITIES, params))] = split_params(&buf)[..] else { panic!("{buf:?}") };
            assert_eq!(buf[0] == 255 && buf[1] == 255, len >= 248, "{len}");
            let mut read = Caps::default();
            read.decode(params, &mut |_| ()).unwrap();
            assert_eq!(read, caps(len));
        }
    }
}
