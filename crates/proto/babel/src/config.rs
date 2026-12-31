//! Configuration of Babel (`proto/babel/config.Y`).

use crate::packet::{INFINITY, MAX_INTERVAL, MIN_INTERVAL};
use bird_core::lib::mac::MacAlg;
use bird_core::password::Password;
use bird_core::prelude::*;

const PORT: u16 = 6696;
const HELLO_INTERVAL: Btime = Btime::secs(4);
const UPDATE_INTERVAL_FACTOR: i64 = 4;
pub const IHU_INTERVAL_FACTOR: i64 = 3;
/// How long an unreachable route is kept, relatively to the update interval.
pub const HOLD_TIME_FACTOR: i64 = 4;
const RXCOST_WIRED: u16 = 96;
const RXCOST_WIRELESS: u16 = 256;
const RTT_COST_TUNNEL: u16 = 96;
const RTT_MIN: Btime = Btime::millis(10);
const RTT_MAX: Btime = Btime::millis(120);
const RTT_DECAY: u32 = 42;

pub const IP_UDP_HEADERS: usize = 48;
/// Packets without headers can always have 512 octets.
pub const MIN_MTU: usize = 512 + IP_UDP_HEADERS;

#[derive(Debug)]
pub struct BabelConfig {
    pub ifaces: Vec<Rc<IfaceConfig>>,
    /// How long unreachable routes and retracted entries are kept.
    pub hold_time: Btime,
    pub randomize_router_id: bool,
    /// Configured half-life of the difference between a metric and its smoothed value,
    /// zero when metrics are not smoothed.
    pub smoothing: Option<Btime>,
}

/// How smoothed metrics follow the real ones (RFC 8966, section A.3).
#[derive(Clone, Copy, Default, Debug)]
pub struct Smoothing {
    /// In this time, the difference is halved. Zero when metrics are not smoothed.
    pub half_life: Btime,
    /// A new route has to wait until it was good for some time, too. That is not the default,
    /// as everybody would use bad routes for a while after a start.
    pub is_strict: bool,
}

impl BabelConfig {
    pub fn smoothing(&self, hello_interval: Btime) -> Smoothing {
        // The recommended time constant is three intervals of hellos. This is the time for 1/e.
        let default = || hello_interval * (3 * 693) / 1000;
        Smoothing { half_life: self.smoothing.unwrap_or_else(default), is_strict: self.smoothing.is_some() }
    }
    pub fn is_smoothed(&self) -> bool {
        self.smoothing != Some(Btime::ZERO)
    }
}

impl Default for BabelConfig {
    fn default() -> BabelConfig {
        BabelConfig { ifaces: vec![], hold_time: Btime::secs(1), randomize_router_id: false, smoothing: None }
    }
}

/// Copies are made just of templates, and definitions of interfaces are not
/// inherited.
impl Clone for BabelConfig {
    fn clone(&self) -> BabelConfig {
        BabelConfig {
            randomize_router_id: self.randomize_router_id,
            smoothing: self.smoothing,
            ..BabelConfig::default()
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum IfaceType {
    Wired = 1,
    Wireless = 2,
    Tunnel = 3,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AuthType {
    None,
    Mac,
    /// Packets which fail authentication are accepted.
    MacPermissive,
}

/// Options of one `interface` block.
#[derive(Clone, Debug)]
pub struct IfaceConfig {
    pub patt: IfacePatt,
    pub rxcost: u16,
    pub ty: IfaceType,
    /// The link works if so many hellos of 16 are received. `None` for 2 of the last 3.
    pub limit: Option<u32>,
    pub check_link: bool,
    /// `None` when it follows from the type.
    pub split_horizon: Option<bool>,
    pub port: u16,
    pub hello_interval: Btime,
    pub ihu_interval: Btime,
    pub update_interval: Btime,
    /// The cost is raised by a part of `rtt_cost` between these limits.
    pub rtt_min: Btime,
    pub rtt_max: Btime,
    pub rtt_cost: u16,
    /// Weight of a new sample of the round trip time, in 1/256.
    pub rtt_decay: u32,
    pub send_timestamps: bool,
    /// Zero for the MTU.
    pub rx_buffer: usize,
    /// Maximum length of packets with headers, zero for the MTU.
    pub tx_length: usize,
    pub tx_tos: u8,
    pub tx_priority: i32,
    pub next_hop4: IpAddr,
    pub next_hop6: IpAddr,
    pub prefer_next_hop6: bool,
    /// Use IPv6 next hops for IPv4 networks.
    pub extended_next_hop: bool,
    pub auth_type: AuthType,
    pub passwords: Vec<Password>,
}

impl HasIfacePatt for IfaceConfig {
    fn patt(&self) -> &IfacePatt {
        &self.patt
    }
}

impl IfaceConfig {
    fn new(patt: IfacePatt) -> IfaceConfig {
        IfaceConfig {
            patt,
            rxcost: 0,
            ty: IfaceType::Wired,
            limit: None,
            check_link: true,
            split_horizon: None,
            port: PORT,
            hello_interval: Btime::ZERO,
            ihu_interval: Btime::ZERO,
            update_interval: Btime::ZERO,
            rtt_min: RTT_MIN,
            rtt_max: RTT_MAX,
            rtt_cost: 0,
            rtt_decay: RTT_DECAY,
            send_timestamps: true,
            rx_buffer: 0,
            tx_length: 0,
            tx_tos: IP_PREC_INTERNET_CONTROL,
            tx_priority: SK_PRIORITY_CONTROL,
            next_hop4: IpAddr::NONE,
            next_hop6: IpAddr::NONE,
            prefer_next_hop6: false,
            extended_next_hop: true,
            auth_type: AuthType::None,
            passwords: vec![],
        }
    }
    #[cfg(test)]
    pub fn for_tests(ty: IfaceType) -> IfaceConfig {
        IfaceConfig { ty, ..IfaceConfig::new(IfacePatt::default()) }
    }
    pub fn has_auth(&self) -> bool {
        self.auth_type != AuthType::None
    }
    pub fn has_same_auth(&self, o: &IfaceConfig) -> bool {
        self.auth_type == o.auth_type && self.passwords == o.passwords
    }
    /// Can the change be made without opening the socket again?
    pub fn has_same_socket(&self, o: &IfaceConfig) -> bool {
        self.port == o.port && self.tx_tos == o.tx_tos && self.tx_priority == o.tx_priority
    }
}

pub fn parse_start(_: &mut Parser<'_>, cf: &mut ProtoConfig, _: &str) -> CfResult {
    cf.spec = Box::new(BabelConfig::default());
    Ok(())
}

pub fn parse_item(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult<bool> {
    let c = cf.spec_mut::<BabelConfig>();
    if p.eat_kw("interface")? {
        let i = parse_iface(p)?;
        c.hold_time = c.hold_time.max(i.update_interval * HOLD_TIME_FACTOR);
        c.ifaces.push(Rc::new(i));
    } else if p.eat_kws(&["randomize", "router", "id"])? {
        c.randomize_router_id = p.bool()?;
    } else if p.eat_kws(&["metric", "smoothing"])? {
        c.smoothing = Some(p.expr_s_or_us()?);
    } else {
        return Ok(false);
    }
    Ok(true)
}

/// `babel_postconfig`
pub fn postconfig(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult {
    if cf.channel(NetType::Ip6).is_some() && cf.channel(NetType::Ip6Sadr).is_some() {
        return p.err("Both ipv6 and ipv6-sadr channels");
    }
    Ok(())
}
pub fn channel4(cf: &ProtoConfig) -> Option<&Rc<ChannelConfig>> {
    cf.channel(NetType::Ip4)
}
pub fn channel6(cf: &ProtoConfig) -> Option<&Rc<ChannelConfig>> {
    cf.channel(NetType::Ip6).or_else(|| cf.channel(NetType::Ip6Sadr))
}

fn parse_iface(p: &mut Parser<'_>) -> CfResult<IfaceConfig> {
    let mut c = IfaceConfig::new(p.iface_patt(false)?);
    let mut rtt_cost = None;
    p.opt_block(|p| parse_iface_item(p, &mut c, &mut rtt_cost))?;
    finish_iface(p, &mut c, rtt_cost)?;
    Ok(c)
}

/// Options which are just switches.
fn parse_switch(p: &mut Parser<'_>, c: &mut IfaceConfig) -> CfResult<bool> {
    let switches: [(&[&str], &mut bool); 3] = [
        (&["check", "link"], &mut c.check_link),
        (&["extended", "next", "hop"], &mut c.extended_next_hop),
        (&["send", "timestamps"], &mut c.send_timestamps),
    ];
    for (kws, var) in switches {
        if p.eat_kws(kws)? {
            *var = p.bool()?;
            return Ok(true);
        }
    }
    Ok(false)
}

fn parse_iface_item(p: &mut Parser<'_>, c: &mut IfaceConfig, rtt_cost: &mut Option<u16>) -> CfResult {
    if parse_switch(p, c)? {
        return Ok(());
    }
    if p.eat_kw("port")? {
        c.port = p.expr_range(1, 65535, "Invalid port number")? as u16;
    } else if p.eat_kw("rxcost")? {
        c.rxcost = p.expr_range(1, 65535, "Invalid rxcost")? as u16;
    } else if p.eat_kw("limit")? {
        c.limit = Some(p.expr_range(1, 16, "Limit must be in range 1-16")?);
    } else if p.eat_kw("type")? {
        c.ty = match p.one_of(&["wired", "wireless", "tunnel"])? {
            Some(0) => IfaceType::Wired,
            Some(1) => IfaceType::Wireless,
            Some(_) => IfaceType::Tunnel,
            None => return p.syntax_error(),
        };
    } else if p.eat_kws(&["hello", "interval"])? {
        c.hello_interval = parse_interval(p, "Hello interval must be in range 10 ms - 655 s")?;
    } else if p.eat_kws(&["update", "interval"])? {
        c.update_interval = parse_interval(p, "Update interval must be in range 10 ms - 655 s")?;
    } else if p.eat_kws(&["split", "horizon"])? {
        c.split_horizon = Some(p.bool()?);
    } else if p.eat_kws(&["rx", "buffer"])? {
        let size = p.expr_range(256, 65535, "RX buffer must be in range 256-65535")?;
        c.rx_buffer = at_least_min_mtu(p, "RX buffer", size as usize);
    } else if p.eat_kws(&["tx", "length"])? {
        let size = p.expr_range(256, 65535, "TX length must be in range 256-65535")?;
        c.tx_length = at_least_min_mtu(p, "TX length", size as usize);
    } else if p.eat_kws(&["tx", "priority"])? {
        c.tx_priority = p.expr()? as i32;
    } else if p.eat_kw("tx")? {
        match p.tos()? {
            Some(tos) => c.tx_tos = tos,
            None => return p.syntax_error(),
        }
    } else if p.eat_kws(&["next", "hop"])? {
        parse_next_hop(p, c)?;
    } else if p.eat_kws(&["authentication", "mac"])? {
        c.auth_type = if p.eat_kw("permissive")? { AuthType::MacPermissive } else { AuthType::Mac };
    } else if p.eat_kws(&["authentication", "none"])? {
        c.auth_type = AuthType::None;
    } else if p.eat_kw("rtt")? {
        parse_rtt(p, c, rtt_cost)?;
    } else if p.at_password_list() {
        p.password_list(&mut c.passwords)?;
    } else {
        return p.syntax_error();
    }
    Ok(())
}

/// Time which fits into packets. The original needs a unit, although its manual
/// has an example without it.
fn parse_interval(p: &mut Parser<'_>, msg: &str) -> CfResult<Btime> {
    let t = p.expr_s_or_us()?;
    if !(MIN_INTERVAL..=MAX_INTERVAL).contains(&t) {
        return p.err(msg);
    }
    Ok(t)
}

fn at_least_min_mtu(p: &mut Parser<'_>, what: &str, size: usize) -> usize {
    if size < MIN_MTU {
        p.warn(format!("{what} of Babel must be at least {MIN_MTU}, using that"));
    }
    size.max(MIN_MTU)
}

fn parse_next_hop(p: &mut Parser<'_>, c: &mut IfaceConfig) -> CfResult {
    if p.eat_kw("ipv4")? {
        c.next_hop4 = p.ipa()?;
        if !c.next_hop4.is_ip4() {
            return p.err("Must be an IPv4 address");
        }
    } else if p.eat_kw("ipv6")? {
        c.next_hop6 = p.ipa()?;
        if !c.next_hop6.is_ip6() {
            return p.err("Must be an IPv6 address");
        }
    } else if p.eat_kw("prefer")? {
        c.prefer_next_hop6 = match p.one_of(&["native", "ipv6"])? {
            Some(i) => i == 1,
            None => return p.syntax_error(),
        };
    } else {
        return p.syntax_error();
    }
    Ok(())
}

fn parse_rtt(p: &mut Parser<'_>, c: &mut IfaceConfig, cost: &mut Option<u16>) -> CfResult {
    match p.one_of(&["min", "max", "cost", "decay"])? {
        Some(0) => c.rtt_min = p.expr_us()?,
        Some(1) => c.rtt_max = p.expr_us()?,
        Some(2) => *cost = Some(p.expr_range(0, u32::from(INFINITY) - 1, "RTT cost must be < 65535")? as u16),
        Some(_) => c.rtt_decay = p.expr_range(1, 256, "RTT decay must be between 1-256")?,
        None => return p.syntax_error(),
    }
    Ok(())
}

/// `babel_iface_finish`
fn finish_iface(p: &mut Parser<'_>, c: &mut IfaceConfig, rtt_cost: Option<u16>) -> CfResult {
    if c.hello_interval.is_zero() {
        c.hello_interval = HELLO_INTERVAL;
    }
    if c.rxcost == 0 {
        c.rxcost = if c.ty == IfaceType::Wireless { RXCOST_WIRELESS } else { RXCOST_WIRED };
    }
    let has_default_cost = c.ty == IfaceType::Tunnel && c.send_timestamps;
    c.rtt_cost = rtt_cost.unwrap_or(if has_default_cost { RTT_COST_TUNNEL } else { 0 });
    if c.rtt_cost > 0 && !c.send_timestamps {
        return p.err("Can't set RTT cost when sending timestamps is disabled");
    }
    if c.rtt_min >= c.rtt_max {
        return p.err("Min RTT must be smaller than max RTT");
    }
    // They have to fit into 16 bits.
    if c.update_interval.is_zero() {
        c.update_interval = (c.hello_interval * UPDATE_INTERVAL_FACTOR).min(MAX_INTERVAL);
    }
    // The longest one would mean that updates are not repeated (RFC 8966, section 4.6.9).
    c.update_interval = c.update_interval.min(MAX_INTERVAL - MIN_INTERVAL);
    c.ihu_interval = (c.hello_interval * IHU_INTERVAL_FACTOR).min(MAX_INTERVAL);

    if c.has_auth() == c.passwords.is_empty() {
        return p.err("Authentication and password options should be used together");
    }
    for key in &mut c.passwords {
        let alg = *key.alg.get_or_insert(MacAlg::HmacSha256);
        if !is_supported(alg) {
            return p.err("Only HMAC and Blake2 algorithms are supported");
        }
    }
    Ok(())
}
fn is_supported(alg: MacAlg) -> bool {
    let is_blake2 =
        matches!(alg, MacAlg::Blake2s128 | MacAlg::Blake2s256 | MacAlg::Blake2b256 | MacAlg::Blake2b512);
    is_blake2 || alg.is_hmac()
}
