//! Configuration of RIP (`proto/rip/config.Y`).

use bird_core::lib::mac::MacAlg;
use bird_core::password::Password;
use bird_core::prelude::*;

const PORT: u16 = 520;
const PORT_NG: u16 = 521;
/// Default limit of next hops, supported by Linux.
const DEFAULT_ECMP_LIMIT: usize = 16;
const DEFAULT_INFINITY: u32 = 16;
/// RIPv2 packet with 25 entries including headers.
const MAX_PKT_LENGTH: usize = 532;
/// Longest password sent by plaintext authentication.
pub const PASSWD_LENGTH: usize = 16;

pub const KEYWORDS: &[&str] = &[
    "rip",
    "ng",
    "ecmp",
    "limit",
    "weight",
    "infinity",
    "metric",
    "update",
    "timeout",
    "garbage",
    "retransmit",
    "port",
    "address",
    "mode",
    "broadcast",
    "multicast",
    "passive",
    "version",
    "split",
    "horizon",
    "poison",
    "reverse",
    "check",
    "zero",
    "time",
    "bfd",
    "authentication",
    "none",
    "plaintext",
    "cryptographic",
    "md5",
    "ttl",
    "security",
    "rx",
    "tx",
    "buffer",
    "length",
    "priority",
    "only",
    "link",
    "demand",
    "circuit",
    "interface",
    "show",
    "interfaces",
    "neighbors",
    "rfc",
    "trailer",
    "auto",
];

#[derive(Debug)]
pub struct RipConfig {
    pub ifaces: Vec<Rc<IfaceConfig>>,
    /// RIPng, otherwise RIPv1 or RIPv2.
    pub ng: bool,
    /// Limit of next hops, zero when multipath routes are off.
    pub ecmp: usize,
    pub infinity: u32,
    /// The shortest `timeout time`.
    pub min_timeout: Btime,
    /// The longest `garbage time`.
    pub max_garbage: Btime,
}

impl RipConfig {
    fn new(ng: bool) -> RipConfig {
        RipConfig {
            ifaces: vec![],
            ng,
            ecmp: DEFAULT_ECMP_LIMIT,
            infinity: DEFAULT_INFINITY,
            min_timeout: Btime::secs(60),
            max_garbage: Btime::secs(60),
        }
    }
}

/// Copies are made just of templates, and definitions of interfaces are not
/// inherited.
impl Clone for RipConfig {
    fn clone(&self) -> RipConfig {
        RipConfig { ecmp: self.ecmp, infinity: self.infinity, ..RipConfig::new(self.ng) }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Multicast,
    Broadcast,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TtlSecurity {
    Off,
    On,
    TxOnly,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AuthType {
    None = 0,
    Plaintext = 2,
    Cryptographic = 3,
}
/// What is written to the field with the length of the authentication data.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AuthLength {
    /// `Trailer` for keyed hashes, `Rfc` for others.
    Auto,
    /// Length of the authentication code (RFC 4822).
    Rfc,
    /// Length of the whole trailer.
    Trailer,
}

/// Options of one `interface` block.
#[derive(Clone, Debug)]
pub struct IfaceConfig {
    pub patt: IfacePatt,
    pub metric: u32,
    pub mode: Mode,
    pub passive: bool,
    /// Destination of updates, zero for the default one.
    pub address: IpAddr,
    pub port: u16,
    /// One or two; one for RIPng.
    pub version: u8,
    /// Ignore packets of another version.
    pub version_only: bool,
    pub split_horizon: bool,
    pub poison_reverse: bool,
    pub check_zero: bool,
    pub demand_circuit: bool,
    pub update_time: Btime,
    pub timeout_time: Btime,
    pub garbage_time: Btime,
    pub retransmit_time: Btime,
    /// Weight minus one.
    pub ecmp_weight: u8,
    /// Zero for the MTU.
    pub rx_buffer: usize,
    /// Maximum length of packets with headers, zero for the MTU.
    pub tx_length: usize,
    pub tx_tos: u8,
    pub tx_priority: i32,
    pub ttl_security: TtlSecurity,
    pub check_link: bool,
    pub bfd: bool,
    pub auth_type: AuthType,
    pub auth_length: AuthLength,
    pub passwords: Vec<Password>,
}

impl HasIfacePatt for IfaceConfig {
    fn patt(&self) -> &IfacePatt {
        &self.patt
    }
}

impl IfaceConfig {
    fn new(patt: IfacePatt, ng: bool) -> IfaceConfig {
        let length = if ng { 0 } else { MAX_PKT_LENGTH };
        IfaceConfig {
            patt,
            metric: 1,
            mode: Mode::Multicast,
            passive: false,
            address: IpAddr::NONE,
            port: if ng { PORT_NG } else { PORT },
            version: if ng { 1 } else { 2 },
            version_only: false,
            split_horizon: true,
            poison_reverse: true,
            check_zero: true,
            demand_circuit: false,
            update_time: Btime::secs(30),
            timeout_time: Btime::secs(180),
            garbage_time: Btime::secs(120),
            retransmit_time: Btime::secs(1),
            ecmp_weight: 0,
            rx_buffer: length,
            tx_length: length,
            tx_tos: IP_PREC_INTERNET_CONTROL,
            tx_priority: SK_PRIORITY_CONTROL,
            ttl_security: if ng { TtlSecurity::On } else { TtlSecurity::Off },
            check_link: true,
            bfd: false,
            auth_type: AuthType::None,
            auth_length: AuthLength::Auto,
            passwords: vec![],
        }
    }
    #[cfg(test)]
    pub fn for_tests() -> IfaceConfig {
        IfaceConfig::new(IfacePatt::default(), false)
    }
    /// Can the change be made without opening the socket again?
    pub fn has_same_socket(&self, o: &IfaceConfig) -> bool {
        self.mode == o.mode
            && self.address == o.address
            && self.port == o.port
            && self.tx_tos == o.tx_tos
            && self.tx_priority == o.tx_priority
            && self.ttl_security == o.ttl_security
            && self.demand_circuit == o.demand_circuit
    }
}

pub fn parse_start(p: &mut Parser<'_>, cf: &mut ProtoConfig, _: &str) -> CfResult {
    let ng = p.eat_kw("ng")?;
    cf.net_type = Some(if ng { NetType::Ip6 } else { NetType::Ip4 });
    cf.spec = Box::new(RipConfig::new(ng));
    Ok(())
}

pub fn parse_item(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult<bool> {
    let c = cf.spec_mut::<RipConfig>();
    if p.eat_kw("ecmp")? {
        let is_on = p.bool()?;
        let mut limit = DEFAULT_ECMP_LIMIT;
        if p.eat_kw("limit")? {
            limit = clamp(p, "ECMP limit", 0, 255)? as usize;
        }
        c.ecmp = if is_on { limit } else { 0 };
    } else if p.eat_kw("infinity")? {
        // The metric 255 has a special meaning in RIPng.
        c.infinity = clamp(p, "Infinity", 2, if c.ng { 254 } else { 255 })?;
    } else if p.eat_kw("interface")? {
        let i = parse_iface(p, c.ng)?;
        c.min_timeout = c.min_timeout.min(i.timeout_time);
        c.max_garbage = c.max_garbage.max(i.garbage_time);
        c.ifaces.push(Rc::new(i));
    } else {
        return Ok(false);
    }
    Ok(true)
}

/// Number which the original accepts out of its range too, just to use a
/// meaningless value.
fn clamp(p: &mut Parser<'_>, what: &str, min: u32, max: u32) -> CfResult<u32> {
    let v = p.expr()?;
    let fixed = v.clamp(min, max);
    if v != fixed {
        p.warn(format!("{what} must be in range {min}-{max}, using {fixed}"));
    }
    Ok(fixed)
}

pub fn postconfig(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult {
    let ty = if cf.spec::<RipConfig>().ng { NetType::Ip6 } else { NetType::Ip4 };
    p.default_channel(cf, ty)
}

fn parse_iface(p: &mut Parser<'_>, ng: bool) -> CfResult<IfaceConfig> {
    let mut c = IfaceConfig::new(p.iface_patt(false)?, ng);
    let mut mode = None;
    p.opt_block(|p| parse_iface_item(p, &mut c, &mut mode, ng))?;
    let is_v1 = !ng && c.version == 1;
    c.mode = mode.unwrap_or(if is_v1 { Mode::Broadcast } else { Mode::Multicast });
    finish_auth(p, &mut c)?;
    Ok(c)
}

/// Options which are just switches.
fn parse_switch(p: &mut Parser<'_>, c: &mut IfaceConfig) -> CfResult<bool> {
    let switches: [(&[&str], &mut bool); 8] = [
        (&["passive"], &mut c.passive),
        (&["version", "only"], &mut c.version_only),
        (&["split", "horizon"], &mut c.split_horizon),
        (&["poison", "reverse"], &mut c.poison_reverse),
        (&["check", "zero"], &mut c.check_zero),
        (&["check", "link"], &mut c.check_link),
        (&["demand", "circuit"], &mut c.demand_circuit),
        (&["bfd"], &mut c.bfd),
    ];
    for (kws, var) in switches {
        if p.eat_kws(kws)? {
            *var = p.bool()?;
            return Ok(true);
        }
    }
    Ok(false)
}

fn parse_iface_item(p: &mut Parser<'_>, c: &mut IfaceConfig, mode: &mut Option<Mode>, ng: bool) -> CfResult {
    if parse_switch(p, c)? {
        return Ok(());
    }
    if p.eat_kw("metric")? {
        c.metric = p.expr_range(1, 255, "Metric must be in range 1-255")?;
    } else if p.eat_kws(&["mode", "multicast"])? {
        *mode = Some(Mode::Multicast);
    } else if p.eat_kws(&["mode", "broadcast"])? {
        *mode = Some(Mode::Broadcast);
        if ng {
            return p.err("Broadcast not supported in RIPng");
        }
    } else if p.eat_kw("address")? {
        c.address = p.ipa()?;
        if c.address.is_ip4() == ng {
            return p.err("IP address version mismatch");
        }
    } else if p.eat_kw("port")? {
        c.port = p.expr_range(1, 65535, "Invalid port number")? as u16;
    } else if p.eat_kw("version")? {
        let v = p.expr()?;
        if ng {
            return p.err("Version not supported in RIPng");
        }
        c.version = match v {
            1 | 2 => v as u8,
            _ => return p.err("Unsupported version"),
        };
    } else if p.eat_kws(&["update", "time"])? {
        c.update_time = parse_time(p, "Update time must be positive")?;
    } else if p.eat_kws(&["timeout", "time"])? {
        c.timeout_time = parse_time(p, "Timeout time must be positive")?;
    } else if p.eat_kws(&["garbage", "time"])? {
        c.garbage_time = parse_time(p, "Garbage time must be positive")?;
    } else if p.eat_kws(&["retransmit", "time"])? {
        c.retransmit_time = p.expr_us()?;
        if c.retransmit_time.is_zero() {
            return p.err("Retransmit time must be positive");
        }
    } else if p.eat_kws(&["ecmp", "weight"])? {
        c.ecmp_weight = (p.expr_range(1, 256, "ECMP weight must be in range 1-256")? - 1) as u8;
    } else if p.eat_kws(&["rx", "buffer"])? {
        c.rx_buffer = p.expr_range(256, 65535, "RX length must be in range 256-65535")? as usize;
    } else if p.eat_kws(&["tx", "length"])? {
        c.tx_length = p.expr_range(256, 65535, "TX length must be in range 256-65535")? as usize;
    } else if p.eat_kws(&["tx", "priority"])? {
        c.tx_priority = p.expr()? as i32;
    } else if p.eat_kw("tx")? {
        match p.tos()? {
            Some(tos) => c.tx_tos = tos,
            None => return p.syntax_error(),
        }
    } else if p.eat_kws(&["ttl", "security", "tx", "only"])? {
        c.ttl_security = TtlSecurity::TxOnly;
    } else if p.eat_kws(&["ttl", "security"])? {
        c.ttl_security = if p.bool()? { TtlSecurity::On } else { TtlSecurity::Off };
    } else if p.eat_kws(&["authentication", "length"])? {
        c.auth_length = match p.one_of(&["auto", "rfc", "trailer"])? {
            Some(0) => AuthLength::Auto,
            Some(1) => AuthLength::Rfc,
            Some(_) => AuthLength::Trailer,
            None => return p.syntax_error(),
        };
    } else if p.eat_kw("authentication")? {
        // MD5 is for backward compatibility.
        c.auth_type = match p.one_of(&["none", "plaintext", "cryptographic", "md5"])? {
            Some(0) => AuthType::None,
            Some(1) => AuthType::Plaintext,
            Some(_) => AuthType::Cryptographic,
            None => return p.syntax_error(),
        };
        if c.auth_type != AuthType::None {
            check_auth(p, ng)?;
        }
    } else if p.at_password_list() {
        p.password_list(&mut c.passwords)?;
        check_auth(p, ng)?;
    } else {
        return p.syntax_error();
    }
    Ok(())
}

/// Number of seconds.
fn parse_time(p: &mut Parser<'_>, msg: &str) -> CfResult<Btime> {
    Ok(Btime::secs(p.expr_range(1, u32::MAX, msg)?.into()))
}

fn check_auth(p: &Parser<'_>, ng: bool) -> CfResult {
    if ng {
        return p.err("Authentication not supported in RIPng");
    }
    Ok(())
}

fn finish_auth(p: &mut Parser<'_>, c: &mut IfaceConfig) -> CfResult {
    if (c.auth_type == AuthType::None) != c.passwords.is_empty() {
        p.warn("Authentication and password options should be used together");
    }
    let is_crypto = c.auth_type == AuthType::Cryptographic;
    if !is_crypto && c.passwords.iter().any(|p| p.alg.is_some()) {
        return p.err("Password algorithm option requires cryptographic authentication");
    }
    if is_crypto {
        c.passwords.iter_mut().for_each(|p| _ = p.alg.get_or_insert(MacAlg::Md5));
    }
    if c.auth_type == AuthType::Plaintext && c.passwords.iter().any(|p| p.key.len() > PASSWD_LENGTH) {
        p.warn(format!("Only {PASSWD_LENGTH} characters of a password are used by plaintext authentication"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_times() {
        let c = IfaceConfig::for_tests();
        let times = [c.update_time, c.timeout_time, c.garbage_time, c.retransmit_time];
        assert_eq!(times, [30, 180, 120, 1].map(Btime::secs));
    }
}
