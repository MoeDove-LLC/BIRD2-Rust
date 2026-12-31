//! Configuration of the protocol and its grammar (`proto/bfd/config.Y`).

use crate::packet::AuthType;
use crate::session::Options;
use crate::socket::TxOptions;
use bird_core::damping::DampingConfig;
use bird_core::password::Password;
use bird_core::prelude::*;

/// List of definitions together with those of a template. Own ones go first, so
/// that they are found before the inherited ones.
pub struct Inherited<T> {
    own: Vec<T>,
    template: Vec<T>,
}

impl<T> Default for Inherited<T> {
    fn default() -> Self {
        Inherited { own: vec![], template: vec![] }
    }
}

/// Configurations are cloned to use them as templates.
impl<T: Clone> Clone for Inherited<T> {
    fn clone(&self) -> Self {
        Inherited { own: vec![], template: self.iter().cloned().collect() }
    }
}
impl<T> Inherited<T> {
    pub fn iter(&self) -> impl Iterator<Item = &T> {
        self.own.iter().chain(&self.template)
    }
}

/// `struct bfd_config`
#[derive(Clone)]
pub struct BfdConfig {
    /// Kinds of accepted sessions.
    pub ipv4: bool,
    pub ipv6: bool,
    pub direct: bool,
    pub multihop: bool,
    pub strict_bind: bool,
    pub zero_udp6_checksum_rx: bool,
    ifaces: Inherited<Rc<IfaceConfig>>,
    /// Options of multihop sessions with neighbors in the given networks.
    networks: Inherited<(Vec<NetAddr>, Rc<IfaceConfig>)>,
    /// The same for other multihop sessions.
    other_multihop: Rc<IfaceConfig>,
    pub neighbors: Inherited<NeighborConfig>,
    /// For direct sessions which match no definition.
    default_iface: Rc<IfaceConfig>,
}

impl Default for BfdConfig {
    fn default() -> BfdConfig {
        BfdConfig {
            ipv4: true,
            ipv6: true,
            direct: true,
            multihop: true,
            strict_bind: false,
            zero_udp6_checksum_rx: false,
            ifaces: Inherited::default(),
            networks: Inherited::default(),
            other_multihop: Rc::new(IfaceConfig::new(true)),
            neighbors: Inherited::default(),
            default_iface: Rc::new(IfaceConfig::new(false)),
        }
    }
}

impl BfdConfig {
    /// Options for a session with the given neighbor (`bfd_find_iface_config`).
    pub fn find(&self, addr: IpAddr, iface: Option<&Iface>) -> &Rc<IfaceConfig> {
        match iface {
            Some(i) => self.ifaces.iter().find(|c| c.patt.matches(i, None)).unwrap_or(&self.default_iface),
            None => {
                let has = |nets: &[NetAddr]| nets.iter().any(|n| n.contains(addr));
                self.networks.iter().find(|n| has(&n.0)).map_or(&self.other_multihop, |n| &n.1)
            }
        }
    }
}

/// Options of a block `interface` or `multihop` (`struct bfd_iface_config`).
#[derive(Clone, PartialEq, Debug)]
pub struct IfaceConfig {
    patt: IfacePatt,
    pub session: Options,
    pub tx: TxOptions,
    /// Packets with a lower TTL are dropped.
    pub min_ttl: u8,
    /// Delay the report that a session is up when it goes down too often.
    pub dampening: Option<Rc<DampingConfig>>,
}

impl IfaceConfig {
    fn new(multihop: bool) -> IfaceConfig {
        let ttl = if multihop { TtlSecurity::Off } else { TtlSecurity::Hops(1) };
        IfaceConfig {
            patt: IfacePatt::default(),
            session: Options::default(),
            tx: TxOptions { ttl: ttl.sent(), ..TxOptions::default() },
            min_ttl: ttl.required(),
            dampening: None,
        }
    }
}

/// Session which exists regardless of other protocols (`struct bfd_neighbor`).
#[derive(Clone, Debug)]
pub struct NeighborConfig {
    pub addr: IpAddr,
    /// `NONE` for the address of the interface.
    pub local: IpAddr,
    pub iface: Option<Rc<Iface>>,
    pub multihop: bool,
}
/// `bfd_same_neighbor`
impl PartialEq for NeighborConfig {
    fn eq(&self, o: &NeighborConfig) -> bool {
        self.addr == o.addr
            && self.local == o.local
            && same_iface(self.iface.as_ref(), o.iface.as_ref())
            && self.multihop == o.multihop
    }
}

/// Protection against packets of remote attackers, RFC 5082.
#[derive(Clone, Copy)]
enum TtlSecurity {
    Off,
    /// Send packets with the highest TTL, but do not check received ones.
    TxOnly,
    /// The neighbor is at most so many hops away.
    Hops(u8),
}

impl TtlSecurity {
    fn sent(self) -> Option<u8> {
        (!matches!(self, TtlSecurity::Off)).then_some(255)
    }
    fn required(self) -> u8 {
        match self {
            TtlSecurity::Hops(n) => 0u8.wrapping_sub(n),
            _ => 0,
        }
    }
}

/// One item of the protocol block (`bfd_proto_item`).
pub fn parse_item(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult<bool> {
    let c = cf.spec_mut::<BfdConfig>();
    if p.eat_kw("accept")? {
        accept(p, c)?;
    } else if p.eat_kw("interface")? {
        let patt = p.iface_patt(false)?;
        let i = IfaceConfig { patt, ..options(p, false)? };
        c.ifaces.own.push(Rc::new(i));
    } else if p.eat_kw("multihop")? {
        multihop(p, c)?;
    } else if p.eat_kw("neighbor")? {
        let n = neighbor(p)?;
        if c.neighbors.iter().any(|x| *x == n) {
            p.warn(format!("Duplicate neighbor {}", n.addr));
        } else {
            c.neighbors.own.push(n);
        }
    } else if p.eat_kws(&["strict", "bind"])? {
        c.strict_bind = p.bool()?;
    } else if p.eat_kws(&["zero", "udp6", "checksum", "rx"])? {
        c.zero_udp6_checksum_rx = p.bool()?;
    } else {
        return Ok(false);
    }
    Ok(true)
}

/// `bfd_accept`: every word excludes its opposite.
fn accept(p: &mut Parser<'_>, c: &mut BfdConfig) -> CfResult {
    (c.ipv4, c.ipv6, c.direct, c.multihop) = (true, true, true, true);
    while let Some(i) = p.one_of(&["ipv4", "ipv6", "direct", "multihop"])? {
        match i {
            0 | 1 => (c.ipv4, c.ipv6) = (i == 0, i == 1),
            _ => (c.direct, c.multihop) = (i == 2, i == 3),
        }
    }
    Ok(())
}

/// `multihop { ... }` or `multihop <prefix>, ... { ... }`
fn multihop(p: &mut Parser<'_>, c: &mut BfdConfig) -> CfResult {
    let mut nets = vec![];
    if !p.at("{") && !p.at(";") {
        nets.push(p.net_or_ipa()?);
        while p.eat(",")? {
            nets.push(p.net_or_ipa()?);
        }
    }
    let opts = Rc::new(options(p, true)?);
    if nets.is_empty() {
        c.other_multihop = opts;
    } else {
        c.networks.own.push((nets, opts));
    }
    Ok(())
}

/// Optional block of session options (`bfd_iface_opt_list`).
fn options(p: &mut Parser<'_>, multihop: bool) -> CfResult<IfaceConfig> {
    let mut i = IfaceConfig::new(multihop);
    let (mut auth_type, mut passwords) = (0, vec![]);
    p.opt_block(|p| {
        if p.eat_kw("authentication")? {
            auth_type = p.bfd_auth_type()?.0;
            Ok(())
        } else if p.at_password_list() {
            p.password_list(&mut passwords)
        } else {
            option(p, &mut i, multihop)
        }
    })?;
    i.session.auth_type = AuthType::from_u8(auth_type);
    i.session.passwords = shared_passwords(p.bfd_passwords(auth_type, passwords)?.as_ref());
    Ok(i)
}

/// Copy of passwords for the thread.
pub fn shared_passwords(list: Option<&Rc<Vec<Password>>>) -> std::sync::Arc<[Password]> {
    list.map_or_else(|| [].into(), |l| l.iter().cloned().collect())
}

fn option(p: &mut Parser<'_>, i: &mut IfaceConfig, multihop: bool) -> CfResult {
    // It fits, as checked by the parser.
    let interval = |p: &mut Parser<'_>| p.bfd_interval().map(|t| t.0 as u32);
    let s = &mut i.session;
    if p.eat_kw("interval")? {
        s.min_rx_int = interval(p)?;
        s.min_tx_int = s.min_rx_int;
    } else if p.eat_kws(&["min", "rx", "interval"])? {
        s.min_rx_int = interval(p)?;
    } else if p.eat_kws(&["min", "tx", "interval"])? {
        s.min_tx_int = interval(p)?;
    } else if p.eat_kws(&["idle", "tx", "interval"])? {
        s.idle_tx_int = p.bfd_idle_interval(1)?.0 as u32;
    } else if p.eat_kw("multiplier")? {
        s.multiplier = p.bfd_multiplier()?;
    } else if p.eat_kw("passive")? {
        s.passive = p.bool()?;
    } else if p.eat_kw("demand")? {
        s.demand = p.bool()?;
    } else if p.eat_kws(&["tx", "priority"])? {
        i.tx.priority = p.expr()? as i32;
    } else if p.eat_kw("tx")? {
        match p.tos()? {
            Some(tos) => i.tx.tos = tos,
            None => return p.syntax_error(),
        }
    } else if p.eat_kws(&["ttl", "security"])? {
        let t = ttl_security(p, multihop)?;
        // Packets for a link are always sent with the highest TTL, RFC 5881 5.
        (i.tx.ttl, i.min_ttl) = (if multihop { t.sent() } else { Some(255) }, t.required());
    } else if p.eat_kw("dampening")? {
        i.dampening = dampening(p)?;
    } else {
        return p.syntax_error();
    }
    Ok(())
}

/// `<switch>`, `tx only` or `hops <number>`
fn ttl_security(p: &mut Parser<'_>, multihop: bool) -> CfResult<TtlSecurity> {
    if p.eat_kws(&["tx", "only"])? {
        return Ok(TtlSecurity::TxOnly);
    }
    if p.eat_kw("hops")? {
        let n = p.expr_range(1, 255, "Number of hops must be in range 1-255")?;
        return Ok(TtlSecurity::Hops(n as u8));
    }
    match p.bool()? {
        false => Ok(TtlSecurity::Off),
        true if multihop => p.err("TTL security of multihop sessions needs a number of hops"),
        true => Ok(TtlSecurity::Hops(1)),
    }
}

/// Penalty for a session going down.
const DAMPENING_PENALTY: u32 = 1000;

/// `<switch>` or a block of parameters, which have the same meaning as for damping
/// of routes. Defaults are those common for interfaces: they hold a session back
/// after three failures in a few seconds, and for 20 seconds at most.
fn dampening(p: &mut Parser<'_>) -> CfResult<Option<Rc<DampingConfig>>> {
    let mut cf = DampingConfig {
        half_life: Btime::secs(5),
        reuse: 1000,
        suppress: 2000,
        max_suppress_time: Btime::secs(20),
        withdraw_penalty: DAMPENING_PENALTY,
        readvertise_penalty: 0,
        change_penalty: 0,
    };
    if !p.at("{") {
        return Ok(p.bool()?.then(|| Rc::new(cf)));
    }
    p.block(|p| {
        if p.eat_kws(&["half", "life"])? {
            cf.half_life = p.expr_s_or_us()?;
        } else if p.eat_kws(&["max", "suppress", "time"])? {
            cf.max_suppress_time = p.expr_s_or_us()?;
        } else if p.eat_kw("reuse")? {
            cf.reuse = p.expr()?;
        } else if p.eat_kw("suppress")? {
            cf.suppress = p.expr()?;
        } else {
            return p.syntax_error();
        }
        Ok(())
    })?;
    match cf.validate() {
        Ok(()) => Ok(Some(Rc::new(cf))),
        Err(msg) => p.err(msg),
    }
}

/// `bfd_neighbor`
fn neighbor(p: &mut Parser<'_>) -> CfResult<NeighborConfig> {
    let addr = p.ipa()?;
    let iface = if p.eat_kw("dev")? {
        let name = p.text()?;
        Some(p.core.if_get_by_name(&name))
    } else {
        p.ipa_scope()?
    };
    let local = if p.eat_kw("local")? { p.ipa()? } else { IpAddr::NONE };
    let multihop = p.eat_kw("multihop")? && p.bool()?;
    if multihop && iface.is_some() {
        return p.err("Neighbor cannot set both interface and multihop");
    }
    if multihop && local.is_zero() {
        return p.err("Multihop neighbor requires specified local address");
    }
    if !local.is_zero() && local.is_ip4() != addr.is_ip4() {
        p.warn("Neighbor and its local address must be of the same family");
    }
    Ok(NeighborConfig { addr, local, iface, multihop })
}
