//! Configuration of protocol `ldp`.

use crate::discovery::HelloTimes;
use crate::options::{NeighborOptions, Options};
use bird_core::conf::{TcpAuth, TcpAuthOptions};
use bird_core::lib::ip::RouterId;
use bird_core::paths::path_channel;
use bird_core::prelude::*;
use std::collections::BTreeMap;

/// Longest path which is accepted when loops are detected, and most hops of any label.
const PATH_LIMIT: u8 = 32;
const HOP_LIMIT: u8 = 254;
/// Hellos are sent so many times in a hold time, or more often.
const HELLOS_PER_HOLD: i64 = 3;

#[derive(Debug)]
pub struct LdpConfig {
    /// Our end of connections, otherwise it is the router ID.
    pub transport: Option<Ip4>,
    pub keepalive: u16,
    pub explicit_null: bool,
    pub detects_loops: bool,
    pub path_limit: u8,
    pub hop_limit: u8,
    pub password_required: bool,
    /// Keep labels of neighbors which restart, and for how long: without a session, and after it is back.
    pub helps_restart: bool,
    pub reconnect_time: Btime,
    pub recovery_time: Btime,
    pub accept_targeted: Vec<NetAddr>,
    pub ifaces: Vec<Rc<IfaceConfig>>,
    /// By router ID, and by address
    pub neighbors: BTreeMap<u32, NeighborConfig>,
    pub targets: BTreeMap<Ip4, TargetConfig>,
}

impl Default for LdpConfig {
    fn default() -> LdpConfig {
        LdpConfig {
            transport: None,
            keepalive: 180,
            explicit_null: false,
            detects_loops: false,
            path_limit: PATH_LIMIT,
            hop_limit: HOP_LIMIT,
            password_required: false,
            helps_restart: true,
            reconnect_time: Btime::secs(120),
            recovery_time: Btime::secs(120),
            accept_targeted: vec![],
            ifaces: vec![],
            neighbors: BTreeMap::new(),
            targets: BTreeMap::new(),
        }
    }
}
/// Copies are made just of templates, and definitions of interfaces are not inherited, as with other
/// protocols.
impl Clone for LdpConfig {
    fn clone(&self) -> LdpConfig {
        LdpConfig {
            ifaces: vec![],
            accept_targeted: self.accept_targeted.clone(),
            neighbors: self.neighbors.clone(),
            targets: self.targets.clone(),
            ..*self
        }
    }
}

/// Options of one block `interface`.
#[derive(Clone, PartialEq, Debug)]
pub struct IfaceConfig {
    pub patt: IfacePatt,
    pub times: HelloTimes,
    pub bfd: bool,
}
impl HasIfacePatt for IfaceConfig {
    fn patt(&self) -> &IfacePatt {
        &self.patt
    }
}
/// Options of one block `neighbor`.
#[derive(Clone, PartialEq, Debug)]
pub struct NeighborConfig {
    pub auth: TcpAuth,
    pub ttl_security: bool,
}
/// Options of one block `targeted`.
#[derive(Clone, PartialEq, Debug)]
pub struct TargetConfig {
    pub times: HelloTimes,
    pub auth: TcpAuth,
}

impl LdpConfig {
    /// Everything for the speaker but interfaces and targets.
    pub fn options(&self, router_id: u32) -> Options {
        let neighbor = |(router, n): (&u32, &NeighborConfig)| {
            let has_password = n.auth != TcpAuth::None;
            (*router, NeighborOptions { has_password, ttl_security: n.ttl_security })
        };
        let has_password = |(_, t): &(&Ip4, &TargetConfig)| t.auth != TcpAuth::None;
        Options {
            keepalive: self.keepalive,
            explicit_null: self.explicit_null,
            hop_limit: self.hop_limit,
            path_limit: self.detects_loops.then_some(self.path_limit),
            restart_help: self.helps_restart.then_some((self.reconnect_time, self.recovery_time)),
            accept_targeted: self.accept_targeted.clone(),
            password_required: self.password_required,
            neighbors: self.neighbors.iter().map(neighbor).collect(),
            password_addresses: self.targets.iter().filter(has_password).map(|(a, _)| (*a).into()).collect(),
            ..Options::new(router_id, self.transport_address(router_id).into())
        }
    }
    pub fn transport_address(&self, router_id: u32) -> Ip4 {
        self.transport.unwrap_or(Ip4(router_id))
    }
    /// Key of connections with a router which has this transport address.
    pub fn auth(&self, router: u32, transport: IpAddr) -> &TcpAuth {
        let of_neighbor = self.neighbors.get(&router).map(|n| &n.auth).filter(|a| **a != TcpAuth::None);
        let of_target = || self.targets.get(&transport.to_ip4()).map(|t| &t.auth);
        of_neighbor.or_else(of_target).unwrap_or(&TcpAuth::None)
    }
}

pub fn parse_start(_: &mut Parser<'_>, cf: &mut ProtoConfig, _: &str) -> CfResult {
    cf.spec = Box::new(LdpConfig::default());
    Ok(())
}

pub fn parse_item(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult<bool> {
    if path_channel(p, cf, NetType::Ip4)? {
        return Ok(true);
    }
    let c = cf.spec_mut::<LdpConfig>();
    if parse_switch(p, c)? {
        return Ok(true);
    }
    if p.eat_kws(&["transport", "address"])? {
        c.transport = Some(address(p, "Transport address")?);
    } else if p.eat_kws(&["keepalive", "time"])? {
        c.keepalive = seconds(p, "Keepalive time")?;
    } else if p.eat_kws(&["path", "vector", "limit"])? {
        c.path_limit = p.expr_range(1, 255, "Path vector limit must be in range 1-255")? as u8;
    } else if p.eat_kws(&["hop", "count", "limit"])? {
        c.hop_limit = p.expr_range(1, 255, "Hop count limit must be in range 1-255")? as u8;
    } else if p.eat_kws(&["reconnect", "time"])? {
        c.reconnect_time = Btime::secs(seconds(p, "Reconnect time")?.into());
    } else if p.eat_kws(&["recovery", "time"])? {
        c.recovery_time = Btime::secs(seconds(p, "Recovery time")?.into());
    } else if p.eat_kws(&["accept", "targeted"])? {
        c.accept_targeted.push(p.net_ip4()?);
        while p.eat(",")? {
            c.accept_targeted.push(p.net_ip4()?);
        }
    } else if p.eat_kw("interface")? {
        c.ifaces.push(Rc::new(parse_iface(p)?));
    } else if p.eat_kw("neighbor")? {
        let router = p.idval()?;
        if router == 0 {
            return p.err("Neighbors are known by their router IDs, and zero is none");
        }
        let n = parse_neighbor(p, c.neighbors.remove(&router))?;
        c.neighbors.insert(router, n);
    } else if p.eat_kw("targeted")? {
        let a = address(p, "Address of a targeted neighbor")?;
        let t = parse_target(p, c.targets.remove(&a))?;
        c.targets.insert(a, t);
    } else {
        return parse_unsupported(p);
    }
    Ok(true)
}

fn parse_switch(p: &mut Parser<'_>, c: &mut LdpConfig) -> CfResult<bool> {
    if p.eat_kws(&["graceful", "restart", "aware"])? {
        c.helps_restart = true;
        return Ok(true);
    }
    let switches: [(&[&str], &mut bool); 3] = [
        (&["explicit", "null"], &mut c.explicit_null),
        (&["loop", "detection"], &mut c.detects_loops),
        (&["password", "required"], &mut c.password_required),
    ];
    for (kws, var) in switches {
        if p.eat_kws(kws)? {
            *var = p.bool()?;
            return Ok(true);
        }
    }
    if p.eat_kws(&["graceful", "restart"])? {
        if p.bool()? {
            return p.err(
                "Protocol ldp cannot keep its own labels over a restart yet, \
                 use 'graceful restart aware' to help neighbors which can",
            );
        }
        c.helps_restart = false;
        return Ok(true);
    }
    Ok(false)
}
/// Modes of LDP which users of other routers may look for.
fn parse_unsupported(p: &mut Parser<'_>) -> CfResult<bool> {
    if p.eat_kws(&["control", "independent"])? {
        return Ok(true);
    }
    if p.eat_kws(&["control", "ordered"])? {
        return p.err("Ordered control is not supported yet, use 'control independent'");
    }
    if p.eat_kws(&["longest", "match"])? {
        return match p.bool()? {
            true => p.err("Longest match needs ordered control, which is not supported yet"),
            false => Ok(true),
        };
    }
    Ok(false)
}

/// Seconds with an optional unit, for a field of 16 bits.
fn seconds(p: &mut Parser<'_>, what: &str) -> CfResult<u16> {
    let t = p.expr_s_or_us()?;
    match u16::try_from(t.to_s()) {
        Ok(s) if s > 0 && Btime::secs(s.into()) == t => Ok(s),
        _ => p.err(format!("{what} must be in range 1-65535 s, without fractions")),
    }
}
fn address(p: &mut Parser<'_>, what: &str) -> CfResult<Ip4> {
    let a = p.ipa()?;
    match a.is_ip4() && a.host_scope().is_some_and(|s| s > Scope::Host) {
        true => Ok(a.to_ip4()),
        false => p.err(format!("{what} must be an IPv4 address of one router")),
    }
}

/// `hello` and `hold` before they are compared.
struct Times {
    hello: Option<Btime>,
    hold: Option<u16>,
    usual: HelloTimes,
}
impl Times {
    fn new(usual: HelloTimes) -> Times {
        Times { hello: None, hold: None, usual }
    }
    fn item(&mut self, p: &mut Parser<'_>) -> CfResult<bool> {
        if p.eat_kw("hello")? {
            let t = p.expr_s_or_us()?;
            if t < Btime::millis(100) {
                return p.err("Hellos must not be sent more often than 10 times in a second");
            }
            self.hello = Some(t);
        } else if p.eat_kw("hold")? {
            self.hold = Some(seconds(p, "Hold time")?);
        } else {
            return Ok(false);
        }
        Ok(true)
    }
    fn finish(self, p: &Parser<'_>) -> CfResult<HelloTimes> {
        let hold = self.hold.unwrap_or(self.usual.hold);
        let longest = Btime::secs(hold.into()) / HELLOS_PER_HOLD;
        if self.hello.is_some_and(|t| t > longest) {
            // A single lost packet would end the session.
            return p.err(format!(
                "Hellos must be sent {HELLOS_PER_HOLD} times in the hold time, which is {hold} s: \
                 use 'hello' up to {:.1} s or a longer 'hold'",
                longest
            ));
        }
        Ok(HelloTimes { interval: self.hello.unwrap_or(self.usual.interval.min(longest)), hold })
    }
}

fn parse_iface(p: &mut Parser<'_>) -> CfResult<IfaceConfig> {
    let patt = p.iface_patt(false)?;
    let (mut times, mut bfd) = (Times::new(HelloTimes::LINK), false);
    p.opt_block(|p| {
        if p.eat_kw("bfd")? {
            bfd = p.bool()?;
        } else if !times.item(p)? {
            return p.syntax_error();
        }
        Ok(())
    })?;
    Ok(IfaceConfig { patt, times: times.finish(p)?, bfd })
}
/// Another block for the same neighbor changes just the options which it has. The first one may be in a template.
fn parse_neighbor(p: &mut Parser<'_>, before: Option<NeighborConfig>) -> CfResult<NeighborConfig> {
    let mut auth = TcpAuthOptions::default();
    let mut n = before.unwrap_or(NeighborConfig { auth: TcpAuth::None, ttl_security: true });
    p.opt_block(|p| {
        if p.eat_kws(&["ttl", "security"])? {
            n.ttl_security = p.bool()?;
        } else if !auth.item(p)? {
            return p.syntax_error();
        }
        Ok(())
    })?;
    n.auth = auth.finish_with_md5(p, n.auth)?;
    Ok(n)
}
fn parse_target(p: &mut Parser<'_>, before: Option<TargetConfig>) -> CfResult<TargetConfig> {
    let (auth, times) = before.map_or((TcpAuth::None, HelloTimes::TARGETED), |t| (t.auth, t.times));
    let (mut new_auth, mut new_times) = (TcpAuthOptions::default(), Times::new(times));
    p.opt_block(|p| if new_times.item(p)? || new_auth.item(p)? { Ok(()) } else { p.syntax_error() })?;
    Ok(TargetConfig { times: new_times.finish(p)?, auth: new_auth.finish_with_md5(p, auth)? })
}

pub fn postconfig(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult {
    if cf.vrf.is_some() {
        return p.err("Protocol ldp works outside of VRFs only, remove the option 'vrf'");
    }
    if cf.is_template {
        return Ok(());
    }
    if cf.channel(NetType::Ip4).is_none() {
        return p.err("Protocol ldp needs the channel 'ipv4 { table <name>; }' for its paths");
    }
    if cf.mpls_channel().is_none() {
        return p.err("Protocol ldp needs the channel 'mpls { table <name>; }' for its labels");
    }
    let c = cf.spec::<LdpConfig>();
    if c.password_required {
        for (router, n) in &c.neighbors {
            if n.auth == TcpAuth::None {
                p.warn(format!("Neighbor {} has no password, so it is ignored", RouterId(*router)));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bird_testkit::Lab;

    #[test]
    fn options_from_a_template() {
        let mut lab = Lab::new(&[&crate::LDP]);
        lab.configure(
            "ipv4 table lsp4; mpls domain labels; mpls table mtab;
             template ldp t {
                 ipv4 { table lsp4; }; mpls { table mtab; };
                 neighbor 192.0.2.9 { password \"a\"; };
                 neighbor 192.0.2.8 { password \"b\"; };
                 targeted 192.0.2.7 { hello 1; hold 9; password \"c\"; };
             }
             protocol ldp l from t {
                 neighbor 192.0.2.9 { ttl security off; };
                 neighbor 192.0.2.8 { authentication none; };
                 targeted 192.0.2.7 { hello 2; };
             }",
        );
        let c = lab.proto("l").cf.spec::<LdpConfig>();
        let neighbor = |i: u8| {
            let n = &c.neighbors[&Ip4::new(192, 0, 2, i).0];
            (n.auth.clone(), n.ttl_security)
        };
        assert_eq!(neighbor(9), (TcpAuth::Md5("a".into()), false));
        assert_eq!(neighbor(8), (TcpAuth::None, true));
        let times = HelloTimes { interval: Btime::secs(2), hold: 9 };
        let auth = TcpAuth::Md5("c".into());
        assert_eq!(c.targets[&Ip4::new(192, 0, 2, 7)], TargetConfig { times, auth });
    }
}
