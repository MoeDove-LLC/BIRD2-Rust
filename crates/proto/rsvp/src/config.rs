//! Configuration of protocol `rsvp`.

use crate::options::{EgressLabel, InterfaceOptions, Options, TunnelOptions};
use crate::packet::{Prefix, Step};
use bird_core::paths::path_channel;
use bird_core::prelude::*;
use std::collections::BTreeMap;

/// Common states are lost sooner than this only when a neighbor says so. That is the time of others, too
/// (RFC 3209 5.3 suggests a few milliseconds, which BFD does better).
const HELLO: Btime = Btime::secs(9);
/// Longest and shortest time between messages about a state, and between Hellos.
const MAX_TIME: Btime = Btime::secs(65535);
const MIN_TIME: Btime = Btime::millis(100);
/// More routers cannot be on a path, as a packet gets through 255 of them.
const MAX_STEPS: usize = 255;

#[derive(Debug)]
pub struct RsvpConfig {
    /// Protocol whose routes are followed, otherwise all of the IGP table are.
    pub igp: Option<Rc<str>>,
    /// Sender of our LSPs, otherwise it is the router ID.
    pub router: Option<Ip4>,
    pub explicit_null: bool,
    /// LSPs of others
    pub limit: usize,
    pub ifaces: Vec<Rc<IfaceConfig>>,
    /// By name
    pub tunnels: BTreeMap<Rc<str>, TunnelOptions>,
}
impl Default for RsvpConfig {
    fn default() -> RsvpConfig {
        RsvpConfig {
            igp: None,
            router: None,
            explicit_null: false,
            limit: Options::new(Ip4::NONE).max_lsps,
            ifaces: vec![],
            tunnels: BTreeMap::new(),
        }
    }
}
/// Copies are made just of templates, and definitions of interfaces are not inherited, as with other
/// protocols.
impl Clone for RsvpConfig {
    fn clone(&self) -> RsvpConfig {
        RsvpConfig { igp: self.igp.clone(), ifaces: vec![], tunnels: self.tunnels.clone(), ..*self }
    }
}

/// Options of one block `interface`.
#[derive(Clone, PartialEq, Debug)]
pub struct IfaceConfig {
    pub patt: IfacePatt,
    pub refresh: Btime,
    pub hello: Option<Btime>,
    pub bfd: bool,
}
impl HasIfacePatt for IfaceConfig {
    fn patt(&self) -> &IfacePatt {
        &self.patt
    }
}

impl RsvpConfig {
    /// Everything for the speaker but interfaces and tunnels.
    pub fn options(&self, router_id: u32) -> Options {
        Options {
            max_lsps: self.limit,
            egress_label: if self.explicit_null { EgressLabel::Explicit } else { EgressLabel::Implicit },
            ..Options::new(self.router_address(router_id))
        }
    }
    pub fn router_address(&self, router_id: u32) -> Ip4 {
        self.router.unwrap_or(Ip4(router_id))
    }
}

pub fn parse_start(_: &mut Parser<'_>, cf: &mut ProtoConfig, _: &str) -> CfResult {
    cf.spec = Box::new(RsvpConfig::default());
    Ok(())
}

pub fn parse_item(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult<bool> {
    if path_channel(p, cf, NetType::Ip4)? {
        return Ok(true);
    }
    let c = cf.spec_mut::<RsvpConfig>();
    if p.eat_kw("igp")? {
        let sym = p.symbol_known()?;
        let Some(igp) = sym.proto().filter(|i| !i.is_template) else {
            return p.err(format!(
                "{} is not a protocol, 'igp' is the name of one which is defined above",
                sym.name
            ));
        };
        c.igp = Some(igp.name.clone());
    } else if p.eat_kws(&["router", "address"])? {
        c.router = Some(address(p, "Router address")?);
    } else if p.eat_kws(&["explicit", "null"])? {
        c.explicit_null = p.bool()?;
    } else if p.eat_kw("limit")? {
        c.limit = p.expr()? as usize;
    } else if p.eat_kw("interface")? {
        c.ifaces.push(Rc::new(parse_iface(p)?));
    } else if p.eat_kw("tunnel")? {
        if matches!(p.peek(), Tok::Ident(_)) && !p.at_symbol_known() {
            return p.err("The name of a tunnel is a text in quotes: tunnel \"pe1\" { to <ip>; }");
        }
        let name = p.text()?;
        if name.is_empty() || name.len() > 255 {
            return p.err("The name of a tunnel must have 1 to 255 octets");
        }
        // Their numbers have 16 bits in messages.
        if c.tunnels.len() >= u16::MAX.into() {
            return p.err("There are too many tunnels, at most 65535 are possible");
        }
        let before = c.tunnels.remove(&name);
        let t = parse_tunnel(p, &name, before)?;
        c.tunnels.insert(name, t);
    } else {
        return parse_unsupported(p);
    }
    Ok(true)
}

/// Options which are planned, and which users of other routers may look for.
fn parse_unsupported(p: &mut Parser<'_>) -> CfResult<bool> {
    if p.eat_kw("bypass")? {
        return p.err("Bypass tunnels are not supported yet, give a tunnel several paths instead");
    }
    if p.eat_kws(&["graceful", "restart"])? {
        return match p.bool()? {
            true => p.err("Protocol rsvp cannot keep LSPs over a restart yet, remove 'graceful restart'"),
            false => Ok(true),
        };
    }
    if p.at_kw("authentication") || p.at_password_list() {
        return p.err(NO_AUTHENTICATION);
    }
    Ok(false)
}
const NO_AUTHENTICATION: &str =
    "Authentication of RSVP is not supported yet, protect the links by a firewall for IP protocol 46";
const NO_BANDWIDTH: &str = "Reservation of bandwidth is not supported yet, remove this option";

fn address(p: &mut Parser<'_>, what: &str) -> CfResult<Ip4> {
    let a = p.ipa()?;
    match a.is_ip4() && a.host_scope().is_some_and(|s| s > Scope::Host) {
        true => Ok(a.to_ip4()),
        false => p.err(format!("{what} must be an IPv4 address of one router")),
    }
}
fn time(p: &mut Parser<'_>, what: &str) -> CfResult<Btime> {
    let t = p.expr_s_or_us()?;
    match (MIN_TIME..=MAX_TIME).contains(&t) {
        true => Ok(t),
        false => p.err(format!("{what} must be in range 100 ms - 65535 s")),
    }
}

fn parse_iface(p: &mut Parser<'_>) -> CfResult<IfaceConfig> {
    let patt = p.iface_patt(false)?;
    let mut c = IfaceConfig {
        patt,
        refresh: InterfaceOptions::new(Ip4::NONE).refresh,
        hello: Some(HELLO),
        bfd: false,
    };
    p.opt_block(|p| {
        if p.eat_kw("refresh")? {
            c.refresh = time(p, "Refresh time")?;
        } else if p.eat_kw("hello")? {
            c.hello = if p.eat_kw("off")? { None } else { Some(time(p, "Time between Hellos")?) };
        } else if p.eat_kw("bfd")? {
            c.bfd = p.bool()?;
        } else if p.at_kw("bandwidth") || p.at_kw("reservable") {
            return p.err(NO_BANDWIDTH);
        } else if p.at_kw("authentication") || p.at_password_list() {
            return p.err(NO_AUTHENTICATION);
        } else {
            return p.syntax_error();
        }
        Ok(())
    })?;
    Ok(c)
}

/// Another block for the same tunnel changes just the options which it has. The first one may be in a template.
fn parse_tunnel(p: &mut Parser<'_>, name: &str, before: Option<TunnelOptions>) -> CfResult<TunnelOptions> {
    let mut t = before.unwrap_or(TunnelOptions::new(name, Ip4::NONE));
    let mut paths = vec![];
    p.opt_block(|p| {
        if p.eat_kw("to")? {
            t.endpoint = address(p, "The end of a tunnel")?;
        } else if p.eat_kw("path")? {
            paths.push(parse_path(p)?);
        } else if p.eat_kw("priority")? {
            t.setup = priority(p)?;
            t.hold = if p.at(";") { t.setup } else { priority(p)? };
            if t.setup < t.hold {
                // Such tunnels would throw out each other in turns (RFC 3209 4.7.1).
                return p.err(format!(
                    "A tunnel must hold its bandwidth at least as firmly as it takes that of others: \
                     use 'priority {} {}' or a lower second number",
                    t.setup, t.setup
                ));
            }
        } else if p.eat_kws(&["switch", "delay"])? {
            t.switch_delay = p.expr_s_or_us()?;
        } else if p.eat_kws(&["record", "route"])? {
            t.record = p.bool()?;
        } else if p.eat_kws(&["record", "label"])? {
            t.record_labels = p.bool()?;
        } else {
            return parse_unsupported_of_tunnel(p);
        }
        Ok(())
    })?;
    if !paths.is_empty() {
        t.paths = paths;
    }
    if t.record_labels && !t.record {
        return p.err("Labels are recorded together with the route, remove 'record route off'");
    }
    Ok(t)
}
fn parse_unsupported_of_tunnel(p: &mut Parser<'_>) -> CfResult {
    if p.at_kw("bandwidth") {
        return p.err(NO_BANDWIDTH);
    }
    if p.eat_kw("reoptimize")? {
        return p.err("Tunnels are not optimized again yet, but follow changed routes by themselves");
    }
    if p.eat_kw("protection")? {
        return p
            .err("Protection by bypass tunnels is not supported yet, give the tunnel several paths instead");
    }
    p.syntax_error()
}
fn priority(p: &mut Parser<'_>) -> CfResult<u8> {
    Ok(p.expr_range(0, 7, "Priorities are in range 0-7, 0 is the highest one")? as u8)
}

/// `igp`, or steps such as `{ 10.0.1.2; loose 192.0.2.7; }`. An empty list means the way of the IGP.
fn parse_path(p: &mut Parser<'_>) -> CfResult<Vec<Step>> {
    if p.eat_kw("igp")? {
        return Ok(vec![]);
    }
    if p.eat_kw("dynamic")? {
        return p.err("Computed paths are not supported yet, use 'path { <hops>; }' or 'path igp'");
    }
    let mut steps = vec![];
    p.block(|p| {
        let loose = p.eat_kw("loose")?;
        if !loose {
            p.eat_kw("strict")?;
        }
        let net = p.net_or_ipa()?;
        let NetAddr::Ip4 { prefix, pxlen } = net else { return p.err("Hops are IPv4 addresses or networks") };
        steps.push(Step::Node { to: Prefix::new(prefix, pxlen), loose });
        Ok(())
    })?;
    if steps.is_empty() {
        return p.err("A path needs hops, use 'path igp' for the way of the IGP");
    }
    if steps.len() > MAX_STEPS {
        return p.err(format!("A path has at most {MAX_STEPS} hops"));
    }
    Ok(steps)
}

pub fn postconfig(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult {
    if cf.vrf.is_some() {
        return p.err("Protocol rsvp works outside of VRFs only, remove the option 'vrf'");
    }
    if cf.is_template {
        return Ok(());
    }
    if cf.channel(NetType::Ip4).is_none() {
        return p.err("Protocol rsvp needs the channel 'ipv4 { table <name>; }' for its paths");
    }
    if cf.mpls_channel().is_none() {
        return p.err("Protocol rsvp needs the channel 'mpls { table <name>; }' for its labels");
    }
    if let Some(other) = p.cf.protos.iter().find(|x| x.class.id == cf.class.id) {
        // LSPs go through a router from any interface to any other one, so both would have to know them.
        return p.err(format!(
            "There is protocol {} already, put all interfaces and tunnels into it",
            other.name
        ));
    }
    let no_end = cf.spec::<RsvpConfig>().tunnels.values().find(|t| t.endpoint == Ip4::NONE);
    if let Some(t) = no_end {
        return p.err(format!("Tunnel {} needs the address of the last router: 'to <ip>;'", t.name));
    }
    Ok(())
}
