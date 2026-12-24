//! Configuration of the protocol and its grammar (`proto/bmp/config.Y`).

use bird_core::conf::{TcpAuth, TcpAuthOptions};
use bird_core::lib::Rd;
use bird_core::prelude::*;
use bird_vpn::{parse_rd, RdOption};

/// Limit of the length of strings in the message Initiation.
const MAX_STRING: usize = 255;

/// Which routes are sent to the station.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct Views {
    /// Received routes before and after the import filter, RFC 7854.
    pub in_pre: bool,
    pub in_post: bool,
    /// Routes for the neighbor before and after the export filter, RFC 8671.
    pub out_pre: bool,
    pub out_post: bool,
    /// Best routes of tables used by BGP, RFC 9069.
    pub local: bool,
}

/// `struct bmp_config`
#[derive(Clone)]
pub struct BmpConfig {
    /// Address or name of the monitoring station; empty only in templates.
    pub station: Rc<str>,
    pub port: u16,
    pub local_addr: IpAddr,
    pub system_description: Rc<str>,
    pub system_name: Rc<str>,
    pub views: Views,
    /// Copy received messages to the station.
    pub mirroring: bool,
    /// Pattern for names of monitored protocols.
    pub protocols: Rc<str>,
    /// Seconds between statistics reports, zero for none.
    pub statistics_interval: u32,
    /// Seconds between attempts to connect.
    pub retry_time: u32,
    /// Limit for data waiting for transmission, in octets.
    pub tx_limit: u64,
    pub auth: TcpAuth,
    auth_options: TcpAuthOptions,
    /// Route distinguishers of VRFs.
    pub distinguishers: Vec<(Rc<str>, Rd)>,
}

impl Default for BmpConfig {
    fn default() -> BmpConfig {
        BmpConfig {
            station: "".into(),
            port: 0,
            local_addr: IpAddr::NONE,
            system_description: "Not defined".into(),
            system_name: "Not defined".into(),
            views: Views::default(),
            mirroring: false,
            protocols: "*".into(),
            statistics_interval: 0,
            retry_time: 10,
            tx_limit: 1 << 30,
            auth: TcpAuth::None,
            auth_options: TcpAuthOptions::default(),
            distinguishers: vec![],
        }
    }
}

impl BmpConfig {
    /// Address of the station, unless it is a name to be resolved.
    pub fn station_addr(&self) -> Option<IpAddr> {
        IpAddr::parse(&self.station)
    }
    pub fn distinguisher(&self, vrf: &str) -> Option<Rd> {
        self.distinguishers.iter().find(|(name, _)| **name == *vrf).map(|(_, rd)| *rd)
    }
    /// Can a running session change to the other configuration?
    pub fn is_same_session(&self, o: &BmpConfig) -> bool {
        self.station == o.station
            && self.port == o.port
            && self.local_addr == o.local_addr
            && self.system_description == o.system_description
            && self.system_name == o.system_name
            && self.views == o.views
            && self.mirroring == o.mirroring
            && self.auth == o.auth
            && self.distinguishers == o.distinguishers
    }
}

pub fn parse_item(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult<bool> {
    let c = cf.spec_mut::<BmpConfig>();
    if p.eat_kws(&["local", "address"])? {
        c.local_addr = p.ipa()?;
    } else if p.eat_kws(&["station", "address"])? {
        station(p, c)?;
    } else if p.eat_kws(&["system", "description"])? {
        c.system_description = system_text(p)?;
    } else if p.eat_kws(&["system", "name"])? {
        c.system_name = system_text(p)?;
    } else if p.eat_kw("monitoring")? {
        monitoring(p, c)?;
    } else if p.eat_kws(&["route", "mirroring"])? {
        c.mirroring = p.bool()?;
    } else if p.eat_kws(&["route", "distinguisher"])? {
        let RdOption::Fixed(rd) = parse_rd(p)? else { return p.err("Route distinguisher must be a number") };
        p.expect_kw("vrf")?;
        let vrf = p.text()?;
        c.distinguishers.retain(|(name, _)| *name != vrf);
        c.distinguishers.push((vrf, rd));
    } else if p.eat_kws(&["statistics", "interval"])? {
        c.statistics_interval = p.expr()?;
    } else if p.eat_kws(&["connect", "retry", "time"])? {
        c.retry_time = p.expr_range(1, 65535, "Connect retry time must be in range 1-65535")?;
    } else if p.eat_kws(&["tx", "buffer", "limit"])? {
        c.tx_limit = u64::from(p.expr()?) << 20;
        if c.tx_limit == 0 {
            return p.err("BMP TX buffer limit must be at least 1 megabyte");
        }
    } else if !c.auth_options.item(p)? {
        return Ok(false);
    }
    Ok(true)
}
/// `bmp_station_address`
fn station(p: &mut Parser<'_>, c: &mut BmpConfig) -> CfResult {
    if let Some(name) = p.opttext()? {
        if name.is_empty() {
            return p.err("String is empty");
        }
        c.station = name;
    }
    loop {
        if p.eat_kw("ip")? {
            let addr = p.ipa()?;
            if addr.is_zero() {
                return p.err("Invalid BMP monitoring station IP address");
            }
            c.station = addr.to_string().into();
        } else if p.eat_kw("port")? {
            c.port = p.expr_range(1, 65535, "Invalid BMP monitoring station port number")? as u16;
        } else {
            return Ok(());
        }
    }
}
fn system_text(p: &mut Parser<'_>) -> CfResult<Rc<str>> {
    let text = p.text()?;
    match text.len() {
        0 => p.err("String is empty"),
        1..=MAX_STRING => Ok(text),
        _ => p.err("Invalid string length"),
    }
}
fn monitoring(p: &mut Parser<'_>, c: &mut BmpConfig) -> CfResult {
    if p.eat_kw("protocols")? {
        c.protocols = p.text()?;
        return Ok(());
    }
    p.expect_kw("rib")?;
    let v = &mut c.views;
    let [pre, post] = if p.eat_kw("local")? {
        v.local = p.bool()?;
        return Ok(());
    } else if p.eat_kw("out")? {
        [&mut v.out_pre, &mut v.out_post]
    } else {
        p.expect_kw("in")?;
        [&mut v.in_pre, &mut v.in_post]
    };
    if p.eat_kw("pre_policy")? {
        *pre = p.bool()?;
    } else {
        p.expect_kw("post_policy")?;
        *post = p.bool()?;
    }
    Ok(())
}

/// `bmp_postconfig`
pub fn postconfig(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult {
    if cf.is_template {
        return Ok(());
    }
    let c = cf.spec_mut::<BmpConfig>();
    if c.station.is_empty() {
        return p.err("Station IP address not specified");
    }
    if c.port == 0 {
        return p.err("Station port number not specified");
    }
    let is_other_family = |a: IpAddr| !c.local_addr.is_zero() && a.is_ip4() != c.local_addr.is_ip4();
    if c.station_addr().is_some_and(is_other_family) {
        return p.err("Local address and station address must be of the same family");
    }
    c.auth = c.auth_options.clone().finish(p)?;
    Ok(())
}
