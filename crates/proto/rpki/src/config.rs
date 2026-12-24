//! Configuration of the RPKI protocol and its grammar.

use crate::packet::{Intervals, MAX_VERSION};
use bird_core::prelude::*;

pub const TCP_PORT: u16 = 323;
pub const SSH_PORT: u16 = 22;

/// `struct rpki_config`
#[derive(Clone)]
pub struct RpkiConfig {
    /// Name or address of the cache server; empty only in templates.
    pub remote: Rc<str>,
    /// Zero stands for the default one until the end of the block.
    pub port: u16,
    /// Servers used when others before them do not work.
    pub backups: Vec<Backup>,
    pub local_ip: IpAddr,
    pub intervals: Intervals,
    /// Which intervals are not changed by the cache.
    pub keep: Keep,
    /// Use the greatest possible maximum length of all ROAs.
    pub ignore_max_length: bool,
    pub min_version: u8,
    pub max_version: u8,
    pub transport: Option<Transport>,
    own: Own,
}

#[derive(Clone)]
pub struct Backup {
    host: Rc<str>,
    /// `None` for the port of the main server.
    port: Option<u16>,
}

/// One of cache servers.
#[derive(Clone, PartialEq, Debug)]
pub struct Server {
    pub host: Rc<str>,
    pub port: u16,
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct Keep {
    pub refresh: bool,
    pub retry: bool,
    pub expire: bool,
}

#[derive(Clone, PartialEq)]
pub enum Transport {
    Tcp(TcpAuth),
    Ssh(SshConfig),
}
#[derive(Clone, PartialEq, Default)]
pub enum TcpAuth {
    #[default]
    None,
    Md5(Rc<str>),
}
/// `struct rpki_tr_ssh_config`
#[derive(Clone, PartialEq, Default)]
pub struct SshConfig {
    pub user: Rc<str>,
    /// Path of the private key, `None` for usual files in the home directory.
    pub private_key: Option<Rc<str>>,
    /// Path of a file in the format of `known_hosts`.
    pub known_hosts: Option<Rc<str>>,
}

/// What was set in this block and not copied from a template, so that another
/// setting is an error.
#[derive(Default)]
struct Own {
    remote: bool,
    backup: bool,
    transport: bool,
}
impl Clone for Own {
    fn clone(&self) -> Own {
        Own::default()
    }
}

impl Default for RpkiConfig {
    fn default() -> RpkiConfig {
        RpkiConfig {
            remote: "".into(),
            port: 0,
            backups: vec![],
            local_ip: IpAddr::NONE,
            intervals: Intervals { refresh: 3600, retry: 600, expire: 7200 },
            keep: Keep::default(),
            ignore_max_length: false,
            min_version: 0,
            max_version: MAX_VERSION,
            transport: None,
            own: Own::default(),
        }
    }
}

impl Server {
    /// Address, unless it is a name to be resolved.
    pub fn address(&self) -> Option<IpAddr> {
        IpAddr::parse(&self.host)
    }
}

impl RpkiConfig {
    pub fn default_port(&self) -> u16 {
        match self.transport {
            Some(Transport::Ssh(_)) => SSH_PORT,
            _ => TCP_PORT,
        }
    }
    /// All servers in the order of preference.
    pub fn servers(&self) -> impl Iterator<Item = Server> + '_ {
        let main = Server { host: self.remote.clone(), port: self.port };
        let backup = |b: &Backup| Server { host: b.host.clone(), port: b.port.unwrap_or(self.port) };
        std::iter::once(main).chain(self.backups.iter().map(backup))
    }
}

/// `rpki_check_refresh_interval`
pub fn check_refresh(seconds: u32) -> Result<u32, &'static str> {
    match seconds {
        0 => Err("Minimum allowed refresh interval is 1 second"),
        1..=86400 => Ok(seconds),
        _ => Err("Maximum allowed refresh interval is 86400 seconds"),
    }
}
/// `rpki_check_retry_interval`
pub fn check_retry(seconds: u32) -> Result<u32, &'static str> {
    match seconds {
        0 => Err("Minimum allowed retry interval is 1 second"),
        1..=7200 => Ok(seconds),
        _ => Err("Maximum allowed retry interval is 7200 seconds"),
    }
}
/// `rpki_check_expire_interval`
pub fn check_expire(seconds: u32) -> Result<u32, &'static str> {
    match seconds {
        0..=599 => Err("Minimum allowed expire interval is 600 seconds"),
        600..=172_800 => Ok(seconds),
        _ => Err("Maximum allowed expire interval is 172800 seconds"),
    }
}

pub fn parse_item(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult<bool> {
    let c = cf.spec_mut::<RpkiConfig>();
    if p.eat_kw("remote")? {
        let (host, port) = server(p)?;
        if std::mem::replace(&mut c.own.remote, true) {
            return p.err("Only one cache server per protocol allowed");
        }
        c.remote = host;
        c.port = port.unwrap_or(c.port);
    } else if p.eat_kws(&["backup", "remote"])? {
        let (host, port) = server(p)?;
        if !std::mem::replace(&mut c.own.backup, true) {
            c.backups.clear();
        }
        c.backups.push(Backup { host, port });
    } else if p.eat_kw("port")? {
        c.port = p.expr_u16()?;
    } else if p.eat_kws(&["local", "address"])? {
        c.local_ip = p.ipa()?;
    } else if p.eat_kw("transport")? {
        c.transport = Some(transport(p, std::mem::replace(&mut c.own.transport, true))?);
    } else if p.eat_kw("refresh")? {
        (c.keep.refresh, c.intervals.refresh) = interval(p, check_refresh)?;
    } else if p.eat_kw("retry")? {
        (c.keep.retry, c.intervals.retry) = interval(p, check_retry)?;
    } else if p.eat_kw("expire")? {
        (c.keep.expire, c.intervals.expire) = interval(p, check_expire)?;
    } else if p.eat_kws(&["ignore", "max", "length"])? {
        c.ignore_max_length = p.bool()?;
    } else if p.eat_kws(&["min", "version"])? {
        c.min_version = version(p, "min")?;
    } else if p.eat_kws(&["max", "version"])? {
        c.max_version = version(p, "max")?;
    } else {
        return Ok(false);
    }
    Ok(true)
}

fn interval(p: &mut Parser<'_>, check: fn(u32) -> Result<u32, &'static str>) -> CfResult<(bool, u32)> {
    let keep = p.eat_kw("keep")?;
    let value = p.expr()?;
    check(value).map(|v| (keep, v)).or_else(|e| p.err(e))
}
fn version(p: &mut Parser<'_>, what: &str) -> CfResult<u8> {
    let v = p.expr()?;
    match u8::try_from(v) {
        Ok(v) if v <= MAX_VERSION => Ok(v),
        _ => p.err(format!("RPKI version {v} unsupported, {what} version must be in range 0-{MAX_VERSION}")),
    }
}
/// Address or name with an optional port (`rpki_cache_addr`).
fn server(p: &mut Parser<'_>) -> CfResult<(Rc<str>, Option<u16>)> {
    let host = match p.text_or_ipa()? {
        Val::String(s) => s,
        v => v.to_string().into(),
    };
    let port = if p.eat_kw("port")? { Some(p.expr_u16()?) } else { None };
    Ok((host, port))
}

fn transport(p: &mut Parser<'_>, is_repeated: bool) -> CfResult<Transport> {
    match p.one_of(&["tcp", "ssh"])? {
        Some(0) => {
            check_transport(p, is_repeated)?;
            tcp(p).map(Transport::Tcp)
        }
        Some(_) if !cfg!(feature = "ssh") => p.err("This build doesn't support SSH"),
        Some(_) => {
            check_transport(p, is_repeated)?;
            ssh(p).map(Transport::Ssh)
        }
        None => p.syntax_error(),
    }
}
fn check_transport(p: &Parser<'_>, is_repeated: bool) -> CfResult {
    if is_repeated {
        return p.err("At the most one transport per protocol allowed");
    }
    Ok(())
}
fn tcp(p: &mut Parser<'_>) -> CfResult<TcpAuth> {
    let (mut md5, mut password) = (false, None);
    p.opt_block(|p| {
        if p.eat_kw("authentication")? {
            match p.one_of(&["none", "md5"])? {
                Some(i) => md5 = i == 1,
                None => return p.syntax_error(),
            }
        } else if p.eat_kw("password")? {
            password = Some(p.text()?);
        } else {
            return p.syntax_error();
        }
        Ok(())
    })?;
    match (md5, password) {
        (false, None) => Ok(TcpAuth::None),
        (true, Some(password)) => Ok(TcpAuth::Md5(password)),
        _ => p.err("Authentication and password options should be used together"),
    }
}
fn ssh(p: &mut Parser<'_>) -> CfResult<SshConfig> {
    let (mut c, mut user) = (SshConfig::default(), None);
    p.block(|p| {
        if p.eat_kws(&["bird", "private", "key"])? {
            c.private_key = Some(p.text()?);
        } else if p.eat_kws(&["remote", "public", "key"])? {
            c.known_hosts = Some(p.text()?);
        } else if p.eat_kw("user")? {
            user = Some(p.text()?);
        } else {
            return p.syntax_error();
        }
        Ok(())
    })?;
    match user {
        Some(user) => Ok(SshConfig { user, ..c }),
        None => p.err("User must be set"),
    }
}

/// `rpki_check_config` and `rpki_postconfig`
pub fn postconfig(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult<()> {
    let is_template = cf.is_template;
    let c = cf.spec_mut::<RpkiConfig>();
    if c.min_version > c.max_version {
        return p.err(format!("Impossible min/max version for RPKI: {}/{}", c.min_version, c.max_version));
    }
    if is_template {
        return Ok(());
    }
    if c.remote.is_empty() {
        return p.err("IP address or hostname of cache server must be set");
    }
    if c.port == 0 {
        c.port = c.default_port();
    }
    let is_other_family = |s: Server| s.address().is_some_and(|a| a.is_ip4() != c.local_ip.is_ip4());
    if !c.local_ip.is_zero() && c.servers().any(is_other_family) {
        return p.err("Local address and address of cache server must be of the same family");
    }
    if cf.channels.is_empty() {
        return p.err("Channel not specified");
    }
    Ok(())
}
