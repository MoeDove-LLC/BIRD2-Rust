//! Configuration of the RPKI protocol and its grammar.

use crate::packet::{Intervals, MAX_VERSION};
use bird_core::conf::{TcpAuth, TcpAuthOptions};
use bird_core::prelude::*;

pub const TCP_PORT: u16 = 323;
pub const SSH_PORT: u16 = 22;
pub const TLS_PORT: u16 = 324;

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
    /// `None` for the default one, see [`RpkiConfig::transport`].
    transport: Option<Transport>,
    own: Own,
}

#[derive(Clone)]
pub struct Backup {
    host: Rc<str>,
    /// `None` for the port of the main server.
    port: Option<u16>,
}

/// One of cache servers.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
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
    Tls(TlsConfig),
}
impl Transport {
    /// What is different in the other one, `None` for nothing.
    pub fn change(&self, other: &Transport) -> Option<&'static str> {
        if self == other {
            return None;
        }
        Some(match (self, other) {
            (Transport::Tcp(TcpAuth::Md5(_)), Transport::Tcp(TcpAuth::Md5(_))) => "MD5 password",
            (Transport::Tcp(TcpAuth::Ao(_)), Transport::Tcp(TcpAuth::Ao(_))) => "AO keys",
            (Transport::Tcp(_), Transport::Tcp(_)) => "Authentication type",
            (Transport::Ssh(_), Transport::Ssh(_)) => "Settings of SSH transport configuration",
            (Transport::Tls(_), Transport::Tls(_)) => "Settings of TLS transport configuration",
            _ => "Transport type",
        })
    }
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

/// Files are in the format PEM.
#[derive(Clone, PartialEq, Default)]
pub struct TlsConfig {
    /// Path of certificates of trusted authorities.
    pub ca: Rc<str>,
    /// Path of the certificate of the router, always together with the key.
    pub certificate: Option<Rc<str>>,
    pub private_key: Option<Rc<str>>,
    /// Name in the certificate of the server when it is not the one it is found by.
    pub server_name: Option<Rc<str>>,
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
    pub fn transport(&self) -> &Transport {
        const DEFAULT: &Transport = &Transport::Tcp(TcpAuth::None);
        self.transport.as_ref().unwrap_or(DEFAULT)
    }
    pub fn default_port(&self) -> u16 {
        match self.transport() {
            Transport::Ssh(_) => SSH_PORT,
            Transport::Tls(_) => TLS_PORT,
            Transport::Tcp(_) => TCP_PORT,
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
    match p.one_of(&["tcp", "ssh", "tls"])? {
        Some(0) => {
            check_transport(p, is_repeated)?;
            tcp(p).map(Transport::Tcp)
        }
        Some(1) if !cfg!(feature = "ssh") => p.err("This build doesn't support SSH"),
        Some(1) => {
            check_transport(p, is_repeated)?;
            ssh(p).map(Transport::Ssh)
        }
        Some(_) if !cfg!(feature = "tls") => p.err("This build doesn't support TLS"),
        Some(_) => {
            check_transport(p, is_repeated)?;
            tls(p).map(Transport::Tls)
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
    let mut auth = TcpAuthOptions::default();
    p.opt_block(|p| if auth.item(p)? { Ok(()) } else { p.syntax_error() })?;
    auth.finish(p)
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

fn tls(p: &mut Parser<'_>) -> CfResult<TlsConfig> {
    let mut c = TlsConfig::default();
    p.block(|p| {
        if p.eat_kws(&["ca", "certificate"])? {
            c.ca = p.text()?;
        } else if p.eat_kw("certificate")? {
            c.certificate = Some(p.text()?);
        } else if p.eat_kws(&["private", "key"])? {
            c.private_key = Some(p.text()?);
        } else if p.eat_kws(&["server", "name"])? {
            c.server_name = Some(p.text()?);
        } else {
            return p.syntax_error();
        }
        Ok(())
    })?;
    if c.ca.is_empty() {
        return p.err("CA certificate must be set");
    }
    if c.certificate.is_some() != c.private_key.is_some() {
        return p.err("Certificate and private key options should be used together");
    }
    Ok(c)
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
        p.warn("Local address and address of cache server are not of the same family");
    }
    if cf.channels.is_empty() {
        return p.err("Channel not specified");
    }
    Ok(())
}
