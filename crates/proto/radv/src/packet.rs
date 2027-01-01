//! Format of ICMPv6 messages used for router discovery: RFC 4861 (router
//! solicitations and advertisements), RFC 4191 (routes) and RFC 8106 (DNS).

use crate::config::{Lifetime, Preference, PrefixFlags};
use bird_core::prelude::*;

pub const ICMPV6_PROTO: u8 = 58;
pub const ICMPV6_RS: u8 = 133;
pub const ICMPV6_RA: u8 = 134;

const RS_LEN: usize = 8;
const RA_LEN: usize = 16;

const FLAG_MANAGED: u8 = 0x80;
const FLAG_OTHER_CFG: u8 = 0x40;

const OPT_SOURCE_LLADDR: u8 = 1;
const OPT_PREFIX: u8 = 3;
const OPT_MTU: u8 = 5;
pub const OPT_ROUTE: u8 = 24;
const OPT_RDNSS: u8 = 25;
const OPT_DNSSL: u8 = 31;

const PREFIX_ONLINK: u8 = 0x80;
const PREFIX_AUTONOMOUS: u8 = 0x40;
const PREFIX_PD_PREFERRED: u8 = 0x10;

/// The length of an option is given in units of 8 octets by a single octet.
const MAX_OPTION_LEN: usize = 255 * 8;
/// Longest data of a custom option, without the type and the length.
pub const MAX_CUSTOM_LEN: usize = MAX_OPTION_LEN - 2;

/// Every link has at least this MTU.
const MIN_MTU: usize = 1280;
/// Longer packets would need the option for jumbograms.
const MAX_MTU: usize = 65535;
const IP6_HEADER_LEN: usize = 40;

/// Read the payload of a configured Route Information Option (RFC 4191
/// section 2.3). Custom options may omit trailing padding. The sender must
/// clear reserved bits and cannot encode a reserved preference.
pub fn route_option(data: &[u8]) -> Option<(NetAddr, Preference, u32)> {
    let (&[len, flags, a, b, c, d], prefix) = data.split_first_chunk::<6>()?;
    let preference = Preference::from_attr(flags.into())?;
    if prefix.len() > 16 || prefix.len() < usize::from(len).div_ceil(8) {
        return None;
    }
    let mut octets = [0; 16];
    octets[..prefix.len()].copy_from_slice(prefix);
    let net = NetAddr::ip6(Ip6::from_bytes(octets), len);
    net.validate().then_some((net, preference, u32::from_be_bytes([a, b, c, d])))
}

/// Fixed part of an advertisement.
pub struct Header {
    pub hop_limit: u8,
    pub managed: bool,
    pub other_config: bool,
    pub preference: Preference,
    /// Lifetime of the router.
    pub lifetime: u16,
    pub reachable_time: u32,
    pub retrans_timer: u32,
}

impl Header {
    fn build(&self) -> [u8; RA_LEN] {
        let mut p = [0; RA_LEN];
        p[0] = ICMPV6_RA;
        // The checksum is up to the kernel.
        p[4] = self.hop_limit;
        p[5] =
            if self.managed { FLAG_MANAGED } else { 0 } | if self.other_config { FLAG_OTHER_CFG } else { 0 };
        // The preference has to be zero in this case (RFC 4191 2.2).
        if self.lifetime > 0 {
            p[5] |= self.preference as u8;
        }
        p[6..8].copy_from_slice(&self.lifetime.to_be_bytes());
        p[8..12].copy_from_slice(&self.reachable_time.to_be_bytes());
        p[12..].copy_from_slice(&self.retrans_timer.to_be_bytes());
        p
    }
}

/// Advertisement which consists of several packets when options do not fit into
/// one (RFC 4861 6.2.3). All of them have the same header.
pub struct Advertisement {
    /// Header and optional default RIO repeated in each independent packet.
    common_len: usize,
    max_len: usize,
    max_packets: usize,
    /// Shortest positive lifetime of information sent only once per rotation.
    pub shortest: u32,
    packets: Vec<Vec<u8>>,
}

/// The option was left out.
#[derive(Debug, PartialEq)]
pub struct TooMuch;

impl Advertisement {
    pub fn new(header: &Header, mtu: usize, max_packets: usize) -> Advertisement {
        let header = header.build();
        let max_len = mtu.clamp(MIN_MTU, MAX_MTU) - IP6_HEADER_LEN;
        Advertisement {
            common_len: RA_LEN,
            max_len,
            max_packets,
            shortest: u32::MAX,
            packets: vec![header.to_vec()],
        }
    }
    /// A Type C host applies the header, then the default RIO, for every
    /// packet it receives (RFC 4191 section 3.1). Reserve both before splitting.
    pub fn default_route(&mut self, preference: Preference, lifetime: u32) -> Result<(), TooMuch> {
        debug_assert_eq!(self.packets[0].len(), RA_LEN);
        self.route(&NetAddr::ip6(Ip6::default(), 0), preference, lifetime)?;
        self.common_len = self.packets[0].len();
        Ok(())
    }
    pub fn current_packet(&self) -> usize {
        self.packets.len() - 1
    }
    pub fn into_packets(self) -> Vec<Vec<u8>> {
        self.packets
    }
    /// Longest option which fits.
    fn max_option(&self) -> usize {
        ((self.max_len - self.common_len) & !7).min(MAX_OPTION_LEN)
    }
    /// Append an option, padded to a multiple of 8 octets.
    fn option(&mut self, ty: u8, data: &[&[u8]]) -> Result<(), TooMuch> {
        let len = (2 + data.iter().map(|d| d.len()).sum::<usize>()).next_multiple_of(8);
        if len > self.max_option() {
            return Err(TooMuch);
        }
        let used = self.packets.last().map_or(self.max_len, |p| p.len());
        if used + len > self.max_len {
            if self.packets.len() >= self.max_packets {
                return Err(TooMuch);
            }
            self.packets.push(self.packets[0][..self.common_len].to_vec());
        }
        let Some(p) = self.packets.last_mut() else { return Err(TooMuch) };
        let end = p.len() + len;
        p.extend_from_slice(&[ty, (len / 8) as u8]);
        data.iter().for_each(|d| p.extend_from_slice(d));
        p.resize(end, 0);
        Ok(())
    }

    fn note_lifetime(&mut self, secs: u32) {
        if secs > 0 {
            self.shortest = self.shortest.min(secs);
        }
    }
    pub fn mtu(&mut self, mtu: u32) -> Result<(), TooMuch> {
        self.option(OPT_MTU, &[&[0; 2], &mtu.to_be_bytes()])
    }
    pub fn prefix(
        &mut self,
        n: &NetAddr,
        flags: PrefixFlags,
        valid: u32,
        preferred: u32,
    ) -> Result<(), TooMuch> {
        self.note_lifetime(valid);
        self.note_lifetime(preferred);
        let flag = |on, bit| if on { bit } else { 0 };
        let flags = flag(flags.onlink, PREFIX_ONLINK)
            | flag(flags.autonomous, PREFIX_AUTONOMOUS)
            | flag(flags.pd_preferred, PREFIX_PD_PREFERRED);
        let addr = n.prefix().to_ip6().octets();
        let lifetimes = [valid.to_be_bytes(), preferred.to_be_bytes()].concat();
        self.option(OPT_PREFIX, &[&[n.pxlen(), flags], &lifetimes, &[0; 4], &addr])
    }
    pub fn route(&mut self, n: &NetAddr, preference: Preference, lifetime: u32) -> Result<(), TooMuch> {
        if n.pxlen() != 0 {
            self.note_lifetime(lifetime);
        }
        // Only a necessary part of the address is present.
        let len = (n.pxlen() as usize).div_ceil(64) * 8;
        let addr = n.prefix().to_ip6().octets();
        self.option(OPT_ROUTE, &[&[n.pxlen(), preference as u8], &lifetime.to_be_bytes(), &addr[..len]])
    }
    pub fn rdnss(&mut self, lifetime: u32, servers: &[Ip6]) -> Result<(), TooMuch> {
        self.note_lifetime(lifetime);
        let addrs: Vec<_> = servers.iter().map(|s| s.octets()).collect();
        for part in addrs.chunks((self.max_option() - 8) / 16) {
            self.option(OPT_RDNSS, &[&[0; 2], &lifetime.to_be_bytes(), &part.concat()])?;
        }
        Ok(())
    }
    /// Domains as made by [`encode_domain`].
    pub fn dnssl(&mut self, lifetime: u32, domains: &[&[u8]]) -> Result<(), TooMuch> {
        self.note_lifetime(lifetime);
        let max = self.max_option() - 8;
        let mut list = vec![];
        for d in domains {
            if !list.is_empty() && list.len() + d.len() > max {
                self.option(OPT_DNSSL, &[&[0; 2], &lifetime.to_be_bytes(), &std::mem::take(&mut list)])?;
            }
            list.extend_from_slice(d);
        }
        self.option(OPT_DNSSL, &[&[0; 2], &lifetime.to_be_bytes(), &list])
    }
    pub fn custom(&mut self, ty: u8, data: &[u8]) -> Result<(), TooMuch> {
        self.option(ty, &[data])
    }
}

/// Lifetime to be advertised; `active` tells whether the trigger is present.
pub fn advertised(l: Lifetime, active: bool) -> u32 {
    if active || !l.sensitive {
        l.secs
    } else {
        0
    }
}

/// Domain name in the format of DNS: labels with their lengths, zero at the end
/// (`radv_process_domain`). `None` when it is not valid.
pub fn encode_domain(name: &str) -> Option<Rc<[u8]>> {
    let mut out = vec![];
    for label in name.strip_suffix('.').unwrap_or(name).split('.') {
        let len = u8::try_from(label.len()).ok().filter(|n| (1..=63).contains(n))?;
        out.push(len);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    (out.len() <= 255).then(|| out.into())
}

/// Received message.
#[derive(Debug, PartialEq)]
pub enum Message {
    Solicitation,
    /// Advertisement of a router with the given lifetime.
    Advertisement {
        lifetime: u16,
    },
}

/// Reason of a refusal with the wrong value.
pub type Reject = (&'static str, u32);

/// Check and parse a message (RFC 4861 6.1). `None` for messages of other types.
/// The checksum was checked by the kernel.
pub fn parse(buf: &[u8], from: IpAddr, hop_limit: i32) -> Option<Result<Message, Reject>> {
    let min = match *buf.first()? {
        ICMPV6_RS => RS_LEN,
        ICMPV6_RA => RA_LEN,
        _ => return None,
    };
    Some(check(buf, from, hop_limit, min))
}

fn check(buf: &[u8], from: IpAddr, hop_limit: i32, min: usize) -> Result<Message, Reject> {
    // The packet came through a router.
    if hop_limit != 255 {
        return Err(("wrong hop limit", hop_limit.max(0) as u32));
    }
    let Some((head, options)) = buf.split_at_checked(min) else {
        return Err(("too short", buf.len() as u32));
    };
    if head[1] != 0 {
        return Err(("wrong code", head[1].into()));
    }
    let has_source = has_source_lladdr(options)?;
    if head[0] == ICMPV6_RS {
        if from.is_zero() && has_source {
            return Err(("source link-layer address without an address", OPT_SOURCE_LLADDR.into()));
        }
        return Ok(Message::Solicitation);
    }
    if !from.is_link_local() {
        return Err(("source is not a link-local address", 0));
    }
    Ok(Message::Advertisement { lifetime: u16::from_be_bytes([head[6], head[7]]) })
}

/// Go through options. Their lengths have to be right, contents are ignored.
fn has_source_lladdr(mut options: &[u8]) -> Result<bool, Reject> {
    let mut found = false;
    while let Some(ty) = options.first() {
        let len = options.get(1).map_or(0, |n| *n as usize * 8);
        if len == 0 || len > options.len() {
            return Err(("invalid length of an option", (*ty).into()));
        }
        found |= *ty == OPT_SOURCE_LLADDR;
        options = &options[len..];
    }
    Ok(found)
}
