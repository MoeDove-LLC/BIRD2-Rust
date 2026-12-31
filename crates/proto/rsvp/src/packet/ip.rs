//! IP headers. Path, PathTear and ResvConf go to an address behind the next hop, which has to look at them
//! nevertheless (RFC 2205 3.3), so they have the option router alert (RFC 2113). Path has the address of the
//! ingress as its source (RFC 2205 3.1.3).

use super::IP_PROTOCOL;
use bird_lib::bytes::{put_u16, PutBytes};
use bird_lib::checksum::ipsum;
use bird_lib::Ip4;

/// The header without its option.
const HEADER: usize = 20;
/// "Router shall examine packet". Its first bit says that all fragments have it.
const ROUTER_ALERT: [u8; 4] = [0x94, 4, 0, 0];
/// Precedence of control messages between routers (RFC 791).
const INTERNETWORK_CONTROL: u8 = 0xc0;
const MORE_FRAGMENTS: u16 = 0x2000;

/// A message in one packet, or in several ones when it does not fit into the MTU. `id` should be another one
/// for each message. `has_alert` when all routers on the way have to look at it.
pub fn ip_packets(
    source: Ip4,
    destination: Ip4,
    ttl: u8,
    id: u16,
    message: &[u8],
    mtu: usize,
    has_alert: bool,
) -> Vec<Vec<u8>> {
    let option: &[u8] = if has_alert { &ROUTER_ALERT } else { &[] };
    let header = HEADER + option.len();
    // Offsets count in units of 8 octets.
    let space = (mtu.saturating_sub(header) & !7).max(8);
    let parts: Vec<&[u8]> =
        if message.len() + header <= mtu { vec![message] } else { message.chunks(space).collect() };
    let last = parts.len() - 1;
    let packet = |(i, part): (usize, &&[u8])| {
        let mut p = Vec::with_capacity(header + part.len());
        p.put(&[0x40 | (header / 4) as u8, INTERNETWORK_CONTROL]);
        p.p16((header + part.len()) as u16);
        p.p16(id);
        p.p16((i * space / 8) as u16 | if i < last { MORE_FRAGMENTS } else { 0 });
        p.put(&[ttl, IP_PROTOCOL, 0, 0]);
        p.p_ip4(source);
        p.p_ip4(destination);
        p.put(option);
        let sum = ipsum(&[&p]);
        put_u16(&mut p[10..], sum);
        p.put(part);
        p
    };
    parts.iter().enumerate().map(packet).collect()
}
