//! Messages of netlink with any contents. Those of the kernel are not going to be like that,
//! but new versions add attributes and longer structures, and a panic would end the daemon.

use bird_sys::netlink::route::RouteOp;
use bird_sys::netlink::{msg::Msgs, Event, Msg, Request};

/// `RTM_*` of links, addresses, routes, neighbors and next hop objects, new and deleted ones.
const TYPES: [u16; 11] = [16, 17, 20, 21, 24, 25, 28, 29, RTM_NEWNEXTHOP, RTM_DELNEXTHOP, 99];
const RTM_NEWNEXTHOP: u16 = 104;
const RTM_DELNEXTHOP: u16 = 105;
const NHA_ID: u16 = 1;

struct Random(u64);
impl Random {
    /// xorshift64*
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        ((self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 33) as usize) % limit
    }
    fn one_of<T: Copy>(&mut self, list: &[T]) -> T {
        list[self.below(list.len())]
    }
    /// Octets which are often small numbers, limits or parts of addresses.
    fn data(&mut self, len: usize) -> Vec<u8> {
        let kind = self.below(4);
        (0..len)
            .map(|i| match kind {
                0 => self.below(256) as u8,
                1 => self.one_of(&[0, 1, 2, 4, 8, 16, 24, 32, 127, 128, 254, 255]),
                2 if i == 0 => self.below(256) as u8,
                _ => 0,
            })
            .collect()
    }
    fn attributes(&mut self, r: &mut Request, depth: usize) {
        for _ in 0..self.below(if depth == 0 { 10 } else { 5 }) {
            let (ty, len) =
                (self.below(70) as u16, self.one_of(&[0, 1, 2, 3, 4, 4, 4, 6, 6, 8, 12, 16, 16, 18, 32, 60]));
            match self.below(4) {
                0 if depth < 3 => {
                    _ = r.nest(ty | self.one_of(&[0, 0x8000]), |r| self.attributes(r, depth + 1))
                }
                1 => _ = r.attr_str(ty, self.one_of(&["", "eth0", "vxlan", "bridge", "vrf", "\u{e9}\n"])),
                2 => _ = r.attr_mpls(ty, &[16, 1 << 19][..self.below(3)]),
                _ => _ = r.attr(ty, &self.data(len)),
            }
        }
    }
    /// Attributes without which a message of the type is refused at once.
    fn needed_attributes(&mut self, r: &mut Request, ty: u16) {
        match ty {
            libc::RTM_NEWLINK | libc::RTM_DELLINK => {
                r.attr_str(libc::IFLA_IFNAME, "eth0").attr_u32(libc::IFLA_MTU, 1500);
                if self.below(2) == 0 {
                    r.attr_u32(libc::IFLA_MASTER, 5);
                }
            }
            libc::RTM_NEWNEIGH | libc::RTM_DELNEIGH => _ = r.attr(libc::NDA_LLADDR, &[2, 0, 0, 0, 0, 1]),
            RTM_NEWNEXTHOP | RTM_DELNEXTHOP => _ = r.attr_u32(NHA_ID, 7),
            _ => {}
        }
    }
    fn message(&mut self) -> Vec<u8> {
        // Structures have from 8 to 16 octets and begin with the family.
        let size = self.one_of(&[8, 8, 12, 12, 12, 16, 16, 4, 0]);
        let mut fixed = self.data(size);
        if let Some(family) = fixed.first_mut().filter(|_| self.below(8) > 0) {
            *family = self.one_of(&[0, 2, 2, 7, 7, 10, 10, 28]);
        }
        let ty = self.one_of(&TYPES);
        let mut r = Request::new(ty, 0, &fixed);
        if self.below(2) == 0 {
            self.needed_attributes(&mut r, ty);
        }
        self.attributes(&mut r, 0);
        let mut data = r.finish(1).unwrap().to_vec();
        for _ in 0..self.one_of(&[0, 0, 1, 2, 5]) {
            let pos = 16 + self.below(data.len() - 15);
            match self.below(3) {
                0 if data.len() > 17 => data.truncate(pos),
                _ => {
                    if let Some(x) = data.get_mut(pos) {
                        *x = self.one_of(&[0, 1, 3, 4, 5, 8, 0x40, 0x80, 0xff])
                    }
                }
            }
        }
        data
    }
}

fn run(seed: u64, count: usize) -> [usize; 7] {
    let mut rnd = Random(seed | 1);
    let mut found = [0; 7];
    for _ in 0..count {
        let data = rnd.message();
        let head = |i: usize| u16::from_ne_bytes([data[i], data[i + 1]]);
        let m = Msg { ty: head(4), flags: rnd.below(1 << 16) as u16, seq: 1, pid: 0, data: &data[16..] };
        let kind = match Event::parse(&m) {
            Ok(None) => 0,
            Ok(Some(Event::Link { .. })) => 1,
            Ok(Some(Event::Addr { .. })) => 2,
            Ok(Some(Event::Route { route, .. })) => {
                // Such a route may be compared, replaced or deleted.
                let _ = route.install_request(RouteOp::Add).finish(1);
                let _ = route.delete_request().finish(1);
                let _ = route.delete_exact_request().finish(1);
                assert!(route.is_like(&route) && route.same_dest(&route) && route.same_attrs(&route));
                let _ = route.clone().as_reported();
                3
            }
            Ok(Some(Event::Nexthop { .. })) => 4,
            Ok(Some(Event::Fdb { .. } | Event::Vlans { .. })) => 5,
            Err(_) => 6,
        };
        found[kind] += 1;
        // More messages in one datagram
        let end = rnd.below(data.len() + 1);
        let more = [&data[..], &data[..end]].concat();
        assert!(Msgs::new(&more).count() <= more.len() / 16);
    }
    found
}

/// `BIRD_FUZZ` is the number of messages for long runs, `BIRD_FUZZ_SEED` changes them.
#[test]
fn damaged_messages() {
    let number = |name, default| std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default);
    let found = run(number("BIRD_FUZZ_SEED", 1) as u64, number("BIRD_FUZZ", 100_000));
    assert!(found.iter().all(|n| *n > 100), "not everything was tested: {found:?}");
}
