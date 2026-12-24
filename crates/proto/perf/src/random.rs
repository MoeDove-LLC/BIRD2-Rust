//! Random networks, the same in every measurement.

use bird_core::lib::ip::AddrClass;
use bird_core::lib::{Ip4, Ip6, IpAddr, NetAddr, Scope};

/// Generator SplitMix64 with a fixed seed.
#[derive(Default)]
pub struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn next_u128(&mut self) -> u128 {
        u128::from(self.next()) << 64 | u128::from(self.next())
    }

    /// Address from a network (`random_gw`).
    pub fn address(&mut self, n: &NetAddr) -> IpAddr {
        match n.prefix() {
            p if p.is_ip4() => {
                let mask = Ip4::mkmask(n.pxlen()).0;
                Ip4(p.to_ip4().0 & mask | self.next() as u32 & !mask).into()
            }
            p => {
                let mask = Ip6::mkmask(n.pxlen()).to_u128();
                Ip6::from_u128(p.to_ip6().to_u128() & mask | self.next_u128() & !mask).into()
            }
        }
    }

    /// Length of a prefix up to `max`. Every length is twice more probable than
    /// the previous one, as in the real Internet.
    fn pxlen(&mut self, max: u8) -> u8 {
        const LENGTHS: u8 = 20;
        let x = self.next() & ((1 << LENGTHS) - 1) | 1;
        max - LENGTHS + 1 + x.ilog2() as u8
    }
    /// `random_net_ip4`
    pub fn net_ip4(&mut self) -> NetAddr {
        loop {
            let pxlen = self.pxlen(24);
            let n = NetAddr::ip4(Ip4(self.next() as u32).and(Ip4::mkmask(pxlen)), pxlen);
            if matches!(n.classify(), Some((AddrClass::Host, s)) if s > Scope::Link) {
                return n;
            }
        }
    }
    /// Global unicast network
    pub fn net_ip6(&mut self) -> NetAddr {
        let pxlen = self.pxlen(48);
        let p = Ip6::from_u128(self.next_u128() >> 3 | 1 << 125);
        NetAddr::ip6(p.and(Ip6::mkmask(pxlen)), pxlen)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn networks() {
        let mut r = Random::default();
        let mut lengths = [0; 129];
        for _ in 0..10000 {
            for (n, range) in [(r.net_ip4(), 5..=24), (r.net_ip6(), 29..=48)] {
                assert!(n.validate() && range.contains(&n.pxlen()), "{n}");
                assert!(matches!(n.classify(), Some((AddrClass::Host, s)) if s > Scope::Link), "{n}");
                lengths[usize::from(n.pxlen())] += 1;
            }
        }
        assert!(lengths[24] > 4000 && lengths[48] > 4000 && lengths[23] < 3500);
    }

    #[test]
    fn next_hops() {
        let mut r = Random::default();
        for text in ["10.1.0.0", "2001:db8::"] {
            let n = NetAddr::from_ipa(IpAddr::parse(text).unwrap(), 16);
            let (a, b) = (r.address(&n), r.address(&n));
            assert!(n.contains(a) && n.contains(b) && a != b);
        }
    }
}
