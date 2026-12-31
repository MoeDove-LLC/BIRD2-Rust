//! Extended community MAC mobility (RFC 7432 7.7).

use bird_core::sets;
use std::cmp::Ordering;

/// Type and subtype of the community.
const EC_MAC_MOBILITY: u64 = 0x0600;
const FLAG_STATIC: u64 = 1;

/// How sure the location of an address is.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct Mobility {
    /// The address was configured and does not move.
    pub is_static: bool,
    /// Grows with each move. After the last number, it goes on from zero.
    pub seq: u32,
}

impl Mobility {
    /// From extended communities of a route.
    pub fn new(communities: &[u8]) -> Mobility {
        let list = sets::iter::<u64>(communities).filter(|ec| ec >> 48 == EC_MAC_MOBILITY);
        let one = |ec: u64| Mobility { is_static: ec >> 40 & FLAG_STATIC != 0, seq: ec as u32 };
        list.map(one).reduce(Mobility::better).unwrap_or_default()
    }
    /// The better one is greater: a static address, or a later number. A number is later when it is
    /// less than half of the range ahead (RFC 7432 15 wants that they may go round). This is not an
    /// order for sorting, so there is no `Ord`.
    pub fn compare(self, o: Mobility) -> Ordering {
        const HALF: u32 = 1 << 31;
        let by_number = match self.seq.wrapping_sub(o.seq) {
            0 => Ordering::Equal,
            HALF => self.seq.cmp(&o.seq),
            1..HALF => Ordering::Greater,
            _ => Ordering::Less,
        };
        self.is_static.cmp(&o.is_static).then(by_number)
    }
    pub fn better(self, o: Mobility) -> Mobility {
        if o.compare(self).is_gt() {
            o
        } else {
            self
        }
    }
    /// Number for an address which has moved here from a router with this one.
    pub fn next_seq(self) -> u32 {
        self.seq.wrapping_add(1)
    }
    /// There is no community for an address which has never moved.
    pub fn community(self) -> Option<u64> {
        let flags = if self.is_static { FLAG_STATIC } else { 0 };
        (self != Mobility::default()).then_some(EC_MAC_MOBILITY << 48 | flags << 40 | u64::from(self.seq))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bird_core::sets::{ec_as2, EcKind};

    #[test]
    fn order() {
        let of = |seq| Mobility { is_static: false, seq };
        let max = u32::MAX;
        for (a, b) in [(1, 0), (max, max - 1), (0, max), (5, max - 5), (1 << 31, 1), (1 << 31, 0)] {
            assert!(of(a).compare(of(b)).is_gt() && of(b).compare(of(a)).is_lt(), "{a} {b}");
            assert_eq!((of(a).better(of(b)), of(b).better(of(a))), (of(a), of(a)));
            assert_eq!(of(a).compare(of(a)), Ordering::Equal);
            let fixed = Mobility { is_static: true, seq: b };
            assert!(fixed.compare(of(a)).is_gt());
        }
        assert!([0, 1 << 31, max].iter().all(|n| of(of(*n).next_seq()).compare(of(*n)).is_gt()));
    }

    #[test]
    fn communities() {
        let target = ec_as2(EcKind::Rt, 1, 5);
        let of = |list: &[u64]| Mobility::new(&sets::from_iter(list.iter().copied()));
        assert_eq!(of(&[target]), Mobility::default());
        assert_eq!(of(&[target, 0x0600_0000_0000_0007]), Mobility { is_static: false, seq: 7 });
        assert_eq!(of(&[0x0600_0000_0000_0007, 0x0600_0100_0000_0000]), Mobility { is_static: true, seq: 0 });
        assert_eq!(Mobility::default().community(), None);
        for m in [Mobility { is_static: true, seq: 0 }, Mobility { is_static: false, seq: u32::MAX }] {
            assert_eq!(of(&[m.community().unwrap()]), m);
        }
    }
}
