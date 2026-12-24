//! Extended community MAC mobility (RFC 7432 7.7).

use bird_core::sets;

/// Type and subtype of the community.
const EC_MAC_MOBILITY: u64 = 0x0600;
const FLAG_STATIC: u64 = 1;

/// How sure the location of an address is. A greater value is better.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Debug)]
pub struct Mobility {
    /// The address was configured and does not move.
    pub is_static: bool,
    /// Grows with each move.
    pub seq: u32,
}

impl Mobility {
    /// From extended communities of a route.
    pub fn new(communities: &[u8]) -> Mobility {
        let list = sets::iter::<u64>(communities).filter(|ec| ec >> 48 == EC_MAC_MOBILITY);
        let one = |ec: u64| Mobility { is_static: ec >> 40 & FLAG_STATIC != 0, seq: ec as u32 };
        list.map(one).max().unwrap_or_default()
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
