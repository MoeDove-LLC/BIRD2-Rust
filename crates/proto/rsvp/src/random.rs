//! Numbers which need not be secret, but should differ between routers and restarts.

use bird_lib::Btime;

/// The generator SplitMix64.
pub struct Random(u64);
impl Random {
    pub fn new(seed: u64) -> Random {
        Random(seed)
    }
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    /// Between a half and three halves of the time (RFC 2205 3.7).
    pub fn around(&mut self, t: Btime) -> Btime {
        let part = (self.next() >> 54) as i64;
        t / 2 + Btime((i128::from(t.0) * i128::from(part) / 1024) as i64)
    }
}
