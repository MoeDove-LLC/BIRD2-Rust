//! Internet checksum (`lib/checksum.c`) and the Fletcher-16 checksum of OSPF
//! LSAs (`lib/fletcher16.h`).

/// One's complement sum of 16-bit words, complemented. An odd trailing octet
/// is padded by zero.
pub fn ipsum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0u64;
    for p in parts {
        for w in p.chunks(2) {
            sum += u16::from_be_bytes([w[0], *w.get(1).unwrap_or(&0)]) as u64;
        }
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Whether data including their checksum field are intact.
pub fn ipsum_verify(parts: &[&[u8]]) -> bool {
    ipsum(parts) == 0
}

fn fletcher_sums(data: impl Iterator<Item = u8>) -> (i32, i32) {
    data.fold((0, 0), |(c0, c1), b| {
        let c0 = (c0 + b as i32) % 255;
        (c0, (c1 + c0) % 255)
    })
}

/// Fletcher-16 checksum of `data`, with the checksum stored at offset `at`
/// (whose current content is taken as zero).
pub fn fletcher16(data: &[u8], at: usize) -> u16 {
    let (c0, c1) =
        fletcher_sums(data.iter().enumerate().map(|(i, b)| if i == at || i == at + 1 { 0 } else { *b }));
    let rest = (data.len() - at - 1) as i32;
    let mut x = (rest * c0 - c1).rem_euclid(255);
    if x == 0 {
        x = 255;
    }
    let mut y = (510 - c0 - x).rem_euclid(255);
    if y == 0 {
        y = 255;
    }
    (x as u16) << 8 | y as u16
}

/// Whether `data`, including their Fletcher-16 checksum, are intact.
pub fn fletcher16_verify(data: &[u8]) -> bool {
    fletcher_sums(data.iter().copied()) == (0, 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_checksum() {
        let h = [0x45, 0, 0, 0x73, 0, 0, 0x40, 0, 0x40, 0x11, 0, 0, 0xc0, 0xa8, 0, 1, 0xc0, 0xa8, 0, 0xc7];
        assert_eq!(ipsum(&[&h]), 0xb861);
        let mut h2 = h;
        h2[10..12].copy_from_slice(&0xb861u16.to_be_bytes());
        assert!(ipsum_verify(&[&h2]));
    }

    #[test]
    fn ip_checksum_in_parts() {
        let d: Vec<u8> = (0..4000u32).flat_map(|i| i.wrapping_mul(0x9e37_79b9).to_be_bytes()).collect();
        let (a, b) = d.split_at(8000);
        assert_eq!(ipsum(&[a, b]), ipsum(&[&d]));
        let sum = ipsum(&[&d]).to_be_bytes();
        assert!(ipsum_verify(&[&d, &sum]));
        assert!(!ipsum_verify(&[&d, &[sum[0], sum[1] ^ 1]]));
        // Zeros only are not a valid sum, the complement would be 0xffff.
        assert!(!ipsum_verify(&[&[0; 20]]));
    }

    /// `lib/fletcher16_test.c`: the checksum follows directly after the data.
    #[test]
    fn fletcher_vectors() {
        fn straightforward(data: &[u8]) -> u16 {
            let (mut a, mut b) = (0u16, 0u16);
            for d in data {
                a = (a + *d as u16) % 255;
                b = (b + a) % 255;
            }
            b = (b + 2 * a) % 255;
            let nonzero = |v: u16| if v == 0 { 255 } else { v };
            nonzero((255 + a - b) % 255) << 8 | nonzero((510 - 2 * a + b) % 255)
        }
        for s in [
            "\x01\x02",
            "",
            "a",
            "abcd",
            "message digest",
            "abcdefghijklmnopqrstuvwxyz",
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
        ] {
            let mut d = s.as_bytes().to_vec();
            d.extend([0, 0]);
            assert_eq!(fletcher16(&d, s.len()), straightforward(s.as_bytes()), "{s}");
        }
    }

    #[test]
    fn fletcher_roundtrip() {
        for len in [20usize, 21, 255, 256, 1000] {
            let mut d: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
            let c = fletcher16(&d, 14);
            d[14..16].copy_from_slice(&c.to_be_bytes());
            assert!(fletcher16_verify(&d), "{len}");
            d[3] ^= 1;
            assert!(!fletcher16_verify(&d), "{len}");
        }
    }
}
