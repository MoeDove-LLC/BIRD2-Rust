//! Internet checksum (`lib/checksum.c`) and the Fletcher-16 checksum of OSPF
//! LSAs (`lib/fletcher16.h`).

/// One's complement sum of 16-bit words, complemented. An odd trailing octet
/// of a part is padded by zero.
pub fn ipsum(parts: &[&[u8]]) -> u16 {
    let mut sum = 0u128;
    for p in parts {
        // The sum of larger words has the same remainder after division by 0xffff, and it
        // does not depend on the order of octets (RFC 1071).
        let (words, rest) = p.as_chunks::<8>();
        for w in words {
            sum += u64::from_ne_bytes(*w) as u128;
        }
        let mut last = [0; 8];
        last[..rest.len()].copy_from_slice(rest);
        sum += u64::from_ne_bytes(last) as u128;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::from_be(sum as u16)
}

/// Whether data including their checksum field are intact.
pub fn ipsum_verify(parts: &[&[u8]]) -> bool {
    ipsum(parts) == 0
}

/// Both sums of all octets modulo 255.
/// Sum of octets, and their sum with weights from 8 to 1. They are computed in four
/// parts of a word at once. The highest part of a product is the sum of products of
/// parts, and no part overflows.
fn sums_of_8(g: [u8; 8]) -> (u32, u32) {
    let parts = |w: u64| w & 0x00ff_00ff_00ff_00ff;
    let highest = |w: u64| (w >> 48) as u32;
    let w = u64::from_le_bytes(g);
    let (even, odd) = (parts(w), parts(w >> 8));
    let sum = highest((even + odd).wrapping_mul(0x0001_0001_0001_0001));
    let weighted = even.wrapping_mul(0x0008_0006_0004_0002) + odd.wrapping_mul(0x0007_0005_0003_0001);
    (sum, highest(weighted))
}
fn fletcher_sums(parts: &[&[u8]]) -> (u32, u32) {
    let (mut c0, mut c1) = (0u32, 0u32);
    // The second sum of that many octets fits into 32 bits.
    for p in parts {
        for block in p.chunks(4096) {
            let (groups, rest) = block.as_chunks::<8>();
            for g in groups {
                let (sum, weighted) = sums_of_8(*g);
                c1 += 8 * c0 + weighted;
                c0 += sum;
            }
            for b in rest {
                c0 += *b as u32;
                c1 += c0;
            }
            c0 %= 255;
            c1 %= 255;
        }
    }
    (c0, c1)
}

/// Fletcher-16 checksum of data to be stored at offset `at`, where they contain
/// two zeros now.
pub fn fletcher16(parts: &[&[u8]], at: usize) -> u16 {
    let (c0, c1) = fletcher_sums(parts);
    let len: usize = parts.iter().map(|p| p.len()).sum();
    let rest = len.saturating_sub(at + 1) as u64 % 255;
    let nonzero = |v: u32| if v == 0 { 255 } else { v };
    let x = nonzero((rest as u32 * c0 + 255 - c1) % 255);
    let y = nonzero((510 - c0 + 255 - x) % 255);
    (x << 8 | y) as u16
}

/// Whether data, including their Fletcher-16 checksum, are intact.
pub fn fletcher16_verify(parts: &[&[u8]]) -> bool {
    fletcher_sums(parts) == (0, 0)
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
        // Any even split is possible, an odd end is padded.
        assert_eq!(ipsum(&[&d[..6], &d[6..]]), ipsum(&[&d]));
        assert_eq!(ipsum(&[&d[..7]]), ipsum(&[&d[..6], &[d[6], 0]]));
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
            assert_eq!(fletcher16(&[&d], s.len()), straightforward(s.as_bytes()), "{s}");
        }
    }

    #[test]
    fn groups_of_octets() {
        for g in [[255; 8], [1, 2, 3, 4, 5, 6, 7, 8], [255, 0, 0, 0, 0, 0, 0, 0], [0, 9, 0, 0, 0, 0, 0, 255]] {
            let expected = g.iter().zip(1u32..).fold((0, 0), |(a, b), (x, i)| (a + *x as u32, b + (9 - i) * *x as u32));
            assert_eq!(sums_of_8(g), expected);
        }
    }

    #[test]
    fn fletcher_roundtrip() {
        for len in [20usize, 21, 255, 256, 1000, 4097, 65_535] {
            // The highest octets are the worst case for overflows.
            for octet in [|i| (i * 7 + 3) as u8, |_| 255] {
                let mut d: Vec<u8> = (0..len).map(octet).collect();
                d[14..16].fill(0);
                let c = fletcher16(&[&d], 14);
                assert_eq!(fletcher16(&[&d[..18], &d[18..]], 14), c, "{len}");
                d[14..16].copy_from_slice(&c.to_be_bytes());
                assert!(fletcher16_verify(&[&d]) && fletcher16_verify(&[&d[..3], &d[3..]]), "{len}");
                d[3] ^= 1;
                assert!(!fletcher16_verify(&[&d]), "{len}");
            }
        }
    }
}
