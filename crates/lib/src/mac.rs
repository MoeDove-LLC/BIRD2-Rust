//! Message authentication codes (`lib/mac.[ch]` and the hash functions).

/// Authentication algorithm, numerically equal to `ALG_*`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord)]
#[repr(u8)]
pub enum MacAlg {
    Md5 = 0x01,
    Sha1 = 0x02,
    Sha224 = 0x03,
    Sha256 = 0x04,
    Sha384 = 0x05,
    Sha512 = 0x06,
    Blake2s128 = 0x07,
    Blake2s256 = 0x08,
    Blake2b256 = 0x09,
    Blake2b512 = 0x0a,
    /// Known only to the kernel, for TCP-AO.
    CmacAes128Ao = 0x0b,
    HmacMd5 = 0x11,
    HmacSha1 = 0x12,
    HmacSha224 = 0x13,
    HmacSha256 = 0x14,
    HmacSha384 = 0x15,
    HmacSha512 = 0x16,
}

/// Padding constant shared by several IETF protocols.
pub const HMAC_MAGIC: u32 = 0x878F_E1F3;
pub const MAX_HASH_SIZE: usize = 64;

impl MacAlg {
    /// Human readable name (`mac_type_name`).
    pub fn name(self) -> &'static str {
        todo!()
    }
    /// Length of the authentication code in octets.
    pub fn length(self) -> usize {
        todo!()
    }
    /// Allowed key lengths, `(0, usize::MAX)` when unrestricted.
    pub fn key_length_limits(self) -> (usize, usize) {
        todo!()
    }
    /// Whether this is an HMAC construction (`alg >= ALG_HMAC`).
    pub fn is_hmac(self) -> bool {
        self as u8 >= 0x10
    }
}

/// Compute the code of the concatenation of `parts` (`mac_fill`).
///
/// The "keyed" non-HMAC variants (`Md5`..`Sha512`) hash just the data, the
/// caller appends the key as the respective protocol demands, as in the C code.
pub fn mac_compute(alg: MacAlg, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let _ = (alg, key, parts);
    todo!()
}

/// Constant time comparison of the computed code with `mac`.
pub fn mac_verify(alg: MacAlg, key: &[u8], parts: &[&[u8]], mac: &[u8]) -> bool {
    let _ = (alg, key, parts, mac);
    todo!()
}

/// Plain MD5 digest.
pub fn md5(parts: &[&[u8]]) -> [u8; 16] {
    let _ = parts;
    todo!()
}
