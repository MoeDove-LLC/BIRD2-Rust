//! Message authentication codes (`lib/mac.[ch]` and the hash functions).

use blake2::digest::consts::{U16, U32, U64};
use blake2::digest::{Digest, FixedOutput, KeyInit, Update};
use blake2::{Blake2b, Blake2bMac, Blake2s, Blake2sMac};
use hmac::{Hmac, Mac};
use md5::Md5;
use sha1::Sha1;
use sha2::{Sha224, Sha256, Sha384, Sha512};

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
        match self {
            MacAlg::Md5 => "Keyed MD5",
            MacAlg::Sha1 => "Keyed SHA-1",
            MacAlg::Sha224 => "Keyed SHA-224",
            MacAlg::Sha256 => "Keyed SHA-256",
            MacAlg::Sha384 => "Keyed SHA-384",
            MacAlg::Sha512 => "Keyed SHA-512",
            MacAlg::Blake2s128 => "Blake2s-128",
            MacAlg::Blake2s256 => "Blake2s-256",
            MacAlg::Blake2b256 => "Blake2b-256",
            MacAlg::Blake2b512 => "Blake2b-512",
            MacAlg::CmacAes128Ao => "CMAC-AES128",
            MacAlg::HmacMd5 => "HMAC-MD5",
            MacAlg::HmacSha1 => "HMAC-SHA-1",
            MacAlg::HmacSha224 => "HMAC-SHA-224",
            MacAlg::HmacSha256 => "HMAC-SHA-256",
            MacAlg::HmacSha384 => "HMAC-SHA-384",
            MacAlg::HmacSha512 => "HMAC-SHA-512",
        }
    }
    /// Length of the authentication code in octets.
    pub fn length(self) -> usize {
        match self {
            MacAlg::Md5 | MacAlg::HmacMd5 | MacAlg::Blake2s128 | MacAlg::CmacAes128Ao => 16,
            MacAlg::Sha1 | MacAlg::HmacSha1 => 20,
            MacAlg::Sha224 | MacAlg::HmacSha224 => 28,
            MacAlg::Sha256 | MacAlg::HmacSha256 | MacAlg::Blake2s256 | MacAlg::Blake2b256 => 32,
            MacAlg::Sha384 | MacAlg::HmacSha384 => 48,
            MacAlg::Sha512 | MacAlg::HmacSha512 | MacAlg::Blake2b512 => 64,
        }
    }
    /// Allowed key lengths, `(0, usize::MAX)` when unrestricted.
    pub fn key_length_limits(self) -> (usize, usize) {
        match self {
            MacAlg::Blake2s128 | MacAlg::Blake2s256 => (0, 32),
            MacAlg::Blake2b256 | MacAlg::Blake2b512 => (0, 64),
            _ => (0, usize::MAX),
        }
    }
    /// Whether this is an HMAC construction (`alg >= ALG_HMAC`).
    pub fn is_hmac(self) -> bool {
        self as u8 >= 0x10
    }
}

fn feed<M: Update + FixedOutput>(mut ctx: M, parts: &[&[u8]]) -> Vec<u8> {
    for p in parts {
        Update::update(&mut ctx, p);
    }
    ctx.finalize_fixed().to_vec()
}

/// Keyed BLAKE2 `K`. The library pads an empty key to a block, but such a code
/// is by definition the plain hash `H`.
fn blake2<H: Digest + Update + FixedOutput, K: KeyInit + Update + FixedOutput>(
    key: &[u8],
    parts: &[&[u8]],
) -> Vec<u8> {
    match K::new_from_slice(key) {
        Ok(ctx) if !key.is_empty() => feed(ctx, parts),
        _ => feed(H::new(), parts),
    }
}

fn hmac<M: Mac + KeyInit + Update + FixedOutput>(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    match <M as KeyInit>::new_from_slice(key) {
        Ok(ctx) => feed(ctx, parts),
        Err(_) => unreachable!("HMAC takes keys of any length"),
    }
}

/// Compute the code of the concatenation of `parts` (`mac_fill`).
///
/// The "keyed" non-HMAC variants (`Md5`..`Sha512`) hash just the data, the
/// caller appends the key as the respective protocol demands, as in the C code.
/// The key must satisfy [`MacAlg::key_length_limits`], which the configuration
/// checks. The result is empty for the algorithm which only the kernel knows.
pub fn mac_compute(alg: MacAlg, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    debug_assert!(key.len() <= alg.key_length_limits().1);
    match alg {
        MacAlg::Md5 => feed(Md5::new(), parts),
        MacAlg::Sha1 => feed(Sha1::new(), parts),
        MacAlg::Sha224 => feed(Sha224::new(), parts),
        MacAlg::Sha256 => feed(Sha256::new(), parts),
        MacAlg::Sha384 => feed(Sha384::new(), parts),
        MacAlg::Sha512 => feed(Sha512::new(), parts),
        MacAlg::Blake2s128 => blake2::<Blake2s<U16>, Blake2sMac<U16>>(key, parts),
        MacAlg::Blake2s256 => blake2::<Blake2s<U32>, Blake2sMac<U32>>(key, parts),
        MacAlg::Blake2b256 => blake2::<Blake2b<U32>, Blake2bMac<U32>>(key, parts),
        MacAlg::Blake2b512 => blake2::<Blake2b<U64>, Blake2bMac<U64>>(key, parts),
        MacAlg::CmacAes128Ao => vec![],
        MacAlg::HmacMd5 => hmac::<Hmac<Md5>>(key, parts),
        MacAlg::HmacSha1 => hmac::<Hmac<Sha1>>(key, parts),
        MacAlg::HmacSha224 => hmac::<Hmac<Sha224>>(key, parts),
        MacAlg::HmacSha256 => hmac::<Hmac<Sha256>>(key, parts),
        MacAlg::HmacSha384 => hmac::<Hmac<Sha384>>(key, parts),
        MacAlg::HmacSha512 => hmac::<Hmac<Sha512>>(key, parts),
    }
}

/// Key for HMAC as RFC 4822 2.5 wants it, when it is another one than `key`: each one which is
/// longer than the code is hashed. RFC 2104 does it only when it is longer than a block of the
/// hash function.
pub fn hashed_key(alg: MacAlg, key: &[u8]) -> Option<Vec<u8>> {
    let hash = match alg {
        MacAlg::HmacMd5 => MacAlg::Md5,
        MacAlg::HmacSha1 => MacAlg::Sha1,
        MacAlg::HmacSha224 => MacAlg::Sha224,
        MacAlg::HmacSha256 => MacAlg::Sha256,
        MacAlg::HmacSha384 => MacAlg::Sha384,
        MacAlg::HmacSha512 => MacAlg::Sha512,
        _ => return None,
    };
    (key.len() > alg.length()).then(|| mac_compute(hash, b"", &[key]))
}

/// Compare the computed code with `mac` in constant time.
pub fn mac_verify(alg: MacAlg, key: &[u8], parts: &[&[u8]], mac: &[u8]) -> bool {
    let code = mac_compute(alg, key, parts);
    !code.is_empty() && secret_eq(&code, mac)
}

/// Comparison whose duration depends only on the lengths.
pub fn secret_eq(a: &[u8], b: &[u8]) -> bool {
    let diff = a.iter().zip(b).fold(0, |d, (x, y)| std::hint::black_box(d | (x ^ y)));
    a.len() == b.len() && diff == 0
}

/// Plain MD5 digest.
pub fn md5(parts: &[&[u8]]) -> [u8; 16] {
    let mut ctx = Md5::new();
    for p in parts {
        Digest::update(&mut ctx, p);
    }
    ctx.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bytes::parse_hex;
    use MacAlg::*;

    /// Vectors of `lib/mac_test.c`: algorithm, key, data and code.
    #[rustfmt::skip]
    const VECTORS: &[(MacAlg, &[u8], &[u8], &str)] = &[
        (Md5, b"", b"", "d41d8cd98f00b204e9800998ecf8427e"),
        (Md5, b"", b"a", "0cc175b9c0f1b6a831c399e269772661"),
        (Md5, b"", b"abc", "900150983cd24fb0d6963f7d28e17f72"),
        (Md5, b"", b"message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
        (Md5, b"", b"abcdefghijklmnopqrstuvwxyz", "c3fcd3d76192e4007dfb496cca67e13b"),
        (Md5, b"", b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "d174ab98d277d9f5a5611c2c9f419d9f"),
        (Md5, b"", b"12345678901234567890123456789012345678901234567890123456789012345678901234567890", "57edf4a22be3c955ac49da2e2107b67a"),
        (Sha1, b"", b"", "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
        (Sha1, b"", b"a", "86f7e437faa5a7fce15d1ddcb9eaeaea377667b8"),
        (Sha1, b"", b"abc", "a9993e364706816aba3e25717850c26c9cd0d89d"),
        (Sha1, b"", b"message digest", "c12252ceda8be8994d5fa0290a47231c1d16aae3"),
        (Sha1, b"", b"abcdefghijklmnopqrstuvwxyz", "32d10c7b8cf96570ca04ce37f2a19d84240d3a89"),
        (Sha1, b"", b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", "761c457bf73b14d27e9e9265c46f4b4dda11f940"),
        (Sha1, b"", b"12345678901234567890123456789012345678901234567890123456789012345678901234567890", "50abf5706a150990a08b2c5ea40fa0e585554732"),
        (Sha1, b"", &[0x61; 160], "6a64fcc1fb970f7339ce886601775d2efea5cd4b"),
        (Sha224, b"", b"", "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f"),
        (Sha224, b"", b"a", "abd37534c7d9a2efb9465de931cd7055ffdb8879563ae98078d6d6d5"),
        (Sha224, b"", b"abc", "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"),
        (Sha224, b"", b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "75388b16512776cc5dba5da1fd890150b0c6455cb4f58b1952522525"),
        (Sha224, b"", &[0x61; 160], "cca7dd1a332a17775d8b0429bdb45055c2d4368ebaab0c7cf385586e"),
        (Sha256, b"", b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
        (Sha256, b"", b"a", "ca978112ca1bbdcafac231b39a23dc4da786eff8147c4e72b9807785afee48bb"),
        (Sha256, b"", b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
        (Sha256, b"", b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
        (Sha256, b"", &[0x61; 160], "bf18b43b61652b5d73f41ebf3d72e5e43aebf5076f497dde31ea3de9de4998ef"),
        (Sha384, b"", b"", "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"),
        (Sha384, b"", b"a", "54a59b9f22b0b80880d8427e548b7c23abd873486e1f035dce9cd697e85175033caa88e6d57bc35efae0b5afd3145f31"),
        (Sha384, b"", b"abc", "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"),
        (Sha384, b"", b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "3391fdddfc8dc7393707a65b1b4709397cf8b1d162af05abfe8f450de5f36bc6b0455a8520bc4e6f5fe95b1fe3c8452b"),
        (Sha384, b"", &[0x61; 160], "6452928a62ca915a60f2d16ea22cc832d8ecb35443d78a3ff6986e7def9174a1dc16ce2ff65d3ed1666db98357f3c05e"),
        (Sha512, b"", b"", "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"),
        (Sha512, b"", b"a", "1f40fc92da241694750979ee6cf582f2d5d7d28e18335de05abc54d0560e0f5302860c652bf08d560252aa5e74210546f369fbbbce8c12cfc7957b2652fe9a75"),
        (Sha512, b"", b"abc", "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"),
        (Sha512, b"", b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "204a8fc6dda82f0a0ced7beb8e08a41657c16ef468b228a8279be331a703c33596fd15c13b1b07f9aa1d3bea57789ca031ad85c7a71dd70354ec631238ca3445"),
        (Sha512, b"", &[0x61; 160], "415509a1c345371acb3e27a88b3835e3b6dfebcbbab5134850596f4db64d7bb22ac42c3cd179446a80c92b8be955460eb536eac01389a7e1fdf09d1dca83922f"),
        // RFC 2202 and RFC 4231
        (HmacMd5, &[0x0b; 16], b"Hi There", "9294727a3638bb1c13f48ef8158bfc9d"),
        (HmacMd5, b"Jefe", b"what do ya want for nothing?", "750c783e6ab0b503eaa86e310a5db738"),
        (HmacMd5, &[0xaa; 16], &[0xdd; 50], "56be34521d144c88dbb8c733f0e8b3f6"),
        (HmacMd5, &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19], &[0xcd; 50], "697eaf0aca3a3aea3a75164746ffaa79"),
        (HmacMd5, &[0x0c; 16], b"Test With Truncation", "56461ef2342edc00f9bab995690efd4c"),
        (HmacMd5, &[0xaa; 80], b"Test Using Larger Than Block-Size Key - Hash Key First", "6b1ab7fe4bd7bf8f0b62e6ce61b9d0cd"),
        (HmacMd5, &[0xaa; 80], b"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data", "6f630fad67cda0ee1fb1f562db3aa53e"),
        (HmacSha1, &[0x0b; 20], b"Hi There", "b617318655057264e28bc0b6fb378c8ef146be00"),
        (HmacSha1, b"Jefe", b"what do ya want for nothing?", "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"),
        (HmacSha1, &[0xaa; 20], &[0xdd; 50], "125d7342b9ac11cd91a39af48aa17b4f63f175d3"),
        (HmacSha1, &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19], &[0xcd; 50], "4c9007f4026250c6bc8414f9bf50c86c2d7235da"),
        (HmacSha1, &[0x0c; 20], b"Test With Truncation", "4c1a03424b55e07fe7f27be1d58bb9324a9a5a04"),
        (HmacSha1, &[0xaa; 80], b"Test Using Larger Than Block-Size Key - Hash Key First", "aa4ae5e15272d00e95705637ce8a3b55ed402112"),
        (HmacSha1, &[0xaa; 80], b"Test Using Larger Than Block-Size Key and Larger Than One Block-Size Data", "e8e99d0f45237d786d6bbaa7965c7808bbff1a91"),
        (HmacSha1, &[0x61; 64], b"Test Using key 64 bytes sized", "a55d4fb80962a6b3d2e720705314bee417d68cf6"),
        (HmacSha224, &[0x0b; 20], b"Hi There", "896fb1128abbdf196832107cd49df33f47b4b1169912ba4f53684b22"),
        (HmacSha224, b"Jefe", b"what do ya want for nothing?", "a30e01098bc6dbbf45690f3a7e9e6d0f8bbea2a39e6148008fd05e44"),
        (HmacSha224, &[0xaa; 20], &[0xdd; 50], "7fb3cb3588c6c1f6ffa9694d7d6ad2649365b0c1f65d69d1ec8333ea"),
        (HmacSha224, &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19], &[0xcd; 50], "6c11506874013cac6a2abc1bb382627cec6a90d86efc012de7afec5a"),
        (HmacSha224, &[0x0c; 20], b"Test With Truncation", "0e2aea68a90c8d37c988bcdb9fca6fa8099cd857c7ec4a1815cac54c"),
        (HmacSha224, &[0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First", "95e9a0db962095adaebe9b2d6f0dbce2d499f112f2d2b7273fa6870e"),
        (HmacSha224, &[0xaa; 131], b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.", "3a854166ac5d9f023f54d517d0b39dbd946770db9c2b95c9f6f565d1"),
        (HmacSha256, &[0x0b; 20], b"Hi There", "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"),
        (HmacSha256, b"Jefe", b"what do ya want for nothing?", "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"),
        (HmacSha256, &[0xaa; 20], &[0xdd; 50], "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"),
        (HmacSha256, &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19], &[0xcd; 50], "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"),
        (HmacSha256, &[0x0c; 20], b"Test With Truncation", "a3b6167473100ee06e0c796c2955552bfa6f7c0a6a8aef8b93f860aab0cd20c5"),
        (HmacSha256, &[0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First", "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"),
        (HmacSha256, &[0xaa; 131], b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.", "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"),
        (HmacSha384, &[0x0b; 20], b"Hi There", "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6"),
        (HmacSha384, b"Jefe", b"what do ya want for nothing?", "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649"),
        (HmacSha384, &[0xaa; 20], &[0xdd; 50], "88062608d3e6ad8a0aa2ace014c8a86f0aa635d947ac9febe83ef4e55966144b2a5ab39dc13814b94e3ab6e101a34f27"),
        (HmacSha384, &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19], &[0xcd; 50], "3e8a69b7783c25851933ab6290af6ca77a9981480850009cc5577c6e1f573b4e6801dd23c4a7d679ccf8a386c674cffb"),
        (HmacSha384, &[0x0c; 20], b"Test With Truncation", "3abf34c3503b2a23a46efc619baef897f4c8e42c934ce55ccbae9740fcbc1af4ca62269e2a37cd88ba926341efe4aeea"),
        (HmacSha384, &[0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First", "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952"),
        (HmacSha384, &[0xaa; 131], b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.", "6617178e941f020d351e2f254e8fd32c602420feb0b8fb9adccebb82461e99c5a678cc31e799176d3860e6110c46523e"),
        (HmacSha512, &[0x0b; 20], b"Hi There", "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"),
        (HmacSha512, b"Jefe", b"what do ya want for nothing?", "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"),
        (HmacSha512, &[0xaa; 20], &[0xdd; 50], "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb"),
        (HmacSha512, &[0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19], &[0xcd; 50], "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3dba91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd"),
        (HmacSha512, &[0x0c; 20], b"Test With Truncation", "415fad6271580a531d4179bc891d87a650188707922a4fbb36663a1eb16da008711c5b50ddd0fc235084eb9d3364a1454fb2ef67cd1d29fe6773068ea266e96b"),
        (HmacSha512, &[0xaa; 131], b"Test Using Larger Than Block-Size Key - Hash Key First", "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598"),
        (HmacSha512, &[0xaa; 131], b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.", "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58"),
    ];

    #[test]
    fn upstream_vectors() {
        assert_eq!(VECTORS.len(), 78);
        for (alg, key, data, mac) in VECTORS {
            let mac = parse_hex(mac).unwrap();
            assert_eq!(mac_compute(*alg, key, &[data]), mac, "{alg:?}");
            assert_eq!(mac.len(), alg.length());
            assert!(mac_verify(*alg, key, &[data], &mac));
            // The split into parts does not matter.
            let (a, b) = data.split_at(data.len() / 3);
            assert!(mac_verify(*alg, key, &[a, &[], b], &mac));
        }
    }

    /// `t_blake2s`, `t_blake2b`: messages 0, 1, 2... with keys of maximal length
    #[test]
    fn blake2_known_answers() {
        let octets: Vec<u8> = (0..=255).collect();
        for (alg, answers) in [
            (Blake2s256, include_str!("testdata/blake2s_kat.txt")),
            (Blake2b512, include_str!("testdata/blake2b_kat.txt")),
        ] {
            assert_eq!(answers.lines().count(), 256);
            for (len, mac) in answers.lines().enumerate() {
                let key = &octets[..alg.length()];
                assert_eq!(Some(mac_compute(alg, key, &[&octets[..len]])), parse_hex(mac), "{len}");
            }
        }
    }

    /// Short and empty keys, computed by Python hashlib
    #[test]
    #[rustfmt::skip]
    fn blake2_keys() {
        for (alg, key, mac) in [
            (Blake2s128, &b""[..], "63de4a283fb889f481c68c3a96730c1b"),
            (Blake2s128, &b"key"[..], "37ff3fbbc984a8066168bdadf1b01567"),
            (Blake2s256, &b""[..], "fa971c9b225ba22a848a13539365d631b9eaaab047d3433b73df8a2156b12826"),
            (Blake2s256, &b"key"[..], "05405b996aeadec25151dd738931d0f29b0d3028cc88a308f101601e5f29e593"),
            (Blake2b256, &b""[..], "a035872d6af8639ede962dfe7536b0c150b590f3234a922fb7064cd11971b58e"),
            (Blake2b256, &b"key"[..], "0b05c30009bdbad5c1a1e7013a2e85ea700731cf9dda9d45eb12ea6ac755485a"),
            (Blake2b512, &b""[..], "8e009c642a5e5ba8916a637ad745fb9269245d75cdbd92571a852230c6defc156d066607bf9baf9b6ab07faabadbf49b59d4d3f3be39d17ed48711ad1447996b"),
            (Blake2b512, &b"key"[..], "fc22e569d005d4161689ef25494abfc2bd64d064c66292c58aa18ddc488d94dce2597e3d17cbf04197d7bebfd0ac52b526e87ed4e4d58e5b08b99ae1bb3e7d90"),
        ] {
            assert_eq!(Some(mac_compute(alg, key, &[b"data"])), parse_hex(mac), "{alg:?} {key:?}");
        }
    }

    #[test]
    fn verification() {
        let mac = mac_compute(HmacSha256, b"key", &[b"data"]);
        assert!(mac_verify(HmacSha256, b"key", &[b"data"], &mac));
        assert!(!mac_verify(HmacSha256, b"kez", &[b"data"], &mac));
        assert!(!mac_verify(HmacSha256, b"key", &[b"datb"], &mac));
        assert!(!mac_verify(HmacSha256, b"key", &[b"data"], &mac[..31]));
        assert!(!mac_verify(HmacSha256, b"key", &[b"data"], &[]));
        assert!(!mac_verify(CmacAes128Ao, b"key", &[b"data"], &[]));
        for i in 0..mac.len() {
            let mut bad = mac.clone();
            bad[i] ^= 0x80;
            assert!(!mac_verify(HmacSha256, b"key", &[b"data"], &bad));
        }
    }

    #[test]
    fn plain_md5() {
        assert_eq!(Some(md5(&[b"a", b"bc"]).to_vec()), parse_hex("900150983cd24fb0d6963f7d28e17f72"));
    }
}
