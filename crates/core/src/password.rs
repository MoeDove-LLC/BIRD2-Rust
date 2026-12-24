//! Lists of authentication keys (`nest/password.c`).

use bird_lib::mac::{secret_eq, MacAlg};
use bird_lib::Btime;
use std::fmt;
use std::sync::Arc;

/// It may be used in other threads, as BFD does.
#[derive(Clone, PartialEq, Eq)]
pub struct Password {
    pub key: Arc<[u8]>,
    pub id: u32,
    pub alg: Option<MacAlg>,
    /// Validity intervals in wall clock time, zero for unlimited.
    pub accept_from: Btime,
    pub accept_to: Btime,
    pub generate_from: Btime,
    pub generate_to: Btime,
}

impl Password {
    /// Shall it be used for sent messages at the wall clock time?
    pub fn can_generate(&self, now: Btime) -> bool {
        self.generate_from < now && (self.generate_to.is_zero() || now < self.generate_to)
    }
    /// Shall it be used for received messages at the wall clock time?
    pub fn can_accept(&self, now: Btime) -> bool {
        self.accept_from <= now && (self.accept_to.is_zero() || now < self.accept_to)
    }
    /// Check the key length against limits of the algorithm; the error is the
    /// full message for the configuration (`password_validate_length`).
    pub fn validate_length(&self) -> Result<(), String> {
        let Some(alg) = self.alg else { return Ok(()) };
        let (len, (min, max)) = (self.key.len(), alg.key_length_limits());
        if len < min {
            return Err(format!("Key length ({len} B) below minimum length of {min} B for {}", alg.name()));
        }
        if len > max {
            return Err(format!("Key length ({len} B) exceeds maximum length of {max} B for {}", alg.name()));
        }
        Ok(())
    }
}

/// Without the key, so it cannot get to logs.
impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Password").field("id", &self.id).field("alg", &self.alg).finish_non_exhaustive()
    }
}

/// Key for generation of messages: the first valid one, or the one with the
/// most recent `generate from` (`password_find`).
pub fn password_find(list: &[Password], first_fit: bool, now_real: Btime) -> Option<&Password> {
    let mut valid = list.iter().filter(|p| p.can_generate(now_real));
    if first_fit {
        return valid.next();
    }
    valid.reduce(|best, p| if p.generate_from > best.generate_from { p } else { best })
}
/// Key valid for received messages (`password_find_by_id`).
pub fn password_find_by_id(list: &[Password], id: u32, now_real: Btime) -> Option<&Password> {
    list.iter().find(|p| p.id == id && p.can_accept(now_real))
}
/// Valid key with the given text, padded by zeros to the field length.
pub fn password_find_by_value<'a>(
    list: &'a [Password],
    pass: &[u8],
    now_real: Btime,
) -> Option<&'a Password> {
    list.iter().find(|p| {
        let mut field = p.key.to_vec();
        field.resize(pass.len(), 0);
        secret_eq(&field, pass) && p.can_accept(now_real)
    })
}
/// Longest authentication code of the list (`max_mac_length`).
pub fn max_mac_length(list: &[Password]) -> usize {
    list.iter().filter_map(|p| p.alg).map(|a| a.length()).max().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(id: u32, key: &str, from: i64, to: i64) -> Password {
        let (from, to) = (Btime::secs(from), Btime::secs(to));
        Password {
            key: key.as_bytes().into(),
            id,
            alg: None,
            accept_from: from,
            accept_to: to,
            generate_from: from,
            generate_to: to,
        }
    }

    #[test]
    fn selection() {
        let list = [key(1, "old", 0, 100), key(2, "a", 50, 0), key(3, "b", 80, 200), key(4, "c", 80, 0)];
        let generate = |first, now| password_find(&list, first, Btime::secs(now)).map(|p| p.id);
        assert_eq!(generate(true, 99), Some(1));
        assert_eq!(generate(true, 100), Some(2));
        assert_eq!(generate(false, 40), Some(1));
        assert_eq!(generate(false, 50), Some(1)); // the start itself is excluded
        assert_eq!(generate(false, 51), Some(2));
        assert_eq!(generate(false, 99), Some(3));
        assert_eq!(generate(false, 200), Some(4));
        assert_eq!(password_find(&list[..1], false, Btime::secs(100)), None);

        let by_id = |id, now| password_find_by_id(&list, id, Btime::secs(now)).map(|p| p.id);
        assert_eq!(by_id(2, 49), None);
        assert_eq!(by_id(2, 50), Some(2));
        assert_eq!(by_id(3, 199), Some(3));
        assert_eq!(by_id(3, 200), None);
        assert_eq!(by_id(9, 90), None);
    }

    #[test]
    fn plain_text_passwords() {
        let list = [key(1, "secret", 0, 0), key(2, "sixteen octets are the limit", 0, 0)];
        let find = |s: &[u8]| password_find_by_value(&list, s, Btime::secs(1)).map(|p| p.id);
        assert_eq!(find(b"secret\0\0\0\0\0\0\0\0\0\0"), Some(1));
        assert_eq!(find(b"secret1\0\0\0\0\0\0\0\0\0"), None);
        assert_eq!(find(b"secre\0\0\0\0\0\0\0\0\0\0\0"), None);
        assert_eq!(find(b"sixteen octets a"), Some(2));
    }

    #[test]
    fn key_lengths() {
        let mut p = key(1, &"x".repeat(33), 0, 0);
        assert_eq!(p.validate_length(), Ok(()));
        p.alg = Some(MacAlg::HmacMd5);
        assert_eq!(p.validate_length(), Ok(()));
        p.alg = Some(MacAlg::Blake2s256);
        assert_eq!(
            p.validate_length(),
            Err("Key length (33 B) exceeds maximum length of 32 B for Blake2s-256".into())
        );
        assert!(!format!("{p:?}").contains("xxx"));
        assert_eq!(max_mac_length(&[key(1, "", 0, 0), p]), 32);
    }
}
