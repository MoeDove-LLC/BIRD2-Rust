//! Texts from outside, whose encoding is not known.
//!
//! The original does not care about encodings: strings of a configuration are octets,
//! which are compared, used as keys and names of files and written to logs as they
//! are. Here they are kept in `str`. An octet which is not a part of valid UTF-8 is
//! represented by a character for private use, and written as the octet again.

use std::borrow::Cow;
use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;

/// Character for the octet 0. Only those over 127 are used. They are near the end of
/// the last plane.
const BASE: u32 = 0x10_ff00;
/// First octet of these characters in UTF-8
const LEAD: u8 = 0xf4;

fn octet(c: char) -> Option<u8> {
    u8::try_from(u32::from(c).checked_sub(BASE)?).ok().filter(|b| *b >= 0x80)
}

/// Text from octets.
pub fn decode(bytes: &[u8]) -> Cow<'_, str> {
    if let Ok(s) = std::str::from_utf8(bytes) {
        if !s.chars().any(|c| octet(c).is_some()) {
            return Cow::Borrowed(s);
        }
    }
    let mut out = String::with_capacity(bytes.len() * 2);
    let raw = |b: &u8| char::from_u32(BASE + u32::from(*b)).unwrap_or(char::REPLACEMENT_CHARACTER);
    for part in bytes.utf8_chunks() {
        for c in part.valid().chars() {
            match octet(c) {
                Some(_) => out.extend(c.encode_utf8(&mut [0; 4]).as_bytes().iter().map(raw)),
                None => out.push(c),
            }
        }
        out.extend(part.invalid().iter().map(raw));
    }
    Cow::Owned(out)
}

/// The original octets.
pub fn encode(text: &str) -> Cow<'_, [u8]> {
    if !text.as_bytes().contains(&LEAD) {
        return Cow::Borrowed(text.as_bytes());
    }
    let mut out = Vec::with_capacity(text.len());
    for c in text.chars() {
        match octet(c) {
            Some(b) => out.push(b),
            None => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    Cow::Owned(out)
}

/// Number of the original octets.
pub fn encoded_len(text: &str) -> usize {
    if !text.as_bytes().contains(&LEAD) {
        return text.len();
    }
    text.chars().map(|c| if octet(c).is_some() { 1 } else { c.len_utf8() }).sum()
}

/// Name of a file.
pub fn path(name: &str) -> PathBuf {
    OsString::from_vec(encode(name).into_owned()).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn everything_returns() {
        let samples: &[&[u8]] = &[
            b"",
            b"plain",
            "příliš žluťoučký 𝄞 \u{10ffff}".as_bytes(),
            b"\xe9t\xe9",
            b"\xff\xfe\x80",
            b"\xc3\xa9\xc3",
            // These characters themselves
            "\u{10ff7f}\u{10ff80}\u{10ffff}".as_bytes(),
            b"\xf4\x8f\xbf\xbf\xf4",
        ];
        for s in samples {
            let text = decode(s);
            assert_eq!(*encode(&text), **s, "{s:?}");
            assert_eq!(encoded_len(&text), s.len());
            assert_eq!(decode(&encode(&text)), text);
        }
        assert!(matches!(decode("žluťoučký".as_bytes()), Cow::Borrowed("žluťoučký")));
        assert_eq!(decode(b"\xe9").chars().count(), 1);
        assert_ne!(decode(b"\xe9"), decode(b"\xe8"));
    }
}
