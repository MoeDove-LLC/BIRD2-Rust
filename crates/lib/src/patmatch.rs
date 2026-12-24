//! Shell-like pattern matching (`lib/patmatch.c`).

use crate::text::encode;

/// Match `s` against `pat`, where `*` stands for any string, `?` for any
/// single character and `\` quotes the next character.
pub fn patmatch(pat: &str, s: &str) -> bool {
    let (p, s) = (&*encode(pat), &*encode(s));
    let (mut i, mut j) = (0, 0);
    // Pattern position after the last `*` and the first character of `s` not
    // covered by it.
    let mut star: Option<(usize, usize)> = None;
    while j < s.len() || i < p.len() {
        if p.get(i) == Some(&b'*') {
            i += 1;
            star = Some((i, j));
        } else if let Some(n) = match_one(&p[i..], s.get(j)) {
            i += n;
            j += 1;
        } else {
            match &mut star {
                Some((after, from)) if *from < s.len() => {
                    *from += 1;
                    (i, j) = (*after, *from);
                }
                _ => return false,
            }
        }
    }
    true
}

/// Length of the first pattern element if it matches the character. A backslash
/// at the end of the pattern is an ordinary character.
fn match_one(p: &[u8], c: Option<&u8>) -> Option<usize> {
    let c = *c?;
    match *p {
        [b'\\', q, ..] => (q == c).then_some(2),
        [b'?', ..] => Some(1),
        [q, ..] => (q == c).then_some(1),
        [] => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `lib/patmatch_test.c`
    #[test]
    fn upstream_patterns() {
        const ABC: &str = "abcdefghijklmnopqrstuvwxyz";
        for (p, s, r) in [
            ("", "", true),
            ("*", "", true),
            ("\\*", "*", true),
            ("\\*", "a", false),
            ("?", "", false),
            (ABC, ABC, true),
            ("??????????????????????????", ABC, true),
            ("*abcdefghijklmnopqrstuvwxyz*", ABC, true),
            ("ab?defg*jklmnop*stu*wxy*z", ABC, true),
            (ABC, "abcdefghijklmnopqrtuvwxyz", false),
            ("abcdefghijklmnopqr?uvwxyz", ABC, false),
            ("aa*aaaaa?aaaaaaaaaaaaaaaaaaa", "aaaaaaaaaaaaaaaaaaaaaaaaaa", false),
        ] {
            assert_eq!(patmatch(p, s), r, "{p} {s}");
        }
    }

    #[test]
    fn patterns() {
        for (p, s, r) in [
            ("eth*", "eth0", true),
            ("eth*", "et", false),
            ("*0", "eth00", true),
            ("a*b*c", "axxbyyc", true),
            ("a*b*c", "axxbyy", false),
            ("a", "ab", false),
            ("a?", "a", false),
            // Never matched in the C version.
            ("**", "eth0", true),
            ("eth*?", "eth0", true),
            ("eth*?", "eth", false),
            ("*\\*", "ab*", true),
            ("*\\*", "abc", false),
            ("a\\", "a\\", true),
        ] {
            assert_eq!(patmatch(p, s), r, "{p} {s}");
        }
    }
}
