//! Shell-like pattern matching (`lib/patmatch.c`).

/// Match `s` against `pat`, where `*` stands for any string, `?` for any
/// single character and `\` quotes the next character.
pub fn patmatch(pat: &str, s: &str) -> bool {
    let (p, s) = (pat.as_bytes(), s.as_bytes());
    let (mut i, mut j) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    loop {
        let ok = match p.get(i) {
            Some(b'*') => {
                i += 1;
                star = Some((i, j));
                continue;
            }
            Some(b'?') if j < s.len() => {
                i += 1;
                true
            }
            Some(b'\\') if i + 1 < p.len() && s.get(j) == Some(&p[i + 1]) => {
                i += 2;
                true
            }
            Some(c) if *c != b'\\' && *c != b'?' && s.get(j) == Some(c) => {
                i += 1;
                true
            }
            None if j == s.len() => return true,
            _ => false,
        };
        if ok {
            j += 1;
            continue;
        }
        match star {
            Some((pi, sj)) if sj < s.len() => {
                (i, j) = (pi, sj + 1);
                star = Some((pi, sj + 1));
            }
            _ => return false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns() {
        for (p, s, r) in [
            ("", "", true),
            ("*", "", true),
            ("eth*", "eth0", true),
            ("eth*", "et", false),
            ("*0", "eth00", true),
            ("e?h*", "eth", true),
            ("?", "", false),
            ("a*b*c", "axxbyyc", true),
            ("a*b*c", "axxbyy", false),
            ("\\*x", "*x", true),
            ("\\*x", "ax", false),
        ] {
            assert_eq!(patmatch(p, s), r, "{p} {s}");
        }
    }
}
