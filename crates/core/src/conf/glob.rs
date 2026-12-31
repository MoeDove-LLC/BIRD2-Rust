//! File name patterns in `include` directives, equal to `glob(3)` with
//! `GLOB_ERR` and `GLOB_NOESCAPE` in the C locale.

use bird_lib::text;
use std::collections::HashMap;
use std::ffi::OsStr;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;

/// Last components of include patterns, indexed by the directories reached
/// during expansion. Record even patterns that did not match any files.
#[derive(Default)]
pub(super) struct Patterns(HashMap<(u64, u64), Vec<Vec<u8>>>);

impl Patterns {
    fn record(&mut self, dir: &str, part: &str) -> io::Result<()> {
        let path = text::path(if dir.is_empty() { "." } else { dir });
        match std::fs::metadata(path) {
            Ok(m) if m.is_dir() => {
                self.0.entry((m.dev(), m.ino())).or_default().push(text::encode(part).into_owned());
            }
            Ok(_) => (),
            Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) => (),
            Err(e) => return Err(e),
        }
        Ok(())
    }

    pub(super) fn matches(&self, dev: u64, ino: u64, name: &OsStr) -> bool {
        self.0.get(&(dev, ino)).is_some_and(|patterns| patterns.iter().any(|p| matches(p, name.as_bytes())))
    }
}

/// Files matching the pattern in sorted order. A directory which cannot be read
/// is an error.
pub(super) fn glob(pattern: &str, mut track: Option<&mut Patterns>) -> io::Result<Vec<String>> {
    let (mut found, rest) = match pattern.strip_prefix('/') {
        Some(rest) => (vec!["/".to_string()], rest),
        None => (vec![String::new()], pattern),
    };
    let parts: Vec<&str> = rest.split('/').filter(|p| !p.is_empty()).collect();
    // Directories before the first wildcard are not examined on their own, so
    // that a missing one is an error.
    let plain = parts.iter().take_while(|p| !is_pattern(p)).count();
    for (i, part) in parts.iter().enumerate() {
        let mut next = vec![];
        for dir in &found {
            if let Some(patterns) = track.as_deref_mut().filter(|_| i + 1 == parts.len()) {
                patterns.record(dir, part)?;
            }
            if is_pattern(part) {
                expand(dir, part, &mut next)?;
            } else {
                let path = join(dir, part);
                if i < plain && plain < parts.len() || std::fs::symlink_metadata(text::path(&path)).is_ok() {
                    next.push(path);
                }
            }
        }
        found = next;
    }
    // By octets, whatever they mean
    found.sort_by_cached_key(|f| text::encode(f).into_owned());
    Ok(found)
}

fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() || dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

fn is_pattern(part: &str) -> bool {
    part.contains(['*', '?', '['])
}

fn expand(dir: &str, part: &str, out: &mut Vec<String>) -> io::Result<()> {
    let list = match std::fs::read_dir(text::path(if dir.is_empty() { "." } else { dir })) {
        Err(e) if e.kind() == io::ErrorKind::NotADirectory => return Ok(()),
        r => r?,
    };
    let pattern = text::encode(part);
    for entry in list {
        let name = entry?.file_name();
        let name = name.as_bytes();
        if matches(&pattern, name) {
            out.push(join(dir, &text::decode(name)));
        }
    }
    Ok(())
}

fn matches(pattern: &[u8], name: &[u8]) -> bool {
    (!name.starts_with(b".") || pattern.starts_with(b".")) && fnmatch(pattern, name)
}

fn fnmatch(p: &[u8], s: &[u8]) -> bool {
    match p {
        [] => s.is_empty(),
        [b'*', rest @ ..] => (0..=s.len()).any(|i| fnmatch(rest, &s[i..])),
        [b'?', rest @ ..] => !s.is_empty() && fnmatch(rest, &s[1..]),
        [b'[', rest @ ..] => match (bracket(rest, s.first().copied()), s) {
            (Some((hit, rest)), [_, s @ ..]) => hit && fnmatch(rest, s),
            (Some(_), []) => false,
            // An unclosed bracket is an ordinary character.
            (None, _) => s.first() == Some(&b'[') && fnmatch(rest, &s[1..]),
        },
        [c, rest @ ..] => s.first() == Some(c) && fnmatch(rest, &s[1..]),
    }
}

/// Match a character with the set at the beginning of `p`, after the opening
/// bracket. Returns the rest of the pattern too, or `None` for an unclosed set.
fn bracket(p: &[u8], c: Option<u8>) -> Option<(bool, &[u8])> {
    let negated = matches!(p.first(), Some(b'!' | b'^'));
    let p = &p[negated as usize..];
    let c = c.unwrap_or(0);
    let mut hit = false;
    let mut i = 0;
    loop {
        match *p.get(i..)? {
            [b']', ..] if i > 0 => return Some((hit != negated, &p[i + 1..])),
            [b'[', b':', ref rest @ ..] => {
                let end = rest.windows(2).position(|w| w == b":]")?;
                hit |= in_class(&rest[..end], c);
                i += end + 4;
            }
            [lo, b'-', hi, ..] if hi != b']' => {
                hit |= (lo..=hi).contains(&c);
                i += 3;
            }
            [x, ..] => {
                hit |= x == c;
                i += 1;
            }
            [] => return None,
        }
    }
}

fn in_class(name: &[u8], c: u8) -> bool {
    match name {
        b"alpha" => c.is_ascii_alphabetic(),
        b"digit" => c.is_ascii_digit(),
        b"alnum" => c.is_ascii_alphanumeric(),
        b"upper" => c.is_ascii_uppercase(),
        b"lower" => c.is_ascii_lowercase(),
        b"xdigit" => c.is_ascii_hexdigit(),
        b"punct" => c.is_ascii_punctuation(),
        b"space" => c.is_ascii_whitespace() || c == 0x0b,
        b"blank" => c == b' ' || c == b'\t',
        b"cntrl" => c.is_ascii_control(),
        b"graph" => c.is_ascii_graphic(),
        b"print" => c.is_ascii_graphic() || c == b' ',
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn patterns() {
        let m = |p: &str, s: &str| fnmatch(p.as_bytes(), s.as_bytes());
        assert!(m("*.conf", "a.conf") && !m("*.conf", "a.conf~"));
        assert!(m("[0-9][!a]*", "1b") && !m("[0-9][!a]*", "1a"));
        assert!(m("[]x]", "]") && m("[[:digit:]_]", "_") && !m("[[:digit:]]", "x"));
        assert!(m("a[b", "a[b") && !m("[a]", ""));
    }

    #[test]
    fn files() {
        let dir = std::env::temp_dir().join(format!("bird-glob-{}", std::process::id()));
        for d in ["b", "a", ".hidden"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
            std::fs::write(dir.join(d).join("x.conf"), "").unwrap();
        }
        std::fs::write(dir.join("file"), "").unwrap();
        let g = |p: &str| -> Vec<String> {
            let base = dir.display().to_string();
            let l = glob(&format!("{base}/{p}"), None).unwrap();
            l.iter().map(|f| f.strip_prefix(&base).unwrap().trim_start_matches('/').to_owned()).collect()
        };
        assert_eq!(g("*/*.conf"), ["a/x.conf", "b/x.conf"]);
        assert_eq!(g("[!a]/x.conf"), ["b/x.conf"]);
        assert_eq!(g("nothing*"), [""; 0]);
        // A name in another encoding
        std::fs::write(dir.join(std::ffi::OsStr::from_bytes(b"\xe9.conf")), "").unwrap();
        assert_eq!(g("?.conf"), [text::decode(b"\xe9.conf")]);
        assert!(glob(&format!("{}/missing/*", dir.display()), None).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
