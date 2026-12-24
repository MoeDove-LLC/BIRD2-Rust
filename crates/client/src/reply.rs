//! Lines sent by the daemon.

/// Meaning of a line (`server_got_reply`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Reply<'a> {
    /// `+text`: message which does not belong to a command.
    Async(&'a [u8]),
    /// ` text`: has the same code as the line before.
    Continuation(&'a [u8]),
    /// `NNNN-text`, or `NNNN text` at the end of the answer.
    Coded {
        code: u16,
        text: &'a [u8],
        is_last: bool,
    },
    Unknown(&'a [u8]),
}

impl Reply<'_> {
    pub fn parse(line: &[u8]) -> Reply<'_> {
        match line {
            [b'+', text @ ..] => Reply::Async(text),
            [b' ', text @ ..] => Reply::Continuation(text),
            [digits @ .., _] if digits.len() < 4 => Reply::Unknown(line),
            [a, b, c, d, sep @ (b' ' | b'-'), text @ ..]
                if [a, b, c, d].iter().all(|x| x.is_ascii_digit()) =>
            {
                let code = [a, b, c, d].iter().fold(0, |n, x| n * 10 + u16::from(**x - b'0'));
                Reply::Coded { code, text, is_last: *sep == b' ' }
            }
            _ => Reply::Unknown(line),
        }
    }

    pub fn is_last(&self) -> bool {
        matches!(self, Reply::Coded { is_last: true, .. })
    }

    /// Text for the user without codes.
    pub fn text(&self) -> Option<Vec<u8>> {
        self.render(b"", false).map(|parts| parts.concat())
    }
    /// Text for the user in parts, `None` when there is nothing to show. The verbose
    /// form contains codes. `line` is the parsed line.
    pub fn render<'a>(&'a self, line: &'a [u8], verbose: bool) -> Option<[&'a [u8]; 3]> {
        Some(match self {
            Reply::Async(t) => [b">>> ", t, b""],
            Reply::Continuation(t) if verbose => [b"     ", t, b""],
            Reply::Continuation(t) => [b"", t, b""],
            Reply::Coded { code: 0, .. } => return None,
            Reply::Coded { .. } if verbose => [b"", line, b""],
            Reply::Coded { text, .. } => [b"", text, b""],
            Reply::Unknown(t) => [b"??? <", t, b">"],
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lines() {
        let show = |line: &str, verbose| {
            let line = line.as_bytes();
            Reply::parse(line).render(line, verbose).map(|t| String::from_utf8(t.concat()).unwrap())
        };
        for (line, plain, verbose, is_last) in [
            ("0001 BIRD ready.", Some("BIRD ready."), Some("0001 BIRD ready."), true),
            ("1002-static1", Some("static1"), Some("1002-static1"), false),
            (" more", Some("more"), Some("     more"), false),
            ("0000 ", None, None, true),
            ("0000-x", None, None, false),
            ("0013 ", Some(""), Some("0013 "), true),
            ("+log message", Some(">>> log message"), Some(">>> log message"), false),
            ("junk", Some("??? <junk>"), Some("??? <junk>"), false),
            ("", Some("??? <>"), Some("??? <>"), false),
            ("0013", Some("??? <0013>"), Some("??? <0013>"), false),
            ("001x text", Some("??? <001x text>"), Some("??? <001x text>"), false),
        ] {
            assert_eq!(show(line, false).as_deref(), plain, "{line}");
            assert_eq!(show(line, true).as_deref(), verbose, "{line}");
            assert_eq!(Reply::parse(line.as_bytes()).is_last(), is_last, "{line}");
        }
    }
}
