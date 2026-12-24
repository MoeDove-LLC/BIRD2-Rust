//! Lexical analysis (`conf/cf-lex.l`).
//!
//! Identifiers are not resolved by the lexer. Whether an identifier acts as a
//! keyword or as a symbol is decided by the parser: a name defined by the user
//! in the current scope takes precedence over a keyword of the same name, with
//! a warning when it gets defined.
//!
//! The input is processed as bytes, so files in any encoding superset of ASCII
//! are accepted.

use super::{CfError, CfResult};
use crate::attrs::Adata;
use bird_lib::{Ip4, Ip6, MacAddr, Rd};
use std::hash::BuildHasher;
use std::path::{Path, PathBuf};
use std::rc::Rc;

const MAX_INCLUDE_DEPTH: u32 = 8;

#[derive(Clone, PartialEq, Debug)]
pub enum Tok {
    Num(u32),
    Ip4(Ip4),
    Ip6(Ip6),
    Rd(Rd),
    Mac(MacAddr),
    Text(Rc<str>),
    /// `hex:...` or other byte strings.
    Bytes(Adata),
    /// Identifier or keyword, with or without apostrophes.
    Ident(Rc<str>),
    /// Operator or punctuation: `;`, `{`, `!=`, `~`, `..`, `&&` and so on.
    /// `else:` written without a space is one token too.
    Op(&'static str),
    End,
}

/// Position of a token.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Pos {
    pub file: u32,
    pub line: u32,
    /// Column as reported in messages: that of the first character, or of the
    /// closing quote for strings and names in apostrophes.
    pub col: u32,
    /// Offset in the source text, to copy expressions of `bt_assert`.
    pub start: usize,
    pub end: usize,
}

/// Source of tokens with a stack of included files.
pub struct Lexer {
    pub files: Vec<String>,
    /// Text of all files by number.
    pub texts: Vec<Rc<[u8]>>,
    stack: Vec<Input>,
    /// Identifiers seen so far.
    names: hashbrown::HashTable<Rc<str>>,
    hasher: hashbrown::DefaultHashBuilder,
    /// Lexing a CLI command: no includes.
    pub cli: bool,
}

struct Input {
    file: u32,
    offset: usize,
    line: u32,
    line_start: usize,
    /// The directive which included this file, for error messages.
    origin: Pos,
    /// Further files matched by the same directive, in reverse order.
    pending: Vec<PathBuf>,
}

impl Input {
    fn newline(&mut self) {
        self.offset += 1;
        self.line += 1;
        self.line_start = self.offset;
    }
}

/// What follows after white space.
enum Next {
    Token,
    /// Another file was included.
    Include,
    End,
}

/// Longest match of a token at some place.
struct Match {
    len: usize,
    kind: Kind,
}
#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    RdAuto,
    RdTyped,
    RdIp,
    Ip4,
    Mac,
    Bytes,
    Ip6,
    Hex,
    Num,
    Else,
    Ident,
}

/// Operators, longer ones first.
pub(super) const OPERATORS: &[&str] = &[
    "!=", "!~", "<=", ">=", "&&", "||", "->", "++", "[=", "=]", "..", "=", "{", "}", ":", ";", ",", ".", "(",
    ")", "+", "*", "/", "%", "<", ">", "~", "[", "]", "?", "!", "|", "-",
];

fn is_ident_start(c: u8) -> bool {
    c.is_ascii_alphabetic() || c == b'_'
}
fn is_ident_char(c: u8) -> bool {
    /// Most of the text of a configuration goes through this.
    static TABLE: [bool; 256] = {
        let mut t = [false; 256];
        let mut c = 0;
        while c < 256 {
            t[c] = (c as u8).is_ascii_alphanumeric() || c as u8 == b'_';
            c += 1;
        }
        t
    };
    TABLE[c as usize]
}
/// Length of the prefix consisting of matching bytes.
fn span(s: &[u8], f: impl Fn(u8) -> bool) -> usize {
    s.iter().position(|c| !f(*c)).unwrap_or(s.len())
}
fn digits(s: &[u8]) -> usize {
    span(s, |c| c.is_ascii_digit())
}
fn xdigits(s: &[u8]) -> usize {
    span(s, |c| c.is_ascii_hexdigit())
}

/// `d.d.d.d`
fn match_quad(s: &[u8]) -> usize {
    let mut p = 0;
    for i in 0..4 {
        if i > 0 {
            if s.get(p) != Some(&b'.') {
                return 0;
            }
            p += 1;
        }
        let n = digits(&s[p..]);
        if n == 0 {
            return 0;
        }
        p += n;
    }
    p
}

/// `:` and digits after `head` characters which matched already.
fn match_colon_num(s: &[u8], head: usize) -> usize {
    if head == 0 || s.get(head) != Some(&b':') {
        return 0;
    }
    match digits(&s[head + 1..]) {
        0 => 0,
        n => head + 1 + n,
    }
}

/// Number of two-digit groups separated by colons.
fn match_groups(s: &[u8]) -> usize {
    let two = |s: &[u8]| s.len() >= 2 && s[0].is_ascii_hexdigit() && s[1].is_ascii_hexdigit();
    if !two(s) {
        return 0;
    }
    let mut n = 1;
    while s.get(3 * n - 1) == Some(&b':') && two(&s[3 * n..]) {
        n += 1;
    }
    n
}

/// Length of `n` groups with separators.
fn groups_len(n: usize) -> usize {
    (3 * n).saturating_sub(1)
}

fn match_bytes(s: &[u8]) -> usize {
    if let Some(t) = s.strip_prefix(b"hex:") {
        return 4 + (xdigits(t) & !1).max(groups_len(match_groups(t)));
    }
    let plain = xdigits(s) & !1;
    let groups = match_groups(s);
    let plain = if plain >= 20 { plain } else { 0 };
    plain.max(if groups >= 10 { groups_len(groups) } else { 0 })
}

/// Anything with `::` or at least three colons, optionally ending in a dotted
/// quad.
fn match_ip6(s: &[u8]) -> usize {
    let n = span(s, |c| c.is_ascii_hexdigit() || c == b':');
    let colons = s[..n].iter().filter(|c| **c == b':').count();
    if colons < 3 && !(colons == 2 && s[..n].windows(2).any(|w| w == b"::")) {
        return 0;
    }
    let last = s[..n].iter().rposition(|c| *c == b':').map_or(0, |p| p + 1);
    match match_quad(&s[last..]) {
        0 => n,
        q => n.max(last + q),
    }
}

/// Find the longest token other than operators; the first one wins when several
/// have the same length.
fn longest_match(s: &[u8]) -> Option<Match> {
    if !s.first().is_some_and(|c| is_ident_char(*c) || *c == b':') {
        return None;
    }
    let num = digits(s);
    let quad = match_quad(s);
    let typed = match s {
        [b'0' | b'2', b':', rest @ ..] => match match_colon_num(rest, digits(rest)) {
            0 => 0,
            n => n + 2,
        },
        _ => 0,
    };
    let hex = match s.strip_prefix(b"0x").map_or(0, xdigits) {
        0 => 0,
        n => n + 2,
    };
    let ident = if s.first().is_some_and(|c| is_ident_start(*c)) { span(s, is_ident_char) } else { 0 };
    let candidates = [
        (Kind::RdAuto, match_colon_num(s, num)),
        (Kind::RdTyped, typed),
        (Kind::RdIp, match_colon_num(s, quad)),
        (Kind::Ip4, quad),
        (Kind::Mac, if match_groups(s) >= 6 { groups_len(6) } else { 0 }),
        (Kind::Bytes, match_bytes(s)),
        (Kind::Ip6, match_ip6(s)),
        (Kind::Hex, hex),
        (Kind::Num, num),
        (Kind::Else, if s.starts_with(b"else:") { 5 } else { 0 }),
        (Kind::Ident, ident),
    ];
    let len = candidates.iter().map(|c| c.1).max().filter(|l| *l > 0)?;
    let kind = candidates.iter().find(|c| c.1 == len)?.0;
    Some(Match { len, kind })
}

/// The same for the most frequent tokens, whose beginning says enough. `None`
/// means that [`longest_match`] has to decide.
fn quick_match(s: &[u8]) -> Option<Match> {
    // Longer ones may be byte strings.
    const MAX_LEN: usize = 19;
    let next = |n: usize| s.get(n).copied().unwrap_or(b' ');
    if is_ident_start(next(0)) {
        let len = span(s, is_ident_char);
        return (len <= MAX_LEN && next(len) != b':').then_some(Match { len, kind: Kind::Ident });
    }
    let len = digits(s);
    if len == 0 || len > MAX_LEN {
        return None;
    }
    match next(len) {
        b'.' => match match_quad(s) {
            0 => None,
            len => (next(len) != b':').then_some(Match { len, kind: Kind::Ip4 }),
        },
        c if c == b':' || is_ident_char(c) => None,
        _ => Some(Match { len, kind: Kind::Num }),
    }
}

fn operator(s: &[u8]) -> Option<&'static str> {
    // Nothing else begins with these.
    match s.first()? {
        b';' => Some(";"),
        b',' => Some(","),
        b'{' => Some("{"),
        b'}' => Some("}"),
        b'/' => Some("/"),
        _ => OPERATORS.iter().find(|o| s.starts_with(o.as_bytes())).copied(),
    }
}

/// Decode pairs of hexadecimal digits with optional colons.
fn decode_hex(s: &str) -> Vec<u8> {
    let d: Vec<u8> = s.bytes().filter_map(|c| (c as char).to_digit(16)).map(|d| d as u8).collect();
    d.as_chunks::<2>().0.iter().map(|[hi, lo]| hi << 4 | lo).collect()
}

/// Route distinguisher from an administrator number of `len1` bits and an
/// assigned number in the remaining bits.
fn make_rd(ty: u64, admin: u64, len2: u32, num: &str) -> Result<Tok, String> {
    let v = num.parse::<u64>().ok().filter(|v| v >> len2 == 0).ok_or("Number out of range")?;
    Ok(Tok::Rd(Rd(ty << 48 | admin << len2 | v)))
}

fn make_token(kind: Kind, t: &str) -> Result<Tok, String> {
    let num = |s: &str, radix| u32::from_str_radix(s, radix).map_err(|_| "Number out of range".to_string());
    Ok(match kind {
        Kind::RdAuto => {
            let (a, b) = t.split_once(':').unwrap_or((t, ""));
            let asn: u32 = a.parse().map_err(|_| "ASN out of range")?;
            if asn > 0xffff {
                make_rd(2, asn as u64, 16, b)?
            } else {
                make_rd(0, asn as u64, 32, b)?
            }
        }
        Kind::RdTyped => {
            let (a, b) = t[2..].split_once(':').unwrap_or(("", ""));
            let asn: u32 = a.parse().map_err(|_| "ASN out of range")?;
            if t.starts_with('2') {
                make_rd(2, asn as u64, 16, b)?
            } else if asn > 0xffff {
                return Err("ASN out of range".into());
            } else {
                make_rd(0, asn as u64, 32, b)?
            }
        }
        Kind::RdIp => {
            let (a, b) = t.split_once(':').unwrap_or((t, ""));
            let ip =
                Ip4::parse(a).ok_or_else(|| format!("Invalid IPv4 address {a} in Route Distinguisher"))?;
            make_rd(1, ip.0 as u64, 16, b)?
        }
        Kind::Ip4 => Tok::Ip4(Ip4::parse(t).ok_or_else(|| format!("Invalid IPv4 address {t}"))?),
        Kind::Ip6 => Tok::Ip6(Ip6::parse(t).ok_or_else(|| format!("Invalid IPv6 address {t}"))?),
        Kind::Mac => Tok::Mac(MacAddr(decode_hex(t).try_into().map_err(|_| "Invalid MAC address")?)),
        Kind::Bytes => Tok::Bytes(decode_hex(t.strip_prefix("hex:").unwrap_or(t)).into()),
        Kind::Hex => Tok::Num(num(&t[2..], 16)?),
        Kind::Num => Tok::Num(num(t, 10)?),
        Kind::Else => Tok::Op("else:"),
        Kind::Ident => Tok::Ident(t.into()),
    })
}

impl Lexer {
    pub fn new(name: &str, text: impl AsRef<[u8]>, cli: bool) -> Lexer {
        let (names, hasher) = Default::default();
        let mut l = Lexer { files: vec![], texts: vec![], stack: vec![], names, hasher, cli };
        l.push_input(name.into(), text.as_ref().into(), Pos::default(), vec![]);
        l
    }

    fn push_input(&mut self, name: String, text: Rc<[u8]>, origin: Pos, pending: Vec<PathBuf>) {
        self.files.push(name);
        self.texts.push(text);
        let file = (self.files.len() - 1) as u32;
        self.stack.push(Input { file, offset: 0, line: 1, line_start: 0, origin, pending });
    }

    /// Next token, entering included files transparently.
    pub fn next_token(&mut self) -> CfResult<(Tok, Pos)> {
        loop {
            let file = self.cur().file as usize;
            let text = self.texts[file].clone();
            match self.skip_blank(&text)? {
                Next::Token => return self.token(&text),
                Next::Include => {}
                Next::End if self.stack.len() == 1 => return Ok((Tok::End, self.end_pos(&text))),
                Next::End => self.leave_file()?,
            }
        }
    }

    fn cur(&mut self) -> &mut Input {
        self.stack.last_mut().expect("the main file is always open")
    }

    /// Position of `len` bytes from the current offset.
    fn pos(&self, len: usize) -> Pos {
        let i = self.stack.last().expect("the main file is always open");
        let col = (i.offset - i.line_start + 1) as u32;
        Pos { file: i.file, line: i.line, col, start: i.offset, end: i.offset + len }
    }

    /// Position after the last character of the file, not on an empty line after
    /// the last newline.
    fn end_pos(&self, text: &[u8]) -> Pos {
        let p = self.pos(0);
        if p.col > 1 || p.line == 1 || p.start == 0 {
            return p;
        }
        let body = &text[..p.start - 1];
        let start = body.iter().rposition(|c| *c == b'\n').map_or(0, |p| p + 1);
        Pos { line: p.line - 1, col: (body.len() - start + 1) as u32, ..p }
    }

    fn error<T>(&self, pos: Pos, msg: impl Into<String>) -> CfResult<T> {
        let file = self.files[pos.file as usize].clone();
        Err(Box::new(CfError { msg: msg.into(), file, line: pos.line, col: pos.col }))
    }

    /// Skip white space and comments and process an include directive.
    fn skip_blank(&mut self, text: &[u8]) -> CfResult<Next> {
        loop {
            let cli = self.cli;
            let i = self.cur();
            if !cli && i.offset == i.line_start && self.include(text)? {
                return Ok(Next::Include);
            }
            let i = self.cur();
            match text[i.offset..] {
                [] => return Ok(Next::End),
                [b' ' | b'\t', ..] => i.offset += 1,
                [b'\n', ..] => i.newline(),
                [b'#', ..] => i.offset += span(&text[i.offset..], |c| c != b'\n'),
                [b'/', b'*', ..] => self.skip_comment(text)?,
                _ => return Ok(Next::Token),
            }
        }
    }

    fn skip_comment(&mut self, text: &[u8]) -> CfResult {
        self.cur().offset += 2;
        loop {
            let i = self.cur();
            match text[i.offset..] {
                [] => {
                    let p = self.end_pos(text);
                    return self.error(p, "Unterminated comment");
                }
                [b'*', b'/', ..] => {
                    i.offset += 2;
                    return Ok(());
                }
                [b'/', b'*', ..] => return self.error(self.pos(2), "Comment nesting not supported"),
                [b'\n', ..] => i.newline(),
                _ => i.offset += 1,
            }
        }
    }

    fn token(&mut self, text: &[u8]) -> CfResult<(Tok, Pos)> {
        let rest = &text[self.cur().offset..];
        match rest[0] {
            b'"' => return self.string(rest),
            b'\'' => return self.apostrophed(rest),
            _ => {}
        }
        let quick = quick_match(rest);
        if let Some(Match { len, kind: Kind::Ident }) = quick {
            let pos = self.pos(len);
            self.cur().offset = pos.end;
            return Ok((Tok::Ident(self.name(&rest[..len])), pos));
        }
        // Otherwise there may be an operator only.
        if let Some(m) = quick.or_else(|| longest_match(rest)) {
            // All tokens consist of ASCII characters.
            let mut t = std::str::from_utf8(&rest[..m.len]).unwrap_or_default();
            if m.kind == Kind::Ip6 && Ip6::parse(t).is_none() {
                // An address before a colon, as in labels of a case.
                t = t.strip_suffix(':').filter(|s| Ip6::parse(s).is_some()).unwrap_or(t);
            }
            let pos = self.pos(t.len());
            let tok = make_token(m.kind, t).or_else(|e| self.error(pos, e))?;
            self.cur().offset = pos.end;
            return Ok((tok, pos));
        }
        let Some(op) = operator(rest) else {
            return self.error(self.pos(1), "Unknown character");
        };
        let pos = self.pos(op.len());
        self.cur().offset = pos.end;
        Ok((Tok::Op(op), pos))
    }

    /// Shared text of an identifier. Most of them are repeated many times.
    fn name(&mut self, s: &[u8]) -> Rc<str> {
        let hash = self.hasher.hash_one(s);
        if let Some(n) = self.names.find(hash, |n| n.as_bytes() == s) {
            return n.clone();
        }
        let name: Rc<str> = String::from_utf8_lossy(s).into();
        let hasher = &self.hasher;
        self.names.insert_unique(hash, name.clone(), |n| hasher.hash_one(n.as_bytes()));
        name
    }

    /// Finish a token closed by a quote at `rest[len - 1]`.
    fn quoted(&mut self, len: usize, tok: impl FnOnce(&[u8]) -> Tok, rest: &[u8]) -> (Tok, Pos) {
        let mut pos = self.pos(len);
        pos.col += len as u32 - 1;
        self.cur().offset = pos.end;
        (tok(&rest[1..len - 1]), pos)
    }

    fn string(&mut self, rest: &[u8]) -> CfResult<(Tok, Pos)> {
        let len = 1 + span(&rest[1..], |c| c != b'"' && c != b'\n');
        if rest.get(len) != Some(&b'"') {
            let mut p = self.pos(len);
            p.col += len as u32;
            return self.error(p, "Unterminated string");
        }
        Ok(self.quoted(len + 1, |s| Tok::Text(String::from_utf8_lossy(s).into()), rest))
    }

    fn apostrophed(&mut self, rest: &[u8]) -> CfResult<(Tok, Pos)> {
        let len = 1 + span(&rest[1..], |c| is_ident_char(c) || matches!(c, b'-' | b'.' | b':'));
        if rest.get(len) != Some(&b'\'') {
            let mut p = self.pos(len);
            p.col += len as u32;
            let end = matches!(rest.get(len), None | Some(b'\n'));
            return self.error(
                p,
                if end { "Unterminated symbol" } else { "Invalid character in apostrophed symbol" },
            );
        }
        Ok(self.quoted(len + 1, |s| Tok::Ident(String::from_utf8_lossy(s).into()), rest))
    }

    // Includes

    /// Process a directive `include "..." ;` at the beginning of a line. Returns
    /// `false` when there is none.
    fn include(&mut self, text: &[u8]) -> CfResult<bool> {
        let blank = |s: &[u8]| span(s, |c| c == b' ' || c == b'\t');
        let line = &text[self.cur().offset..];
        let mut p = blank(line);
        if !line[p..].starts_with(b"include") {
            return Ok(false);
        }
        p += 7;
        p += blank(&line[p..]);
        if line.get(p) != Some(&b'"') {
            return Ok(false);
        }
        p += 1;
        let arg = span(&line[p..], |c| c != b'"' && c != b'\n');
        let mut end = p + arg;
        let mut pos = self.pos(0);
        pos.col += p as u32;
        if arg == 0 && line.get(p) == Some(&b'"') {
            return self.error(pos, "Include with empty argument");
        }
        if line.get(end) == Some(&b'"') {
            end += 1;
            end += blank(&line[end..]);
        }
        if end == p + arg || line.get(end) != Some(&b';') {
            return self.error(pos, "Unterminated include");
        }
        let arg = String::from_utf8_lossy(&line[p..p + arg]).into_owned();
        self.cur().offset += end + 1;
        self.enter_include(&arg, pos)?;
        Ok(true)
    }

    fn enter_include(&mut self, arg: &str, pos: Pos) -> CfResult {
        if self.stack.len() as u32 >= MAX_INCLUDE_DEPTH {
            return self.error(pos, "Max include depth reached");
        }
        let dir = Path::new(&self.files[pos.file as usize]).parent().filter(|d| !d.as_os_str().is_empty());
        let path = if arg.starts_with('/') {
            arg.to_string()
        } else {
            format!("{}/{arg}", dir.unwrap_or(Path::new(".")).display())
        };
        if !arg.contains(['?', '*', '[']) {
            return self.open_include(PathBuf::from(path), vec![], pos);
        }
        let found = super::glob::glob(&path)
            .or_else(|e| self.error(pos, format!("Unable to match pattern {path}: {}", errno_text(&e))))?;
        let mut files = vec![];
        for f in found {
            match std::fs::metadata(&f) {
                Ok(m) if m.is_dir() => {}
                Ok(_) => files.push(f),
                Err(e) => {
                    let msg = format!("Unable to stat included file {}: {}", f.display(), errno_text(&e));
                    return self.error(pos, msg);
                }
            }
        }
        files.reverse();
        match files.pop() {
            Some(first) => self.open_include(first, files, pos),
            None => Ok(()),
        }
    }

    fn open_include(&mut self, path: PathBuf, pending: Vec<PathBuf>, pos: Pos) -> CfResult {
        match std::fs::read(&path) {
            Ok(text) => {
                self.push_input(path.display().to_string(), text.into(), pos, pending);
                Ok(())
            }
            Err(e) => self
                .error(pos, format!("Unable to open included file {}: {}", path.display(), errno_text(&e))),
        }
    }

    /// Return to the including file, or go on with the next one matching the
    /// same pattern.
    fn leave_file(&mut self) -> CfResult {
        let mut done = self.stack.pop().expect("the main file is always open");
        match done.pending.pop() {
            Some(next) => self.open_include(next, done.pending, done.origin),
            None => Ok(()),
        }
    }

    /// Source text between two positions of the same file.
    pub fn source(&self, from: Pos, to: Pos) -> String {
        let text = &self.texts[from.file as usize];
        let range = from.start..if from.file == to.file { to.end } else { text.len() };
        String::from_utf8_lossy(text.get(range).unwrap_or_default()).into_owned()
    }
}

/// Text of a system error without the number, as `%m` prints it.
pub(crate) fn errno_text(e: &std::io::Error) -> String {
    let s = e.to_string();
    match s.rfind(" (os error ") {
        Some(p) => s[..p].into(),
        None => s,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The shortcut never differs from the complete rules.
    #[test]
    fn quick_match_is_right() {
        let pieces: &[&str] = &[
            "0", "1", "12", "255", "0x", "a", "f", "ab", "hex", "else", "x", "_", ":", "::", ".", "..", " ",
            ";", "/", "-", "1.2.3.4", "10.0.0.0", "00:11:22:33:44:55", "2001:db8", "0123456789",
            "abcdefabcdef",
        ];
        let mut n = 1u64;
        let mut quick = 0;
        for _ in 0..200_000 {
            let mut s = String::new();
            for _ in 0..5 {
                n = n.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
                s += pieces[(n >> 33) as usize % pieces.len()];
            }
            if let Some(m) = quick_match(s.as_bytes()) {
                let all = longest_match(s.as_bytes()).unwrap();
                assert_eq!((m.kind, m.len), (all.kind, all.len), "{s}");
                quick += 1;
            }
            let op = OPERATORS.iter().find(|o| s.starts_with(**o)).copied();
            assert_eq!(operator(s.as_bytes()), op);
        }
        assert!(quick > 50_000, "{quick}");
    }
}
