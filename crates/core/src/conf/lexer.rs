//! Lexical analysis (`conf/cf-lex.l`).
//!
//! Identifiers are not resolved by the lexer. Whether an identifier acts as a
//! keyword or as a symbol is decided by the parser: a name defined by the user
//! in the current scope takes precedence over a keyword of the same name, with
//! a warning when it gets defined.
//!
//! The input is processed as bytes, so files in any encoding superset of ASCII
//! are accepted.

use super::symbols::{name_hash, spread, Name};
use super::{CfError, CfResult};
use crate::attrs::Adata;
use bird_lib::text::{self, decode};
use bird_lib::{Ip4, Ip6, MacAddr, Rd};
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::fs::FileTypeExt;
use std::path::Path;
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
    Ident(Name),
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
    /// Offset in the file, to copy expressions of `bt_assert`.
    pub start: u32,
    pub end: u32,
}

/// Source of tokens with a stack of included files.
pub struct Lexer {
    pub files: Vec<Rc<str>>,
    pub(super) patterns: Option<Box<super::glob::Patterns>>,
    /// Length of all texts read so far.
    pub size: usize,
    /// The file being read.
    cur: Input,
    /// Files which include it, the main one first.
    outer: Vec<Input>,
    /// Identifiers seen so far.
    names: hashbrown::HashTable<Name>,
    /// Lexing a CLI command: no includes.
    pub cli: bool,
}

struct Input {
    /// Piece of the text which is being read. It ends with a whole line.
    text: Rc<[u8]>,
    /// The piece before it, see [`Lexer::source`].
    last_text: Rc<[u8]>,
    /// Following pieces
    source: Source,
    file: u32,
    /// Position of the piece in the file. Offsets below are in the piece.
    base: usize,
    offset: usize,
    line: u32,
    line_start: usize,
    /// The directive which included this file, for error messages.
    origin: Pos,
    /// Further files matched by the same directive, in reverse order.
    pending: Vec<String>,
}

impl Input {
    fn new(file: usize, text: Rc<[u8]>, source: Source, origin: Pos, pending: Vec<String>) -> Input {
        let last_text = Rc::default();
        Input { text, last_text, source, file: file as u32, base: 0, offset: 0, line: 1, line_start: 0, origin, pending }
    }
    fn newline(&mut self) {
        self.offset += 1;
        self.line += 1;
        self.line_start = self.offset;
    }
}

/// What follows after white space.
enum Next {
    Token,
    /// Another piece of the text or an included file
    OtherText,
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

/// What a token may be according to its first character.
#[derive(Clone, Copy, PartialEq)]
enum Class {
    /// It may be a name.
    Letter,
    /// A character of a name which cannot be the first one.
    Digit,
    /// Punctuation, except for characters which may begin something else.
    Operator,
    Blank,
    Newline,
    Other,
}

/// Most of the text of a configuration goes through this.
static CLASSES: [Class; 256] = {
    let mut t = [Class::Other; 256];
    let mut c = 0;
    while c < 256 {
        t[c] = match c as u8 {
            b'a'..=b'z' | b'A'..=b'Z' | b'_' => Class::Letter,
            b'0'..=b'9' => Class::Digit,
            b';' | b',' | b'{' | b'}' | b'(' | b')' | b'.' | b'=' | b'+' | b'-' | b'[' | b']' | b'<' | b'>' | b'~'
            | b'!' | b'&' | b'|' | b'*' | b'%' | b'?' => Class::Operator,
            b' ' | b'\t' => Class::Blank,
            b'\n' => Class::Newline,
            _ => Class::Other,
        };
        c += 1;
    }
    t
};

fn is_ident_start(c: u8) -> bool {
    CLASSES[c as usize] == Class::Letter
}
fn is_ident_char(c: u8) -> bool {
    matches!(CLASSES[c as usize], Class::Letter | Class::Digit)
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

/// Value of less than ten digits
fn decimal(s: &[u8]) -> u32 {
    s.iter().fold(0, |n, c| n * 10 + u32::from(c - b'0'))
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

/// Longer names and numbers may be byte strings.
const QUICK_LEN: usize = 19;

/// Comparison of names. Those of a usual length need no loop, just two comparisons of parts
/// which may overlap.
#[inline]
pub(super) fn is_same(a: &[u8], b: &[u8]) -> bool {
    fn ends<const N: usize>(s: &[u8]) -> (Option<&[u8; N]>, Option<&[u8; N]>) {
        (s.first_chunk(), s.last_chunk())
    }
    a.len() == b.len()
        && match a.len() {
            4..=8 => ends::<4>(a) == ends::<4>(b),
            9..=16 => ends::<8>(a) == ends::<8>(b),
            _ => a == b,
        }
}

/// Shared text of an identifier. Most of them are repeated many times.
fn shared_name(names: &mut hashbrown::HashTable<Name>, s: &[u8]) -> Name {
    let hash = name_hash(s);
    if let Some(n) = names.find(spread(hash), |n| is_same(n.as_bytes(), s)) {
        return n.clone();
    }
    let text = std::str::from_utf8(s).map_or_else(|_| String::from_utf8_lossy(s).into(), Rc::from);
    let name = Name::with_hash(text, hash);
    names.insert_unique(spread(hash), name.clone(), Name::hash);
    name
}

/// The same for the most frequent tokens, whose beginning says enough. `None`
/// means that [`longest_match`] has to decide.
fn quick_match(s: &[u8]) -> Option<Match> {
    let next = |n: usize| s.get(n).copied().unwrap_or(b' ');
    if is_ident_start(next(0)) {
        let len = span(s, is_ident_char);
        return (len <= QUICK_LEN && next(len) != b':').then_some(Match { len, kind: Kind::Ident });
    }
    let len = digits(s);
    if len == 0 || len > QUICK_LEN {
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
    let next = s.get(1).copied().unwrap_or(b' ');
    Some(match (s.first()?, next) {
        (b';', _) => ";",
        (b',', _) => ",",
        (b'{', _) => "{",
        (b'}', _) => "}",
        (b'/', _) => "/",
        (b'(', _) => "(",
        (b')', _) => ")",
        (b'.', b'.') => "..",
        (b'.', _) => ".",
        (b'=', b']') => "=]",
        (b'=', _) => "=",
        (b'[', b'=') => "[=",
        (b'[', _) => "[",
        (b']', _) => "]",
        (b'!', b'=') => "!=",
        (b'!', b'~') => "!~",
        (b'!', _) => "!",
        (b'<', b'=') => "<=",
        (b'<', _) => "<",
        (b'>', b'=') => ">=",
        (b'>', _) => ">",
        (b'&', b'&') => "&&",
        (b'|', b'|') => "||",
        (b'|', _) => "|",
        (b'-', b'>') => "->",
        (b'-', _) => "-",
        (b'+', b'+') => "++",
        (b'+', _) => "+",
        (b':', _) => ":",
        (b'*', _) => "*",
        (b'%', _) => "%",
        (b'~', _) => "~",
        (b'?', _) => "?",
        _ => return None,
    })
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
    /// Lexer of a text in memory.
    pub fn new(name: &str, text: Rc<[u8]>, cli: bool) -> Lexer {
        Lexer::of_source(name, text, Source::default(), cli)
    }
    /// Lexer of a file, given by its first piece and the rest, see [`Source::open`].
    pub(super) fn of_source(name: &str, text: Rc<[u8]>, source: Source, cli: bool) -> Lexer {
        let size = text.len();
        let cur = Input::new(0, text, source, Pos::default(), vec![]);
        Lexer {
            files: vec![name.into()],
            patterns: None,
            size,
            cur,
            outer: vec![],
            names: Default::default(),
            cli,
        }
    }
    /// Go on with the next piece of a file which was read to its end; `false` when there
    /// is none.
    fn next_piece(&mut self) -> CfResult<bool> {
        let text = match self.cur.source.next_piece() {
            Ok(text) if text.is_empty() => return Ok(false),
            Ok(text) => text,
            Err(e) => {
                let file = &self.files[self.cur.file as usize];
                return self.error(self.pos(0), format!("Unable to read file {file}: {}", errno_text(&e)));
            }
        };
        let i = &mut self.cur;
        i.base += i.text.len();
        i.line_start -= i.text.len();
        i.offset = 0;
        self.size += text.len();
        i.last_text = std::mem::replace(&mut i.text, text.into());
        Ok(true)
    }

    /// Read the next token, entering included files transparently.
    #[inline]
    pub fn read(&mut self, tok: &mut Tok, pos: &mut Pos) -> CfResult {
        if self.read_usual(tok, pos).is_some() { Ok(()) } else { self.read_any(tok, pos) }
    }
    /// Read a short name, a number or an operator after spaces and newlines, which is
    /// nearly everything. For other tokens, nothing happens.
    #[inline(always)]
    fn read_usual(&mut self, tok: &mut Tok, pos: &mut Pos) -> Option<()> {
        let i = &mut self.cur;
        let text = &i.text[..];
        let (mut start, mut line, mut line_start) = (i.offset, i.line, i.line_start);
        let class = loop {
            match CLASSES[*text.get(start)? as usize] {
                Class::Blank => start += 1,
                Class::Newline => {
                    start += 1;
                    (line, line_start) = (line + 1, start);
                }
                class => break class,
            }
        };
        let rest = &text[start..];
        let len = match class {
            Class::Letter => {
                let len = span(rest, is_ident_char);
                let is_include = || rest.starts_with(b"include") && text[line_start..start].iter().all(|c| *c <= b' ');
                if rest.get(len) == Some(&b':') || len > QUICK_LEN || rest[0] == b'i' && is_include() {
                    return None;
                }
                *tok = Tok::Ident(shared_name(&mut self.names, &rest[..len]));
                len
            }
            Class::Digit => {
                let len = digits(rest);
                let next = *rest.get(len)?;
                if next == b'.' || next == b':' || is_ident_char(next) || len > 9 {
                    return None;
                }
                *tok = Tok::Num(decimal(&rest[..len]));
                len
            }
            Class::Operator => {
                let op = operator(rest)?;
                *tok = Tok::Op(op);
                op.len()
            }
            _ => return None,
        };
        let col = (start - line_start + 1) as u32;
        *pos = Pos { file: i.file, line, col, start: (i.base + start) as u32, end: (i.base + start + len) as u32 };
        (i.offset, i.line, i.line_start) = (start + len, line, line_start);
        Some(())
    }
    #[inline(never)]
    fn read_any(&mut self, tok: &mut Tok, pos: &mut Pos) -> CfResult {
        loop {
            let text = self.cur.text.clone();
            match self.skip_blank(&text)? {
                Next::Token => {
                    *tok = self.token(&text, pos)?;
                    return Ok(());
                }
                Next::OtherText => {}
                Next::End if self.next_piece()? => {}
                Next::End if self.outer.is_empty() => {
                    (*tok, *pos) = (Tok::End, self.end_pos(&text));
                    return Ok(());
                }
                Next::End => self.leave_file()?,
            }
        }
    }
    pub fn next_token(&mut self) -> CfResult<(Tok, Pos)> {
        let mut t = (Tok::End, Pos::default());
        self.read(&mut t.0, &mut t.1)?;
        Ok(t)
    }

    /// Position of `len` bytes from the current offset.
    fn pos(&self, len: usize) -> Pos {
        let i = &self.cur;
        let col = (i.offset - i.line_start + 1) as u32;
        let start = i.base + i.offset;
        Pos { file: i.file, line: i.line, col, start: start as u32, end: (start + len) as u32 }
    }

    /// Position after the last character of the file, not on an empty line after
    /// the last newline.
    fn end_pos(&self, text: &[u8]) -> Pos {
        let p = self.pos(0);
        if p.col > 1 || p.line == 1 || self.cur.offset == 0 {
            return p;
        }
        let body = &text[..self.cur.offset - 1];
        let start = body.iter().rposition(|c| *c == b'\n').map_or(0, |p| p + 1);
        Pos { line: p.line - 1, col: (body.len() - start + 1) as u32, ..p }
    }

    fn error<T>(&self, pos: Pos, msg: impl Into<String>) -> CfResult<T> {
        let file = self.files[pos.file as usize].to_string();
        Err(Box::new(CfError { msg: msg.into(), file, line: pos.line, col: pos.col }))
    }

    /// Skip white space and comments and process an include directive.
    fn skip_blank(&mut self, text: &[u8]) -> CfResult<Next> {
        loop {
            if self.cur.offset == self.cur.line_start && !self.cli && self.include(text)? {
                return Ok(Next::OtherText);
            }
            let i = &mut self.cur;
            i.offset += span(&text[i.offset..], |c| c == b' ' || c == b'\t');
            match text[i.offset..] {
                [] => return Ok(Next::End),
                [b'\n', ..] => i.newline(),
                [b'#', ..] => i.offset += span(&text[i.offset..], |c| c != b'\n'),
                [b'/', b'*', ..] if self.skip_comment()? => return Ok(Next::OtherText),
                [b'/', b'*', ..] => {}
                _ => return Ok(Next::Token),
            }
        }
    }

    /// The result tells whether it goes on in another piece.
    fn skip_comment(&mut self) -> CfResult<bool> {
        self.cur.offset += 2;
        let (mut text, mut is_other) = (self.cur.text.clone(), false);
        loop {
            if self.cur.offset == text.len() && self.next_piece()? {
                (text, is_other) = (self.cur.text.clone(), true);
            }
            let i = &mut self.cur;
            match text[i.offset..] {
                [] => {
                    let p = self.end_pos(&text);
                    return self.error(p, "Unterminated comment");
                }
                [b'*', b'/', ..] => {
                    i.offset += 2;
                    return Ok(is_other);
                }
                [b'/', b'*', ..] => return self.error(self.pos(2), "Comment nesting not supported"),
                [b'\n', ..] => i.newline(),
                _ => i.offset += 1,
            }
        }
    }

    fn token(&mut self, text: &[u8], pos: &mut Pos) -> CfResult<Tok> {
        let rest = &text[self.cur.offset..];
        let class = CLASSES[rest[0] as usize];
        if class == Class::Operator {
            return self.operator(rest, pos);
        }
        let quick = quick_match(rest);
        if let Some(Match { len, kind: Kind::Ident }) = quick {
            *pos = self.take(len);
            return Ok(Tok::Ident(shared_name(&mut self.names, &rest[..len])));
        }
        match rest[0] {
            b'"' => return self.string(rest, pos),
            b'\'' => return self.apostrophed(rest, pos),
            _ => {}
        }
        match quick.or_else(|| longest_match(rest)) {
            Some(m) => self.literal(rest, m, pos),
            None => self.operator(rest, pos),
        }
    }
    /// Go over a token of this length.
    fn take(&mut self, len: usize) -> Pos {
        let pos = self.pos(len);
        self.cur.offset += len;
        pos
    }
    fn operator(&mut self, rest: &[u8], pos: &mut Pos) -> CfResult<Tok> {
        let Some(op) = operator(rest) else {
            return self.error(self.pos(1), "Unknown character");
        };
        *pos = self.take(op.len());
        Ok(Tok::Op(op))
    }
    /// Token other than a name.
    fn literal(&mut self, rest: &[u8], mut m: Match, pos: &mut Pos) -> CfResult<Tok> {
        // It cannot overflow.
        if m.kind == Kind::Num && m.len < 10 {
            *pos = self.take(m.len);
            return Ok(Tok::Num(decimal(&rest[..m.len])));
        }
        // All tokens consist of ASCII characters.
        let mut t = std::str::from_utf8(&rest[..m.len]).unwrap_or_default();
        if m.kind == Kind::Ip6 && Ip6::parse(t).is_none() {
            // An address before a colon, as in labels of a case
            if let Some(s) = t.strip_suffix(':') {
                let kind = longest_match(s.as_bytes()).filter(|x| x.len == s.len()).map(|x| x.kind);
                if kind == Some(Kind::Mac) || Ip6::parse(s).is_some() {
                    (t, m.kind) = (s, kind.unwrap_or(m.kind));
                }
            }
        }
        let place = self.pos(t.len());
        let tok = make_token(m.kind, t).or_else(|e| self.error(place, e))?;
        *pos = self.take(t.len());
        Ok(tok)
    }

    /// Go over a token of this length which is closed by a quote.
    fn quoted(&mut self, len: usize, pos: &mut Pos) {
        *pos = self.take(len);
        pos.col += len as u32 - 1;
    }

    fn string(&mut self, rest: &[u8], pos: &mut Pos) -> CfResult<Tok> {
        let len = 1 + span(&rest[1..], |c| c != b'"' && c != b'\n');
        if rest.get(len) != Some(&b'"') {
            let mut p = self.pos(len);
            p.col += len as u32;
            return self.error(p, "Unterminated string");
        }
        self.quoted(len + 1, pos);
        Ok(Tok::Text(decode(&rest[1..len]).into()))
    }

    fn apostrophed(&mut self, rest: &[u8], pos: &mut Pos) -> CfResult<Tok> {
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
        self.quoted(len + 1, pos);
        Ok(Tok::Ident(shared_name(&mut self.names, &rest[1..len])))
    }

    // Includes

    /// Process a directive `include "..." ;` at the beginning of a line. Returns
    /// `false` when there is none.
    fn include(&mut self, text: &[u8]) -> CfResult<bool> {
        let blank = |s: &[u8]| span(s, |c| c == b' ' || c == b'\t');
        let line = &text[self.cur.offset..];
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
        let arg = decode(&line[p..p + arg]).into_owned();
        self.cur.offset += end + 1;
        self.enter_include(&arg, pos)?;
        Ok(true)
    }

    fn enter_include(&mut self, arg: &str, pos: Pos) -> CfResult {
        if self.outer.len() as u32 + 1 >= MAX_INCLUDE_DEPTH {
            return self.error(pos, "Max include depth reached");
        }
        let dir = Path::new(&*self.files[pos.file as usize]).parent().filter(|d| !d.as_os_str().is_empty());
        let path = if arg.starts_with('/') {
            arg.to_string()
        } else {
            format!("{}/{arg}", dir.unwrap_or(Path::new(".")).display())
        };
        if !arg.contains(['?', '*', '[']) {
            return self.open_include(path, vec![], pos);
        }
        let found = super::glob::glob(&path, self.patterns.as_deref_mut())
            .or_else(|e| self.error(pos, format!("Unable to match pattern {path}: {}", errno_text(&e))))?;
        let mut files = vec![];
        for f in found {
            match std::fs::metadata(text::path(&f)) {
                Ok(m) if m.is_dir() => {}
                Ok(_) => files.push(f),
                Err(e) => {
                    let msg = format!("Unable to stat included file {f}: {}", errno_text(&e));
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

    fn open_include(&mut self, path: String, pending: Vec<String>, pos: Pos) -> CfResult {
        match Source::open(&text::path(&path)) {
            Ok((text, source)) => {
                self.size += text.len();
                let new = Input::new(self.files.len(), text, source, pos, pending);
                self.files.push(path.into());
                self.outer.push(std::mem::replace(&mut self.cur, new));
                Ok(())
            }
            Err(e) => self.error(pos, format!("Unable to open included file {path}: {}", errno_text(&e))),
        }
    }

    /// Return to the including file, or go on with the next one matching the
    /// same pattern.
    fn leave_file(&mut self) -> CfResult {
        let Some(outer) = self.outer.pop() else { return Ok(()) };
        let mut done = std::mem::replace(&mut self.cur, outer);
        match done.pending.pop() {
            Some(next) => self.open_include(next, done.pending, done.origin),
            None => Ok(()),
        }
    }

    /// Text between two positions of a file, if it was read recently: in the last two pieces.
    pub fn source(&self, file: u32, range: std::ops::Range<u32>) -> Option<Vec<u8>> {
        let i = self.outer.iter().chain([&self.cur]).find(|i| i.file == file)?;
        let base = i.base - i.last_text.len();
        let (start, end) = ((range.start as usize).checked_sub(base)?, (range.end as usize).checked_sub(base)?);
        let text = i.last_text.iter().chain(&*i.text).copied();
        (start <= end).then(|| text.skip(start).take(end - start).collect())
    }
}

/// The rest of a file. A large file is read in pieces, because routes and sets made of it
/// need the memory.
#[derive(Default)]
pub(super) struct Source {
    file: Option<File>,
    /// Beginning of a line whose end was not read yet
    line: Vec<u8>,
}
/// Usual length of a piece
const PIECE: usize = 1 << 18;

impl Source {
    /// Open a file and read the first piece.
    pub fn open(path: &Path) -> io::Result<(Rc<[u8]>, Source)> {
        let mut file = File::open(path)?;
        if file.metadata()?.file_type().is_char_device() {
            return Ok((read_device(&mut file)?.into(), Source::default()));
        }
        let mut source = Source { file: Some(file), line: vec![] };
        Ok((source.next_piece()?.into(), source))
    }
    /// The next piece, which ends with a whole line if it is not the last one. It is empty at
    /// the end.
    fn next_piece(&mut self) -> io::Result<Vec<u8>> {
        let mut text = std::mem::take(&mut self.line);
        while let Some(file) = &mut self.file {
            let read = file.take(PIECE as u64).read_to_end(&mut text)?;
            if read < PIECE {
                self.file = None;
            } else if let Some(end) = text.iter().rposition(|c| *c == b'\n') {
                self.line = text.split_off(end + 1);
                break;
            }
        }
        Ok(text)
    }
}

/// Content of a device. It may have no end, so nothing is read behind a zero octet, as it
/// is an error there.
fn read_device(file: &mut File) -> io::Result<Vec<u8>> {
    let mut text = Vec::new();
    let mut part = [0; 4096];
    loop {
        let read = match file.read(&mut part) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            r => &part[..r?],
        };
        text.extend(read);
        if read.is_empty() || read.contains(&0) {
            return Ok(text);
        }
    }
}

/// Text of a system error without the number, as `%m` prints it.
pub(crate) fn errno_text(e: &io::Error) -> String {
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
        }
        assert!(quick > 50_000, "{quick}");
    }

    /// Both ways of reading give the same tokens at the same positions.
    #[test]
    fn usual_tokens_are_right() {
        let pieces: &[&str] = &[
            "0", "17", "4294967295", "123456789", "1234567890", "0x1f", "a", "interface", "include", "i", "else", ":",
            "::", ".", "..", " ", "  ", "\t", "\n", "\n", ";", "/", "/* x\n */", "# y\n", "-", "->", "1.2.3.4",
            "00:11:22:33:44:55", "2001:db8::1", "abcdefabcdefabcdefab", "\"text\"", "'name'", "$", "[", "=", "=]", "(",
        ];
        let mut n = 7u64;
        let (mut tokens, mut usual) = (0, 0);
        for _ in 0..20_000 {
            let mut s = String::new();
            for _ in 0..8 {
                n = n.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(1);
                s += pieces[(n >> 33) as usize % pieces.len()];
            }
            let new = || Lexer::new("file", s.as_bytes().into(), false);
            let (mut a, mut b) = (new(), new());
            loop {
                let (mut tok, mut pos) = (Tok::End, Pos::default());
                let expected = b.read_any(&mut tok, &mut pos).map(|()| (tok, pos));
                usual += new().read_usual(&mut Tok::End, &mut Pos::default()).is_some() as u32;
                let found = a.next_token();
                assert_eq!(found, expected, "{s:?}");
                tokens += 1;
                if !matches!(&found, Ok((t, _)) if *t != Tok::End) {
                    break;
                }
            }
        }
        assert!(usual > tokens / 4, "{usual} of {tokens}");
    }

    /// Pieces of a file end anywhere, without any effect on tokens and their positions.
    #[test]
    fn pieces() {
        let dir = std::env::temp_dir().join(format!("bird-lexer-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("large.conf");
        let some = "route 10.0.0.0/8 via \"eth0\"; # comment\n/* one\n two */ x = 'a.b';\n\n";
        let comment = format!("/*{}*/ y;\n", "long\n".repeat(PIECE / 2));
        let line = format!("{};\n", "word ".repeat(PIECE / 3));
        let text = [&some.repeat(3 * PIECE / some.len()), &comment, &line, &some.repeat(PIECE / some.len()), "end"].concat();
        for end in ["", "\n", "\n\n", " /* a\n", "\n#", "\n\""] {
            let text = text.clone() + end;
            std::fs::write(&path, &text).unwrap();
            let (first, source) = Source::open(&path).unwrap();
            assert!(first.len() <= PIECE);
            let mut parts = Lexer::of_source("file", first, source, false);
            let mut whole = Lexer::new("file", text.as_bytes().into(), false);
            loop {
                let (a, b) = (whole.next_token(), parts.next_token());
                assert_eq!(a, b);
                match a {
                    Ok((Tok::End, _)) | Err(_) => break,
                    Ok((_, pos)) => {
                        let text = text.as_bytes()[pos.start as usize..pos.end as usize].to_vec();
                        assert_eq!(whole.source(0, pos.start..pos.end).as_ref(), Some(&text));
                        assert_eq!(parts.source(0, pos.start..pos.end), Some(text));
                    }
                }
            }
            assert_eq!((whole.size, parts.size), (text.len(), text.len()));
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn operators() {
        for a in 0..128u8 {
            for b in 0..128u8 {
                let s = [a, b];
                let op = OPERATORS.iter().find(|o| s.starts_with(o.as_bytes())).copied();
                assert_eq!(operator(&s), op, "{s:?}");
                assert_eq!(operator(&s[..1]), OPERATORS.iter().find(|o| o.as_bytes() == &s[..1]).copied());
            }
        }
    }
}
