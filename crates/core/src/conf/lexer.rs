//! Lexical analysis (`conf/cf-lex.l`).
//!
//! Identifiers are not resolved by the lexer. Whether an identifier acts as a
//! keyword or as a symbol is decided by the parser: a name defined by the user
//! in the current scope takes precedence over a keyword of the same name, with
//! a warning when it gets defined.

use super::CfResult;
use bird_lib::{Ip4, Ip6, MacAddr, Rd};
use std::path::PathBuf;
use std::rc::Rc;

#[derive(Clone, PartialEq, Debug)]
pub enum Tok {
    Num(u32),
    Ip4(Ip4),
    Ip6(Ip6),
    Rd(Rd),
    Mac(MacAddr),
    Text(Rc<str>),
    /// `hex:...` or other byte strings.
    Bytes(Rc<[u8]>),
    /// Identifier or keyword.
    Ident(Rc<str>),
    /// Symbol in apostrophes, never a keyword.
    Quoted(Rc<str>),
    /// Operator or punctuation: `;`, `{`, `!=`, `~`, `..`, `&&` and so on.
    Op(&'static str),
    End,
}

/// Position of a token.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Pos {
    pub file: u32,
    pub line: u32,
    pub col: u32,
    /// Offset in the source text, to copy expressions of `bt_assert`.
    pub start: usize,
    pub end: usize,
}

/// Source of tokens with a stack of included files.
pub struct Lexer {
    pub files: Vec<String>,
    /// Text of all files by number.
    pub texts: Vec<Rc<str>>,
    pub(crate) stack: Vec<Input>,
    /// Lexing a CLI command: no includes, and tokens such as `show` patterns.
    pub cli: bool,
}
pub(crate) struct Input {
    pub file: u32,
    pub offset: usize,
    pub line: u32,
    pub line_start: usize,
    /// Files matched by the include pattern which are waiting.
    pub pending: Vec<PathBuf>,
}

#[allow(unused_variables)]
impl Lexer {
    pub fn new(name: &str, text: &str, cli: bool) -> Lexer {
        Lexer {
            files: vec![name.into()],
            texts: vec![text.into()],
            stack: vec![Input { file: 0, offset: 0, line: 1, line_start: 0, pending: vec![] }],
            cli,
        }
    }
    /// Next token, entering included files transparently.
    pub fn next(&mut self) -> CfResult<(Tok, Pos)> {
        todo!()
    }
}

/// Keywords of the common grammar; those of protocols are in their classes.
pub const CORE_KEYWORDS: &[&str] = &[];
