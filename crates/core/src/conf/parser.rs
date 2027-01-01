//! Parser primitives shared by all grammars (`conf/confbase.Y`).
//!
//! Conventions: `eat_*` consume a token when it matches and return whether they
//! did; `expect_*` fail otherwise; other functions parse one nonterminal of the
//! same name as in the original grammar.
//!
//! ```ignore
//! fn parse_item(p: &mut Parser, cf: &mut ProtoConfig) -> CfResult<bool> {
//!     let c = cf.spec_mut::<RadvConfig>();
//!     if p.eat_kws(&["trigger"])? {
//!         c.trigger = Some(p.net_ip6()?);
//!     } else if p.eat_kws(&["max", "ra", "interval"])? {
//!         c.max_ra_int = p.expr()?;
//!     } else {
//!         return Ok(false);
//!     }
//!     Ok(true)
//! }
//! ```

use super::keywords::{meaning, AttrNames, Word};
use super::lexer::{is_same, Lexer, Pos, Tok};
use super::symbols::{Name, ScopeRef, SymClass, SymRef, Symbol, SYM_MAX_LEN};
use super::{CfError, CfResult, Config, IfaceRef, ProtoConfig};
use crate::filter::block::Block;
use crate::filter::{AttrDef, Line, Ty, Val};
use crate::log::Level;
use crate::table::TableConfig;
use crate::Core;
use bird_lib::time::{MS, S, US};
use bird_lib::{Btime, IpAddr};
use smallvec::{smallvec, SmallVec};
use std::collections::HashMap;
use std::rc::Rc;

pub struct Parser<'a> {
    pub core: &'a mut Core,
    /// Configuration being built. For CLI commands, an empty one whose scope
    /// is a child of the scope of the running configuration.
    pub cf: Config,
    pub scope: ScopeRef,
    /// Options made by `parse_start` for the current protocol, when they were
    /// replaced by those of its template.
    pub replaced_spec: Option<Box<dyn super::ProtoSpec>>,
    pub(super) declarations: HashMap<Rc<str>, Rc<ProtoConfig>>,
    pub(super) iface_names: HashMap<Rc<str>, Rc<IfaceRef>>,
    table_orders: Vec<TableOrder>,
    pub(super) labelled: Vec<super::igp::Labelled>,
    pub(super) vpn_imports: Vec<(Rc<str>, Rc<TableConfig>)>,
    pub(super) read_mode: super::ReadMode,
    /// Held by the configuration command until its outcome is known.
    pub(crate) report: Option<crate::cli::ConfigReport>,
    pub(super) earlier_mrtdumps: Vec<String>,
    /// What has to be checked when everything is known, with the place for its messages.
    end_checks: Vec<(Pos, EndCheck)>,
    pub(crate) lex: Lexer,
    pub(crate) tok: Tok,
    pub(crate) pos: Pos,
    /// Tokens read ahead.
    pub(crate) ahead: std::collections::VecDeque<(Tok, Pos)>,
    /// Position of the last consumed token.
    pub(crate) last: Pos,
    /// How far sequences of keywords starting by the current token matched.
    partial: Option<Partial>,
    attr_names: Rc<AttrNames>,
    /// Last number used in names generated from a template.
    name_counters: HashMap<String, u32>,
    /// Memory for commands of the next filter
    pub(crate) block: Block,
    /// Address on the native stack at the beginning, and how far it is possible to go
    stack: (usize, usize),
}

type EndCheck = Box<dyn FnOnce(&mut Parser<'_>) -> CfResult>;

/// A requirement on the final table options, with the protocol's source position.
struct TableOrder {
    table: Rc<TableConfig>,
    sorted: bool,
    error: &'static str,
    pos: Pos,
}

/// The longest incomplete match of a sequence of keywords.
struct Partial {
    /// Number of matching words.
    len: usize,
    /// Words which could follow.
    expecting: SmallVec<[&'static str; 4]>,
}

impl<'a> Parser<'a> {
    /// Start with the first token of the input.
    pub(crate) fn new(core: &'a mut Core, cf: Config, lex: Lexer) -> CfResult<Parser<'a>> {
        let scope = cf.root_scope.clone();
        let attr_names = core.conf.attr_names.take().unwrap_or_else(|| Rc::new(AttrNames::new(&core.classes)));
        core.conf.attr_names = Some(attr_names.clone());
        let mut p = Parser {
            core,
            cf,
            scope,
            replaced_spec: None,
            declarations: HashMap::new(),
            iface_names: HashMap::new(),
            table_orders: vec![],
            labelled: vec![],
            vpn_imports: vec![],
            read_mode: super::ReadMode::ParseOnly,
            report: None,
            earlier_mrtdumps: vec![],
            end_checks: vec![],
            lex,
            tok: Tok::End,
            pos: Pos::default(),
            ahead: Default::default(),
            last: Pos::default(),
            partial: None,
            attr_names,
            name_counters: Default::default(),
            block: Block::default(),
            stack: (stack_place(), STACK_LIMIT.with(|l| *l)),
        };
        (p.tok, p.pos) = p.lex.next_token()?;
        Ok(p)
    }

    /// Refuse terms and commands nested so deep that they would need more of the native
    /// stack than there is. It is measured, as they differ a lot, and the original accepts
    /// thousands of levels.
    pub(crate) fn check_nesting(&self) -> CfResult {
        if self.stack.0.abs_diff(stack_place()) > self.stack.1 {
            return self.err("Expression or commands nested too deep");
        }
        Ok(())
    }

    /// Do this at the end of the configuration, because it needs definitions which may come later. Its
    /// messages are about the present place.
    pub fn check_at_end(&mut self, check: impl FnOnce(&mut Parser<'_>) -> CfResult + 'static) {
        self.end_checks.push((self.last, Box::new(check)));
    }
    pub(super) fn run_end_checks(&mut self) -> CfResult {
        let last = self.last;
        for (place, check) in std::mem::take(&mut self.end_checks) {
            self.last = place;
            check(self)?;
        }
        self.last = last;
        Ok(())
    }

    // Errors are cold, so that code for them is not between parts of grammars which are always run.

    /// Error at the last consumed token (`cf_error`).
    #[cold]
    #[inline(never)]
    pub fn err<T>(&self, msg: impl std::fmt::Display) -> CfResult<T> {
        Err(self.error(msg))
    }
    #[cold]
    #[inline(never)]
    pub fn error(&self, msg: impl std::fmt::Display) -> Box<CfError> {
        self.error_at(self.last, msg.to_string())
    }
    fn error_at(&self, pos: Pos, msg: String) -> Box<CfError> {
        let file = self.lex.files.get(pos.file as usize).cloned().unwrap_or_default();
        Box::new(CfError { msg, file, line: pos.line, col: pos.col })
    }
    /// Report following errors at the current token, not at the last consumed
    /// one. For places where the original has to read a token more to know that
    /// something is complete.
    pub fn look_ahead(&mut self) {
        if self.tok != Tok::End {
            self.last = self.pos;
        }
    }
    /// The error Bison reports for an unexpected token.
    #[cold]
    #[inline(never)]
    pub fn syntax_error<T>(&self) -> CfResult<T> {
        self.unexpected("")
    }
    /// Syntax error where only `what` could continue.
    #[cold]
    #[inline(never)]
    pub fn expected<T>(&self, what: &str) -> CfResult<T> {
        self.unexpected(&format!(", expecting {what}"))
    }
    #[cold]
    fn unexpected<T>(&self, tail: &str) -> CfResult<T> {
        // When the beginning of something made sense, complain about the first
        // word which did not.
        if let Some(p) = &self.partial {
            if let Some((tok, pos)) = self.ahead.get(p.len - 1) {
                let before = if p.len > 1 { self.ahead[p.len - 2].1 } else { self.pos };
                let many = p.expecting.len() > 4;
                let words: Vec<String> = p.expecting.iter().map(|w| w.to_uppercase()).collect();
                let tail = if many { String::new() } else { format!(", expecting {}", words.join(" or ")) };
                return self.unexpected_token(tok, *pos, before, &tail);
            }
        }
        self.unexpected_token(&self.tok, self.pos, self.last, tail)
    }
    fn unexpected_token<T>(&self, tok: &Tok, pos: Pos, before: Pos, tail: &str) -> CfResult<T> {
        // The end is reported at the last token, as there may be a lot of empty
        // lines or comments between.
        let pos = if *tok == Tok::End { before } else { pos };
        let msg = match tok {
            Tok::Ident(n) if self.lookup(n).is_some() => format!("unexpected symbol {n}"),
            Tok::Ident(n) => match meaning(n) {
                Some(Word::Enum) => format!("unexpected constant {n}"),
                Some(_) => format!("unexpected {}", n.to_uppercase()),
                None => format!("unknown symbol {n}"),
            },
            t => format!("unexpected {}", token_name(t)),
        };
        Err(self.error_at(pos, format!("syntax error, {msg}{tail}")))
    }
    fn note_partial(&mut self, len: usize, next: &'static str) {
        if len == 0 {
            return;
        }
        match &mut self.partial {
            Some(p) if p.len > len => {}
            Some(p) if p.len == len => {
                if !p.expecting.contains(&next) {
                    p.expecting.push(next);
                }
            }
            p => *p = Some(Partial { len, expecting: smallvec![next] }),
        }
    }
    /// Report a warning about the last consumed token (`cf_warn`).
    #[cold]
    #[inline(never)]
    pub fn warn(&self, msg: impl std::fmt::Display) {
        let e = self.error("");
        if e.file.is_empty() {
            self.warn_plain(msg);
        } else {
            self.warn_plain(format_args!("{}:{}:{}: {msg}", e.file, e.line, e.col));
        }
    }

    /// A warning about the configuration as a whole, without a token position.
    pub fn warn_plain(&self, msg: impl std::fmt::Display) {
        self.diagnose(Level::Warn, format_args!("{msg}"));
    }

    pub(crate) fn diagnose(&self, level: Level, msg: std::fmt::Arguments<'_>) {
        match &self.report {
            Some(report) => report.borrow_mut().push(level, msg),
            None if self.lex.cli => crate::log::log_msg(level, msg),
            None => crate::log::diagnostic(level, msg),
        }
    }

    pub fn peek(&self) -> &Tok {
        &self.tok
    }
    /// Token after the current one, `n` = 1 for the next one.
    pub fn peek_nth(&mut self, n: usize) -> CfResult<&Tok> {
        if n == 0 {
            return Ok(&self.tok);
        }
        while self.ahead.len() < n {
            let t = self.lex.next_token()?;
            self.ahead.push_back(t);
        }
        Ok(self.nth(n))
    }
    /// The same for a token which was read already
    pub(crate) fn nth(&self, n: usize) -> &Tok {
        if n == 0 { &self.tok } else { &self.ahead[n - 1].0 }
    }
    /// Consume the current token.
    pub fn advance(&mut self) -> CfResult {
        self.last = self.pos;
        // Nearly always there are neither. No register has to be saved then, which would be a
        // third of the work.
        if self.partial.is_some() || !self.ahead.is_empty() {
            return self.advance_ahead();
        }
        self.lex.read(&mut self.tok, &mut self.pos)
    }
    #[inline(never)]
    fn advance_ahead(&mut self) -> CfResult {
        self.partial = None;
        match self.ahead.pop_front() {
            Some(t) => (self.tok, self.pos) = t,
            None => self.lex.read(&mut self.tok, &mut self.pos)?,
        }
        Ok(())
    }
    /// Is the current token the given operator?
    #[inline(always)]
    pub fn at(&self, op: &str) -> bool {
        matches!(self.tok, Tok::Op(o) if is_equal(o, op))
    }
    #[inline]
    pub fn eat(&mut self, op: &str) -> CfResult<bool> {
        let r = self.at(op);
        if r {
            self.advance()?;
        }
        Ok(r)
    }
    pub fn expect(&mut self, op: &str) -> CfResult {
        if self.eat(op)? {
            Ok(())
        } else {
            self.expected(&token_name(&op_token(op)))
        }
    }
    /// Is the current token the given keyword, not redefined by the user?
    ///
    /// A block compares its items with tens of keywords, one after another, so what most of them
    /// need is a part of the caller.
    #[inline(always)]
    pub fn at_kw(&self, kw: &str) -> bool {
        self.resembles(kw) && self.is_kw(&self.tok, kw)
    }
    /// Does the current token have the same length and the first letter?
    #[inline(always)]
    fn resembles(&self, kw: &str) -> bool {
        matches!(&self.tok, Tok::Ident(n) if n.len() == kw.len() && n.as_bytes().first() == kw.as_bytes().first())
    }
    fn is_kw(&self, tok: &Tok, kw: &str) -> bool {
        matches!(tok, Tok::Ident(n) if is_same(n.as_bytes(), kw.as_bytes()) && self.lookup(n).is_none())
    }
    /// Are the current and following tokens the given keywords?
    #[inline]
    pub fn at_kws(&mut self, kws: &[&'static str]) -> CfResult<bool> {
        match kws {
            [first, rest @ ..] if self.at_kw(first) => self.are_next_kws(rest),
            _ => Ok(kws.is_empty()),
        }
    }
    fn are_next_kws(&mut self, kws: &[&'static str]) -> CfResult<bool> {
        for (i, k) in kws.iter().enumerate() {
            self.peek_nth(i + 1)?;
            if !self.is_kw(&self.ahead[i].0, k) {
                self.note_partial(i + 1, k);
                return Ok(false);
            }
        }
        Ok(true)
    }
    #[inline(always)]
    pub fn eat_kw(&mut self, kw: &str) -> CfResult<bool> {
        let r = self.at_kw(kw);
        if r {
            self.advance()?;
        }
        Ok(r)
    }
    /// Consume the whole sequence of keywords or nothing.
    #[inline(always)]
    pub fn eat_kws(&mut self, kws: &[&'static str]) -> CfResult<bool> {
        match kws {
            [first, ..] if !self.resembles(first) => Ok(false),
            _ => self.eat_all_kws(kws),
        }
    }
    fn eat_all_kws(&mut self, kws: &[&'static str]) -> CfResult<bool> {
        let r = self.at_kws(kws)?;
        if r {
            for _ in kws {
                self.advance()?;
            }
        }
        Ok(r)
    }
    pub fn expect_kw(&mut self, kw: &str) -> CfResult {
        if self.eat_kw(kw)? {
            Ok(())
        } else {
            self.expected(&kw.to_uppercase())
        }
    }
    /// Consume one of keywords and return its index.
    pub fn one_of(&mut self, kws: &[&str]) -> CfResult<Option<usize>> {
        for (i, k) in kws.iter().enumerate() {
            if self.eat_kw(k)? {
                return Ok(Some(i));
            }
        }
        Ok(None)
    }
    /// Parse `{ item; item; ... }`, stray semicolons included.
    pub fn block(&mut self, mut item: impl FnMut(&mut Self) -> CfResult) -> CfResult {
        self.expect("{")?;
        loop {
            while self.eat(";")? {}
            if self.eat("}")? {
                return Ok(());
            }
            item(self)?;
            self.expect(";")?;
        }
    }
    /// As [`Parser::block`], or nothing when there is no brace.
    pub fn opt_block(&mut self, item: impl FnMut(&mut Self) -> CfResult) -> CfResult {
        if self.at("{") {
            self.block(item)
        } else {
            Ok(())
        }
    }

    // Values

    /// Constant symbol or parenthesised term (`conf_expr`). Other symbols give
    /// a void value, which fails in the following check of the type.
    pub fn conf_expr(&mut self) -> CfResult<Val> {
        if self.eat("(")? {
            let v = self.const_term()?;
            self.expect(")")?;
            return Ok(v);
        }
        if !self.at_symbol_known() {
            return self.syntax_error();
        }
        Ok(self.symbol_known()?.constant().unwrap_or_default())
    }
    pub fn at_conf_expr(&self) -> bool {
        self.at("(") || self.at_symbol_known()
    }
    /// Evaluate a term which cannot depend on a route (`cf_eval`).
    pub fn const_term(&mut self) -> CfResult<Val> {
        let (line, _) = self.term_line()?;
        self.eval_constant(&line)
    }
    /// Value of the current literal selected by `f`, or of an expression with
    /// the result accepted by `g`.
    fn value<T>(
        &mut self,
        f: impl FnOnce(&Tok) -> Option<T>,
        g: impl FnOnce(&Val) -> Option<T>,
        msg: &str,
    ) -> CfResult<T> {
        if let Some(v) = f(&self.tok) {
            self.advance()?;
            return Ok(v);
        }
        let v = self.conf_expr()?;
        g(&v).ok_or_else(|| self.error(msg))
    }

    pub fn expr(&mut self) -> CfResult<u32> {
        let f = |t: &Tok| if let Tok::Num(n) = t { Some(*n) } else { None };
        self.value(f, |v| if let Val::Int(n) = v { Some(*n) } else { None }, "Number expected")
    }
    pub fn at_expr(&self) -> bool {
        matches!(self.tok, Tok::Num(_)) || self.at_conf_expr()
    }
    /// Number within bounds, with the given error message otherwise.
    pub fn expr_range(&mut self, lo: u32, hi: u32, msg: &str) -> CfResult<u32> {
        let v = self.expr()?;
        if (lo..=hi).contains(&v) {
            Ok(v)
        } else {
            self.err(msg)
        }
    }
    /// Number which the original accepts out of its range too, just to use a
    /// meaningless or cut value. The configuration has to work, so the nearest
    /// number is used, with a warning.
    pub fn expr_clamped(&mut self, lo: u32, hi: u32, what: &str) -> CfResult<u32> {
        let v = self.expr()?;
        let used = v.clamp(lo, hi);
        if used != v {
            self.warn(format!("{what} must be in range {lo}-{hi}, using {used}"));
        }
        Ok(used)
    }
    /// Number of 16 bits (`check_u16`).
    pub fn expr_u16(&mut self) -> CfResult<u16> {
        let v = self.expr()?;
        u16::try_from(v).or_else(|_| self.err(format!("Value {v} out of range (0-65535)")))
    }
    /// `expr_us`: a number with a mandatory unit `s`, `ms` or `us`.
    pub fn expr_us(&mut self) -> CfResult<Btime> {
        let v = self.expr()? as i64;
        match self.time_unit()? {
            Some(unit) => Ok(Btime(unit.0 * v)),
            None => self.syntax_error(),
        }
    }
    /// Number of seconds with an optional unit.
    pub fn expr_s_or_us(&mut self) -> CfResult<Btime> {
        let v = self.expr()? as i64;
        Ok(Btime(self.time_unit()?.unwrap_or(S).0 * v))
    }
    fn time_unit(&mut self) -> CfResult<Option<Btime>> {
        Ok(self.one_of(&["s", "ms", "us"])?.map(|i| [S, MS, US][i]))
    }
    /// Switch; nothing means yes.
    pub fn bool(&mut self) -> CfResult<bool> {
        if let Some(i) = self.one_of(&["on", "yes", "true", "off", "no", "false"])? {
            return Ok(i < 3);
        }
        let v = match self.tok {
            Tok::Num(n) => {
                self.advance()?;
                Val::Int(n)
            }
            _ if self.at_conf_expr() => self.conf_expr()?,
            _ => return Ok(true),
        };
        match v {
            Val::Bool(b) => Ok(b),
            Val::Int(n) => {
                self.warn("Number argument for switch option deprecated");
                Ok(n != 0)
            }
            _ => self.err("Switch value expected"),
        }
    }
    pub fn ipa(&mut self) -> CfResult<IpAddr> {
        self.value(ip_token, |v| if let Val::Ip(a) = v { Some(*a) } else { None }, "IP address expected")
    }
    /// `[%iface]`
    pub fn ipa_scope(&mut self) -> CfResult<Option<Rc<IfaceRef>>> {
        if !self.eat("%")? {
            return Ok(None);
        }
        let s = self.symbol()?;
        Ok(Some(self.iface_ref(s.name.clone())))
    }
    /// Number or IPv4 address, as for router IDs.
    pub fn idval(&mut self) -> CfResult<u32> {
        let f = |t: &Tok| match t {
            Tok::Num(n) => Some(*n),
            Tok::Ip4(a) => Some(a.0),
            _ => None,
        };
        let g = |v: &Val| match v {
            Val::Int(n) | Val::Quad(n) => Some(*n),
            Val::Ip(a) if a.is_ip4() => Some(a.to_ip4().0),
            _ => None,
        };
        self.value(f, g, "Number or IPv4 address expected")
    }
    pub fn text(&mut self) -> CfResult<Rc<str>> {
        let f = |t: &Tok| if let Tok::Text(s) = t { Some(s.clone()) } else { None };
        self.value(f, |v| if let Val::String(s) = v { Some(s.clone()) } else { None }, "String expected")
    }
    pub fn opttext(&mut self) -> CfResult<Option<Rc<str>>> {
        let Tok::Text(s) = &self.tok else { return Ok(None) };
        let s = s.clone();
        self.advance()?;
        Ok(Some(s))
    }
    pub fn time(&mut self) -> CfResult<Btime> {
        let t = self.text()?;
        bird_lib::time::parse_time(&t).filter(|t| !t.is_zero()).ok_or_else(|| self.error("Invalid date/time"))
    }
    pub fn bytestring(&mut self) -> CfResult<Rc<[u8]>> {
        match self.bytestring_value()? {
            Val::Bytestring(b) => Ok(b[..].into()),
            _ => self.err("Bytestring expected"),
        }
    }
    pub fn bytestring_or_text(&mut self) -> CfResult<Val> {
        if let Some(s) = self.opttext()? {
            return Ok(Val::String(s));
        }
        match self.bytestring_value()? {
            v @ (Val::Bytestring(_) | Val::String(_)) => Ok(v),
            _ => self.err("Bytestring or string expected"),
        }
    }
    fn bytestring_value(&mut self) -> CfResult<Val> {
        if let Tok::Bytes(b) = &self.tok {
            let v = Val::Bytestring(b[..].into());
            self.advance()?;
            return Ok(v);
        }
        if self.at_kw("from_hex") {
            return self.const_term();
        }
        self.conf_expr()
    }
    pub fn text_or_ipa(&mut self) -> CfResult<Val> {
        let f = |t: &Tok| match t {
            Tok::Text(s) => Some(Val::String(s.clone())),
            t => ip_token(t).map(Val::Ip),
        };
        let g = |v: &Val| matches!(v, Val::String(_) | Val::Ip(_)).then(|| v.clone());
        self.value(f, g, "String or IP address expected")
    }

    // Symbols

    /// Is the name a keyword, not redefined by the user?
    pub(super) fn is_keyword(&self, name: &Name) -> bool {
        self.lookup(name).is_none() && meaning(name).is_some()
    }
    /// Definition of a route attribute of the core or of a protocol class.
    pub(crate) fn attr_def(&self, name: &Name) -> Option<&'static AttrDef> {
        self.attr_names.find(name)
    }
    /// Any identifier, defined or not, keywords included (`symbol`). An unknown
    /// one gets an undefined symbol in the current scope.
    pub fn symbol(&mut self) -> CfResult<SymRef> {
        let Tok::Ident(name) = &self.tok else { return self.syntax_error() };
        let name = name.clone();
        let known = self.scope.find_name(&name);
        let word = if known.is_none() { meaning(&name) } else { None };
        if matches!(word, Some(Word::Exclusive | Word::Enum)) {
            return self.syntax_error();
        }
        self.advance()?;
        match known {
            Some(s) => Ok(s),
            None => self.new_symbol(&name, word.is_some()),
        }
    }
    pub(super) fn new_symbol(&mut self, name: &Name, keyword: bool) -> CfResult<SymRef> {
        if name.len() > SYM_MAX_LEN {
            return self.err("Symbol too long");
        }
        let s = Symbol::new(name.clone(), SymClass::Void, self.scope.depth, keyword);
        // Mentioning a keyword does not hide it, unlike its definition.
        if !keyword {
            self.scope.insert(&s);
        }
        Ok(s)
    }
    /// Defined symbol (`CF_SYM_KNOWN`).
    pub fn symbol_known(&mut self) -> CfResult<SymRef> {
        match self.known() {
            Some(s) => {
                self.advance()?;
                Ok(s)
            }
            None => self.syntax_error(),
        }
    }
    fn known(&self) -> Option<SymRef> {
        match &self.tok {
            Tok::Ident(n) => self.lookup(n),
            _ => None,
        }
    }
    /// Is the current token a symbol with a definition?
    pub fn at_symbol_known(&self) -> bool {
        self.known().is_some()
    }
    /// Definition of an identifier in the current scope.
    pub fn lookup(&self, name: &Name) -> Option<SymRef> {
        self.scope.find_name(name).filter(|s| !s.is_void())
    }
    /// Define a symbol in the current scope, which must not define it yet
    /// (`cf_define_symbol`).
    pub fn define(&mut self, sym: &SymRef, class: SymClass) -> CfResult<SymRef> {
        let local = self.scope.namesake(sym);
        let s = match local {
            Some(s) if s.is_void() => s,
            Some(_) => return self.err(format!("Symbol '{}' already defined", sym.name)),
            None => {
                if sym.keyword && sym.is_void() {
                    self.warn(format!("Symbol '{}' overrides existing keyword", sym.name));
                }
                let s = Symbol::new(sym.full_name(), SymClass::Void, self.scope.depth, sym.keyword);
                self.scope.insert(&s);
                s
            }
        };
        *s.class.borrow_mut() = class;
        Ok(s)
    }
    /// Generated name such as `bgp1` (`cf_default_name`).
    pub fn default_name(&mut self, template: &str) -> SymRef {
        loop {
            let n = self.name_counters.entry(template.to_string()).or_default();
            *n += 1;
            let name = format!("{template}{n}");
            match self.scope.find(&name) {
                Some(s) if !s.is_void() => {}
                Some(s) => return s,
                None => {
                    let s = Symbol::new(&*name, SymClass::Void, self.scope.depth, false);
                    self.scope.insert(&s);
                    return s;
                }
            }
        }
    }
    pub fn push_scope(&mut self, owner: Option<SymRef>, block: bool) {
        self.scope = self.scope.child(owner, block);
    }
    pub fn pop_scope(&mut self) {
        if let Some(parent) = self.scope.parent.clone() {
            self.scope = parent;
        }
    }

    // Routing tables

    /// Known routing table (`rtable`).
    pub fn rtable(&mut self) -> CfResult<Rc<TableConfig>> {
        let s = self.symbol_known()?;
        match s.table() {
            Some(t) => Ok(t),
            None => self.err("Table name required"),
        }
    }
    /// The master table may be declared or changed after the protocol.
    pub fn require_table_order(&mut self, table: &Rc<TableConfig>, sorted: bool, error: &'static str) {
        self.table_orders.push(TableOrder { table: table.clone(), sorted, error, pos: self.last });
    }
    pub(super) fn check_table_orders(&self) -> CfResult {
        for r in &self.table_orders {
            if r.table.opts.borrow().sorted != r.sorted {
                return Err(self.error_at(r.pos, r.error.into()));
            }
        }
        Ok(())
    }
    /// Commands of the filter language in braces, such as those setting attributes
    /// of a static route.
    pub fn command_block(&mut self) -> CfResult<Line> {
        self.push_scope(None, true);
        let l = crate::filter::parse::filter_body(self)?;
        self.pop_scope();
        Ok(l)
    }
    /// Expression evaluated at run time.
    pub fn term_line(&mut self) -> CfResult<(Line, Ty)> {
        crate::filter::parse::term_line(self)
    }
}

thread_local! {
    /// The rest is for callers and for functions called at the last level.
    static STACK_LIMIT: usize = {
        let size = bird_sys::proc::stack_size();
        size - (size / 4).min(512 << 10)
    };
}

/// Approximate address of the top of the native stack
#[inline(always)]
fn stack_place() -> usize {
    let mark = 0u8;
    std::ptr::addr_of!(mark) as usize
}

/// Comparison of short texts. Most of them differ at once.
#[inline(always)]
fn is_equal(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.as_bytes().first() == b.as_bytes().first() && (a.len() == 1 || a == b)
}

fn ip_token(t: &Tok) -> Option<IpAddr> {
    match t {
        Tok::Ip4(a) => Some(IpAddr::from_ip4(*a)),
        Tok::Ip6(a) => Some(IpAddr::from_ip6(*a)),
        _ => None,
    }
}

fn op_token(op: &str) -> Tok {
    Tok::Op(super::lexer::OPERATORS.iter().find(|o| **o == op).copied().unwrap_or("else:"))
}

/// Name of a token used by Bison in messages.
fn token_name(t: &Tok) -> String {
    let name = match t {
        Tok::Num(_) => "NUM",
        Tok::Ip4(_) => "IP4",
        Tok::Ip6(_) => "IP6",
        Tok::Rd(_) => "VPN_RD",
        Tok::Mac(_) => "MAC_",
        Tok::Text(_) => "TEXT",
        Tok::Bytes(_) => "BYTETEXT",
        Tok::Ident(n) => n,
        Tok::End => "END",
        Tok::Op(o) => match *o {
            ".." => "DDOT",
            "!=" => "NEQ",
            "!~" => "NMA",
            "<=" => "LEQ",
            ">=" => "GEQ",
            "&&" => "AND",
            "||" => "OR",
            "->" => "IMP",
            "++" => "PP",
            "[=" => "PO",
            "=]" => "PC",
            "else:" => "ELSECOL",
            o => return format!("'{o}'"),
        },
    };
    name.into()
}
