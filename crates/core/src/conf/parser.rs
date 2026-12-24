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

use super::lexer::{Lexer, Pos, Tok};
use super::symbols::{ScopeRef, SymClass, SymRef};
use super::{CfError, CfResult, Config, ProtoConfig};
use crate::channel::ChannelConfig;
use crate::filter::{FilterRef, Line, Ty, Val};
use crate::iface::{Iface, IfacePatt};
use crate::password::Password;
use crate::table::TableConfig;
use crate::Core;
use bird_lib::{Btime, IpAddr, NetAddr, NetType};
use std::rc::Rc;

pub struct Parser<'a> {
    pub core: &'a mut Core,
    /// Configuration being built. For CLI commands, an empty one whose scope
    /// is a child of the scope of the running configuration.
    pub cf: Config,
    pub scope: ScopeRef,
    pub(crate) lex: Lexer,
    pub(crate) tok: Tok,
    pub(crate) pos: Pos,
    /// Tokens read ahead.
    pub(crate) ahead: std::collections::VecDeque<(Tok, Pos)>,
    /// Position of the last consumed token.
    pub(crate) last: Pos,
}

#[allow(unused_variables)]
impl Parser<'_> {
    /// Error at the last consumed token (`cf_error`).
    pub fn err<T>(&self, msg: impl std::fmt::Display) -> CfResult<T> {
        Err(self.error(msg))
    }
    pub fn error(&self, msg: impl std::fmt::Display) -> Box<CfError> {
        let file = self.lex.files.get(self.last.file as usize).cloned().unwrap_or_default();
        Box::new(CfError { msg: msg.to_string(), file, line: self.last.line, col: self.last.col })
    }
    /// The error Bison reports for an unexpected token.
    pub fn syntax_error<T>(&self) -> CfResult<T> {
        todo!()
    }
    /// `cf_warn`
    pub fn warn(&self, msg: impl std::fmt::Display) {
        todo!()
    }

    pub fn peek(&self) -> &Tok {
        &self.tok
    }
    /// Token after the current one, `n` = 1 for the next one.
    pub fn peek_nth(&mut self, n: usize) -> CfResult<&Tok> {
        todo!()
    }
    /// Consume the current token.
    pub fn advance(&mut self) -> CfResult<Tok> {
        todo!()
    }
    /// Is the current token the given operator?
    pub fn at(&self, op: &str) -> bool {
        matches!(self.tok, Tok::Op(o) if o == op)
    }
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
            self.syntax_error()
        }
    }
    /// Is the current token the given keyword, not redefined by the user?
    pub fn at_kw(&self, kw: &str) -> bool {
        todo!()
    }
    /// Are the current and following tokens the given keywords?
    pub fn at_kws(&mut self, kws: &[&str]) -> CfResult<bool> {
        todo!()
    }
    pub fn eat_kw(&mut self, kw: &str) -> CfResult<bool> {
        let r = self.at_kw(kw);
        if r {
            self.advance()?;
        }
        Ok(r)
    }
    /// Consume the whole sequence of keywords or nothing.
    pub fn eat_kws(&mut self, kws: &[&str]) -> CfResult<bool> {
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
            self.syntax_error()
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

    /// Constant symbol or parenthesised term (`conf_expr`).
    pub fn conf_expr(&mut self) -> CfResult<Val> {
        todo!()
    }
    pub fn at_conf_expr(&self) -> bool {
        todo!()
    }
    pub fn expr(&mut self) -> CfResult<u32> {
        todo!()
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
    /// `expr_us`: a number with a mandatory unit `s`, `ms` or `us`.
    pub fn expr_us(&mut self) -> CfResult<Btime> {
        todo!()
    }
    /// Number of seconds with an optional unit.
    pub fn expr_s_or_us(&mut self) -> CfResult<Btime> {
        todo!()
    }
    /// Switch; nothing means yes.
    pub fn bool(&mut self) -> CfResult<bool> {
        todo!()
    }
    pub fn ipa(&mut self) -> CfResult<IpAddr> {
        todo!()
    }
    /// `[%iface]`
    pub fn ipa_scope(&mut self) -> CfResult<Option<Rc<Iface>>> {
        todo!()
    }
    pub fn idval(&mut self) -> CfResult<u32> {
        todo!()
    }
    pub fn net_ip4(&mut self) -> CfResult<NetAddr> {
        todo!()
    }
    pub fn net_ip6(&mut self) -> CfResult<NetAddr> {
        todo!()
    }
    pub fn net_ip(&mut self) -> CfResult<NetAddr> {
        todo!()
    }
    pub fn net_or_ipa(&mut self) -> CfResult<NetAddr> {
        todo!()
    }
    /// Network of any type (`net_any`).
    pub fn net_any(&mut self) -> CfResult<NetAddr> {
        todo!()
    }
    /// May a network literal start here?
    pub fn at_net(&mut self) -> CfResult<bool> {
        todo!()
    }
    pub fn label_stack(&mut self) -> CfResult<Vec<u32>> {
        todo!()
    }
    pub fn text(&mut self) -> CfResult<Rc<str>> {
        todo!()
    }
    pub fn opttext(&mut self) -> CfResult<Option<Rc<str>>> {
        todo!()
    }
    pub fn time(&mut self) -> CfResult<Btime> {
        todo!()
    }
    pub fn bytestring(&mut self) -> CfResult<Rc<[u8]>> {
        todo!()
    }
    /// `text_or_ipa`
    pub fn text_or_ipa(&mut self) -> CfResult<Val> {
        todo!()
    }
    pub fn bytestring_or_text(&mut self) -> CfResult<Val> {
        todo!()
    }

    // Symbols

    /// Any identifier, defined or not, keywords included (`symbol`).
    pub fn symbol(&mut self) -> CfResult<SymRef> {
        todo!()
    }
    /// Defined symbol (`CF_SYM_KNOWN`).
    pub fn symbol_known(&mut self) -> CfResult<SymRef> {
        todo!()
    }
    /// Is the current token a symbol with a definition?
    pub fn at_symbol_known(&self) -> bool {
        todo!()
    }
    /// Definition of an identifier in the current scope.
    pub fn lookup(&self, name: &str) -> Option<SymRef> {
        self.scope.find(name).filter(|s| !s.is_void())
    }
    /// Define a symbol in the current scope, which must not define it yet
    /// (`cf_define_symbol`).
    pub fn define(&mut self, sym: &SymRef, class: SymClass) -> CfResult<SymRef> {
        todo!()
    }
    /// Generated name such as `bgp1` (`cf_default_name`).
    pub fn default_name(&mut self, template: &str) -> SymRef {
        todo!()
    }
    pub fn push_scope(&mut self, owner: Option<SymRef>, block: bool) {
        todo!()
    }
    pub fn pop_scope(&mut self) {
        todo!()
    }

    // Parts of other grammars used by protocols

    /// `filter X`, `filter { ... }`, `where term`, `all`, `none`
    /// (`imexport`).
    pub fn imexport(&mut self) -> CfResult<FilterRef> {
        todo!()
    }
    /// Expression evaluated at run time.
    pub fn term_line(&mut self) -> CfResult<(Line, Ty)> {
        todo!()
    }
    /// Known routing table (`rtable`).
    pub fn rtable(&mut self) -> CfResult<Rc<TableConfig>> {
        todo!()
    }
    /// Debug flags: `all`, `off` or `{ states, routes, ... }` (`debug_mask`).
    pub fn debug_mask(&mut self) -> CfResult<u32> {
        todo!()
    }
    pub fn mrtdump_mask(&mut self) -> CfResult<u32> {
        todo!()
    }
    /// List of interface patterns (`iface_patt_list`); `nopref` refuses
    /// prefixes.
    pub fn iface_patt(&mut self, allow_prefix: bool) -> CfResult<IfacePatt> {
        todo!()
    }
    /// `iface_patt` without a list and negation is `Any` for an empty text.
    pub fn password_list(&mut self) -> CfResult<Vec<Password>> {
        todo!()
    }
    pub fn at_password_list(&self) -> bool {
        self.at_kw("password") || self.at_kw("passwords")
    }
    /// BFD options: a switch or `{ ... }`, without the keyword `bfd`.
    pub fn bfd_options(&mut self, opts: &mut crate::bfd::BfdOptions) -> CfResult {
        todo!()
    }
    /// Channel type such as `ipv4` or `flow6` (`net_type`).
    pub fn net_type(&mut self) -> CfResult<Option<NetType>> {
        todo!()
    }

    /// New channel or the one inherited from a template
    /// (`channel_config_get`). The caller puts it back by
    /// [`Parser::channel_end`].
    pub fn channel_start(
        &mut self,
        cf: &mut ProtoConfig,
        name: &str,
        ty: NetType,
    ) -> CfResult<ChannelConfig> {
        todo!()
    }
    /// Common channel option without the final semicolon (`channel_item`);
    /// `false` when it is not one.
    pub fn channel_item(&mut self, cf: &ProtoConfig, ch: &mut ChannelConfig) -> CfResult<bool> {
        todo!()
    }
    /// Checks at the end of a channel block; stores the channel.
    pub fn channel_end(&mut self, cf: &mut ProtoConfig, ch: ChannelConfig) -> CfResult {
        todo!()
    }
    /// Common protocol option (`proto_item`), channels of basic types included.
    pub fn proto_item(&mut self, cf: &mut ProtoConfig) -> CfResult<bool> {
        todo!()
    }
    /// Protocol without channel blocks gets the default main channel
    /// (`proto_postconfig` helper in several protocols).
    pub fn default_channel(&mut self, cf: &mut ProtoConfig, ty: NetType) -> CfResult {
        todo!()
    }
}
