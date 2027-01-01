//! Grammar of filters (`filter/config.Y`).
//!
//! Terms are parsed by precedence climbing. Operators from the lowest
//! precedence are `&&` with `||` (sic, both on one level), comparisons (which
//! cannot be chained), `+ - ++`, `* / %`, `!` and the dot of methods.

use super::block::{Block, Cases, Condition};
use super::code::{Var, EC_GENERIC};
use super::route::StaticAttr;
use super::set::{Item, Operand, SetTemplate, NO_INT};
use super::value::max_pxlen;
use super::{enum_constant, methods, null_adata, AttrDef, DynAttr, Expr, Filter, FilterId, FilterResult, Function};
use super::{Interval, Intervals, Line, PathMaskItem, Ty, Val};
use crate::attrs::{ea_code, EaType};
use crate::conf::lexer::{Pos, Tok};
use crate::conf::symbols::Name;
use crate::conf::{CfResult, Parser, SymClass, SymRef, Symbol, TestSame, TestSuite};
use crate::proto::ProtoClassId;
use crate::trie::Trie;
use bird_lib::NetType;
use smallvec::SmallVec;
use std::cmp::Ordering;
use std::rc::Rc;

fn line(p: &Parser<'_>) -> u32 {
    p.last.line
}

/// Turn a message into an error at the current position.
fn at<T>(p: &Parser<'_>, r: Result<T, String>) -> CfResult<T> {
    r.map_err(|e| p.error(e))
}

fn constant(p: &Parser<'_>, v: Val) -> Expr {
    Expr::constant(v, line(p))
}

/// Value of an expression known now (`cf_eval`).
fn eval(p: &mut Parser<'_>, e: Expr) -> CfResult<Val> {
    if let Some(v) = e.as_const() {
        return Ok(v.clone());
    }
    p.eval_constant(&e.line())
}

impl Parser<'_> {
    pub(crate) fn eval_constant(&self, line: &Line) -> CfResult<Val> {
        use super::interp::{run, EvalMode};
        let report = |level, msg: std::fmt::Arguments<'_>| self.diagnose(level, msg);
        let mode =
            if self.lex.cli && self.report.is_none() { EvalMode::Runtime } else { EvalMode::Config(&report) };
        run(self.core, line, None, &[], mode).map_err(|_| {
            if self.report.is_some() {
                self.error("Runtime error while evaluating expression")
            } else {
                self.error("Runtime error while evaluating expression; see log for details")
            }
        })
    }
}
fn int(p: &Parser<'_>, v: Val) -> CfResult<u32> {
    match v {
        Val::Int(i) => Ok(i),
        _ => p.err(NO_INT),
    }
}
/// `cnum`
fn cnum(p: &mut Parser<'_>) -> CfResult<u32> {
    let e = term(p)?;
    let v = eval(p, e)?;
    int(p, v)
}
fn number(p: &mut Parser<'_>) -> CfResult<u32> {
    let Tok::Num(n) = *p.peek() else { return p.expected("NUM") };
    p.advance()?;
    Ok(n)
}

// Definitions

/// Top-level definitions: `filter`, `function`, `attribute`, `eval` and tests;
/// `define` is in the common grammar. Returns `false` when the current token
/// starts something else.
pub(crate) fn parse_definition(p: &mut Parser<'_>) -> CfResult<bool> {
    const WORDS: &[&str] = &["filter", "function", "attribute", "eval", "bt_test_suite", "bt_test_same"];
    match p.one_of(WORDS)? {
        Some(0) => define_filter(p)?,
        Some(1) => define_function(p)?,
        Some(2) => define_attribute(p)?,
        Some(3) => {
            cnum(p)?;
        }
        Some(4) => {
            p.expect("(")?;
            let f = test_function(p)?;
            p.expect(",")?;
            let desc = p.text()?.to_string();
            p.expect(")")?;
            if let Some((name, body)) = function_of(&f).and_then(|f| Some((f.name.to_string(), f.body.get()?.clone()))) {
                p.cf.tests.push(TestSuite { name, desc, body });
            }
        }
        Some(_) => {
            p.expect("(")?;
            let a = test_function(p)?;
            p.expect(",")?;
            let b = test_function(p)?;
            p.expect(",")?;
            let result = p.expr()? != 0;
            p.expect(")")?;
            p.cf.tests_same.push(TestSame { a, b, result });
        }
        None => return Ok(false),
    }
    Ok(true)
}

fn function_of(s: &SymRef) -> Option<Rc<Function>> {
    match &*s.class.borrow() {
        SymClass::Function(f) => Some(f.clone()),
        _ => None,
    }
}

fn test_function(p: &mut Parser<'_>) -> CfResult<SymRef> {
    let s = p.symbol_known()?;
    if function_of(&s).is_none() {
        return p.err("Function name required");
    }
    Ok(s)
}

fn define_filter(p: &mut Parser<'_>) -> CfResult {
    let s = p.symbol()?;
    let s = p.define(&s, SymClass::Filter(None))?;
    p.push_scope(Some(s.clone()), false);
    let root = filter_body(p)?;
    p.pop_scope();
    let f = Filter { id: Some(FilterId::new(&s)), root };
    *s.class.borrow_mut() = SymClass::Filter(Some(Rc::new(f)));
    Ok(())
}

fn define_function(p: &mut Parser<'_>) -> CfResult {
    let s = p.symbol()?;
    let name = s.name.clone();
    let s = p.define(&s, SymClass::Function(Rc::new(Function::new(name.clone(), vec![], None))))?;
    p.push_scope(Some(s.clone()), false);
    p.expect("(")?;
    let mut args = Vec::new();
    if !p.at(")") {
        loop {
            let ty = var_type(p)?;
            let arg = p.symbol()?;
            let offset = p.scope.slots.get();
            if offset >= 0xfe {
                return p.err("Too many declarations, at most 255 allowed");
            }
            p.define(&arg, SymClass::Variable { ty, offset })?;
            p.scope.slots.set(offset + 1);
            args.push((arg.name.clone(), ty));
            if !p.eat(";")? {
                break;
            }
        }
    }
    if !p.eat(")")? {
        return p.expected("';' or ')'");
    }
    let ret = if p.eat("->")? { Some(var_type(p)?) } else { None };
    let f = Rc::new(Function::new(name, args, ret));
    *s.class.borrow_mut() = SymClass::Function(f.clone());
    let body = filter_body(p)?;
    let _ = f.body.set(body);
    p.pop_scope();
    Ok(())
}

/// Names of BGP attributes which have their own meaning, by code.
const BGP_ATTRS: &[(u32, &str)] = &[
    (1, "origin"),
    (2, "as_path"),
    (3, "next_hop"),
    (4, "med"),
    (5, "local_pref"),
    (6, "atomic_aggr"),
    (7, "aggregator"),
    (8, "community"),
    (9, "originator_id"),
    (10, "cluster_list"),
    (14, "mp_reach_nlri"),
    (15, "mp_unreach_nlri"),
    (16, "ext_community"),
    (17, "as4_path"),
    (18, "as4_aggregator"),
    (22, "pmsi_tunnel"),
    (26, "aigp"),
    (32, "large_community"),
    (35, "otc"),
    (254, "mpls_label_stack"),
];
const BGP_OPTIONAL_TRANSITIVE: u8 = 0xc0;

/// `attribute type name;`, `attribute bgp number bytestring name;`
fn define_attribute(p: &mut Parser<'_>) -> CfResult {
    let bgp = p.core.classes.iter().any(|c| c.id == ProtoClassId::Bgp);
    if bgp && p.eat_kw("bgp")? {
        let n = p.expr()?;
        let ty = var_type(p)?;
        let s = p.symbol()?;
        p.expect(";")?;
        if !(1..=255).contains(&n) {
            return p.err(format!("Invalid attribute number (Given {}, must be 1-255)", n as i32));
        }
        if ty != Ty::Bytestring {
            return p.err(format!("Attribute type must be bytestring, not {}", ty.name()));
        }
        if let Some((_, name)) = BGP_ATTRS.iter().find(|a| a.0 == n) {
            return p.err(format!("Attribute BGP.{n} already known as {name}"));
        }
        let code = ea_code(ProtoClassId::Bgp, n as u8);
        let attr = DynAttr { flags: BGP_OPTIONAL_TRANSITIVE, ..DynAttr::new(EaType::Opaque, ty, code) };
        p.define(&s, SymClass::Attribute(attr))?;
        return Ok(());
    }
    let ty = var_type(p)?;
    let s = p.symbol()?;
    p.expect(";")?;
    let Some(ea) = methods::attr_type(ty) else {
        return p.err("Custom route attribute of unsupported type");
    };
    // Report a duplicate even when its first declaration took the last slot.
    let s = p.define(&s, SymClass::Void)?;
    let Some(attr) = p.cf.pending_attrs.reserve(p.core, &s.name, ea) else {
        return p.err("Too many custom attributes.");
    };
    *s.class.borrow_mut() = SymClass::Attribute(DynAttr::new(ea, ty, attr.code));
    Ok(())
}

/// Commands in braces, with possible old-style declarations before them
/// (`filter_body`, `function_body`).
pub(crate) fn filter_body(p: &mut Parser<'_>) -> CfResult<Line> {
    let mut body = std::mem::take(&mut p.block);
    while let Some(ty) = opt_type(p)? {
        let s = p.symbol()?;
        p.expect(";")?;
        let v = new_var(p, &s, ty)?;
        body.add(Expr::var_undefined(v, line(p)));
    }
    if !p.eat("{")? {
        return p.syntax_error();
    }
    commands(p, &mut body)?;
    after_term(p, "}")?;
    let line = body.line();
    p.block = body;
    Ok(line)
}

/// `where` clause without the keyword (`where_filter`).
pub(crate) fn where_filter(p: &mut Parser<'_>) -> CfResult<Rc<Filter>> {
    let e = term(p)?;
    let root = at(p, Block::where_clause(e, line(p)))?;
    Ok(Rc::new(Filter { id: None, root }))
}

// Types and variables

fn var_type(p: &mut Parser<'_>) -> CfResult<Ty> {
    match opt_type(p)? {
        Some(t) => Ok(t),
        None => p.syntax_error(),
    }
}

/// Meaning of a name in filters, unless it is defined by the user. Every name remembers
/// it, as each command and value would have to be compared with all these words.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Word {
    Type(Ty),
    Attr(StaticAttr),
    /// Beginning of a network which is not an IP prefix
    Net,
    Other,
}

impl Word {
    /// All of them with their names
    pub(super) fn all() -> impl Iterator<Item = (&'static str, Word)> {
        const TYPES: &[(&str, Ty)] = &[
            ("int", Ty::Int),
            ("bool", Ty::Bool),
            ("ip", Ty::Ip),
            ("rd", Ty::Rd),
            ("mac", Ty::Mac),
            ("prefix", Ty::Net),
            ("pair", Ty::Pair),
            ("quad", Ty::Quad),
            ("ec", Ty::Ec),
            ("lc", Ty::Lc),
            ("string", Ty::String),
            ("bytestring", Ty::Bytestring),
            ("bgpmask", Ty::PathMask),
            ("bgppath", Ty::Path),
            ("clist", Ty::Clist),
            ("eclist", Ty::Eclist),
            ("lclist", Ty::Lclist),
            ("route", Ty::Route),
        ];
        const NETS: &[&str] = &["flow4", "flow6", "eth", "mpls", "aspa", "evpn", "neighbor"];
        let types = TYPES.iter().map(|(name, ty)| (*name, Word::Type(*ty)));
        let attrs = StaticAttr::all().map(|a| (a.name(), Word::Attr(a)));
        types.chain(attrs).chain(NETS.iter().map(|name| (*name, Word::Net)))
    }
}

/// Meaning of the current token in filters
fn word(p: &Parser<'_>) -> Word {
    match p.peek() {
        Tok::Ident(n) if n.word != Word::Other && !p.at_symbol_known() => n.word,
        _ => Word::Other,
    }
}

/// Type, if some starts here (`type`).
fn opt_type(p: &mut Parser<'_>) -> CfResult<Option<Ty>> {
    let mut ty = match word(p) {
        Word::Type(ty) => {
            p.advance()?;
            ty
        }
        _ if p.eat_kw("enum")? => {
            let Some(t) = Ty::ENUMS.into_iter().find(|t| p.at_kw(&t.name()["enum ".len()..])) else {
                return p.syntax_error();
            };
            p.advance()?;
            t
        }
        _ => return Ok(None),
    };
    while at_set(p)? {
        p.advance()?;
        ty = match ty {
            Ty::Net => Ty::PrefixSet,
            t if t.is_set_element() => Ty::Set,
            _ => return p.err("You can't create sets of this type."),
        };
    }
    Ok(Some(ty))
}

/// Does `set` belong to the type before it? At the end of a declaration it is
/// the declared name instead, as in `int set;`.
fn at_set(p: &mut Parser<'_>) -> CfResult<bool> {
    Ok(p.at_kw("set")
        && match p.peek_nth(1)? {
            Tok::Op(o) => !matches!(*o, ";" | ")" | "="),
            Tok::Ident(n) => **n != *"in",
            _ => true,
        })
}

/// Define a variable in the next free slot (`f_new_var`). Blocks use slots
/// after those of enclosing blocks.
fn new_var(p: &mut Parser<'_>, s: &SymRef, ty: Ty) -> CfResult<Var> {
    let scope = p.scope.clone();
    let mut offset = u32::from(scope.slots.get());
    let mut outer = &scope;
    while let (true, Some(parent)) = (outer.block, &outer.parent) {
        outer = parent;
        offset += u32::from(outer.slots.get());
    }
    if offset >= 0xff {
        return p.err("Too many variables, at most 255 allowed");
    }
    let slot = offset as u8;
    p.define(s, SymClass::Variable { ty, offset: slot })?;
    scope.slots.set(scope.slots.get() + 1);
    Ok(Var { slot, ty })
}

/// Function whose body is being parsed.
fn this_function(p: &Parser<'_>) -> Option<Rc<Function>> {
    let mut s = Some(p.scope.clone());
    while let Some(scope) = s {
        if !scope.block {
            return scope.owner.as_ref().and_then(function_of);
        }
        s = scope.parent.clone();
    }
    None
}

// Attributes

pub(super) fn static_attr(p: &mut Parser<'_>) -> CfResult<Option<StaticAttr>> {
    let Word::Attr(a) = word(p) else { return Ok(None) };
    p.advance()?;
    Ok(Some(a))
}

/// Attribute of the core or of a protocol class by its name, which was consumed
/// already. Misspelled names accepted for compatibility give a warning.
fn find_attr(p: &Parser<'_>, name: &Name) -> Option<DynAttr> {
    p.attr_def(name).map(|a| use_attr(p, a))
}
fn use_attr(p: &Parser<'_>, a: &AttrDef) -> DynAttr {
    if let Some(better) = a.use_instead {
        p.warn(format!("Attribute {} is deprecated (typo), use {better}", a.name));
    }
    a.attr
}

pub(super) fn dynamic_attr(p: &mut Parser<'_>) -> CfResult<Option<DynAttr>> {
    let Tok::Ident(n) = p.peek() else { return Ok(None) };
    let Some(a) = p.attr_def(n).filter(|_| !p.at_symbol_known()) else { return Ok(None) };
    p.advance()?;
    Ok(Some(use_attr(p, a)))
}

/// Body of a filter with arguments in predefined variables, such as `routes`
/// in `merge by` of the aggregator.
pub fn body_with_args(p: &mut Parser<'_>, args: &[(&str, Ty)]) -> CfResult<Line> {
    p.push_scope(None, false);
    for (name, ty) in args {
        let s = Symbol::new(*name, SymClass::Void, p.scope.depth, false);
        new_var(p, &s, *ty)?;
    }
    let body = filter_body(p)?;
    p.pop_scope();
    Ok(body)
}

// Terms

/// Expression of the filter language (`term`).
pub(crate) fn term(p: &mut Parser<'_>) -> CfResult<Expr> {
    binary(p, 1)
}

/// Expression compiled for repeated evaluation, with its type if known.
pub(crate) fn term_line(p: &mut Parser<'_>) -> CfResult<(Line, Ty)> {
    let e = term(p)?;
    let ty = e.ty;
    Ok((e.line(), ty))
}

/// Precedence of a binary operator, zero for other tokens.
fn precedence(op: &str) -> u8 {
    match op {
        "&&" | "||" => 1,
        "=" | "!=" | "<" | "<=" | ">" | ">=" | "~" | "!~" => 2,
        "+" | "-" | "++" => 3,
        "*" | "/" | "%" => 4,
        _ => 0,
    }
}

/// Operators of the precedence `min` or higher.
fn binary(p: &mut Parser<'_>, min: u8) -> CfResult<Expr> {
    p.check_nesting()?;
    let negated = p.at("!");
    let mut left = unary(p)?;
    operators(p, min, &mut left, negated)?;
    Ok(left)
}

/// Operators after their left operand, which may be `negated`. The result replaces it.
fn operators(p: &mut Parser<'_>, min: u8, left: &mut Expr, negated: bool) -> CfResult {
    // The last operator outside of parentheses, to warn about traps
    let mut prev = if negated { "!" } else { "" };
    loop {
        let Tok::Op(op) = *p.peek() else { return Ok(()) };
        let prec = precedence(op);
        if prec < min || prec == 0 {
            return Ok(());
        }
        p.advance()?;
        if prev == "||" && op == "&&" {
            p.warn("Operators && and || have the same precedence, please use parentheses");
        }
        if prev == "!" && matches!(op, "~" | "!~") {
            p.warn(format!("Operator ! is applied before {op}, please use parentheses"));
        }
        prev = op;
        let right = binary(p, prec + 1)?;
        *left = apply(p, op, std::mem::take(left), right)?;
        if prec == 2 && matches!(p.peek(), Tok::Op(o) if precedence(o) == 2) {
            // Comparisons are not associative
            return p.syntax_error();
        }
    }
}

// Functions which are called at every level of nesting should not have much on the stack, so
// the following ones are not a part of them.
#[inline(never)]
fn apply(p: &mut Parser<'_>, op: &str, a: Expr, b: Expr) -> CfResult<Expr> {
    let l = line(p);
    let (def, swap) = match op {
        "&&" | "||" => return at(p, Expr::logical(op == "||", a, b, l)),
        "++" => return method_x(p, "append", a, b),
        "=" => (&methods::EQ, false),
        "!=" => (&methods::NEQ, false),
        "<" => (&methods::LT, false),
        "<=" => (&methods::LTE, false),
        ">" => (&methods::LT, true),
        ">=" => (&methods::LTE, true),
        "~" => (&methods::MATCH, false),
        "!~" => (&methods::NOT_MATCH, false),
        "+" => (&methods::ADD, false),
        "-" => (&methods::SUBTRACT, false),
        "*" => (&methods::MULTIPLY, false),
        "/" => (&methods::DIVIDE, false),
        _ => (&methods::MODULO, false),
    };
    let args = if swap { [b, a] } else { [a, b] };
    at(p, Expr::builtin(def, args, l))
}

/// Result of a construction which may give a warning.
fn warned<T>(p: &Parser<'_>, (e, warning): (T, Option<impl std::fmt::Display>)) -> T {
    if let Some(w) = warning {
        p.warn(w);
    }
    e
}
#[inline(never)]
fn method_x(p: &mut Parser<'_>, name: &str, obj: Expr, arg: Expr) -> CfResult<Expr> {
    let e = at(p, Expr::method_x(name, obj, arg, line(p)))?;
    at(p, warned(p, e))
}
/// Token after an expression or commands. As a lot of others may be there, the
/// error does not tell what was expected.
fn after_term(p: &mut Parser<'_>, op: &str) -> CfResult {
    if p.eat(op)? { Ok(()) } else { p.syntax_error() }
}

fn unary(p: &mut Parser<'_>) -> CfResult<Expr> {
    // No recursion for a sequence of negations
    let mut negations = 0;
    while p.eat("!")? {
        negations += 1;
    }
    let mut e = primary(p)?;
    while p.eat(".")? {
        e = method(p, e)?;
    }
    // The original applies `!` to `a` in `!a ~ b`, which is an error unless it is
    // a boolean value. The whole comparison is meant then.
    if negations > 0 && !matches!(e.ty, Ty::Bool | Ty::Void) {
        operators(p, 2, &mut e, false)?;
    }
    for _ in 0..negations {
        e = at(p, Expr::builtin(&methods::NOT, [e], line(p)))?;
    }
    Ok(e)
}

/// Method or attribute after the dot (`method_name_cont`).
fn method(p: &mut Parser<'_>, obj: Expr) -> CfResult<Expr> {
    if obj.ty == Ty::Void {
        return p.err("Can't infer type to properly call a method, please assign the value to a variable");
    }
    if !methods::has_methods(obj.ty) {
        return p.err(format!("No methods defined for type {}", obj.ty.name()));
    }
    let Tok::Ident(name) = p.peek().clone() else { return p.syntax_error() };
    // Names of variables and constants do not matter here
    let known = p.lookup(&name);
    p.advance()?;
    let found = name.method.find(obj.ty);
    if let Some(m) = found.clone().next() {
        let mut args = SmallVec::new();
        if m.args.len() > 1 {
            p.expect("(")?;
            terms(p, ")", |a| args.push(a))?;
        }
        let e = at(p, Expr::method(&name, found, obj, args, false, line(p)))?;
        return at(p, warned(p, e));
    }
    let attr = match name.word {
        Word::Attr(a) => Some(Ok(a)),
        _ => find_attr(p, &name).map(Err),
    };
    let attr = attr.or_else(|| match &*known?.class.borrow() {
        SymClass::Attribute(a) if obj.ty == Ty::Route => Some(Err(*a)),
        _ => None,
    });
    match attr {
        None => p.err(format!("Unknown symbol {name}")),
        Some(_) if obj.ty != Ty::Route => {
            p.err(format!("Getting a route attribute from {}, need a route", obj.ty.name()))
        }
        Some(Ok(a)) => Ok(Expr::rta_get(obj, a, line(p))),
        Some(Err(a)) => Ok(Expr::ea_get(obj, a, line(p))),
    }
}

/// Expressions and the given token after them (`var_list`). The original accepts
/// an empty first one, too.
fn var_list(p: &mut Parser<'_>, end: &str) -> CfResult<Vec<Expr>> {
    let mut args = Vec::new();
    terms(p, end, |a| args.push(a))?;
    Ok(args)
}
fn terms(p: &mut Parser<'_>, end: &str, mut add: impl FnMut(Expr)) -> CfResult {
    if p.eat(end)? {
        return Ok(());
    }
    if !p.at(",") {
        add(term(p)?);
    }
    while p.eat(",")? {
        add(term(p)?);
    }
    after_term(p, end)
}

/// Value of a constant, variable or custom attribute (`symbol_value`).
fn symbol_value(p: &mut Parser<'_>) -> CfResult<Expr> {
    let s = p.symbol_known()?;
    let class = s.class.borrow();
    match &*class {
        SymClass::Constant(v) => Ok(constant(p, v.clone())),
        SymClass::Variable { ty, offset } => Ok(Expr::var_get(Var { slot: *offset, ty: *ty }, line(p))),
        SymClass::Attribute(a) => Ok(Expr::ea_get(Expr::current_route(line(p)), *a, line(p))),
        _ => p.err(format!("Can't get value of symbol {}", s.name)),
    }
}

/// Call of a user defined function; the name is the current token.
fn function_call(p: &mut Parser<'_>) -> CfResult<Expr> {
    let s = p.symbol_known()?;
    p.expect("(")?;
    let args = var_list(p, ")")?;
    match function_of(&s) {
        Some(f) => at(p, Expr::call(&f, args, line(p))),
        None => p.err("You can't call something which is not a function. Really."),
    }
}

/// Arguments of built-in functions with a fixed number of them.
fn arguments<const N: usize>(p: &mut Parser<'_>) -> CfResult<[Expr; N]> {
    p.expect("(")?;
    let mut args = [(); N].map(|_| Expr::empty());
    for (i, a) in args.iter_mut().enumerate() {
        if i > 0 {
            after_term(p, ",")?;
        }
        *a = term(p)?;
    }
    after_term(p, ")")?;
    Ok(args)
}

/// Term without binary operators outside of parentheses.
fn primary(p: &mut Parser<'_>) -> CfResult<Expr> {
    if p.at_net()? {
        // A route distinguisher may stand alone
        if !matches!(p.peek(), Tok::Rd(_)) || matches!(p.peek_nth(1)?, Tok::Ip4(_) | Tok::Ip6(_)) {
            let n = p.net_literal()?;
            return Ok(constant(p, Val::Net(n)));
        }
    }
    let literal = match p.peek() {
        Tok::Num(n) => Some(Val::Int(*n)),
        Tok::Ip4(a) => Some(Val::Ip((*a).into())),
        Tok::Ip6(a) => Some(Val::Ip((*a).into())),
        Tok::Rd(r) => Some(Val::Rd(*r)),
        Tok::Mac(m) => Some(Val::Mac(*m)),
        Tok::Text(t) => Some(Val::String(t.clone())),
        Tok::Bytes(b) => Some(Val::Bytestring(b.clone())),
        _ => None,
    };
    if let Some(v) = literal {
        p.advance()?;
        return Ok(constant(p, v));
    }
    match p.peek().clone() {
        Tok::Op("(") => parentheses(p),
        Tok::Op("[") => set(p),
        Tok::Op("[=") => path_mask(p),
        Tok::Op("+") => {
            p.advance()?;
            p.expect_kw("empty")?;
            p.expect("+")?;
            Ok(constant(p, Val::Path(null_adata())))
        }
        Tok::Op("-") => {
            let mut n = 0;
            while n < 3 && p.eat("-")? {
                n += 1;
            }
            if n < 3 && !p.at_kw("empty") {
                return p.expected("'-' or EMPTY");
            }
            p.expect_kw("empty")?;
            for _ in 0..n {
                p.expect("-")?;
            }
            let v = [Val::Clist, Val::Eclist, Val::Lclist][n - 1](null_adata());
            Ok(constant(p, v))
        }
        Tok::Ident(_) if p.at_symbol_known() => match p.peek_nth(1)? {
            Tok::Op("(") => function_call(p),
            _ => symbol_value(p),
        },
        Tok::Ident(name) => named_term(p, &name),
        _ => p.syntax_error(),
    }
}

/// Term starting with a keyword.
fn named_term(p: &mut Parser<'_>, name: &Name) -> CfResult<Expr> {
    if let Some(v) = enum_constant(name) {
        p.advance()?;
        return Ok(constant(p, v));
    }
    if let Some(a) = static_attr(p)? {
        return Ok(Expr::rta_get(Expr::current_route(line(p)), a, line(p)));
    }
    if let Some(a) = dynamic_attr(p)? {
        return Ok(Expr::ea_get(Expr::current_route(line(p)), a, line(p)));
    }
    match &**name {
        "true" | "false" => {
            p.advance()?;
            Ok(constant(p, Val::Bool(**name == *"true")))
        }
        "defined" => {
            p.advance()?;
            let args: [Expr; 1] = arguments(p)?;
            at(p, Expr::builtin(&methods::DEFINED, args, line(p)))
        }
        // In `merge by` it is a variable, which has the precedence.
        "routes" => {
            p.advance()?;
            Ok(Expr::routes(line(p)))
        }
        "from_hex" => {
            p.advance()?;
            let args: [Expr; 1] = arguments(p)?;
            at(p, Expr::builtin(&methods::FROM_HEX, args, line(p)))
        }
        "format" => {
            p.advance()?;
            let [arg] = arguments(p)?;
            Ok(Expr::format(arg, line(p)))
        }
        "prepend" | "append" | "add" | "delete" | "filter" => {
            p.advance()?;
            let [obj, arg] = arguments(p)?;
            method_x(p, name, obj, arg)
        }
        "roa_check"
        | "aspa_check"
        | "aspa_check_downstream"
        | "aspa_check_upstream"
        | "aspa_check_session" => table_check(p, name),
        _ => p.syntax_error(),
    }
}

/// Functions which look into a table
#[inline(never)]
fn table_check(p: &mut Parser<'_>, name: &Name) -> CfResult<Expr> {
    match &**name {
        "roa_check" => {
            p.advance()?;
            p.expect("(")?;
            let table = p.rtable()?;
            let args = if p.eat(",")? {
                let net = term(p)?;
                after_term(p, ",")?;
                Some((net, term(p)?))
            } else {
                None
            };
            after_term(p, ")")?;
            at(p, Expr::roa_check(table, args, line(p)))
        }
        "aspa_check" => {
            p.advance()?;
            p.expect("(")?;
            let table = p.rtable()?;
            p.expect(",")?;
            let path = term(p)?;
            after_term(p, ",")?;
            let upstream = term(p)?;
            after_term(p, ")")?;
            at(p, Expr::aspa_check(table, path, upstream, line(p)))
        }
        "aspa_check_session" => {
            p.advance()?;
            p.expect("(")?;
            let table = p.rtable()?;
            if table.addr_type != NetType::Aspa {
                return p.err("Table type must be ASPA");
            }
            p.expect(")")?;
            Ok(Expr::aspa_session(table, line(p)))
        }
        // Shortcuts for the path of a BGP route
        "aspa_check_downstream" | "aspa_check_upstream" => {
            let Some(path) = find_attr(p, &"bgp_path".into()) else { return p.syntax_error() };
            p.advance()?;
            p.expect("(")?;
            let table = p.rtable()?;
            p.expect(")")?;
            let path = Expr::ea_get(Expr::current_route(line(p)), path, line(p));
            let upstream = constant(p, Val::Bool(**name == *"aspa_check_upstream"));
            at(p, Expr::aspa_check(table, path, upstream, line(p)))
        }
        _ => p.syntax_error(),
    }
}

/// Kind of an extended community (`ec_kind`).
fn ec_kind(p: &mut Parser<'_>) -> CfResult<Option<u16>> {
    Ok(match p.one_of(&["rt", "ro", "generic", "unknown"])? {
        Some(0) => Some(2),
        Some(1) => Some(3),
        Some(2) => Some(EC_GENERIC),
        // Further bits of the number have no place in the community
        Some(_) => Some(number(p)? as u16),
        None => None,
    })
}

/// Term in parentheses, or a pair or community from its parts.
fn parentheses(p: &mut Parser<'_>) -> CfResult<Expr> {
    p.expect("(")?;
    if let Some(kind) = ec_kind(p)? {
        return ec_parts(p, kind);
    }
    let first = term(p)?;
    if p.eat(")")? { Ok(first) } else { other_parts(p, first) }
}
/// The rest of an extended community
#[inline(never)]
fn ec_parts(p: &mut Parser<'_>, kind: u16) -> CfResult<Expr> {
    p.expect(",")?;
    let key = term(p)?;
    after_term(p, ",")?;
    let val = term(p)?;
    after_term(p, ")")?;
    at(p, Expr::ec(kind, key, val, line(p)))
}
/// The rest of a pair or of a large community
#[inline(never)]
fn other_parts(p: &mut Parser<'_>, first: Expr) -> CfResult<Expr> {
    after_term(p, ",")?;
    let second = term(p)?;
    if p.eat(")")? {
        return at(p, Expr::builtin(&methods::PAIR_CONSTRUCT, [first, second], line(p)));
    }
    after_term(p, ",")?;
    let third = term(p)?;
    after_term(p, ")")?;
    at(p, Expr::builtin(&methods::LC_CONSTRUCT, [first, second, third], line(p)))
}

/// `[= 1 * 2..3 [4, 5] ? + (x) y =]`
fn path_mask(p: &mut Parser<'_>) -> CfResult<Expr> {
    p.expect("[=")?;
    let mut items = Vec::new();
    while !p.eat("=]")? {
        let simple = match p.peek() {
            Tok::Op("*") => Some(PathMaskItem::Asterisk),
            Tok::Op("?") => Some(PathMaskItem::Question),
            Tok::Op("+") => Some(PathMaskItem::Loop),
            _ => None,
        };
        let item = if let Some(i) = simple {
            p.advance()?;
            i
        } else if let Tok::Num(from) = *p.peek() {
            p.advance()?;
            match p.eat("..")? {
                true => PathMaskItem::Range(from, number(p)?),
                false => PathMaskItem::Asn(from),
            }
        } else if p.eat("[")? {
            let set = if p.eat("]")? { Items::default() } else { set_list(p)? };
            if set.ty.is_some_and(|ty| ty != Ty::Int) {
                return p.err("Only integer sets allowed in path mask");
            }
            if !set.values.is_empty() {
                items.push(set.finish(p));
                continue;
            }
            PathMaskItem::Set(Intervals::build(set.items, true))
        } else if p.eat("(")? {
            items.push(term(p)?);
            after_term(p, ")")?;
            continue;
        } else {
            items.push(symbol_value(p)?);
            continue;
        };
        items.push(constant(p, Val::PathMaskItem(Box::new(item))));
    }
    at(p, Expr::path_mask(items, line(p)))
}

// Sets and labels of cases

fn set(p: &mut Parser<'_>) -> CfResult<Expr> {
    p.expect("[")?;
    if p.eat("]")? {
        return Ok(constant(p, Val::Set(None)));
    }
    if matches!(p.peek(), Tok::Ip4(_) | Tok::Ip6(_)) && *p.peek_nth(1)? == Tok::Op("/") {
        let set = prefix_set(p)?;
        after_term(p, "]")?;
        return Ok(constant(p, Val::PrefixSet(Rc::new(set))));
    }
    Ok(set_list(p)?.finish(p))
}

/// `fprefix_set`
fn prefix_set(p: &mut Parser<'_>) -> CfResult<Trie> {
    let mut trie = Trie::new();
    loop {
        if !matches!(p.peek(), Tok::Ip4(_) | Tok::Ip6(_)) {
            return p.expected("IP4 or IP6");
        }
        let n = p.net_ip()?;
        let (len, max) = (n.pxlen(), max_pxlen(n.net_type()));
        let (lo, hi) = if p.eat("+")? {
            (len, max)
        } else if p.eat("-")? {
            (0, len)
        } else if p.eat("{")? {
            let lo = number(p)?;
            p.expect(",")?;
            let hi = number(p)?;
            p.expect("}")?;
            if lo > hi || hi > max.into() {
                return p.err(format!("Invalid prefix pattern range: {{{lo}, {hi}}}"));
            }
            (lo as u8, hi as u8)
        } else {
            (len, len)
        };
        if !trie.add_prefix(&n, lo, hi) {
            return p.err("Mixed IPv4/IPv6 prefixes in prefix set");
        }
        if !p.eat(",")? {
            return Ok(trie);
        }
    }
}

/// Items of a set or labels of a case being collected.
#[derive(Default)]
struct Items {
    items: Vec<Interval>,
    /// Items which depend on variables, and expressions with these variables
    later: Vec<Item>,
    values: Vec<Expr>,
    /// Type of the first item
    ty: Option<Ty>,
    /// They are labels of a case, and the number of the branch.
    is_case: bool,
    branch: u32,
    /// The last item was a value which may begin a range.
    open: bool,
}

impl Items {
    /// Add an item. The original accepts those of other types than the first one, although
    /// they do not work.
    fn add(&mut self, p: &Parser<'_>, item: Item, ty: Ty) -> CfResult {
        let want = *self.ty.get_or_insert(ty);
        if item.is_known() {
            let (items, branch) = (&mut self.items, self.branch);
            return at(p, item.each(&[], &mut |from, to| add_interval(p, items, want, branch, [from, to])));
        }
        let is_address = |ty| matches!(ty, Ty::Ip | Ty::Quad);
        if ty == want || ty == Ty::Void || is_address(ty) && is_address(want) {
            self.later.push(item);
        } else {
            p.warn(format!("Mixed types in set: {} and {}, ignoring the latter", want.name(), ty.name()));
        }
        Ok(())
    }

    /// Value of an expression, or its number among those which are known later.
    fn operand(&mut self, p: &mut Parser<'_>, e: Expr) -> CfResult<Operand> {
        if !e.has_variables() {
            return Ok(Operand::Known(eval(p, e)?));
        }
        if self.is_case {
            return p.err("Labels of a case cannot depend on variables");
        }
        self.values.push(e);
        Ok(Operand::Later(self.values.len() as u32 - 1))
    }
    /// The same for a number.
    fn number(&mut self, p: &mut Parser<'_>, e: Expr) -> CfResult<Operand> {
        let ty = e.ty;
        match self.operand(p, e)? {
            Operand::Known(v) => Ok(Operand::Known(Val::Int(int(p, v)?))),
            _ if !matches!(ty, Ty::Int | Ty::Void) => p.err(NO_INT),
            later => Ok(later),
        }
    }
    /// `cnum`
    fn cnum(&mut self, p: &mut Parser<'_>) -> CfResult<Operand> {
        let e = term(p)?;
        self.number(p, e)
    }

    fn finish(self, p: &Parser<'_>) -> Expr {
        if self.values.is_empty() {
            return constant(p, Val::Set(Intervals::build(self.items, true)));
        }
        let ty = self.ty.unwrap_or_default();
        let template = SetTemplate::new(ty, self.items, self.later, self.values.len() as u32);
        Expr::set(template, self.values, line(p))
    }
}

/// Add an interval of known values to those of the type.
fn add_interval(p: &Parser<'_>, items: &mut Vec<Interval>, want: Ty, branch: u32, mut ends: [Val; 2]) {
    for v in &mut ends {
        if let Some(c) = v.convert(want) {
            *v = c;
        } else if v.ty() != want {
            p.warn(format!("Mixed types in set: {} and {}, ignoring {v}", want.name(), v.ty().name()));
            return;
        }
    }
    let [from, to] = ends;
    if from.compare(&to) == Some(Ordering::Greater) {
        p.warn(format!("Range {from}..{to} is empty"));
        return;
    }
    items.push(Interval { from, to, branch });
}

/// Items up to the closing bracket.
fn set_list(p: &mut Parser<'_>) -> CfResult<Items> {
    let mut items = Items::default();
    add_items(p, &mut items)?;
    if !p.eat("]")? {
        return p.expected(if items.open { "DDOT or ',' or ']'" } else { "',' or ']'" });
    }
    Ok(items)
}
/// Items separated by commas. `case` labels cannot be symbols, as these may
/// start a command.
fn add_items(p: &mut Parser<'_>, items: &mut Items) -> CfResult {
    loop {
        set_item(p, items)?;
        if !p.eat(",")? {
            return Ok(());
        }
    }
}

/// Extended communities in an option of a protocol: one item of a set, or a list
/// in brackets, which may be empty (`ec_item`, `ec_items`). Returns disjoint
/// intervals in ascending order.
pub fn ec_items(p: &mut Parser<'_>) -> CfResult<Vec<(u64, u64)>> {
    let mut items = Items::default();
    if p.eat("[")? {
        if !p.at("]") {
            ec_item(p, &mut items)?;
        }
        while !p.eat("]")? {
            if !p.eat(",")? {
                return p.expected("',' or ']'");
            }
            ec_item(p, &mut items)?;
        }
    } else {
        ec_item(p, &mut items)?;
    }
    let set = Intervals::build(items.items, true);
    let all = set.iter().flat_map(|s| s.iter()).filter_map(|i| match i {
        (Val::Ec(from), Val::Ec(to)) => Some((from, to)),
        _ => None,
    });
    Ok(all.collect())
}
fn ec_item(p: &mut Parser<'_>, items: &mut Items) -> CfResult {
    let is_kind = |t: &Tok| matches!(t, Tok::Ident(n) if matches!(&**n, "rt" | "ro" | "generic" | "unknown"));
    if !p.at("(") {
        return p.expected("'('");
    }
    if !is_kind(p.peek_nth(1)?) {
        p.advance()?;
        return p.expected("RT or RO or UNKNOWN or GENERIC");
    }
    set_item(p, items)
}

/// Value which may be in a set and its type, not in parentheses (`set_atom`).
fn set_atom(p: &mut Parser<'_>, items: &mut Items) -> CfResult<(Operand, Ty)> {
    let v = match p.peek().clone() {
        Tok::Num(n) => Val::Int(n),
        Tok::Ip4(a) => Val::Ip(a.into()),
        Tok::Ip6(a) => Val::Ip(a.into()),
        Tok::Rd(r) => Val::Rd(r),
        Tok::Mac(m) => Val::Mac(m),
        Tok::Op("(") => {
            p.advance()?;
            let e = term(p)?;
            let ty = e.ty;
            let v = items.operand(p, e)?;
            after_term(p, ")")?;
            return check_atom(p, v, ty, None);
        }
        Tok::Ident(_) if p.at_symbol_known() && !items.is_case => {
            let s = p.symbol_known()?;
            return match s.constant() {
                Some(v) => check_atom(p, Operand::Known(v), Ty::Void, Some(&s.name)),
                None => p.err("Constant name required"),
            };
        }
        Tok::Ident(n) if !p.at_symbol_known() => match enum_constant(&n) {
            Some(v) => v,
            None => return p.syntax_error(),
        },
        _ => return p.syntax_error(),
    };
    p.advance()?;
    let ty = v.ty();
    Ok((Operand::Known(v), ty))
}

/// The type is the one of the expression, for a value which is not known yet.
fn check_atom(p: &Parser<'_>, v: Operand, ty: Ty, name: Option<&str>) -> CfResult<(Operand, Ty)> {
    let is_known = v.is_known();
    let ty = if let Operand::Known(v) = &v { v.ty() } else { ty };
    if ty.is_set_element() || !is_known && ty == Ty::Void {
        return Ok((v, ty));
    }
    let prefix = name.map_or(String::new(), |n| format!("{n}: "));
    p.err(format!("{prefix}Set-incompatible type ({})", ty.name()))
}

/// Part of a pair or a large community: a number, a range, or `*`.
#[derive(Clone)]
enum Part {
    One(Operand),
    Range(Operand, Operand),
    All,
}
impl Part {
    /// First and last values
    fn bounds(self, max: u32) -> [Operand; 2] {
        match self {
            Part::One(a) => [a.clone(), a],
            Part::Range(a, b) => [a, b],
            Part::All => [0, max].map(|n| Operand::Known(Val::Int(n))),
        }
    }
    fn is_range(&self) -> bool {
        !matches!(self, Part::One(_))
    }
}
/// The rest of a part after its first number.
fn part_from(p: &mut Parser<'_>, items: &mut Items, from: Operand) -> CfResult<Part> {
    Ok(if p.eat("..")? { Part::Range(from, items.cnum(p)?) } else { Part::One(from) })
}
fn part(p: &mut Parser<'_>, items: &mut Items) -> CfResult<Part> {
    if p.eat("*")? {
        return Ok(Part::All);
    }
    let from = items.cnum(p)?;
    part_from(p, items, from)
}

fn set_item(p: &mut Parser<'_>, items: &mut Items) -> CfResult {
    items.open = false;
    if !p.at("(") {
        let from = set_atom(p, items)?;
        return atom_range(p, items, from);
    }
    p.advance()?;
    if let Some(kind) = ec_kind(p)? {
        p.expect(",")?;
        let key = term(p)?;
        let (ty, is_later) = (key.ty, key.has_variables());
        let key = items.operand(p, key)?;
        if is_later && !matches!(ty, Ty::Int | Ty::Quad | Ty::Ip | Ty::Void) {
            return p.err(NO_INT);
        }
        after_term(p, ",")?;
        let val = part(p, items)?;
        p.expect(")")?;
        let values = if let Part::All = val { None } else { Some(val.bounds(0)) };
        return items.add(p, Item::Ec { kind, key, values }, Ty::Ec);
    }
    let first = if p.eat("*")? {
        Part::All
    } else {
        let e = term(p)?;
        if e.has_variables() {
            let ty = e.ty;
            if p.at(")") {
                let v = items.operand(p, e)?;
                p.advance()?;
                let from = check_atom(p, v, ty, None)?;
                return atom_range(p, items, from);
            }
            let from = items.number(p, e)?;
            part_from(p, items, from)?
        } else {
            let v = eval(p, e)?;
            if p.eat(")")? {
                let from = check_atom(p, Operand::Known(v), Ty::Void, None)?;
                return atom_range(p, items, from);
            }
            let from = Operand::Known(Val::Int(int(p, v)?));
            part_from(p, items, from)?
        }
    };
    after_term(p, ",")?;
    let second = part(p, items)?;
    if p.eat(")")? {
        return pair_item(p, items, first, second);
    }
    // Only a part followed by asterisks may be a range
    if first.is_range() && !matches!(second, Part::All) {
        return p.syntax_error();
    }
    after_term(p, ",")?;
    if second.is_range() && !p.at("*") {
        return p.expected("'*'");
    }
    let third = part(p, items)?;
    after_term(p, ")")?;
    let has_range = first.is_range() || second.is_range() || third.is_range();
    let [[a, a2], [b, b2], [c, c2]] = [first, second, third].map(|x| x.bounds(u32::MAX));
    let (from, mut to) = ([a, b, c], [a2, b2, c2]);
    if !has_range && p.eat("..")? {
        p.expect("(")?;
        to[0] = items.cnum(p)?;
        p.expect(",")?;
        to[1] = items.cnum(p)?;
        p.expect(",")?;
        to[2] = items.cnum(p)?;
        p.expect(")")?;
    }
    items.add(p, Item::Lc { from, to }, Ty::Lc)
}

fn pair_item(p: &mut Parser<'_>, items: &mut Items, a: Part, b: Part) -> CfResult {
    // Ranges of the first part with all values are continuous
    let each = a.is_range() && !matches!(b, Part::All);
    let is_single = !a.is_range() && !b.is_range();
    let (mut a, mut b) = (a.bounds(0xffff), b.bounds(0xffff));
    if is_single && p.eat("..")? {
        p.expect("(")?;
        a[1] = items.cnum(p)?;
        p.expect(",")?;
        b[1] = items.cnum(p)?;
        p.expect(")")?;
    }
    items.add(p, Item::Pair { a, b, each }, Ty::Pair)
}

/// The rest of an item starting with a simple value.
fn atom_range(p: &mut Parser<'_>, items: &mut Items, (from, ty): (Operand, Ty)) -> CfResult {
    items.open = !p.eat("..")?;
    let to = if items.open { from.clone() } else { set_atom(p, items)?.0 };
    items.add(p, Item::Value([from, to]), ty)
}

// Commands

/// Commands up to the closing brace or a label of a `case` (`cmds`).
fn commands(p: &mut Parser<'_>, out: &mut Block) -> CfResult {
    loop {
        let label = match p.peek().clone() {
            Tok::Num(_) | Tok::Ip4(_) | Tok::Ip6(_) | Tok::Rd(_) | Tok::Mac(_) => true,
            Tok::Op("}" | "(" | "else:") | Tok::End => true,
            Tok::Ident(n) => !p.at_symbol_known() && (*n == *"else" || enum_constant(&n).is_some()),
            _ => false,
        };
        if label {
            return Ok(());
        }
        match opt_type(p)? {
            Some(ty) => out.add(declaration(p, ty)?),
            None => command(p, out)?,
        }
    }
}

/// Commands in their own scope (`cmds_scoped`).
fn scoped(p: &mut Parser<'_>, out: &mut Block) -> CfResult {
    p.push_scope(None, true);
    commands(p, out)?;
    p.pop_scope();
    Ok(())
}

/// `type name;`, `type name = term;`
fn declaration(p: &mut Parser<'_>, ty: Ty) -> CfResult<Expr> {
    let s = p.symbol()?;
    let value = if p.eat("=")? { Some(term(p)?) } else { None };
    if value.is_none() && !p.at(";") {
        return p.expected("'=' or ';'");
    }
    after_term(p, ";")?;
    let v = new_var(p, &s, ty)?;
    match value {
        Some(e) => at(p, Expr::var_init(e, v, line(p))),
        None => Ok(Expr::var_reset(v, line(p))),
    }
}

/// What may be modified (`lvalue`).
enum Lvalue {
    Var(Var),
    Static(StaticAttr),
    Dynamic(DynAttr),
}

impl Lvalue {
    fn get(&self, line: u32) -> Expr {
        let route = || Expr::current_route(line);
        match self {
            Lvalue::Var(v) => Expr::var_get(*v, line),
            Lvalue::Static(a) => Expr::rta_get(route(), *a, line),
            Lvalue::Dynamic(a) => Expr::ea_get(route(), *a, line),
        }
    }
    fn set(&self, value: Expr, line: u32) -> Result<Expr, String> {
        match self {
            Lvalue::Var(v) => Expr::var_set(value, *v, line),
            Lvalue::Static(a) => Expr::rta_set(value, *a, line),
            Lvalue::Dynamic(a) => Expr::ea_set(value, *a, line),
        }
    }
}

fn symbol_lvalue(s: &SymRef) -> Option<Lvalue> {
    match &*s.class.borrow() {
        SymClass::Variable { ty, offset } => Some(Lvalue::Var(Var { slot: *offset, ty: *ty })),
        SymClass::Attribute(a) => Some(Lvalue::Dynamic(*a)),
        _ => None,
    }
}

/// Attribute which is not a symbol.
fn attr_lvalue(p: &mut Parser<'_>) -> CfResult<Option<Lvalue>> {
    if let Some(a) = static_attr(p)? {
        return Ok(Some(Lvalue::Static(a)));
    }
    Ok(dynamic_attr(p)?.map(Lvalue::Dynamic))
}

fn command(p: &mut Parser<'_>, out: &mut Block) -> CfResult {
    p.check_nesting()?;
    if p.eat("{")? {
        scoped(p, out)?;
        return after_term(p, "}");
    }
    if p.at_symbol_known() {
        out.add(symbol_command(p)?);
        return Ok(());
    }
    let Tok::Ident(name) = p.peek().clone() else { return p.syntax_error() };
    match &*name {
        "if" => condition(p, out),
        "for" => for_cycle(p, out),
        "case" => switch(p, out),
        "accept" | "reject" | "error" | "print" | "printn" => {
            p.advance()?;
            let items = var_list(p, ";")?;
            let (flush, result) = match &*name {
                "print" => (true, None),
                "printn" => (false, None),
                "accept" => (!items.is_empty(), Some(FilterResult::Accept)),
                "reject" => (!items.is_empty(), Some(FilterResult::Reject)),
                _ => (!items.is_empty(), Some(FilterResult::Error)),
            };
            out.print(items, flush, result, line(p));
            Ok(())
        }
        _ => {
            let e = match attr_lvalue(p)? {
                Some(lval) if p.eat("=")? => assign(p, &lval)?,
                Some(lval) if p.at(".") => method_command(p, &lval)?,
                Some(_) => return p.syntax_error(),
                None => simple_command(p, &name)?,
            };
            out.add(e);
            Ok(())
        }
    }
}

/// Commands which contain just expressions
fn simple_command(p: &mut Parser<'_>, name: &str) -> CfResult<Expr> {
    match name {
        "return" => return_value(p),
        "unset" => {
            p.advance()?;
            p.expect("(")?;
            let attr = if p.at_symbol_known() {
                let s = p.symbol_known()?;
                match symbol_lvalue(&s) {
                    Some(Lvalue::Dynamic(a)) => a,
                    _ => return p.err(format!("Can't unset symbol {}", s.name)),
                }
            } else {
                match dynamic_attr(p)? {
                    Some(a) => a,
                    None => return p.syntax_error(),
                }
            };
            p.expect(")")?;
            p.expect(";")?;
            Ok(Expr::ea_unset(attr, line(p)))
        }
        "bt_assert" => {
            p.advance()?;
            p.expect("(")?;
            let start = p.last;
            let e = term(p)?;
            let text = source_text(p, start, p.pos);
            after_term(p, ")")?;
            p.expect(";")?;
            at(p, e.assert(text, line(p)))
        }
        "bt_check_assign" => {
            p.advance()?;
            p.expect("(")?;
            let start = p.last;
            let lval = if p.at_symbol_known() {
                let s = p.symbol_known()?;
                symbol_lvalue(&s).ok_or_else(|| p.error("Variable name or custom attribute name required"))?
            } else {
                match attr_lvalue(p)? {
                    Some(l) => l,
                    None => return p.syntax_error(),
                }
            };
            let text = source_text(p, start, p.pos);
            p.expect(",")?;
            let e = term(p)?;
            after_term(p, ")")?;
            p.expect(";")?;
            let l = line(p);
            let mut set = at(p, lval.set(e.clone(), l))?;
            let check = at(p, Expr::builtin(&methods::EQ, [e, lval.get(l)], l))?;
            set.append(at(p, check.assert(text, l))?);
            Ok(set)
        }
        _ => p.syntax_error(),
    }
}

/// Command starting with a user defined name.
fn symbol_command(p: &mut Parser<'_>) -> CfResult<Expr> {
    if *p.peek_nth(1)? == Tok::Op("(") {
        let e = function_call(p)?;
        p.expect(";")?;
        return Ok(e.drop_value(line(p)));
    }
    let s = p.symbol_known()?;
    let lval = symbol_lvalue(&s);
    if p.eat("=")? {
        return match lval {
            Some(l) => assign(p, &l),
            None => p.err(format!("Can't assign to symbol {}", s.name)),
        };
    }
    if !p.at(".") {
        return p.expected("'=' or '.' or '('");
    }
    match lval {
        Some(l) => method_command(p, &l),
        None => p.err("Variable name or custom attribute name required"),
    }
}

fn assign(p: &mut Parser<'_>, lval: &Lvalue) -> CfResult<Expr> {
    let e = term(p)?;
    if let (Lvalue::Static(a), Some(v)) = (lval, e.as_const()) {
        // The original does not tell before a route comes.
        if let Err(msg) = a.check_value(v) {
            p.warn(format!("{msg}, so the filter ends with an error here"));
        }
    }
    after_term(p, ";")?;
    at(p, lval.set(e, line(p)))
}

/// `bgp_path.prepend(1);`
fn method_command(p: &mut Parser<'_>, lval: &Lvalue) -> CfResult<Expr> {
    p.expect(".")?;
    let e = method(p, lval.get(line(p)))?;
    p.expect(";")?;
    at(p, lval.set(e, line(p)))
}

fn condition(p: &mut Parser<'_>, out: &mut Block) -> CfResult {
    let mut all = Condition::default();
    while p.eat_kw("if")? {
        let cond = term(p)?;
        let l = line(p);
        if !p.eat_kw("then")? {
            return p.syntax_error();
        }
        all.start_arm(out, cond, l);
        command(p, out)?;
        all.end_arm(out, l);
        // `else :` is a label of a case
        if !p.at_kw("else") || *p.peek_nth(1)? == Tok::Op(":") {
            break;
        }
        p.advance()?;
        if !p.at_kw("if") {
            // Another `if` after this command does not belong to the chain.
            command(p, out)?;
            break;
        }
    }
    at(p, all.finish(out))
}

fn for_cycle(p: &mut Parser<'_>, out: &mut Block) -> CfResult {
    p.expect_kw("for")?;
    p.push_scope(None, true);
    // Two slots before the variable are for the iteration
    p.scope.slots.set(2);
    let Some(ty) = opt_type(p)? else {
        if p.at_symbol_known() {
            p.advance()?;
            return p.err("Use of a pre-defined variable in for loop is not allowed");
        }
        return p.syntax_error();
    };
    let s = p.symbol()?;
    let var = new_var(p, &s, ty)?;
    p.expect_kw("in")?;
    // The variable is not visible in the term
    let inner = p.scope.clone();
    p.pop_scope();
    let iter = term(p)?;
    p.scope = inner;
    let l = line(p);
    if !p.eat_kw("do")? {
        return p.syntax_error();
    }
    let cycle = out.start_cycle(var, iter, l);
    command(p, out)?;
    p.pop_scope();
    at(p, cycle.finish(out, &s.name))
}

fn return_value(p: &mut Parser<'_>) -> CfResult<Expr> {
    p.expect_kw("return")?;
    let value = if p.at(";") { None } else { Some(term(p)?) };
    after_term(p, ";")?;
    let Some(f) = this_function(p) else {
        return p.err("Can't return from a non-function, use accept or reject instead.");
    };
    let ty = value.as_ref().map_or(Ty::Void, |e| e.ty);
    match f.ret.get() {
        // The type of a value may be unknown, but this is a function without a result.
        None if value.is_none() => f.ret.set(Some(Ty::Void)),
        None if ty != Ty::Void => {
            let (name, ty_name) = (&f.name, ty.name());
            p.warn(format!("Inferring function {name} return type from its return value: {ty_name}"));
            f.ret.set(Some(ty));
        }
        Some(want) if want != ty => {
            let (name, ty, want) = (&f.name, ty.name(), want.name());
            return p.err(format!("Can't return type {ty} from function {name}, expected {want}"));
        }
        _ => {}
    }
    Ok(Expr::ret(value, line(p)))
}

fn switch(p: &mut Parser<'_>, out: &mut Block) -> CfResult {
    p.expect_kw("case")?;
    let value = term(p)?;
    let l = line(p);
    after_term(p, "{")?;
    let mut cases = Cases::new(out, value, l);
    let mut labels = Items { is_case: true, ..Items::default() };
    while !p.eat("}")? {
        if p.eat("else:")? || p.eat_kw("else")? && p.expect(":").map(|_| true)? {
            let mut commands = Block::default();
            scoped(p, &mut commands)?;
            cases.add_default(commands);
            continue;
        }
        labels.branch = cases.next();
        add_items(p, &mut labels)?;
        if !p.eat(":")? {
            return p.expected(if labels.open { "DDOT or ',' or ':'" } else { "',' or ':'" });
        }
        scoped(p, out)?;
        cases.end_branch(out);
    }
    if let Some(warning) = at(p, cases.finish(out, labels.items))? {
        p.warn(warning);
    }
    Ok(())
}

/// Text between two tokens in the source, without line breaks and repeated
/// blanks (`assert_copy_expr`).
fn source_text(p: &Parser<'_>, from: Pos, to: Pos) -> Rc<str> {
    let text = (from.file == to.file).then_some(from.end..to.start).and_then(|r| p.lex.source(from.file, r));
    let Some(text) = text else { return "???".into() };
    let blank = |c: u8| c == b' ' || c == b'\t';
    let mut out = Vec::with_capacity(text.len());
    let mut prev = 0;
    for c in text {
        if c != b'\n' && !(blank(c) && blank(prev)) {
            out.push(if c == b'\t' { b' ' } else { c });
        }
        prev = c;
    }
    bird_lib::text::decode(&out).into()
}
