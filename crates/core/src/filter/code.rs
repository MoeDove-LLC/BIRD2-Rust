//! Compiled filters and their construction with type checks and constant
//! folding (`filter/f-inst.c`, `filter/decl.m4`).
//!
//! Code is a sequence of instructions of a stack machine with relative jumps.
//! The parser builds it directly: an expression is a fragment which leaves one
//! value on the stack, a command one which leaves nothing. There is no syntax
//! tree, so long expressions need no recursion.

use super::methods::{self, Builtin};
use super::route::StaticAttr;
use super::{DynAttr, FilterResult, PathMaskItem, Tree, Ty, Val};
use crate::table::TableConfig;
use crate::trie::Trie;
use std::cell::{Cell, OnceCell, RefCell};
use std::collections::HashSet;
use std::rc::{Rc, Weak};

/// Instruction. Jumps are relative to the following instruction.
#[derive(Clone, Debug)]
pub(super) enum Op {
    Const(Val),
    Builtin(&'static Builtin),
    /// Extended community of the kind from key and value.
    Ec(u16),
    /// Path mask of the number of items.
    PathMask(u32),
    Format,
    /// Keep a false (true) value and skip the second operand, or drop it.
    And(u32),
    Or(u32),
    JumpUnless(u32),
    Jump(u32),
    JumpBack(u32),
    Switch(Rc<Switch>),
    VarInit(Var),
    /// Set to the default value.
    VarReset(Var),
    VarSet(Var),
    VarGet(u8),
    /// Prepare iteration of a value of the type. The value is in the slot, the
    /// position in the next one and the loop variable after it.
    ForInit(Var),
    /// Advance, or skip the body of the loop.
    ForNext {
        slot: u8,
        exit: u32,
    },
    Print,
    Flush,
    Die(FilterResult),
    /// Attribute of the current route, or of one on the stack.
    RtaGet {
        attr: StaticAttr,
        current: bool,
    },
    RtaSet(StaticAttr),
    EaGet {
        attr: DynAttr,
        current: bool,
    },
    EaSet(DynAttr),
    EaUnset(DynAttr),
    /// Routes to be merged, given as an argument of the filter.
    Routes,
    Return,
    Call(Rc<Function>),
    /// Recursive call of the function with this name and number of arguments.
    CallSelf(Rc<str>, u8),
    Drop,
    RoaCheck {
        table: Rc<TableConfig>,
        explicit: bool,
    },
    AspaCheck(Rc<TableConfig>),
    Assert(Rc<str>),
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) struct Var {
    pub slot: u8,
    pub ty: Ty,
}

/// Branches of a `case`.
#[derive(Debug)]
pub(super) struct Switch {
    pub tree: Option<Rc<Tree>>,
    /// Jumps to branches by their number in the tree.
    pub targets: Vec<u32>,
    /// Jump for other values.
    pub default: u32,
}

#[derive(Clone, Debug)]
pub(super) struct Inst {
    pub op: Op,
    /// Line of the configuration file, for messages.
    pub line: u32,
}

/// Compiled expression or block of commands; cheap to clone.
#[derive(Clone, Debug)]
pub struct Line(pub(super) Rc<Code>);

#[derive(Debug)]
pub(super) struct Code {
    pub ops: Vec<Inst>,
    /// Number of slots for variables, arguments included.
    pub vars: usize,
}

/// User defined function.
#[derive(Debug)]
pub struct Function {
    pub name: Rc<str>,
    pub args: Vec<(Rc<str>, Ty)>,
    /// Declared or inferred type of the result.
    pub ret: Cell<Option<Ty>>,
    /// Set after the body is parsed.
    pub body: OnceCell<Line>,
    /// The same function in another configuration, found by a commit.
    pub(super) same_as: RefCell<Weak<Function>>,
}

impl Function {
    pub fn new(name: Rc<str>, args: Vec<(Rc<str>, Ty)>, ret: Option<Ty>) -> Function {
        Function { name, args, ret: Cell::new(ret), body: OnceCell::new(), same_as: Default::default() }
    }

    /// Is it known to be the same as `o` from another configuration?
    fn known_same(self: &Rc<Self>, o: &Rc<Function>) -> bool {
        let linked =
            |a: &Rc<Function>, b: &Rc<Function>| std::ptr::eq(a.same_as.borrow().as_ptr(), Rc::as_ptr(b));
        Rc::ptr_eq(self, o) || linked(self, o) || linked(o, self)
    }

    /// Remember the same function of the old configuration.
    pub(super) fn link(&self, old: Option<&Rc<Function>>) {
        self.same_as.replace(old.map_or_else(Weak::new, Rc::downgrade));
    }

    /// Structural equality, provided that functions called by them have been
    /// compared before.
    pub(super) fn same(&self, o: &Function) -> bool {
        let types = |f: &Function| f.args.iter().map(|a| a.1).collect::<Vec<_>>();
        types(self) == types(o)
            && self.ret.get() == o.ret.get()
            && match (self.body.get(), o.body.get()) {
                (Some(a), Some(b)) => a.same(b),
                _ => false,
            }
    }
}

impl Op {
    fn same(&self, o: &Op) -> bool {
        let table = |a: &Rc<TableConfig>, b: &Rc<TableConfig>| a.name == b.name && a.addr_type == b.addr_type;
        match (self, o) {
            (Op::Const(a), Op::Const(b)) => a.ty() == b.ty() && a.same(b),
            (Op::Builtin(a), Op::Builtin(b)) => a == b,
            (Op::Ec(a), Op::Ec(b)) => a == b,
            (Op::PathMask(a), Op::PathMask(b))
            | (Op::And(a), Op::And(b))
            | (Op::Or(a), Op::Or(b))
            | (Op::JumpUnless(a), Op::JumpUnless(b))
            | (Op::Jump(a), Op::Jump(b))
            | (Op::JumpBack(a), Op::JumpBack(b)) => a == b,
            (Op::Switch(a), Op::Switch(b)) => {
                a.targets == b.targets
                    && a.default == b.default
                    && Tree::same(a.tree.as_ref(), b.tree.as_ref())
            }
            (Op::VarInit(a), Op::VarInit(b))
            | (Op::VarReset(a), Op::VarReset(b))
            | (Op::VarSet(a), Op::VarSet(b))
            | (Op::ForInit(a), Op::ForInit(b)) => a == b,
            (Op::VarGet(a), Op::VarGet(b)) => a == b,
            (Op::ForNext { slot: a, exit: c }, Op::ForNext { slot: b, exit: d }) => a == b && c == d,
            (Op::Die(a), Op::Die(b)) => a == b,
            (Op::RtaGet { attr: a, current: c }, Op::RtaGet { attr: b, current: d }) => a == b && c == d,
            (Op::RtaSet(a), Op::RtaSet(b)) => a == b,
            (Op::EaGet { attr: a, current: c }, Op::EaGet { attr: b, current: d }) => a == b && c == d,
            (Op::EaSet(a), Op::EaSet(b)) | (Op::EaUnset(a), Op::EaUnset(b)) => a == b,
            (Op::Call(a), Op::Call(b)) => a.name == b.name && a.known_same(b),
            // The function being compared
            (Op::CallSelf(a, n), Op::CallSelf(b, m)) => a == b && n == m,
            (Op::RoaCheck { table: a, explicit: c }, Op::RoaCheck { table: b, explicit: d }) => {
                table(a, b) && c == d
            }
            (Op::AspaCheck(a), Op::AspaCheck(b)) => table(a, b),
            (Op::Assert(a), Op::Assert(b)) => a == b,
            (Op::Format, Op::Format)
            | (Op::Print, Op::Print)
            | (Op::Flush, Op::Flush)
            | (Op::Routes, Op::Routes)
            | (Op::Return, Op::Return)
            | (Op::Drop, Op::Drop) => true,
            _ => false,
        }
    }

    /// Name of the instruction in messages about its arguments.
    pub(super) fn name(&self) -> &'static str {
        match self {
            Op::Const(_) => "CONSTANT",
            Op::Builtin(b) => b.name,
            Op::Ec(_) => "EC_CONSTRUCT",
            Op::PathMask(_) => "PATHMASK_CONSTRUCT",
            Op::Format => "FORMAT",
            Op::And(_) => "AND",
            Op::Or(_) => "OR",
            Op::JumpUnless(_) => "CONDITION",
            Op::Jump(_) | Op::JumpBack(_) => "JUMP",
            Op::Switch(_) => "SWITCH",
            Op::VarInit(_) => "VAR_INIT",
            Op::VarReset(_) => "VAR_INIT0",
            Op::VarSet(_) => "VAR_SET",
            Op::VarGet(_) => "VAR_GET",
            Op::ForInit(v) => match v.ty {
                Ty::Path => "PATH_FOR_NEXT",
                Ty::Clist => "CLIST_FOR_NEXT",
                Ty::Eclist => "ECLIST_FOR_NEXT",
                Ty::Lclist => "LCLIST_FOR_NEXT",
                _ => "ROUTES_BLOCK_FOR_NEXT",
            },
            Op::ForNext { .. } => "FOR_NEXT",
            Op::Print => "PRINT",
            Op::Flush => "FLUSH",
            Op::Die(_) => "DIE",
            Op::RtaGet { .. } => "RTA_GET",
            Op::RtaSet(_) => "RTA_SET",
            Op::EaGet { .. } => "EA_GET",
            Op::EaSet(_) => "EA_SET",
            Op::EaUnset(_) => "EA_UNSET",
            Op::Routes => "ROUTES",
            Op::Return => "RETURN",
            Op::Call(_) | Op::CallSelf(..) => "CALL",
            Op::Drop => "DROP_RESULT",
            Op::RoaCheck { explicit: false, .. } => "ROA_CHECK_IMPLICIT",
            Op::RoaCheck { explicit: true, .. } => "ROA_CHECK_EXPLICIT",
            Op::AspaCheck(_) => "ASPA_CHECK_EXPLICIT",
            Op::Assert(_) => "ASSERT",
        }
    }
}

impl Line {
    /// Structural equality (`f_same`).
    pub fn same(&self, o: &Line) -> bool {
        let (a, b) = (&self.0.ops, &o.0.ops);
        Rc::ptr_eq(&self.0, &o.0) || a.len() == b.len() && a.iter().zip(b).all(|(a, b)| a.op.same(&b.op))
    }

    /// Tables used by `roa_check` and `aspa_check`, also in called functions.
    /// Routes have to be evaluated again after a change of these tables.
    pub fn roa_tables(&self) -> Vec<Rc<TableConfig>> {
        let mut found: Vec<Rc<TableConfig>> = Vec::new();
        let mut seen = HashSet::new();
        let mut todo = vec![self.clone()];
        while let Some(l) = todo.pop() {
            for i in &l.0.ops {
                match &i.op {
                    Op::RoaCheck { table, .. } | Op::AspaCheck(table) => {
                        if !found.iter().any(|t| Rc::ptr_eq(t, table)) {
                            found.push(table.clone());
                        }
                    }
                    Op::Call(f) if seen.insert(Rc::as_ptr(f)) => todo.extend(f.body.get().cloned()),
                    _ => {}
                }
            }
        }
        found
    }

    /// Listing for debugging (`f_dump_line`).
    pub fn dump(&self, out: &mut String) {
        use std::fmt::Write;
        for (n, i) in self.0.ops.iter().enumerate() {
            let next = n + 1;
            let _ = write!(out, "    {n:4}: {}", i.op.name());
            let _ = match &i.op {
                Op::Const(v) => write!(out, " {} {v}", v.ty().name()),
                Op::Ec(k) => write!(out, " {k:#06x}"),
                Op::PathMask(n) => write!(out, " {n} items"),
                Op::And(j) | Op::Or(j) | Op::JumpUnless(j) | Op::Jump(j) => {
                    write!(out, " to {}", next + *j as usize)
                }
                Op::JumpBack(j) => write!(out, " to {}", next.saturating_sub(*j as usize)),
                Op::Switch(s) => {
                    let _ = write!(out, " {}, branches", Tree::format(s.tree.as_ref()));
                    for t in &s.targets {
                        let _ = write!(out, " {}", next + *t as usize);
                    }
                    write!(out, ", otherwise {}", next + s.default as usize)
                }
                Op::VarInit(v) | Op::VarReset(v) | Op::VarSet(v) | Op::ForInit(v) => {
                    write!(out, " {} at {}", v.ty.name(), v.slot)
                }
                Op::VarGet(s) => write!(out, " at {s}"),
                Op::ForNext { slot, exit } => write!(out, " at {slot} or to {}", next + *exit as usize),
                Op::Die(r) => write!(out, " {r:?}"),
                Op::RtaGet { attr, .. } | Op::RtaSet(attr) => write!(out, " {}", attr.name()),
                Op::EaGet { attr, .. } | Op::EaSet(attr) | Op::EaUnset(attr) => {
                    write!(out, " {:#06x}", attr.code).and_then(|_| match attr.bit {
                        Some(b) => write!(out, " bit {b}"),
                        None => Ok(()),
                    })
                }
                Op::Call(f) => write!(out, " {}", f.name),
                Op::CallSelf(name, _) => write!(out, " {name}"),
                Op::RoaCheck { table, .. } | Op::AspaCheck(table) => write!(out, " table {}", table.name),
                Op::Assert(s) => write!(out, " {s}"),
                _ => Ok(()),
            };
            let _ = writeln!(out, " (line {})", i.line);
        }
    }
}

/// Fragment of code being built by the parser, with the type of its value.
///
/// Constructors return texts of configuration errors.
#[derive(Clone, Debug, Default)]
pub struct Expr {
    /// Type of the value, `Void` if it is not known or for commands.
    pub ty: Ty,
    code: Vec<Inst>,
}

type Build = Result<Expr, String>;

/// Error found by evaluation of constants.
fn preevaluation(line: u32, msg: impl std::fmt::Display) -> String {
    format!("filter preevaluation, line {line}: {msg}")
}

pub(super) fn argument_error(n: usize, name: &str, want: Ty, got: Ty) -> String {
    format!("Argument {n} of {name} must be of type {}, got type {}", want.name(), got.name())
}

/// Extended community from its parts (`FI_EC_CONSTRUCT`).
pub(super) fn ec_construct(kind: u16, key: &Val, val: u32) -> Result<Val, String> {
    let (ip, key) = match key {
        Val::Int(k) => (false, *k),
        Val::Quad(k) => (true, *k),
        Val::Ip(a) if a.is_ip4() => (true, a.to_ip4().0),
        v => {
            let ty = v.ty() as u8;
            return Err(format!(
                "Argument 1 of EC constructor must be integer or IPv4 address, got 0x{ty:02x}"
            ));
        }
    };
    let short = u16::try_from(val);
    if kind == EC_GENERIC || !ip && key < 0x10000 || short.is_ok() {
        return Ok(Val::Ec(ec_value(kind, ip, key, val)));
    }
    let what = if ip { "IP-address key" } else { "4-byte ASN" };
    Err(format!("4-byte value {val} can't be used with {what} in extended community"))
}

pub(super) const EC_GENERIC: u16 = 0xffff;

/// Encoding of an extended community by the size of its key.
pub(super) fn ec_value(kind: u16, ip: bool, key: u32, val: u32) -> u64 {
    let (key, val) = (u64::from(key), u64::from(val));
    let kind = u64::from(kind);
    match () {
        _ if kind == EC_GENERIC.into() => key << 32 | val,
        _ if ip => (kind | 0x0100) << 48 | key << 16 | val,
        _ if key < 0x10000 => kind << 48 | key << 32 | val,
        _ => (kind | 0x0200) << 48 | key << 16 | val,
    }
}

/// Path mask from its items (`FI_PATHMASK_CONSTRUCT`).
pub(super) fn path_mask(items: &[Val]) -> Result<Val, String> {
    let mut mask = Vec::with_capacity(items.len());
    for v in items {
        mask.push(match v {
            Val::PathMaskItem(i) => (**i).clone(),
            Val::Int(asn) => PathMaskItem::Asn(*asn),
            Val::Set(t) if t.as_ref().is_none_or(|t| t.ty() == Ty::Int) => PathMaskItem::Set(t.clone()),
            Val::Set(_) => return Err("Only integer sets allowed in path mask".into()),
            _ => return Err("Error resolving path mask template: value not an integer".into()),
        });
        if let Some(PathMaskItem::Loop) = mask.last() {
            // Matching wants the iterator before the repeated item
            let n = mask.len();
            if n < 2 {
                return Err("Path mask iterator '+' cannot be first".into());
            }
            mask.swap(n - 1, n - 2);
        }
    }
    Ok(Val::PathMask(Rc::new(mask)))
}

impl Expr {
    /// No commands.
    pub(super) fn empty() -> Expr {
        Expr::default()
    }
    pub(super) fn constant(v: Val, line: u32) -> Expr {
        Expr { ty: v.ty(), code: vec![Inst { op: Op::Const(v), line }] }
    }
    pub(super) fn as_const(&self) -> Option<&Val> {
        match &self.code[..] {
            [Inst { op: Op::Const(v), .. }] => Some(v),
            _ => None,
        }
    }
    fn len(&self) -> u32 {
        self.code.len() as u32
    }
    fn push(mut self, op: Op, line: u32) -> Expr {
        self.code.push(Inst { op, line });
        self
    }
    fn typed(mut self, ty: Ty) -> Expr {
        self.ty = ty;
        self
    }
    /// Append commands.
    pub(super) fn append(&mut self, mut o: Expr) {
        if self.code.is_empty() {
            self.code = o.code;
        } else {
            self.code.append(&mut o.code);
        }
    }
    fn join(args: Vec<Expr>) -> Expr {
        let mut all = Expr::empty();
        args.into_iter().for_each(|a| all.append(a));
        all
    }

    /// Code ready for evaluation (`f_linearize`).
    pub fn line(self) -> Line {
        let slots = self.code.iter().map(|i| match i.op {
            Op::VarInit(v) | Op::VarReset(v) | Op::VarSet(v) => v.slot as usize + 1,
            Op::VarGet(s) => s as usize + 1,
            Op::ForInit(v) => v.slot as usize + 3,
            _ => 0,
        });
        let vars = slots.max().unwrap_or(0);
        Line(Rc::new(Code { ops: self.code, vars }))
    }

    /// Would a constant be implicitly converted to the type
    /// (`f_try_const_promotion`)?
    fn promoted(&self, want: Ty) -> Option<Val> {
        match (self.as_const()?, want) {
            (Val::Ip(a), Ty::Quad) if a.is_ip4() => Some(Val::Quad(a.to_ip4().0)),
            (Val::Set(None), Ty::PrefixSet) => Some(Val::PrefixSet(Rc::new(Trie::new()))),
            _ => None,
        }
    }
    /// May the value be of the type, after conversion of a constant?
    fn accepts(&self, want: Ty) -> bool {
        self.ty == want || self.promoted(want).is_some()
    }
    fn promote(&mut self, want: Ty) -> bool {
        let Some(v) = self.promoted(want) else { return false };
        *self = Expr::constant(v, self.code[0].line);
        true
    }
    /// Static check of an argument (`ARG_TYPE_STATIC`).
    fn check(&mut self, n: usize, name: &str, want: Ty) -> Result<(), String> {
        if self.ty == Ty::Void || self.ty == want || self.promote(want) {
            Ok(())
        } else {
            Err(argument_error(n, name, want, self.ty))
        }
    }
    /// Value of a constant boolean, with a check of its type.
    fn const_bool(&self, name: &str, line: u32) -> Result<Option<bool>, String> {
        match self.as_const() {
            Some(Val::Bool(b)) => Ok(Some(*b)),
            Some(v) => Err(preevaluation(line, argument_error(1, name, Ty::Bool, v.ty()))),
            None => Ok(None),
        }
    }
    /// Join arguments of a pure instruction, or compute it from constants.
    fn fold(args: Vec<Expr>, op: Op, ty: Ty, line: u32, f: impl Fn(&[Val]) -> Result<Val, String>) -> Build {
        let vals: Option<Vec<Val>> = args.iter().map(|a| a.as_const().cloned()).collect();
        match vals {
            Some(v) => Ok(Expr::constant(f(&v).map_err(|e| preevaluation(line, e))?, line)),
            None => Ok(Expr::join(args).push(op, line).typed(ty)),
        }
    }

    pub(super) fn builtin(b: &'static Builtin, mut args: Vec<Expr>, line: u32) -> Build {
        for (i, (a, t)) in args.iter_mut().zip(b.args).enumerate() {
            if *t != Ty::Void {
                a.check(i + 1, b.name, *t)?;
            }
        }
        if let [x, y] = &mut args[..] {
            let relation = matches!(b.name, "EQ" | "NEQ" | "LT" | "LTE");
            if relation && x.ty != Ty::Void && y.ty != Ty::Void && x.ty != y.ty {
                let same = y.promote(x.ty) || x.promote(y.ty);
                if !same && matches!(b.name, "LT" | "LTE") {
                    return Err(format!("Arguments 1 and 2 of {} must be of the same type", b.name));
                }
            }
        }
        Expr::fold(args, Op::Builtin(b), b.ret, line, |v| {
            for (i, (v, t)) in v.iter().zip(b.args).enumerate() {
                if *t != Ty::Void && v.ty() != *t {
                    return Err(argument_error(i + 1, b.name, *t, v.ty()));
                }
            }
            (b.call)(v)
        })
    }

    /// Call one of overloaded methods (`f_dispatch_method`). In messages,
    /// arguments are counted from the object in the functional form `add(x, y)`.
    /// Returns also a possible warning.
    pub(super) fn method(
        name: &str,
        found: impl Iterator<Item = &'static Builtin> + Clone,
        args: Vec<Expr>,
        functional: bool,
        line: u32,
    ) -> Result<(Build, Option<&'static str>), String> {
        let matching =
            |b: &Builtin| args.iter().zip(b.args).skip(1).take_while(|(a, t)| a.accepts(**t)).count() + 1;
        if let Some(b) = found.clone().find(|b| args.len() == b.args.len() && matching(b) == args.len()) {
            return Ok((Expr::builtin(b, args, line), b.deprecated));
        }
        // Report what is wanted at the longest match
        let best = found.clone().map(matching).max().unwrap_or(1);
        let mut want: Vec<&str> = Vec::new();
        for b in found.filter(|b| matching(b) == best) {
            let t = b.args.get(best).map_or(Ty::None, |t| *t).name();
            if !want.contains(&t) {
                want.push(t);
            }
        }
        let got = args.get(best).map_or(Ty::None, |a| a.ty);
        let pos = best + functional as usize;
        if got == Ty::Void {
            return Err(format!(
                "Cannot infer type of argument {pos} of '{name}', please assign it to a variable"
            ));
        }
        let dots = if want.len() > 8 { " / ..." } else { "" };
        want.truncate(8);
        Err(format!("Argument {pos} of '{name}' expected {}{dots}, got {}", want.join(" / "), got.name()))
    }

    /// Functional form of a method, `add(x, y)` or `x ++ y`
    /// (`f_dispatch_method_x`).
    pub(super) fn method_x(
        name: &str,
        obj: Expr,
        arg: Expr,
        line: u32,
    ) -> Result<(Build, Option<&'static str>), String> {
        let found = methods::find(obj.ty, name);
        if found.clone().next().is_none() {
            return Err(format!("Cannot dispatch method '{name}'"));
        }
        Expr::method(name, found, vec![obj, arg], true, line)
    }

    pub(super) fn ec(kind: u16, key: Expr, mut val: Expr, line: u32) -> Build {
        val.check(2, "EC_CONSTRUCT", Ty::Int)?;
        Expr::fold(vec![key, val], Op::Ec(kind), Ty::Ec, line, |v| match v {
            [key, Val::Int(val)] => ec_construct(kind, key, *val),
            [_, val] => Err(argument_error(2, "EC_CONSTRUCT", Ty::Int, val.ty())),
            _ => Ok(Val::Void),
        })
    }
    pub(super) fn path_mask(items: Vec<Expr>, line: u32) -> Build {
        let op = Op::PathMask(items.len() as u32);
        Expr::fold(items, op, Ty::PathMask, line, path_mask)
    }
    pub(super) fn format(arg: Expr, line: u32) -> Build {
        Expr::fold(vec![arg], Op::Format, Ty::String, line, |v| Ok(Val::String(v[0].to_string().into())))
    }

    /// `a && b`, or `a || b`
    pub(super) fn logical(or: bool, mut a: Expr, mut b: Expr, line: u32) -> Build {
        let op = if or { Op::Or(b.len()) } else { Op::And(b.len()) };
        a.check(1, op.name(), Ty::Bool)?;
        b.check(2, op.name(), Ty::Bool)?;
        match a.const_bool(op.name(), line)? {
            Some(v) if v == or => Ok(a),
            Some(_) => Ok(b),
            None => {
                let mut e = a.push(op, line).typed(Ty::Bool);
                e.append(b);
                Ok(e)
            }
        }
    }

    /// Commands of `if`, `else if` and so on, then those of the last `else`.
    pub(super) fn condition(arms: Vec<(Expr, Expr, u32)>, last: Expr) -> Build {
        let mut last = last;
        let mut kept = Vec::with_capacity(arms.len());
        for (mut cond, then, line) in arms {
            cond.check(1, "CONDITION", Ty::Bool)?;
            match cond.const_bool("CONDITION", line)? {
                Some(true) => {
                    last = then;
                    break;
                }
                Some(false) => {}
                None => kept.push((cond, then, line)),
            }
        }
        // Lengths of code after each arm
        let mut rest = last.len();
        let mut tails = Vec::with_capacity(kept.len());
        for (cond, then, _) in kept.iter().rev() {
            tails.push(rest);
            rest += cond.len() + then.len() + 1 + (tails[tails.len() - 1] > 0) as u32;
        }
        let mut all = Expr::empty();
        for (cond, then, line) in kept {
            let tail = tails.pop().unwrap_or(0);
            let jump = tail > 0;
            all.append(cond);
            all = all.push(Op::JumpUnless(then.len() + jump as u32), line);
            all.append(then);
            if jump {
                all = all.push(Op::Jump(tail), line);
            }
        }
        all.append(last);
        Ok(all)
    }

    /// `case` with labels which have numbers of their branches. Returns also
    /// a possible warning.
    pub(super) fn switch(
        value: Expr,
        labels: Vec<Tree>,
        branches: Vec<Expr>,
        defaults: Vec<Expr>,
        line: u32,
    ) -> Result<(Expr, Option<String>), String> {
        const OVERLAP: &str = "Overlaping intervals in switch cases not allowed";
        let addr = |t| matches!(t, Ty::Ip | Ty::Quad);
        let differs = |t: &&Tree| t.ty() != value.ty && !(addr(t.ty()) && addr(value.ty));
        // The original selects a random branch then, but it accepts it
        let warning = labels.first().filter(differs).filter(|_| value.ty != Ty::Void).map(|t| {
            let (label, expr) = (t.ty().name(), value.ty.name());
            format!("Type of case label ({label}) does not match expression type ({expr})")
        });
        let overlap = defaults.len() > 1;
        let mut defaults = defaults.into_iter();
        if let Some(v) = value.as_const() {
            // The first match is used, but it would be an error for a variable
            let warn = Tree::build(labels.clone(), false).is_none() && !labels.is_empty() || overlap;
            let found = labels.iter().find(|t| t.find(v).is_some()).map(|t| t.branch as usize);
            let code = match found {
                Some(n) => branches.into_iter().nth(n),
                None => defaults.next(),
            };
            return Ok((code.unwrap_or_default(), warning.or(warn.then(|| OVERLAP.into()))));
        }
        let some = !labels.is_empty();
        let tree = Tree::build(labels, false);
        if some && tree.is_none() || overlap {
            return Err(OVERLAP.into());
        }
        let default = defaults.next().unwrap_or_default();
        let total: u32 = branches.iter().map(|b| b.len() + 1).sum::<u32>() + default.len();
        let mut body = Expr::empty();
        let mut targets = Vec::with_capacity(branches.len());
        for b in branches {
            targets.push(body.len());
            body.append(b);
            let end = total - body.len() - 1;
            body = body.push(Op::Jump(end), line);
        }
        let switch = Switch { tree, targets, default: body.len() };
        body.append(default);
        let mut e = value.push(Op::Switch(Rc::new(switch)), line).typed(Ty::Void);
        e.append(body);
        Ok((e, warning))
    }

    pub(super) fn for_cycle(name: &str, var: Var, iter: Expr, body: Expr, line: u32) -> Build {
        if iter.ty == Ty::Void {
            return Err("Cannot infer type of FOR expression, please assign it to a variable".into());
        }
        let Some(el) = iter.ty.element() else {
            return Err(format!("Type {} is not iterable, can't be used in FOR", iter.ty.name()));
        };
        if var.ty != el {
            return Err(format!(
                "Loop variable '{name}' in FOR must be of type {}, got {}",
                el.name(),
                var.ty.name()
            ));
        }
        // The two slots before the variable are reserved
        let slot = var.slot - 2;
        let init = Op::ForInit(Var { slot, ty: iter.ty });
        let n = body.len();
        let mut e = iter.push(init, line).push(Op::ForNext { slot, exit: n + 1 }, line).typed(Ty::Void);
        e.append(body);
        Ok(e.push(Op::JumpBack(n + 2), line))
    }

    pub(super) fn var_init(mut value: Expr, v: Var, line: u32) -> Build {
        value.check(1, "VAR_INIT", v.ty)?;
        Ok(value.push(Op::VarInit(v), line).typed(Ty::Void))
    }
    pub(super) fn var_reset(v: Var, line: u32) -> Expr {
        Expr::empty().push(Op::VarReset(v), line)
    }
    pub(super) fn var_set(mut value: Expr, v: Var, line: u32) -> Build {
        value.check(1, "VAR_SET", v.ty)?;
        Ok(value.push(Op::VarSet(v), line).typed(Ty::Void))
    }
    pub(super) fn var_get(v: Var, line: u32) -> Expr {
        Expr::empty().push(Op::VarGet(v.slot), line).typed(v.ty)
    }

    /// Route used by attributes without an explicit one.
    pub(super) fn current_route(line: u32) -> Expr {
        Expr::constant(Val::Route(None), line)
    }
    /// Is the route the current one? It is not put on the stack then.
    fn take_route(self) -> (bool, Expr) {
        match self.as_const() {
            Some(Val::Route(None)) => (true, Expr::empty()),
            _ => (false, self),
        }
    }
    pub(super) fn routes(line: u32) -> Expr {
        Expr::empty().push(Op::Routes, line).typed(Ty::RoutesBlock)
    }
    pub(super) fn rta_get(route: Expr, attr: StaticAttr, line: u32) -> Expr {
        let (current, e) = route.take_route();
        e.push(Op::RtaGet { attr, current }, line).typed(attr.ty())
    }
    pub(super) fn ea_get(route: Expr, attr: DynAttr, line: u32) -> Expr {
        let (current, e) = route.take_route();
        e.push(Op::EaGet { attr, current }, line).typed(attr.f_type)
    }
    pub(super) fn rta_set(mut value: Expr, attr: StaticAttr, line: u32) -> Build {
        if attr.readonly() {
            return Err("This static attribute is read-only.".into());
        }
        value.check(1, "RTA_SET", attr.ty())?;
        Ok(value.push(Op::RtaSet(attr), line).typed(Ty::Void))
    }
    pub(super) fn ea_set(mut value: Expr, attr: DynAttr, line: u32) -> Build {
        value.check(1, "EA_SET", attr.f_type)?;
        if attr.f_type == Ty::EnumEmpty {
            return Err("Setting opaque attribute is not allowed".into());
        }
        if attr.readonly {
            return Err("This attribute is read-only.".into());
        }
        Ok(value.push(Op::EaSet(attr), line).typed(Ty::Void))
    }
    pub(super) fn ea_unset(attr: DynAttr, line: u32) -> Expr {
        Expr::empty().push(Op::EaUnset(attr), line)
    }

    pub(super) fn call(f: &Rc<Function>, mut args: Vec<Expr>, line: u32) -> Build {
        if args.len() != f.args.len() {
            return Err(format!(
                "Function '{}' expects {} arguments, got {} arguments",
                f.name,
                f.args.len(),
                args.len()
            ));
        }
        for (i, (a, (_, t))) in args.iter_mut().zip(&f.args).enumerate() {
            if a.ty != Ty::Void && a.ty != *t && !a.promote(*t) {
                let (want, got) = (t.name(), a.ty.name());
                return Err(format!("Argument {} of '{}' must be {want}, got {got}", i + 1, f.name));
            }
        }
        let op = match f.body.get() {
            Some(_) => Op::Call(f.clone()),
            // Only the function being defined has no body yet. A reference to
            // it in its own body would be a cycle.
            None => Op::CallSelf(f.name.clone(), args.len() as u8),
        };
        Ok(Expr::join(args).push(op, line).typed(f.ret.get().unwrap_or(Ty::Void)))
    }
    /// `return`, with a void value when there is none.
    pub(super) fn ret(value: Option<Expr>, line: u32) -> Expr {
        value.unwrap_or_else(|| Expr::constant(Val::Void, line)).push(Op::Return, line).typed(Ty::Void)
    }
    /// Drop the value of an expression used as a command.
    pub(super) fn drop_value(self, line: u32) -> Expr {
        self.push(Op::Drop, line).typed(Ty::Void)
    }

    /// `print`, `printn`, and `accept` or `reject` with a message (`f_print`).
    pub(super) fn print(items: Vec<Expr>, flush: bool, result: Option<FilterResult>, line: u32) -> Expr {
        let mut all = Expr::empty();
        for i in items {
            all.append(i);
            all = all.push(Op::Print, line);
        }
        if flush {
            all = all.push(Op::Flush, line);
        }
        match result {
            Some(r) => all.push(Op::Die(r), line),
            None => all,
        }
    }

    /// `roa_check(table)`, `roa_check(table, prefix, asn)`
    pub(super) fn roa_check(table: Rc<TableConfig>, args: Option<(Expr, Expr)>, line: u32) -> Build {
        let mut e = Expr::empty();
        let op = Op::RoaCheck { table, explicit: args.is_some() };
        if let Some((mut net, mut asn)) = args {
            net.check(1, op.name(), Ty::Net)?;
            asn.check(2, op.name(), Ty::Int)?;
            e = Expr::join(vec![net, asn]);
        }
        Ok(e.push(op, line).typed(Ty::EnumRoa))
    }
    /// `aspa_check(table, path, upstream)`
    pub(super) fn aspa_check(table: Rc<TableConfig>, mut path: Expr, mut upstream: Expr, line: u32) -> Build {
        let op = Op::AspaCheck(table);
        path.check(1, op.name(), Ty::Path)?;
        upstream.check(2, op.name(), Ty::Bool)?;
        Ok(Expr::join(vec![path, upstream]).push(op, line).typed(Ty::EnumAspa))
    }
    pub(super) fn assert(mut self, text: Rc<str>, line: u32) -> Build {
        self.check(1, "ASSERT", Ty::Bool)?;
        Ok(self.push(Op::Assert(text), line).typed(Ty::Void))
    }

    /// `where` clause (`f_new_where`).
    pub(super) fn where_clause(self, line: u32) -> Build {
        let die = |r| Expr::empty().push(Op::Die(r), line);
        Expr::condition(vec![(self, die(FilterResult::Accept), line)], die(FilterResult::Reject))
    }
}
