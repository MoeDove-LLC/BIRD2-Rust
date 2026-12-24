//! Compiled filters and their construction with type checks and constant
//! folding (`filter/f-inst.c`, `filter/decl.m4`).
//!
//! Code is a sequence of instructions with relative jumps. The parser builds it
//! directly: an expression is a fragment which leaves one value on a stack, a command
//! one which leaves nothing. There is no syntax tree, so long expressions need no
//! recursion.
//!
//! The height of the stack is known at every place. When a fragment is complete,
//! places on the stack become numbered slots behind those of variables
//! ([`Expr::line`]), so instructions of the final code work with slots only.

use super::methods::{self, Builtin, Call};
use super::route::StaticAttr;
use super::{DynAttr, FilterResult, Interval, Intervals, PathMaskItem, Ty, Val};
use crate::dump::Dump;
use crate::table::TableConfig;
use crate::trie::Trie;
use smallvec::SmallVec;
use std::cell::{Cell, OnceCell, RefCell};
use std::collections::HashSet;
use std::rc::{Rc, Weak};

/// Where an argument of an instruction comes from. Simple ones are used directly and do
/// not go through the stack. For the representation, see [`Val`].
#[derive(Clone, Debug)]
#[repr(u8)]
pub(super) enum Arg {
    None,
    /// The highest value on the stack. It is replaced by a slot in the final code.
    Stack,
    Const(Val),
    /// Variable or result of a previous instruction
    Slot(u32),
    /// Attributes of the current route
    Rta(StaticAttr),
    Ea(DynAttr),
}

/// Operation of an instruction. Its last argument is in [`Inst::arg`], others are in
/// slots from [`Inst::to`] on unless it has them here. Jumps are relative to the
/// following instruction.
#[derive(Clone, Debug)]
pub(super) enum Op {
    /// The result is the argument.
    Load,
    /// Function and the first one of two arguments
    Builtin(&'static Builtin, Arg),
    /// Extended community of the kind from key and value.
    Ec(u16),
    /// Path mask of the number of items.
    PathMask(u32),
    Format,
    /// Function with a logical result and the first one of two arguments. It jumps when
    /// the result is `on`, otherwise it goes on behind the next instruction, which was a
    /// jump depending on the result.
    Test {
        function: &'static Builtin,
        first: Arg,
        on: bool,
        skip: u32,
    },
    /// Keep a false (true) value and skip the second operand, or drop it.
    And(u32),
    Or(u32),
    JumpUnless(u32),
    JumpIf(u32),
    Jump(u32),
    JumpBack(u32),
    Switch(Rc<Switch>),
    VarInit(Var),
    /// Set to the default value.
    VarReset(Var),
    VarSet(Var),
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
    /// Attribute of a route given as the argument
    RtaGet(StaticAttr),
    RtaSet(StaticAttr),
    EaGet(DynAttr),
    EaSet(DynAttr),
    /// Function which changes an attribute, with the attribute as the first argument, such
    /// as `bgp_path.prepend(1)`. It is shorter than `Builtin` and `EaSet`.
    EaChange(&'static Builtin, DynAttr),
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
    pub labels: Option<Rc<Intervals>>,
    /// Jumps to branches by their numbers.
    pub targets: Vec<u32>,
    /// Jump for other values.
    pub default: u32,
}

#[derive(Clone, Debug)]
pub(super) struct Inst {
    pub op: Op,
    /// The last argument
    pub arg: Arg,
    /// Slot of the result, [`ON_STACK`] until it is known
    pub to: u32,
    /// Line of the configuration file, for messages.
    pub line: u32,
}

const ON_STACK: u32 = u32::MAX;

/// Let jumps of logical operators go directly to the place where it is known what to do
/// next. Most of conditions need no values for them then.
fn thread_jumps(ops: &mut [Inst]) {
    // Those which are behind have their final target already.
    for i in (0..ops.len()).rev() {
        let (value, skip) = match ops[i].op {
            Op::And(n) => (false, n),
            Op::Or(n) => (true, n),
            _ => continue,
        };
        let target = i + 1 + skip as usize;
        let uses_value = |x: &&Inst| matches!(x.arg, Arg::Slot(s) if s == ops[i].to);
        // The value of a jump at the target, and is the value needed there?
        let next = ops.get(target).filter(uses_value).and_then(|x| match x.op {
            Op::And(n) => Some((false, n, true)),
            Op::Or(n) => Some((true, n, true)),
            Op::JumpUnless(n) => Some((false, n, false)),
            Op::JumpIf(n) => Some((true, n, false)),
            _ => None,
        });
        let (target, is_needed) = match next {
            Some((v, n, is_kept)) if v == value => (target + 1 + n as usize, is_kept),
            Some(_) => (target + 1, false),
            None => (target, true),
        };
        let skip = (target - i - 1) as u32;
        ops[i].op = match (value, is_needed) {
            (false, true) => Op::And(skip),
            (true, true) => Op::Or(skip),
            (false, false) => Op::JumpUnless(skip),
            (true, false) => Op::JumpIf(skip),
        };
    }
}

/// Join functions with logical results and jumps behind them. No other jump goes between
/// them after [`thread_jumps`].
fn join_tests(ops: &mut [Inst]) {
    for i in 1..ops.len() {
        let (on, skip) = match ops[i].op {
            Op::JumpUnless(n) => (false, n),
            Op::JumpIf(n) => (true, n),
            _ => continue,
        };
        let Arg::Slot(slot) = ops[i].arg else { continue };
        let last = &mut ops[i - 1];
        if let Op::Builtin(function, first) = &mut last.op {
            if last.to == slot && function.ret == Ty::Bool {
                let first = std::mem::replace(first, Arg::None);
                last.op = Op::Test { function, first, on, skip: skip + 1 };
            }
        }
    }
}

/// Compiled expression or block of commands; cheap to clone.
#[derive(Clone, Debug)]
pub struct Line(pub(super) Rc<Code>);

#[derive(Debug)]
pub(super) struct Code {
    pub ops: Box<[Inst]>,
    /// Number of all slots. The first ones are for arguments of a function and other
    /// variables.
    pub slots: usize,
    /// Slot with the value of an expression
    pub result: Option<u32>,
    /// The code or a function called by it may change attributes of the route.
    pub changes_route: bool,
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

impl Arg {
    fn same(&self, o: &Arg) -> bool {
        match (self, o) {
            (Arg::None, Arg::None) | (Arg::Stack, Arg::Stack) => true,
            (Arg::Const(a), Arg::Const(b)) => a.ty() == b.ty() && a.same(b),
            (Arg::Slot(a), Arg::Slot(b)) => a == b,
            (Arg::Rta(a), Arg::Rta(b)) => a == b,
            (Arg::Ea(a), Arg::Ea(b)) => a == b,
            _ => false,
        }
    }
    fn is_on_stack(&self) -> bool {
        matches!(self, Arg::Stack)
    }
}
/// For debugging
impl std::fmt::Display for Arg {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Arg::None | Arg::Stack => Ok(()),
            Arg::Const(v) => write!(f, " ({} {v})", v.ty().name()),
            Arg::Slot(s) => write!(f, " (slot {s})"),
            Arg::Rta(a) => write!(f, " ({})", a.name()),
            Arg::Ea(a) => write!(f, " ({:#06x}{})", a.code, a.bit_text()),
        }
    }
}

impl Inst {
    fn same(&self, o: &Inst) -> bool {
        self.op.same(&o.op) && self.arg.same(&o.arg) && self.to == o.to
    }
}

impl Inst {
    /// Number of slots for variables which it uses
    fn variables(&self) -> u32 {
        let slots = |a: &Arg| if let Arg::Slot(s) = a { s + 1 } else { 0 };
        let own = match &self.op {
            Op::VarInit(v) | Op::VarReset(v) | Op::VarSet(v) => u32::from(v.slot) + 1,
            Op::ForInit(v) => u32::from(v.slot) + 3,
            Op::Builtin(_, first) => slots(first),
            _ => 0,
        };
        let to = if self.to == ON_STACK { 0 } else { self.to + 1 };
        own.max(slots(&self.arg)).max(to)
    }
    /// Replace places on the stack by slots. `top` is the first slot behind the stack.
    fn assign_slots(&mut self, top: &mut u32) {
        let hidden = self.op.stack_args();
        let mut own = [Some(&mut self.arg), None];
        if let Op::Builtin(_, first) = &mut self.op {
            own.rotate_right(1);
            own[0] = Some(first);
        }
        let on_stack: SmallVec<[&mut Arg; 2]> = own.into_iter().flatten().filter(|a| a.is_on_stack()).collect();
        *top -= hidden + on_stack.len() as u32;
        for (i, a) in on_stack.into_iter().enumerate() {
            *a = Arg::Slot(*top + hidden + i as u32);
        }
        let is_stored = self.to != ON_STACK;
        if !is_stored {
            self.to = *top;
        }
        *top += (self.op.has_result() && !is_stored) as u32;
    }
}

impl Op {
    /// Number of arguments which are not in `Inst::arg`, but always on the stack
    fn stack_args(&self) -> u32 {
        match self {
            Op::Builtin(b, _) if b.args.len() == 3 => 2,
            Op::Ec(_) | Op::RoaCheck { explicit: true, .. } | Op::AspaCheck(_) => 1,
            Op::PathMask(n) => *n,
            Op::Call(f) => f.args.len() as u32,
            Op::CallSelf(_, n) => (*n).into(),
            _ => 0,
        }
    }
    /// May it change attributes of the route? Functions are complete when they are
    /// called, except for the one being defined.
    fn changes_route(&self) -> bool {
        match self {
            Op::RtaSet(_) | Op::EaSet(_) | Op::EaChange(..) | Op::EaUnset(_) => true,
            Op::Call(f) => f.body.get().is_none_or(|l| l.0.changes_route),
            _ => false,
        }
    }
    /// Does it leave a value on the stack? `And` and `Or` do it only when they jump.
    fn has_result(&self) -> bool {
        matches!(
            self,
            Op::Load
                | Op::Builtin(..)
                | Op::Ec(_)
                | Op::PathMask(_)
                | Op::Format
                | Op::RtaGet(_)
                | Op::EaGet(_)
                | Op::Routes
                | Op::Call(_)
                | Op::CallSelf(..)
                | Op::RoaCheck { .. }
                | Op::AspaCheck(_)
        )
    }

    fn same(&self, o: &Op) -> bool {
        let table = |a: &Rc<TableConfig>, b: &Rc<TableConfig>| a.name == b.name && a.addr_type == b.addr_type;
        match (self, o) {
            (Op::Builtin(a, x), Op::Builtin(b, y)) => a == b && x.same(y),
            (
                Op::Test { function: a, first: x, on: v, skip: m },
                Op::Test { function: b, first: y, on: w, skip: n },
            ) => a == b && x.same(y) && (v, m) == (w, n),
            (Op::Ec(a), Op::Ec(b)) => a == b,
            (Op::PathMask(a), Op::PathMask(b))
            | (Op::And(a), Op::And(b))
            | (Op::Or(a), Op::Or(b))
            | (Op::JumpUnless(a), Op::JumpUnless(b))
            | (Op::JumpIf(a), Op::JumpIf(b))
            | (Op::Jump(a), Op::Jump(b))
            | (Op::JumpBack(a), Op::JumpBack(b)) => a == b,
            (Op::Switch(a), Op::Switch(b)) => {
                a.targets == b.targets
                    && a.default == b.default
                    && Intervals::same(a.labels.as_ref(), b.labels.as_ref())
            }
            (Op::VarInit(a), Op::VarInit(b))
            | (Op::VarReset(a), Op::VarReset(b))
            | (Op::VarSet(a), Op::VarSet(b))
            | (Op::ForInit(a), Op::ForInit(b)) => a == b,
            (Op::ForNext { slot: a, exit: c }, Op::ForNext { slot: b, exit: d }) => a == b && c == d,
            (Op::Die(a), Op::Die(b)) => a == b,
            (Op::RtaGet(a), Op::RtaGet(b)) | (Op::RtaSet(a), Op::RtaSet(b)) => a == b,
            (Op::EaChange(a, x), Op::EaChange(b, y)) => a == b && x == y,
            (Op::EaGet(a), Op::EaGet(b)) | (Op::EaSet(a), Op::EaSet(b)) | (Op::EaUnset(a), Op::EaUnset(b)) => a == b,
            (Op::Call(a), Op::Call(b)) => a.name == b.name && a.known_same(b),
            // The function being compared
            (Op::CallSelf(a, n), Op::CallSelf(b, m)) => a == b && n == m,
            (Op::RoaCheck { table: a, explicit: c }, Op::RoaCheck { table: b, explicit: d }) => {
                table(a, b) && c == d
            }
            (Op::AspaCheck(a), Op::AspaCheck(b)) => table(a, b),
            (Op::Assert(a), Op::Assert(b)) => a == b,
            (Op::Load, Op::Load)
            | (Op::Format, Op::Format)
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
            Op::Load => "LOAD",
            Op::Builtin(b, _) | Op::EaChange(b, _) => b.name,
            Op::Test { function, .. } => function.name,
            Op::Ec(_) => "EC_CONSTRUCT",
            Op::PathMask(_) => "PATHMASK_CONSTRUCT",
            Op::Format => "FORMAT",
            Op::And(_) => "AND",
            Op::Or(_) => "OR",
            Op::JumpUnless(_) | Op::JumpIf(_) => "CONDITION",
            Op::Jump(_) | Op::JumpBack(_) => "JUMP",
            Op::Switch(_) => "SWITCH",
            Op::VarInit(_) => "VAR_INIT",
            Op::VarReset(_) => "VAR_INIT0",
            Op::VarSet(_) => "VAR_SET",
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
            Op::RtaGet(_) => "RTA_GET",
            Op::RtaSet(_) => "RTA_SET",
            Op::EaGet(_) => "EA_GET",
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
        Rc::ptr_eq(&self.0, &o.0) || a.len() == b.len() && a.iter().zip(b).all(|(a, b)| a.same(b))
    }

    /// May the code change attributes of the route?
    pub fn changes_route(&self) -> bool {
        self.0.changes_route
    }

    /// Tables used by `roa_check` and `aspa_check`, also in called functions.
    /// Routes have to be evaluated again after a change of these tables.
    pub fn roa_tables(&self) -> Vec<Rc<TableConfig>> {
        let mut found: Vec<Rc<TableConfig>> = Vec::new();
        let mut seen = HashSet::new();
        let mut todo = vec![self.clone()];
        while let Some(l) = todo.pop() {
            for i in l.0.ops.iter() {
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
    pub fn dump(&self, out: &mut Dump<'_>) {
        use std::fmt::Write;
        for (n, i) in self.0.ops.iter().enumerate() {
            let next = n + 1;
            let _ = write!(out, "    {n:4}: {}", i.op.name());
            let _ = match &i.op {
                Op::Builtin(_, first) => write!(out, "{first}"),
                Op::Test { first, on, skip, .. } => {
                    write!(out, "{first} if {on} to {}", next + *skip as usize)
                }
                Op::Ec(k) => write!(out, " {k:#06x}"),
                Op::PathMask(n) => write!(out, " {n} items"),
                Op::And(j) | Op::Or(j) | Op::JumpUnless(j) | Op::JumpIf(j) | Op::Jump(j) => {
                    write!(out, " to {}", next + *j as usize)
                }
                Op::JumpBack(j) => write!(out, " to {}", next.saturating_sub(*j as usize)),
                Op::Switch(s) => {
                    let _ = write!(out, " {}, branches", Intervals::format(s.labels.as_ref()));
                    for t in &s.targets {
                        let _ = write!(out, " {}", next + *t as usize);
                    }
                    write!(out, ", otherwise {}", next + s.default as usize)
                }
                Op::VarInit(v) | Op::VarReset(v) | Op::VarSet(v) | Op::ForInit(v) => {
                    write!(out, " {} at {}", v.ty.name(), v.slot)
                }
                Op::ForNext { slot, exit } => write!(out, " at {slot} or to {}", next + *exit as usize),
                Op::Die(r) => write!(out, " {r:?}"),
                Op::RtaGet(attr) | Op::RtaSet(attr) => write!(out, " {}", attr.name()),
                Op::EaGet(attr) | Op::EaSet(attr) | Op::EaChange(_, attr) | Op::EaUnset(attr) => {
                    write!(out, " {:#06x}{}", attr.code, attr.bit_text())
                }
                Op::Call(f) => write!(out, " {}", f.name),
                Op::CallSelf(name, _) => write!(out, " {name}"),
                Op::RoaCheck { table, .. } | Op::AspaCheck(table) => write!(out, " table {}", table.name),
                Op::Assert(s) => write!(out, " {s}"),
                _ => Ok(()),
            };
            let _ = write!(out, "{}", i.arg);
            if i.op.has_result() {
                let _ = write!(out, " to {}", i.to);
            }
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
        let ty = v.ty();
        Expr::load(Arg::Const(v), line).typed(ty)
    }
    pub(super) fn as_const(&self) -> Option<&Val> {
        match &self.code[..] {
            [Inst { op: Op::Load, arg: Arg::Const(v), .. }] => Some(v),
            _ => None,
        }
    }
    fn len(&self) -> u32 {
        self.code.len() as u32
    }
    fn load(arg: Arg, line: u32) -> Expr {
        Expr::empty().push_arg(Op::Load, arg, line)
    }
    fn push_arg(mut self, op: Op, arg: Arg, line: u32) -> Expr {
        if self.code.is_empty() {
            // Most pieces of code remain so short.
            self.code.reserve_exact(1);
        }
        self.code.push(Inst { op, arg, to: ON_STACK, line });
        self
    }
    /// Append an instruction without arguments, or with all of them on the stack.
    fn push(self, op: Op, line: u32) -> Expr {
        self.push_arg(op, Arg::None, line)
    }
    /// Append an instruction with this value as its last argument.
    fn push_with(self, op: Op, line: u32) -> Expr {
        let (e, arg) = self.into_arg();
        e.push_arg(op, arg, line)
    }
    /// Code which has to be run before an instruction uses the value, and where the
    /// value is then. Code with more instructions may jump to its end, so even a simple
    /// last one has to stay there.
    fn into_arg(mut self) -> (Expr, Arg) {
        match self.code.pop() {
            Some(Inst { op: Op::Load, arg, .. }) if self.code.is_empty() => (Expr::empty(), arg),
            last => {
                self.code.extend(last);
                (self, Arg::Stack)
            }
        }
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
        let mut ops = self.code.into_boxed_slice();
        let vars = ops.iter().map(Inst::variables).max().unwrap_or(0);
        // The code is structured: the stack is empty between commands, and a jump which
        // leaves a value on it goes to the place where other ways leave it too.
        let (mut top, mut slots) = (vars, vars);
        for i in &mut ops {
            i.assign_slots(&mut top);
            slots = slots.max(top);
        }
        thread_jumps(&mut ops);
        join_tests(&mut ops);
        let result = (top > vars).then_some(vars);
        let changes_route = ops.iter().any(|i| i.op.changes_route());
        Line(Rc::new(Code { ops, slots: slots as usize, result, changes_route }))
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
    /// Compute an instruction with constant arguments. Returns the arguments back when
    /// they are not constant.
    fn fold(
        args: Vec<Expr>,
        line: u32,
        f: impl Fn(&[Val]) -> Result<Val, String>,
    ) -> Result<Result<Expr, Vec<Expr>>, String> {
        if args.iter().any(|a| a.as_const().is_none()) {
            return Ok(Err(args));
        }
        let vals: Vec<Val> = args.iter().filter_map(|a| a.as_const().cloned()).collect();
        Ok(Ok(Expr::constant(f(&vals).map_err(|e| preevaluation(line, e))?, line)))
    }
    /// Join arguments of an instruction, whose last one is used directly.
    fn with_args(args: Vec<Expr>, op: Op, line: u32) -> Expr {
        let mut args = args.into_iter();
        let last = args.next_back().unwrap_or_default();
        let mut all = Expr::join(args.collect());
        let (code, arg) = last.into_arg();
        all.append(code);
        all.push_arg(op, arg, line)
    }
    /// Is the value just a constant, variable or attribute?
    fn is_simple(&self) -> bool {
        matches!(self.code[..], [Inst { op: Op::Load, .. }])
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
        match Expr::fold(args, line, |v| b.apply(&v.iter().collect::<Vec<_>>()))? {
            Ok(e) => Ok(e),
            Err(args) => Ok(Expr::call_builtin(b, args, line).typed(b.ret)),
        }
    }
    fn call_builtin(b: &'static Builtin, args: Vec<Expr>, line: u32) -> Expr {
        let [x, y] = match <[Expr; 2]>::try_from(args) {
            Ok(two) => two,
            Err(args) => return Expr::with_args(args, Op::Builtin(b, Arg::None), line),
        };
        let (mut e, first) = x.into_arg_before(&y);
        let (code, arg) = y.into_arg();
        e.append(code);
        e.push_arg(Op::Builtin(b, first), arg, line)
    }
    /// The same as [`Expr::into_arg`] for a value which is used after evaluation of
    /// another expression. A function called there may change attributes of the route.
    fn into_arg_before(self, next: &Expr) -> (Expr, Arg) {
        let is_attr = matches!(self.code[..], [Inst { arg: Arg::Rta(_) | Arg::Ea(_), .. }]);
        if is_attr && !next.is_simple() {
            return (self, Arg::Stack);
        }
        self.into_arg()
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
        let result = Expr::fold(vec![key, val], line, |v| match v {
            [key, Val::Int(val)] => ec_construct(kind, key, *val),
            [_, val] => Err(argument_error(2, "EC_CONSTRUCT", Ty::Int, val.ty())),
            _ => Ok(Val::Void),
        })?;
        Ok(result.unwrap_or_else(|args| Expr::with_args(args, Op::Ec(kind), line).typed(Ty::Ec)))
    }
    pub(super) fn path_mask(items: Vec<Expr>, line: u32) -> Build {
        let op = Op::PathMask(items.len() as u32);
        let result = Expr::fold(items, line, path_mask)?;
        // Items are together on the stack.
        Ok(result.unwrap_or_else(|items| Expr::join(items).push(op, line).typed(Ty::PathMask)))
    }
    pub(super) fn format(arg: Expr, line: u32) -> Build {
        let result = Expr::fold(vec![arg], line, |v| Ok(Val::String(v[0].to_string().into())))?;
        Ok(result.unwrap_or_else(|args| Expr::with_args(args, Op::Format, line).typed(Ty::String)))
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
                let mut e = a.push_with(op, line).typed(Ty::Bool);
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
            // The condition ends by a jump, which may use its value directly.
            let cond = if cond.is_simple() { 1 } else { cond.len() + 1 };
            rest += cond + then.len() + (tails[tails.len() - 1] > 0) as u32;
        }
        let mut all = Expr::empty();
        for (cond, then, line) in kept {
            let tail = tails.pop().unwrap_or(0);
            let jump = tail > 0;
            all.append(cond.push_with(Op::JumpUnless(then.len() + jump as u32), line));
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
        labels: Vec<Interval>,
        branches: Vec<Expr>,
        defaults: Vec<Expr>,
        line: u32,
    ) -> Result<(Expr, Option<String>), String> {
        const OVERLAP: &str = "Overlaping intervals in switch cases not allowed";
        let addr = |t| matches!(t, Ty::Ip | Ty::Quad);
        let differs = |t: &Ty| *t != value.ty && !(addr(*t) && addr(value.ty));
        // The original selects a random branch then, but it accepts it
        let ty = labels.first().map(|i| i.from.ty()).filter(differs).filter(|_| value.ty != Ty::Void);
        let warning = ty.map(|t| {
            let (label, expr) = (t.name(), value.ty.name());
            format!("Type of case label ({label}) does not match expression type ({expr})")
        });
        let overlap = defaults.len() > 1;
        let mut defaults = defaults.into_iter();
        if let Some(v) = value.as_const() {
            // The first match is used, but it would be an error for a variable
            let warn = Intervals::build(labels.clone(), false).is_none() && !labels.is_empty() || overlap;
            let found = labels.iter().find(|i| i.contains(v)).map(|i| i.branch as usize);
            let code = match found {
                Some(n) => branches.into_iter().nth(n),
                None => defaults.next(),
            };
            return Ok((code.unwrap_or_default(), warning.or(warn.then(|| OVERLAP.into()))));
        }
        let some = !labels.is_empty();
        let labels = Intervals::build(labels, false);
        if some && labels.is_none() || overlap {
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
        let switch = Switch { labels, targets, default: body.len() };
        body.append(default);
        let mut e = value.push_with(Op::Switch(Rc::new(switch)), line).typed(Ty::Void);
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
        let mut e = iter.push_with(init, line).push(Op::ForNext { slot, exit: n + 1 }, line).typed(Ty::Void);
        e.append(body);
        Ok(e.push(Op::JumpBack(n + 2), line))
    }

    pub(super) fn var_init(mut value: Expr, v: Var, line: u32) -> Build {
        value.check(1, "VAR_INIT", v.ty)?;
        Ok(value.store(Op::VarInit(v), v, line))
    }
    pub(super) fn var_reset(v: Var, line: u32) -> Expr {
        Expr::empty().push(Op::VarReset(v), line)
    }
    /// The beginning of a variable declared before the body of a function. Unlike others,
    /// even a list is not defined.
    pub(super) fn var_undefined(v: Var, line: u32) -> Expr {
        let mut e = Expr::constant(Val::Void, line);
        e.code[0].to = v.slot.into();
        e
    }
    pub(super) fn var_set(mut value: Expr, v: Var, line: u32) -> Build {
        value.check(1, "VAR_SET", v.ty)?;
        Ok(value.store(Op::VarSet(v), v, line))
    }
    /// Store the value to a variable by the given instruction, or directly.
    fn store(mut self, op: Op, v: Var, line: u32) -> Expr {
        // Logical operators jump behind the last instruction, but other functions are
        // always run. Those with more arguments have them where the result belongs.
        let is_direct = matches!(self.code.last(), Some(Inst { op: op @ Op::Builtin(b, _), .. })
            if b.ret == v.ty && v.ty != Ty::Bool && op.stack_args() == 0);
        match self.code.last_mut() {
            Some(last) if is_direct => {
                last.to = v.slot.into();
                self.typed(Ty::Void)
            }
            _ => self.push_with(op, line).typed(Ty::Void),
        }
    }
    pub(super) fn var_get(v: Var, line: u32) -> Expr {
        Expr::load(Arg::Slot(v.slot.into()), line).typed(v.ty)
    }

    /// Route used by attributes without an explicit one.
    pub(super) fn current_route(line: u32) -> Expr {
        Expr::constant(Val::Route(None), line)
    }
    fn is_current_route(&self) -> bool {
        matches!(self.as_const(), Some(Val::Route(None)))
    }
    pub(super) fn routes(line: u32) -> Expr {
        Expr::empty().push(Op::Routes, line).typed(Ty::RoutesBlock)
    }
    pub(super) fn rta_get(route: Expr, attr: StaticAttr, line: u32) -> Expr {
        let e = match route.is_current_route() {
            true => Expr::load(Arg::Rta(attr), line),
            false => route.push_with(Op::RtaGet(attr), line),
        };
        e.typed(attr.ty())
    }
    pub(super) fn ea_get(route: Expr, attr: DynAttr, line: u32) -> Expr {
        let e = match route.is_current_route() {
            true => Expr::load(Arg::Ea(attr), line),
            false => route.push_with(Op::EaGet(attr), line),
        };
        e.typed(attr.f_type)
    }
    pub(super) fn rta_set(mut value: Expr, attr: StaticAttr, line: u32) -> Build {
        if attr.readonly() {
            return Err("This static attribute is read-only.".into());
        }
        value.check(1, "RTA_SET", attr.ty())?;
        Ok(value.push_with(Op::RtaSet(attr), line).typed(Ty::Void))
    }
    pub(super) fn ea_set(mut value: Expr, attr: DynAttr, line: u32) -> Build {
        value.check(1, "EA_SET", attr.f_type)?;
        if attr.f_type == Ty::EnumEmpty {
            return Err("Setting opaque attribute is not allowed".into());
        }
        if attr.readonly {
            return Err("This attribute is read-only.".into());
        }
        // Results of these functions are not logical, so no jump goes behind them.
        if let Some(Inst { op, .. }) = value.code.last_mut() {
            if let Op::Builtin(f @ Builtin { call: Call::Val2(_), .. }, Arg::Ea(a)) = op {
                if *a == attr && f.ret == attr.f_type {
                    *op = Op::EaChange(f, attr);
                    return Ok(value.typed(Ty::Void));
                }
            }
        }
        Ok(value.push_with(Op::EaSet(attr), line).typed(Ty::Void))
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
        value.unwrap_or_else(|| Expr::constant(Val::Void, line)).push_with(Op::Return, line).typed(Ty::Void)
    }
    /// Drop the value of an expression used as a command.
    pub(super) fn drop_value(self, line: u32) -> Expr {
        self.push_with(Op::Drop, line).typed(Ty::Void)
    }

    /// `print`, `printn`, and `accept` or `reject` with a message (`f_print`).
    pub(super) fn print(items: Vec<Expr>, flush: bool, result: Option<FilterResult>, line: u32) -> Expr {
        let mut all = Expr::empty();
        for i in items {
            all.append(i.push_with(Op::Print, line));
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
            e = Expr::with_args(vec![net, asn], op, line);
        } else {
            e = e.push(op, line);
        }
        Ok(e.typed(Ty::EnumRoa))
    }
    /// `aspa_check(table, path, upstream)`
    pub(super) fn aspa_check(table: Rc<TableConfig>, mut path: Expr, mut upstream: Expr, line: u32) -> Build {
        let op = Op::AspaCheck(table);
        path.check(1, op.name(), Ty::Path)?;
        upstream.check(2, op.name(), Ty::Bool)?;
        Ok(Expr::with_args(vec![path, upstream], op, line).typed(Ty::EnumAspa))
    }
    pub(super) fn assert(mut self, text: Rc<str>, line: u32) -> Build {
        self.check(1, "ASSERT", Ty::Bool)?;
        Ok(self.push_with(Op::Assert(text), line).typed(Ty::Void))
    }

    /// `where` clause (`f_new_where`).
    pub(super) fn where_clause(self, line: u32) -> Build {
        let die = |r| Expr::empty().push(Op::Die(r), line);
        Expr::condition(vec![(self, die(FilterResult::Accept), line)], die(FilterResult::Reject))
    }
}
