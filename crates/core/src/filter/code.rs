//! Compiled filters and their construction with type checks and constant
//! folding (`filter/f-inst.c`, `filter/decl.m4`).
//!
//! Code is a sequence of instructions with relative jumps. The parser builds it
//! directly: an expression ([`Expr`]) is a fragment which leaves one value on a stack, and
//! commands are appended to a [`Block`](super::block::Block). There is no syntax tree, so
//! long expressions need no recursion.
//!
//! The height of the stack is known at every place. When the code is complete
//! ([`Line::new`]), places on the stack become numbered slots behind those of variables, so
//! instructions of the final code work with slots only. Constants and definitions of
//! attributes move to tables.

use super::methods::{Builtin, Call};
use super::names;
use super::route::StaticAttr;
use super::set::SetTemplate;
use super::{DynAttr, FilterResult, Intervals, PathMaskItem, RpkiChecks, Ty, Val};
use crate::conf::symbols::hash_of;
use crate::dump::Dump;
use crate::table::TableConfig;
use crate::trie::Trie;
use smallvec::{smallvec, SmallVec};
use std::cell::{Cell, OnceCell, RefCell};
use std::collections::HashSet;
use std::rc::{Rc, Weak};

/// Where an argument of an instruction being built comes from. Simple ones are used
/// directly and do not go through the stack. For the representation, see [`Val`].
#[derive(Clone, Debug, Default)]
#[repr(u8)]
pub(super) enum Arg {
    #[default]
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

/// The same in the final code. Constants and definitions of attributes are in tables of the
/// code, as most of instructions have neither, and would need three times more memory.
#[derive(Clone, Copy, PartialEq, Debug)]
#[repr(u8)]
pub(super) enum Place {
    None,
    Const(u32),
    Slot(u32),
    Rta(StaticAttr),
    Ea(u32),
}

/// Operation of an instruction. Its last argument is in [`Inst::arg`], others are in
/// slots from [`Inst::to`] on unless one is in [`Inst::first`]. Jumps are relative to the
/// following instruction.
#[derive(Clone, Debug)]
pub(super) enum Op {
    /// The result is the argument.
    Load,
    /// Function with up to three arguments
    Builtin(&'static Builtin),
    /// Extended community of the kind from key and value.
    Ec(u16),
    /// Path mask of the number of items.
    PathMask(u32),
    /// Set with items which depend on values on the stack.
    Set(Rc<SetTemplate>),
    Format,
    /// Function with a logical result. It jumps when the result is `on`, otherwise it goes
    /// on behind the next instruction, which was a jump depending on the result.
    Test {
        function: &'static Builtin,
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
    /// The attribute is the first argument.
    EaGet,
    EaSet,
    /// Function which changes an attribute, with the attribute as the first argument, such
    /// as `bgp_path.prepend(1)`. It is shorter than `Builtin` and `EaSet`.
    EaChange(&'static Builtin),
    EaUnset,
    /// Routes to be merged, given as an argument of the filter.
    Routes,
    Return,
    Call(Rc<Function>),
    /// Recursive call of the function with this name and number of arguments.
    CallSelf(Box<(Rc<str>, u8)>),
    Drop,
    RoaCheck {
        table: Rc<TableConfig>,
        explicit: bool,
    },
    AspaCheck(Rc<TableConfig>),
    AspaSession(Rc<TableConfig>),
    Assert(Box<Rc<str>>),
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

/// Instruction with arguments of the type `Arg` while the code is being built, and `Place`
/// when it is complete.
#[derive(Clone, Debug)]
pub(super) struct Inst<A = Arg> {
    pub op: Op,
    /// The first argument, when there are two and it is not on the stack
    pub first: A,
    /// The last argument
    pub arg: A,
    /// Slot of the result, [`ON_STACK`] until it is known
    pub to: u32,
    /// Line of the configuration file, for messages.
    pub line: u32,
}

pub(super) const ON_STACK: u32 = u32::MAX;

/// Let jumps of logical operators go directly to the place where it is known what to do
/// next. Most of conditions need no values for them then.
fn thread_jumps(ops: &mut [Inst<Place>]) {
    // Those which are behind have their final target already.
    for i in (0..ops.len()).rev() {
        let (value, skip) = match ops[i].op {
            Op::And(n) => (false, n),
            Op::Or(n) => (true, n),
            _ => continue,
        };
        let target = i + 1 + skip as usize;
        let uses_value = |x: &&Inst<Place>| matches!(x.arg, Place::Slot(s) if s == ops[i].to);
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
fn join_tests(ops: &mut [Inst<Place>]) {
    for i in 1..ops.len() {
        let (on, skip) = match ops[i].op {
            Op::JumpUnless(n) => (false, n),
            Op::JumpIf(n) => (true, n),
            _ => continue,
        };
        let Place::Slot(slot) = ops[i].arg else { continue };
        let last = &mut ops[i - 1];
        if let Op::Builtin(function) = last.op {
            if last.to == slot && function.ret == Ty::Bool {
                last.op = Op::Test { function, on, skip: skip + 1 };
            }
        }
    }
}

/// Compiled expression or block of commands; cheap to clone.
#[derive(Clone, Debug)]
pub struct Line(pub(super) Rc<Code>);

#[derive(Debug)]
pub(super) struct Code {
    pub ops: Box<[Inst<Place>]>,
    pub values: Box<[Val]>,
    pub attrs: Box<[DynAttr]>,
    /// Number of all slots. The first ones are for arguments of a function and other
    /// variables.
    pub slots: u32,
    /// Slot with the value of an expression
    pub result: Option<u32>,
    /// The code or a function called by it may change attributes of the route.
    pub changes_route: bool,
    /// A move to another interface may change the result of the filter.
    reads_interface: bool,
    /// The same with `roa_check` or `aspa_check`
    pub uses_rpki: bool,
    /// Needs the original BGP input even if policy rewrites the path first.
    uses_aspa_session: bool,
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

impl Code {
    fn new(ops: &mut Vec<Inst>) -> Code {
        // Tables have the right size at once, unless an attribute is used more times.
        let (mut vars, mut constants, mut uses) = (0, 0, 0);
        for i in ops.iter() {
            vars = vars.max(i.variables());
            for a in [&i.first, &i.arg] {
                constants += matches!(a, Arg::Const(_)) as usize;
                uses += matches!(a, Arg::Ea(_)) as usize;
            }
        }
        let mut values = Vec::with_capacity(constants);
        let mut attrs: Vec<DynAttr> = Vec::with_capacity(uses);
        let mut place = |a: Arg| match a {
            Arg::Slot(s) => Place::Slot(s),
            Arg::Rta(a) => Place::Rta(a),
            Arg::Const(v) => {
                values.push(v);
                Place::Const(values.len() as u32 - 1)
            }
            Arg::Ea(a) => {
                let known = attrs.iter().position(|x| x.code == a.code && *x == a);
                Place::Ea(known.unwrap_or_else(|| {
                    attrs.push(a);
                    attrs.len() - 1
                }) as u32)
            }
            Arg::None | Arg::Stack => Place::None,
        };
        // The code is structured: the stack is empty between commands, and a jump which
        // leaves a value on it goes to the place where other ways leave it too.
        let (mut top, mut slots) = (vars, vars);
        // Most of code is short and without conditions, which need further passes.
        let (mut changes_route, mut uses_rpki, mut has_conditions) = (false, false, false);
        let mut reads_interface = false;
        let mut uses_aspa_session = false;
        let complete = |mut i: Inst| {
            i.assign_slots(&mut top);
            slots = slots.max(top);
            changes_route = changes_route || i.op.changes_route();
            reads_interface = reads_interface || i.reads_interface();
            uses_rpki = uses_rpki || i.op.uses_rpki();
            uses_aspa_session = uses_aspa_session || i.op.uses_aspa_session();
            has_conditions |= matches!(i.op, Op::And(_) | Op::Or(_) | Op::JumpUnless(_) | Op::JumpIf(_));
            Inst { op: i.op, first: place(i.first), arg: place(i.arg), to: i.to, line: i.line }
        };
        let mut ops: Box<[_]> = ops.drain(..).map(complete).collect();
        if has_conditions {
            thread_jumps(&mut ops);
            join_tests(&mut ops);
        }
        let result = (top > vars).then_some(vars);
        Code {
            ops,
            values: values.into(),
            attrs: attrs.into(),
            slots,
            result,
            changes_route,
            reads_interface,
            uses_rpki,
            uses_aspa_session,
        }
    }
    /// Definition of an attribute used by an instruction
    pub fn attr(&self, p: Place) -> Option<&DynAttr> {
        match p {
            Place::Ea(i) => self.attrs.get(i as usize),
            _ => None,
        }
    }

    fn same(&self, o: &Code) -> bool {
        let place = |a: Place, b: Place| match (a, b) {
            (Place::Const(a), Place::Const(b)) => {
                let (a, b) = (&self.values[a as usize], &o.values[b as usize]);
                // An undefined list equals an empty one, but defined() distinguishes them.
                a.ty() == b.ty() && a.is_defined() == b.is_defined() && a.same(b)
            }
            (Place::Ea(_), Place::Ea(_)) => self.attr(a) == o.attr(b),
            (a, b) => a == b,
        };
        let inst = |(a, b): (&Inst<Place>, &Inst<Place>)| {
            a.op.same(&b.op) && place(a.first, b.first) && place(a.arg, b.arg) && a.to == b.to
        };
        self.ops.len() == o.ops.len() && self.ops.iter().zip(&o.ops).all(inst)
    }
    /// For debugging
    fn place_text(&self, p: Place) -> String {
        match p {
            Place::None => String::new(),
            Place::Const(i) => {
                let v = &self.values[i as usize];
                format!(" ({} {v})", v.ty().name())
            }
            Place::Slot(s) => format!(" (slot {s})"),
            Place::Rta(a) => format!(" ({})", a.name()),
            Place::Ea(_) => self.attr(p).map_or(String::new(), |a| format!(" ({:#06x}{})", a.code, a.bit_text())),
        }
    }
}

impl Arg {
    fn is_on_stack(&self) -> bool {
        matches!(self, Arg::Stack)
    }
}

impl Inst {
    fn reads_interface(&self) -> bool {
        use StaticAttr::{Ifindex, Ifname};
        let reads = |arg: &Arg| matches!(arg, Arg::Rta(Ifname | Ifindex));
        reads(&self.first)
            || reads(&self.arg)
            || match &self.op {
                Op::RtaGet(Ifname | Ifindex) => true,
                Op::Call(f) => f.body.get().is_none_or(Line::reads_interface),
                _ => false,
            }
    }

    /// Number of slots for variables which it uses
    fn variables(&self) -> u32 {
        let slots = |a: &Arg| if let Arg::Slot(s) = a { s + 1 } else { 0 };
        let own = match &self.op {
            Op::VarInit(v) | Op::VarReset(v) | Op::VarSet(v) => u32::from(v.slot) + 1,
            Op::ForInit(v) => u32::from(v.slot) + 3,
            _ => 0,
        };
        let to = if self.to == ON_STACK { 0 } else { self.to + 1 };
        own.max(slots(&self.first)).max(slots(&self.arg)).max(to)
    }
    /// Replace places on the stack by slots. `top` is the first slot behind the stack.
    fn assign_slots(&mut self, top: &mut u32) {
        let hidden = self.op.stack_args();
        *top -= hidden + self.first.is_on_stack() as u32 + self.arg.is_on_stack() as u32;
        let used = [&mut self.first, &mut self.arg].into_iter().filter(|a| a.is_on_stack());
        for (slot, a) in (*top + hidden..).zip(used) {
            *a = Arg::Slot(slot);
        }
        let is_stored = self.to != ON_STACK;
        if !is_stored {
            self.to = *top;
        }
        *top += (self.op.has_result() && !is_stored) as u32;
    }
}

impl Op {
    /// Number of arguments which are neither in `Inst::first` nor in `Inst::arg`, but always
    /// on the stack
    fn stack_args(&self) -> u32 {
        match self {
            Op::Builtin(b) if b.args.len() == 3 => 2,
            Op::Ec(_) | Op::RoaCheck { explicit: true, .. } | Op::AspaCheck(_) => 1,
            Op::PathMask(n) => *n,
            Op::Set(s) => s.count,
            Op::Call(f) => f.args.len() as u32,
            Op::CallSelf(f) => f.1.into(),
            _ => 0,
        }
    }
    /// May it change attributes of the route? Functions are complete when they are
    /// called, except for the one being defined.
    fn changes_route(&self) -> bool {
        match self {
            Op::RtaSet(_) | Op::EaSet | Op::EaChange(_) | Op::EaUnset => true,
            Op::Call(f) => f.body.get().is_none_or(|l| l.0.changes_route),
            _ => false,
        }
    }
    /// Does its result depend on tables of RPKI?
    fn uses_rpki(&self) -> bool {
        match self {
            Op::RoaCheck { .. } | Op::AspaCheck(_) | Op::AspaSession(_) => true,
            Op::Call(f) => f.body.get().is_none_or(|l| l.0.uses_rpki),
            _ => false,
        }
    }
    fn uses_aspa_session(&self) -> bool {
        match self {
            Op::AspaSession(_) => true,
            Op::Call(f) => f.body.get().is_none_or(Line::uses_aspa_session),
            _ => false,
        }
    }
    /// Does it leave a value on the stack? `And` and `Or` do it only when they jump.
    fn has_result(&self) -> bool {
        matches!(
            self,
            Op::Load
                | Op::Builtin(_)
                | Op::Ec(_)
                | Op::PathMask(_)
                | Op::Set(_)
                | Op::Format
                | Op::RtaGet(_)
                | Op::EaGet
                | Op::Routes
                | Op::Call(_)
                | Op::CallSelf(_)
                | Op::RoaCheck { .. }
                | Op::AspaCheck(_)
                | Op::AspaSession(_)
        )
    }

    fn same(&self, o: &Op) -> bool {
        match (self, o) {
            (Op::Builtin(a), Op::Builtin(b)) | (Op::EaChange(a), Op::EaChange(b)) => a == b,
            (Op::Test { function: a, on: v, skip: m }, Op::Test { function: b, on: w, skip: n }) => {
                a == b && (v, m) == (w, n)
            }
            (Op::Ec(a), Op::Ec(b)) => a == b,
            (Op::Set(a), Op::Set(b)) => a.same(b),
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
            (Op::Call(a), Op::Call(b)) => a.name == b.name && a.known_same(b),
            // The function being compared
            (Op::CallSelf(a), Op::CallSelf(b)) => a == b,
            // A table may be replaced under the same name, also during undo.
            (Op::RoaCheck { table: a, explicit: c }, Op::RoaCheck { table: b, explicit: d }) => {
                a.is_bound_to(b.table.get()) && c == d
            }
            (Op::AspaCheck(a), Op::AspaCheck(b)) | (Op::AspaSession(a), Op::AspaSession(b)) => {
                a.is_bound_to(b.table.get())
            }
            (Op::Assert(a), Op::Assert(b)) => a == b,
            (Op::Load, Op::Load)
            | (Op::EaGet, Op::EaGet)
            | (Op::EaSet, Op::EaSet)
            | (Op::EaUnset, Op::EaUnset)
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
            Op::Builtin(b) | Op::EaChange(b) => b.name,
            Op::Test { function, .. } => function.name,
            Op::Ec(_) => "EC_CONSTRUCT",
            Op::PathMask(_) => "PATHMASK_CONSTRUCT",
            Op::Set(_) => "SET_CONSTRUCT",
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
            Op::EaGet => "EA_GET",
            Op::EaSet => "EA_SET",
            Op::EaUnset => "EA_UNSET",
            Op::Routes => "ROUTES",
            Op::Return => "RETURN",
            Op::Call(_) | Op::CallSelf(_) => "CALL",
            Op::Drop => "DROP_RESULT",
            Op::RoaCheck { explicit: false, .. } => "ROA_CHECK_IMPLICIT",
            Op::RoaCheck { explicit: true, .. } => "ROA_CHECK_EXPLICIT",
            Op::AspaCheck(_) => "ASPA_CHECK_EXPLICIT",
            Op::AspaSession(_) => "ASPA_CHECK_SESSION",
            Op::Assert(_) => "ASSERT",
        }
    }
}

impl Line {
    /// Make code ready for evaluation (`f_linearize`). The list is empty then.
    pub(super) fn new(code: &mut Vec<Inst>) -> Line {
        Line(Rc::new(Code::new(code)))
    }

    /// Structural equality (`f_same`).
    pub fn same(&self, o: &Line) -> bool {
        Rc::ptr_eq(&self.0, &o.0) || self.0.same(&o.0)
    }

    /// May the code change attributes of the route?
    pub fn changes_route(&self) -> bool {
        self.0.changes_route
    }

    pub(crate) fn reads_interface(&self) -> bool {
        self.0.reads_interface
    }

    /// Does the code or a function called by it use `roa_check` or `aspa_check`?
    pub fn uses_rpki(&self) -> bool {
        self.0.uses_rpki
    }

    pub(super) fn uses_aspa_session(&self) -> bool {
        self.0.uses_aspa_session
    }

    /// Tables used by `roa_check` and `aspa_check`, also in called functions.
    /// Routes have to be evaluated again after a change of these tables.
    pub fn roa_tables(&self) -> Vec<Rc<TableConfig>> {
        self.rpki_sources().into_iter().map(|(table, _)| table).collect()
    }

    pub(super) fn rpki_sources(&self) -> Vec<(Rc<TableConfig>, RpkiChecks)> {
        if !self.0.uses_rpki {
            return vec![];
        }
        let mut found: Vec<(Rc<TableConfig>, RpkiChecks)> = Vec::new();
        let mut seen = HashSet::new();
        let mut todo = vec![self.clone()];
        while let Some(l) = todo.pop() {
            for i in l.0.ops.iter() {
                let (table, check) = match &i.op {
                    Op::RoaCheck { table, .. } | Op::AspaCheck(table) => (table, RpkiChecks::QUERY),
                    Op::AspaSession(table) => (table, RpkiChecks::SESSION),
                    Op::Call(f) if seen.insert(Rc::as_ptr(f)) => {
                        todo.extend(f.body.get().cloned());
                        continue;
                    }
                    _ => continue,
                };
                if let Some((_, checks)) = found.iter_mut().find(|(t, _)| t.same_table(table)) {
                    checks.insert(check);
                } else {
                    found.push((table.clone(), check));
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
            let _ = write!(out, "    {n:4}: {}{}", i.op.name(), self.0.place_text(i.first));
            let _ = match &i.op {
                Op::Test { on, skip, .. } => write!(out, " if {on} to {}", next + *skip as usize),
                Op::Ec(k) => write!(out, " {k:#06x}"),
                Op::PathMask(n) => write!(out, " {n} items"),
                Op::Set(s) => {
                    let (known, later) = s.sizes();
                    write!(out, " {known} known items, {later} others")
                }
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
                Op::Call(f) => write!(out, " {}", f.name),
                Op::CallSelf(f) => write!(out, " {}", f.0),
                Op::RoaCheck { table, .. } | Op::AspaCheck(table) | Op::AspaSession(table) => {
                    write!(out, " table {}", table.name)
                }
                Op::Assert(s) => write!(out, " {s}"),
                _ => Ok(()),
            };
            let _ = write!(out, "{}", self.0.place_text(i.arg));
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
    /// Line of a value without code
    line: u32,
    code: Vec<Inst>,
    /// Where the value is after the code. Constants, variables and attributes, which are
    /// most of values, have no code until something needs them on the stack.
    value: Arg,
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
        Expr::simple(v.ty(), Arg::Const(v), line)
    }
    fn simple(ty: Ty, value: Arg, line: u32) -> Expr {
        Expr { ty, line, code: vec![], value }
    }
    pub(super) fn as_const(&self) -> Option<&Val> {
        match &self.value {
            Arg::Const(v) => Some(v),
            _ => None,
        }
    }
    /// All arguments when they are constant.
    fn constants<const N: usize>(args: &[Expr; N]) -> Option<[&Val; N]> {
        let is_const = args.iter().all(|a| a.as_const().is_some());
        is_const.then(|| args.each_ref().map(|a| a.as_const().unwrap_or(&Val::Void)))
    }
    fn len(&self) -> u32 {
        self.code.len() as u32
    }
    fn push_arg(self, op: Op, arg: Arg, line: u32) -> Expr {
        self.push_args(op, Arg::None, arg, line)
    }
    fn push_args(mut self, op: Op, first: Arg, arg: Arg, line: u32) -> Expr {
        if self.code.is_empty() {
            // Most pieces of code remain so short: this instruction and one which uses it.
            self.code.reserve_exact(2);
        }
        self.value = if op.has_result() { Arg::Stack } else { Arg::None };
        self.code.push(Inst { op, first, arg, to: ON_STACK, line });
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
    /// value is then.
    fn into_arg(mut self) -> (Expr, Arg) {
        let arg = std::mem::take(&mut self.value);
        (self, arg)
    }
    /// Code which leaves the value on the stack.
    fn on_stack(self) -> Expr {
        match self.value {
            Arg::None | Arg::Stack => self,
            _ => {
                let line = self.line;
                self.push_with(Op::Load, line)
            }
        }
    }
    fn typed(mut self, ty: Ty) -> Expr {
        self.ty = ty;
        self
    }
    /// The value is stored or not needed any more.
    fn command(mut self) -> Expr {
        self.value = Arg::None;
        self.typed(Ty::Void)
    }
    /// Append commands, or an expression whose value is left on the stack.
    pub(super) fn append(&mut self, o: Expr) {
        let mut o = o.on_stack();
        if self.code.is_empty() {
            self.code = o.code;
        } else {
            self.code.append(&mut o.code);
        }
        self.value = o.value;
    }
    fn join(args: impl IntoIterator<Item = Expr>) -> Expr {
        let mut all = Expr::empty();
        args.into_iter().for_each(|a| all.append(a));
        all
    }

    /// Append commands, or an expression whose value is left on the stack.
    pub(super) fn append_to(mut self, code: &mut Vec<Inst>) {
        match self.append_code(code) {
            Arg::None | Arg::Stack => {}
            arg => code.push(Inst { op: Op::Load, first: Arg::None, arg, to: ON_STACK, line: self.line }),
        }
    }
    /// Append code which has to be run before an instruction uses the value. Returns where the
    /// value is then.
    pub(super) fn append_code(&mut self, code: &mut Vec<Inst>) -> Arg {
        code.append(&mut self.code);
        std::mem::take(&mut self.value)
    }

    /// Code ready for evaluation.
    pub fn line(self) -> Line {
        Line::new(&mut self.on_stack().code)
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
        *self = Expr::constant(v, self.line);
        true
    }
    /// Static check of an argument (`ARG_TYPE_STATIC`).
    pub(super) fn check(&mut self, n: usize, name: &str, want: Ty) -> Result<(), String> {
        if self.ty == Ty::Void || self.ty == want || self.promote(want) {
            Ok(())
        } else {
            Err(argument_error(n, name, want, self.ty))
        }
    }
    /// Value of a constant boolean, with a check of its type.
    pub(super) fn const_bool(&self, name: &str, line: u32) -> Result<Option<bool>, String> {
        match self.as_const() {
            Some(Val::Bool(b)) => Ok(Some(*b)),
            Some(v) => Err(preevaluation(line, argument_error(1, name, Ty::Bool, v.ty()))),
            None => Ok(None),
        }
    }
    /// Instruction with arguments on the stack, except for the last one.
    fn with_args<const N: usize>(args: [Expr; N], op: Op, line: u32) -> Expr {
        let mut args = args.into_iter();
        let last = args.next_back().unwrap_or_default();
        let mut all = Expr::join(args);
        let (code, arg) = last.into_arg();
        all.append(code);
        all.push_arg(op, arg, line)
    }
    /// Is the value just a constant, variable or attribute?
    fn is_simple(&self) -> bool {
        !matches!(self.value, Arg::None | Arg::Stack)
    }

    pub(super) fn builtin<const N: usize>(b: &'static Builtin, mut args: [Expr; N], line: u32) -> Build {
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
        if let Some(values) = Expr::constants(&args) {
            return Ok(Expr::constant(b.apply(&values).map_err(|e| preevaluation(line, e))?, line));
        }
        let mut args = args.into_iter();
        let last = args.next_back().unwrap_or_default();
        // One of two arguments may be used directly too.
        let (mut e, first) = match args.next() {
            Some(first) if N == 2 => first.into_arg_before(&last),
            first => (Expr::join(first.into_iter().chain(args)), Arg::None),
        };
        let (code, arg) = last.into_arg();
        e.append(code);
        Ok(e.push_args(Op::Builtin(b), first, arg, line).typed(b.ret))
    }
    /// The same as [`Expr::into_arg`] for a value which is used after evaluation of
    /// another expression. A function called there may change attributes of the route.
    fn into_arg_before(self, next: &Expr) -> (Expr, Arg) {
        let is_attr = matches!(self.value, Arg::Rta(_) | Arg::Ea(_));
        if is_attr && !next.is_simple() { self.on_stack().into_arg() } else { self.into_arg() }
    }

    /// Call one of overloaded methods (`f_dispatch_method`). In messages,
    /// arguments are counted from the object in the functional form `add(x, y)`.
    /// Returns also a possible warning.
    pub(super) fn method(
        name: &str,
        found: impl Iterator<Item = &'static Builtin> + Clone,
        obj: Expr,
        args: SmallVec<[Expr; 1]>,
        functional: bool,
        line: u32,
    ) -> Result<(Build, Option<&'static str>), String> {
        // The type of the object matches, positions are counted together with it.
        let count = args.len() + 1;
        let matching = |b: &Builtin| args.iter().zip(&b.args[1..]).take_while(|(a, t)| a.accepts(**t)).count() + 1;
        if let Some(b) = found.clone().find(|b| count == b.args.len() && matching(b) == count) {
            let mut args = args.into_iter();
            let e = match (args.next(), args.next()) {
                (None, _) => Expr::builtin(b, [obj], line),
                (Some(x), None) => Expr::builtin(b, [obj, x], line),
                (Some(x), Some(y)) => Expr::builtin(b, [obj, x, y], line),
            };
            return Ok((e, b.deprecated));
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
        let got = args.get(best - 1).map_or(Ty::None, |a| a.ty);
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
        let found = names::meaning(name, hash_of(name)).1.find(obj.ty);
        if found.clone().next().is_none() {
            return Err(format!("Cannot dispatch method '{name}'"));
        }
        Expr::method(name, found, obj, smallvec![arg], true, line)
    }

    pub(super) fn ec(kind: u16, key: Expr, mut val: Expr, line: u32) -> Build {
        val.check(2, "EC_CONSTRUCT", Ty::Int)?;
        let args = [key, val];
        if let Some([key, val]) = Expr::constants(&args) {
            let v = match val {
                Val::Int(val) => ec_construct(kind, key, *val),
                val => Err(argument_error(2, "EC_CONSTRUCT", Ty::Int, val.ty())),
            };
            return Ok(Expr::constant(v.map_err(|e| preevaluation(line, e))?, line));
        }
        Ok(Expr::with_args(args, Op::Ec(kind), line).typed(Ty::Ec))
    }
    pub(super) fn path_mask(items: Vec<Expr>, line: u32) -> Build {
        if let Some(items) = items.iter().map(|i| i.as_const().cloned()).collect::<Option<Vec<_>>>() {
            return Ok(Expr::constant(path_mask(&items).map_err(|e| preevaluation(line, e))?, line));
        }
        // Items are together on the stack.
        let op = Op::PathMask(items.len() as u32);
        Ok(Expr::join(items).push(op, line).typed(Ty::PathMask))
    }
    /// Set whose items need values which are known only when the code runs.
    pub(super) fn set(template: SetTemplate, values: Vec<Expr>, line: u32) -> Expr {
        Expr::join(values).push(Op::Set(Rc::new(template)), line).typed(Ty::Set)
    }
    /// Does the value depend on variables or arguments of the function?
    pub(super) fn has_variables(&self) -> bool {
        matches!(self.value, Arg::Slot(_)) || self.code.iter().any(|i| i.variables() > 0)
    }
    pub(super) fn format(arg: Expr, line: u32) -> Expr {
        match arg.as_const() {
            Some(v) => Expr::constant(Val::String(v.to_string().into()), line),
            None => arg.push_with(Op::Format, line).typed(Ty::String),
        }
    }

    /// `a && b`, or `a || b`
    pub(super) fn logical(or: bool, mut a: Expr, mut b: Expr, line: u32) -> Build {
        let name = if or { "OR" } else { "AND" };
        a.check(1, name, Ty::Bool)?;
        b.check(2, name, Ty::Bool)?;
        match a.const_bool(name, line)? {
            Some(v) if v == or => Ok(a),
            Some(_) => Ok(b),
            None => {
                let b = b.on_stack();
                let op = if or { Op::Or(b.len()) } else { Op::And(b.len()) };
                let mut e = a.push_with(op, line).typed(Ty::Bool);
                e.append(b);
                Ok(e)
            }
        }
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
        let op = Inst { op: Op::Load, first: Arg::None, arg: Arg::Const(Val::Void), to: v.slot.into(), line };
        Expr { code: vec![op], ..Expr::empty() }
    }
    pub(super) fn var_set(mut value: Expr, v: Var, line: u32) -> Build {
        value.check(1, "VAR_SET", v.ty)?;
        Ok(value.store(Op::VarSet(v), v, line))
    }
    /// Store the value to a variable by the given instruction, or directly.
    fn store(mut self, op: Op, v: Var, line: u32) -> Expr {
        // Logical operators jump behind the last instruction, but other functions are
        // always run. Those with more arguments have them where the result belongs.
        let is_direct = matches!(self.code.last(), Some(Inst { op: op @ Op::Builtin(b), .. })
            if b.ret == v.ty && v.ty != Ty::Bool && op.stack_args() == 0);
        match self.code.last_mut() {
            Some(last) if is_direct => {
                last.to = v.slot.into();
                self.command()
            }
            _ => self.push_with(op, line).command(),
        }
    }
    pub(super) fn var_get(v: Var, line: u32) -> Expr {
        Expr::simple(v.ty, Arg::Slot(v.slot.into()), line)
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
        match route.is_current_route() {
            true => Expr::simple(attr.ty(), Arg::Rta(attr), line),
            false => route.push_with(Op::RtaGet(attr), line).typed(attr.ty()),
        }
    }
    pub(super) fn ea_get(route: Expr, attr: DynAttr, line: u32) -> Expr {
        match route.is_current_route() {
            true => Expr::simple(attr.f_type, Arg::Ea(attr), line),
            false => {
                let (e, arg) = route.into_arg();
                e.push_args(Op::EaGet, Arg::Ea(attr), arg, line).typed(attr.f_type)
            }
        }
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
        if let Some(Inst { op, first: Arg::Ea(a), .. }) = value.code.last_mut() {
            if let Op::Builtin(f @ Builtin { call: Call::Val2(_), .. }) = op {
                if *a == attr && f.ret == attr.f_type {
                    *op = Op::EaChange(f);
                    return Ok(value.command());
                }
            }
        }
        let (e, arg) = value.into_arg();
        Ok(e.push_args(Op::EaSet, Arg::Ea(attr), arg, line).typed(Ty::Void))
    }
    pub(super) fn ea_unset(attr: DynAttr, line: u32) -> Expr {
        Expr::empty().push_args(Op::EaUnset, Arg::Ea(attr), Arg::None, line)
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
            None => Op::CallSelf(Box::new((f.name.clone(), args.len() as u8))),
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

    /// `roa_check(table)`, `roa_check(table, prefix, asn)`
    pub(super) fn roa_check(table: Rc<TableConfig>, args: Option<(Expr, Expr)>, line: u32) -> Build {
        let mut e = Expr::empty();
        let op = Op::RoaCheck { table, explicit: args.is_some() };
        if let Some((mut net, mut asn)) = args {
            net.check(1, op.name(), Ty::Net)?;
            asn.check(2, op.name(), Ty::Int)?;
            e = Expr::with_args([net, asn], op, line);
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
        Ok(Expr::with_args([path, upstream], op, line).typed(Ty::EnumAspa))
    }
    /// `aspa_check_session(table)`
    pub(super) fn aspa_session(table: Rc<TableConfig>, line: u32) -> Expr {
        Expr::empty().push(Op::AspaSession(table), line).typed(Ty::EnumAspa)
    }
    pub(super) fn assert(mut self, text: Rc<str>, line: u32) -> Build {
        self.check(1, "ASSERT", Ty::Bool)?;
        Ok(self.push_with(Op::Assert(Box::new(text)), line).typed(Ty::Void))
    }
}
