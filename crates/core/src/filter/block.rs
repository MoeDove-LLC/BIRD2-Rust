//! Commands of filters, with jumps of conditions, cases and cycles.
//!
//! Commands are appended in the order of the source, so blocks inside of others are not
//! copied. A jump is completed when its target is known. Errors are found at the end of a
//! structure and reported there, as the original does.

use super::code::{Arg, Expr, Inst, Line, Op, Switch, Var, ON_STACK};
use super::{FilterResult, Interval, Intervals, Ty, Val};
use smallvec::SmallVec;
use std::rc::Rc;

/// Commands being built.
#[derive(Default, Debug)]
pub(crate) struct Block {
    code: Vec<Inst>,
}

impl Block {
    /// Append a command made from an expression.
    pub(super) fn add(&mut self, e: Expr) {
        e.append_to(&mut self.code);
    }
    /// Append an instruction with the value as its argument.
    fn add_with(&mut self, mut value: Expr, op: Op, line: u32) {
        let arg = value.append_code(&mut self.code);
        self.code.push(Inst { op, first: Arg::None, arg, to: ON_STACK, line });
    }
    fn push(&mut self, op: Op, line: u32) {
        self.code.push(Inst { op, first: Arg::None, arg: Arg::None, to: ON_STACK, line });
    }
    /// Code of all commands. The block is empty then, but keeps its memory for others.
    pub(super) fn line(&mut self) -> Line {
        Line::new(&mut self.code)
    }

    /// `print`, `printn`, and `accept` or `reject` with a message (`f_print`).
    pub(super) fn print(&mut self, items: impl IntoIterator<Item = Expr>, flush: bool, result: Option<FilterResult>, line: u32) {
        items.into_iter().for_each(|i| self.add_with(i, Op::Print, line));
        if flush {
            self.push(Op::Flush, line);
        }
        if let Some(r) = result {
            self.push(Op::Die(r), line);
        }
    }

    /// Beginning of a cycle over the value. Two slots before the variable are for it.
    pub(super) fn start_cycle(&mut self, var: Var, iter: Expr, line: u32) -> Cycle {
        let (slot, ty) = (var.slot - 2, iter.ty);
        self.add_with(iter, Op::ForInit(Var { slot, ty }), line);
        self.push(Op::ForNext { slot, exit: 0 }, line);
        Cycle { var, ty, body: self.code.len(), line }
    }

    /// `where` clause (`f_new_where`).
    pub(super) fn where_clause(e: Expr, line: u32) -> Result<Line, String> {
        let (mut b, mut c) = (Block::default(), Condition::default());
        c.start_arm(&mut b, e, line);
        b.push(Op::Die(FilterResult::Accept), line);
        c.end_arm(&mut b, line);
        b.push(Op::Die(FilterResult::Reject), line);
        c.finish(&mut b)?;
        Ok(b.line())
    }
}

/// `for` whose body is being built.
pub(super) struct Cycle {
    var: Var,
    /// Type of the iterated value
    ty: Ty,
    /// Place of the body
    body: usize,
    line: u32,
}

impl Cycle {
    pub fn finish(self, out: &mut Block, name: &str) -> Result<(), String> {
        if self.ty == Ty::Void {
            return Err("Cannot infer type of FOR expression, please assign it to a variable".into());
        }
        let Some(el) = self.ty.element() else {
            return Err(format!("Type {} is not iterable, can't be used in FOR", self.ty.name()));
        };
        if self.var.ty != el {
            let (el, ty) = (el.name(), self.var.ty.name());
            return Err(format!("Loop variable '{name}' in FOR must be of type {el}, got {ty}"));
        }
        let len = (out.code.len() - self.body) as u32;
        out.push(Op::JumpBack(len + 2), self.line);
        if let Op::ForNext { exit, .. } = &mut out.code[self.body - 1].op {
            *exit = len + 1;
        }
        Ok(())
    }
}

/// `if` with its commands, further conditions behind `else`, and commands of the last
/// `else`.
#[derive(Default)]
pub(super) struct Condition {
    /// Places of commands of arms and those behind them
    arms: SmallVec<[(usize, usize); 4]>,
    arm: Arm,
    /// End of commands of an arm which is always used. The following ones never are.
    end: Option<usize>,
    error: Option<String>,
}

/// Arm which is being built
#[derive(Default)]
enum Arm {
    /// Place of its commands
    Tested(usize),
    #[default]
    Always,
    /// Place of commands which are not needed
    Never(usize),
}

impl Condition {
    pub fn start_arm(&mut self, out: &mut Block, mut cond: Expr, line: u32) {
        const NAME: &str = "CONDITION";
        let value = cond.check(1, NAME, Ty::Bool).and_then(|()| cond.const_bool(NAME, line));
        self.arm = match value {
            Ok(None) => {
                out.add_with(cond, Op::JumpUnless(0), line);
                Arm::Tested(out.code.len())
            }
            Ok(Some(true)) => Arm::Always,
            Ok(Some(false)) => Arm::Never(out.code.len()),
            Err(e) => {
                // The original completes the last condition of the chain first.
                self.error = Some(e);
                Arm::Always
            }
        };
    }
    /// Commands of the arm are complete.
    pub fn end_arm(&mut self, out: &mut Block, line: u32) {
        match self.arm {
            Arm::Tested(start) => {
                // Behind commands of the following arms
                out.push(Op::Jump(0), line);
                self.arms.push((start, out.code.len()));
            }
            Arm::Always => {
                self.end.get_or_insert(out.code.len());
            }
            Arm::Never(start) => out.code.truncate(start),
        }
    }
    pub fn finish(mut self, out: &mut Block) -> Result<(), String> {
        if let Some(e) = self.error {
            return Err(e);
        }
        if let Some(end) = self.end {
            out.code.truncate(end);
            self.arms.retain(|a| a.1 <= end);
        }
        for (start, next) in self.arms.into_iter().rev() {
            let end = out.code.len();
            let mut skip = next - start;
            if end == next {
                // There is nothing to jump over.
                out.code.pop();
                skip -= 1;
            } else {
                out.code[next - 1].op = Op::Jump((end - next) as u32);
            }
            out.code[start - 1].op = Op::JumpUnless(skip as u32);
        }
        Ok(())
    }
}

/// `case` with its branches.
pub(super) struct Cases {
    value: Option<Val>,
    ty: Ty,
    /// Place of the first branch, behind the instruction for selection of branches
    start: usize,
    /// Places of commands of branches and those behind them
    branches: Vec<(usize, usize)>,
    /// Commands for other values
    defaults: Vec<Block>,
    line: u32,
}

impl Cases {
    pub fn new(out: &mut Block, value: Expr, line: u32) -> Cases {
        let (constant, ty) = (value.as_const().cloned(), value.ty);
        // It is replaced when labels are known.
        out.add_with(value, Op::Drop, line);
        Cases { value: constant, ty, start: out.code.len(), branches: vec![], defaults: vec![], line }
    }
    /// Number of the next branch, for its labels
    pub fn next(&self) -> u32 {
        self.branches.len() as u32
    }
    /// Commands from the place `start` to the end are a branch.
    pub fn end_branch(&mut self, out: &mut Block) {
        let start = self.branches.last().map_or(self.start, |b| b.1);
        out.push(Op::Jump(0), self.line);
        self.branches.push((start, out.code.len()));
    }
    pub fn add_default(&mut self, commands: Block) {
        self.defaults.push(commands);
    }

    /// `labels` have numbers of their branches. Returns a possible warning.
    pub fn finish(self, out: &mut Block, labels: Vec<Interval>) -> Result<Option<String>, String> {
        const OVERLAP: &str = "Overlaping intervals in switch cases not allowed";
        let addr = |t| matches!(t, Ty::Ip | Ty::Quad);
        let differs = |t: &Ty| *t != self.ty && !(addr(*t) && addr(self.ty));
        // The original selects a random branch then, but it accepts it
        let ty = labels.first().map(|i| i.from.ty()).filter(differs).filter(|_| self.ty != Ty::Void);
        let warning = ty.map(|t| {
            let (label, expr) = (t.name(), self.ty.name());
            format!("Type of case label ({label}) does not match expression type ({expr})")
        });
        let overlap = self.defaults.len() > 1;
        let default = self.defaults.into_iter().next().unwrap_or_default().code;
        if let Some(v) = &self.value {
            // The first match is used, but it would be an error for a variable
            let warn = Intervals::build(labels.clone(), false).is_none() && !labels.is_empty() || overlap;
            let found = labels.iter().find(|i| i.contains(v)).map(|i| i.branch as usize);
            let code = match found.and_then(|n| self.branches.get(n)) {
                Some(&(start, next)) => out.code.drain(start..next - 1).collect(),
                None => default,
            };
            out.code.truncate(self.start - 1);
            out.code.extend(code);
            return Ok(warning.or(warn.then(|| OVERLAP.into())));
        }
        let some = !labels.is_empty();
        let labels = Intervals::build(labels, false);
        if some && labels.is_none() || overlap {
            return Err(OVERLAP.into());
        }
        let place = |p: usize| (p - self.start) as u32;
        let targets = self.branches.iter().map(|b| place(b.0)).collect();
        let switch = Switch { labels, targets, default: place(out.code.len()) };
        out.code[self.start - 1].op = Op::Switch(Rc::new(switch));
        out.code.extend(default);
        let end = out.code.len();
        for (_, next) in self.branches {
            out.code[next - 1].op = Op::Jump((end - next) as u32);
        }
        Ok(warning)
    }
}
