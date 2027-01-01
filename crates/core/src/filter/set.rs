//! Items of sets, and sets which are made when the code runs because their items have
//! variables, as in `[(65000, 1, x), (65000, 2, x)]`.
//!
//! The original computes all items when it reads the configuration. Variables have no values
//! then, and it uses numbers which are left on its stack.

use super::code::{ec_value, EC_GENERIC};
use super::{Interval, Intervals, Ty, Val};
use crate::sets::Lc;
use std::cell::RefCell;
use std::cmp::Ordering;

/// Value in an item, or the number of the argument of the instruction which has it.
#[derive(Clone, Debug)]
pub(super) enum Operand {
    Known(Val),
    Later(u32),
}

impl Operand {
    pub fn is_known(&self) -> bool {
        matches!(self, Operand::Known(_))
    }
    fn get<'a>(&'a self, values: &'a [Val]) -> &'a Val {
        match self {
            Operand::Known(v) => v,
            Operand::Later(n) => values.get(*n as usize).unwrap_or(&Val::Void),
        }
    }
    fn int(&self, values: &[Val]) -> Result<u32, String> {
        match self.get(values) {
            Val::Int(i) => Ok(*i),
            _ => Err(NO_INT.into()),
        }
    }
    fn same(&self, o: &Operand) -> bool {
        match (self, o) {
            (Operand::Known(a), Operand::Known(b)) => a.same(b),
            (Operand::Later(a), Operand::Later(b)) => a == b,
            _ => false,
        }
    }
}

pub(super) const NO_INT: &str = "Expression of type int expected";

/// Item with its first and last values.
#[derive(Clone, Debug)]
pub(super) enum Item {
    Value([Operand; 2]),
    /// Ranges of both parts. With `each`, there is an interval for every first part.
    Pair { a: [Operand; 2], b: [Operand; 2], each: bool },
    /// Without values, all of the key
    Ec { kind: u16, key: Operand, values: Option<[Operand; 2]> },
    Lc { from: [Operand; 3], to: [Operand; 3] },
}

impl Item {
    fn operands(&self) -> impl Iterator<Item = &Operand> {
        let (a, b, c): (&[_], &[_], &[_]) = match self {
            Item::Value(v) => (v, &[], &[]),
            Item::Pair { a, b, .. } => (a, b, &[]),
            Item::Ec { key, values, .. } => {
                (std::slice::from_ref(key), values.as_ref().map_or(&[], |v| v.as_slice()), &[])
            }
            Item::Lc { from, to } => (from, to, &[]),
        };
        a.iter().chain(b).chain(c)
    }
    pub fn is_known(&self) -> bool {
        self.operands().all(Operand::is_known)
    }

    /// Give first and last values of all intervals to a function.
    pub fn each(&self, values: &[Val], add: &mut impl FnMut(Val, Val)) -> Result<(), String> {
        let ends = |[from, to]: &[Operand; 2]| Ok::<_, String>((from.int(values)?, to.int(values)?));
        match self {
            Item::Value([from, to]) => {
                let (from, to) = (from.get(values), to.get(values));
                if let Some(v) = [from, to].into_iter().find(|v| !v.ty().is_set_element()) {
                    return Err(format!("Set-incompatible type ({})", v.ty().name()));
                }
                add(from.clone(), to.clone());
            }
            // `f_new_pair_item`, `f_new_pair_set`
            Item::Pair { a, b, each } => {
                let (a, b) = (ends(a)?, ends(b)?);
                if let Some(v) = [a.0, a.1, b.0, b.1].into_iter().find(|v| *v > 0xffff) {
                    return Err(format!("Value {v} out of range (0-65535)"));
                }
                if a.1 < a.0 || b.1 < b.0 {
                    return Err("From value cannot be higher that To value in pair sets".into());
                }
                let pair = |a, b| Val::Pair(a << 16 | b);
                if *each {
                    (a.0..=a.1).for_each(|x| add(pair(x, b.0), pair(x, b.1)));
                } else {
                    add(pair(a.0, b.0), pair(a.1, b.1));
                }
            }
            // `f_new_ec_item`
            Item::Ec { kind, key, values: val } => {
                let (ip, key) = match key.get(values) {
                    Val::Int(k) => (false, *k),
                    Val::Quad(k) => (true, *k),
                    Val::Ip(a) if a.is_ip4() => (true, a.to_ip4().0),
                    _ => return Err(NO_INT.into()),
                };
                let short = *kind != EC_GENERIC && (ip || key >= 0x10000);
                let (from, to) = match val {
                    Some(v) => ends(v)?,
                    None => (0, if short { 0xffff } else { u32::MAX }),
                };
                if let Some(v) = [from, to].into_iter().find(|v| short && *v > 0xffff) {
                    return Err(format!("Value {v} out of range (0-65535)"));
                }
                add(Val::Ec(ec_value(*kind, ip, key, from)), Val::Ec(ec_value(*kind, ip, key, to)));
            }
            Item::Lc { from, to } => {
                let lc = |[a, b, c]: &[Operand; 3]| {
                    let (asn, ldp1, ldp2) = (a.int(values)?, b.int(values)?, c.int(values)?);
                    Ok::<_, String>(Val::Lc(Lc { asn, ldp1, ldp2 }))
                };
                add(lc(from)?, lc(to)?);
            }
        }
        Ok(())
    }

    fn same(&self, o: &Item) -> bool {
        let is_alike = match (self, o) {
            (Item::Value(_), Item::Value(_)) | (Item::Lc { .. }, Item::Lc { .. }) => true,
            (Item::Pair { each: a, .. }, Item::Pair { each: b, .. }) => a == b,
            (Item::Ec { kind: a, values: v, .. }, Item::Ec { kind: b, values: w, .. }) => {
                a == b && v.is_some() == w.is_some()
            }
            _ => false,
        };
        is_alike && self.operands().zip(o.operands()).all(|(a, b)| a.same(b))
    }
}

/// Set which is completed when the code runs.
#[derive(Debug)]
pub(super) struct SetTemplate {
    ty: Ty,
    known: Vec<Interval>,
    later: Vec<Item>,
    /// Number of arguments
    pub count: u32,
    /// The last arguments and the set for them. Most functions are called with the same ones
    /// for many routes.
    last: RefCell<Option<(Box<[Val]>, Val)>>,
}

impl SetTemplate {
    pub fn new(ty: Ty, known: Vec<Interval>, later: Vec<Item>, count: u32) -> SetTemplate {
        SetTemplate { ty, known, later, count, last: RefCell::default() }
    }

    pub fn cached(&self, values: &[Val]) -> Result<Val, String> {
        if let Some((last, set)) = &*self.last.borrow() {
            if last.iter().zip(values).all(|(a, b)| a.same(b)) {
                return Ok(set.clone());
            }
        }
        let set = self.build(values)?;
        self.last.replace(Some((values.into(), set.clone())));
        Ok(set)
    }

    /// A command's file name can call functions of the active configuration.
    /// Evaluating it must leave their cached arguments and results alone.
    pub fn build(&self, values: &[Val]) -> Result<Val, String> {
        let mut items = self.known.clone();
        let mut add = |from: Val, to: Val| {
            let convert = |v: Val| v.convert(self.ty).unwrap_or(v);
            let (from, to) = (convert(from), convert(to));
            // Empty ranges are left out, as in sets which are known.
            let is_empty = from.compare(&to) == Some(Ordering::Greater);
            if from.ty() == self.ty && to.ty() == self.ty && !is_empty {
                items.push(Interval::new(from, to));
            }
        };
        for i in &self.later {
            i.each(values, &mut add)?;
        }
        Ok(Val::Set(Intervals::build(items, true)))
    }

    pub fn same(&self, o: &SetTemplate) -> bool {
        let interval = |(a, b): (&Interval, &Interval)| a.from.same(&b.from) && a.to.same(&b.to);
        (self.ty, self.count, self.known.len(), self.later.len()) == (o.ty, o.count, o.known.len(), o.later.len())
            && self.known.iter().zip(&o.known).all(interval)
            && self.later.iter().zip(&o.later).all(|(a, b)| a.same(b))
    }
    /// Numbers of items which are known and which are not
    pub fn sizes(&self) -> (usize, usize) {
        (self.known.len(), self.later.len())
    }
}
