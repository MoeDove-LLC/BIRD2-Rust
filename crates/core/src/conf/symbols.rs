//! Symbols and their scopes (symbol part of `conf/cf-lex.l`).

use super::ProtoConfig;
use crate::filter::{DynAttr, Filter, Function, Ty, Val};
use crate::mpls::{MplsDomainConfig, MplsRangeConfig};
use crate::table::TableConfig;
use std::cell::{Cell, RefCell};
use std::rc::Rc;

pub const SYM_MAX_LEN: usize = 64;

/// Meaning of a symbol (`SYM_*`).
#[derive(Clone, Debug)]
pub enum SymClass {
    /// Used but not defined yet.
    Void,
    /// Protocol under this name exists; `None` while its block is parsed.
    Proto(Option<Rc<ProtoConfig>>),
    Template(Option<Rc<ProtoConfig>>),
    /// `None` while the body is parsed, which makes recursion an error unless
    /// the type of the result is declared.
    Function(Rc<Function>),
    Filter(Option<Rc<Filter>>),
    Table(Rc<TableConfig>),
    Attribute(DynAttr),
    MplsDomain(Rc<MplsDomainConfig>),
    MplsRange(Rc<MplsRangeConfig>),
    Variable {
        ty: Ty,
        offset: u8,
    },
    Constant(Val),
}

impl SymClass {
    /// `cf_symbol_class_name`
    pub fn name(&self) -> &'static str {
        match self {
            SymClass::Void => "undefined",
            SymClass::Proto(_) => "protocol",
            SymClass::Template(_) => "protocol template",
            SymClass::Function(_) => "function",
            SymClass::Filter(_) => "filter",
            SymClass::Table(_) => "routing table",
            SymClass::Attribute(_) => "custom attribute",
            SymClass::MplsDomain(_) => "MPLS domain",
            SymClass::MplsRange(_) => "MPLS label range",
            SymClass::Variable { .. } => "variable",
            SymClass::Constant(_) => "constant",
        }
    }
}

pub struct Symbol {
    pub name: Rc<str>,
    pub class: RefCell<SymClass>,
    /// Number of the defining scope, see [`Scope::depth`].
    pub scope: u32,
    /// The function or filter is the same as in the old configuration
    /// (`SYM_FLAG_SAME`).
    pub same: Cell<bool>,
}
pub type SymRef = Rc<Symbol>;

impl std::fmt::Debug for Symbol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.name, self.class.borrow().name())
    }
}

impl Symbol {
    pub fn is_void(&self) -> bool {
        matches!(*self.class.borrow(), SymClass::Void)
    }
    pub fn constant(&self) -> Option<Val> {
        match &*self.class.borrow() {
            SymClass::Constant(v) => Some(v.clone()),
            _ => None,
        }
    }
    pub fn table(&self) -> Option<Rc<TableConfig>> {
        match &*self.class.borrow() {
            SymClass::Table(t) => Some(t.clone()),
            _ => None,
        }
    }
    pub fn filter(&self) -> Option<Rc<Filter>> {
        match &*self.class.borrow() {
            SymClass::Filter(f) => f.clone(),
            _ => None,
        }
    }
    pub fn proto(&self) -> Option<Rc<ProtoConfig>> {
        match &*self.class.borrow() {
            SymClass::Proto(p) => p.clone(),
            _ => None,
        }
    }
}

/// Lexical scope: the root, a function or filter frame, or a block in it.
#[derive(Debug)]
pub struct Scope {
    pub parent: Option<ScopeRef>,
    /// Function or filter the scope belongs to.
    pub owner: Option<SymRef>,
    pub symbols: RefCell<std::collections::HashMap<Rc<str>, SymRef>>,
    /// Symbols in order of definition.
    pub order: RefCell<Vec<SymRef>>,
    pub depth: u32,
    /// Variables defined in this scope.
    pub slots: Cell<u8>,
    /// Block without its own stack frame.
    pub block: bool,
}
pub type ScopeRef = Rc<Scope>;

impl Scope {
    pub fn root() -> ScopeRef {
        Rc::new(Scope {
            parent: None,
            owner: None,
            symbols: Default::default(),
            order: Default::default(),
            depth: 0,
            slots: Cell::new(0),
            block: false,
        })
    }
    /// Find in this scope and enclosing ones (`cf_find_symbol`).
    pub fn find(&self, name: &str) -> Option<SymRef> {
        if let Some(s) = self.symbols.borrow().get(name) {
            return Some(s.clone());
        }
        self.parent.as_ref()?.find(name)
    }
}
