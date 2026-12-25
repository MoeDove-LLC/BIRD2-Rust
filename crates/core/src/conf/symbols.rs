//! Symbols and their scopes (symbol part of `conf/cf-lex.l`).

use super::ProtoConfig;
use crate::filter::methods::MethodName;
use crate::filter::names;
use crate::filter::parse::Word;
use crate::filter::{DynAttr, Filter, Function, Ty, Val};
use crate::mpls::{MplsDomainConfig, MplsRangeConfig};
use crate::table::TableConfig;
use hashbrown::HashTable;
use std::cell::{Cell, RefCell};
use std::ops::Deref;
use std::rc::Rc;

pub const SYM_MAX_LEN: usize = 64;

/// Text of an identifier with its hash. It is looked up in several tables, so the hash
/// is computed just once.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Name {
    text: Rc<str>,
    hash: u32,
    /// What it means in filters
    pub(crate) word: Word,
    pub(crate) method: MethodName,
}
impl Name {
    pub(super) fn with_hash(text: Rc<str>, hash: u32) -> Name {
        let (word, method) = names::meaning(&text, spread(hash));
        Name { word, method, text, hash }
    }
    pub(crate) fn hash(&self) -> u64 {
        spread(self.hash)
    }
}
impl Deref for Name {
    type Target = str;
    fn deref(&self) -> &str {
        &self.text
    }
}
impl From<&str> for Name {
    fn from(s: &str) -> Name {
        Name::with_hash(s.into(), name_hash(s.as_bytes()))
    }
}
impl From<Name> for Rc<str> {
    fn from(n: Name) -> Rc<str> {
        n.text
    }
}
impl std::fmt::Display for Name {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

/// Hash of short texts. It need not resist attacks, as only the administrator defines
/// names.
pub(super) fn name_hash(s: &[u8]) -> u32 {
    let mix = |h: u64, x: u64| (h.rotate_left(5) ^ x).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let (words, rest) = s.as_chunks::<8>();
    let h = words.iter().fold(s.len() as u64, |h, w| mix(h, u64::from_le_bytes(*w)));
    // The last words overlap others, so that there is no loop for single characters of names
    // with a usual length.
    let word = |w: &[u8; 4]| u64::from(u32::from_le_bytes(*w));
    let last = match (s.last_chunk::<8>(), s.first_chunk::<4>(), s.last_chunk::<4>()) {
        (Some(w), ..) => u64::from_le_bytes(*w),
        (_, Some(a), Some(b)) => word(a) << 32 | word(b),
        _ => rest.iter().fold(0, |x, c| x << 8 | *c as u64),
    };
    (mix(h, last) >> 32) as u32
}
/// Hash for tables, which use the highest and the lowest bits.
pub(super) fn spread(hash: u32) -> u64 {
    (hash as u64) << 32 | hash as u64
}

/// Hash of a name for tables, the same as [`Name::hash`]
pub(crate) fn hash_of(name: &str) -> u64 {
    spread(name_hash(name.as_bytes()))
}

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
    hash: u32,
    pub class: RefCell<SymClass>,
    /// Number of the defining scope, see [`Scope::depth`].
    pub scope: u32,
    /// The function or filter is the same as in the old configuration
    /// (`SYM_FLAG_SAME`).
    pub same: Rc<Cell<bool>>,
    /// The name is a keyword, so its definition hides the keyword.
    pub keyword: bool,
}
pub type SymRef = Rc<Symbol>;

impl std::fmt::Debug for Symbol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.name, self.class.borrow().name())
    }
}

impl Symbol {
    pub fn new(name: impl Into<Name>, class: SymClass, scope: u32, keyword: bool) -> SymRef {
        let name = name.into();
        Rc::new(Symbol {
            name: name.text,
            hash: name.hash,
            class: RefCell::new(class),
            scope,
            same: Default::default(),
            keyword,
        })
    }
    /// Name to be used for another symbol.
    pub(super) fn full_name(&self) -> Name {
        Name::with_hash(self.name.clone(), self.hash)
    }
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
    pub fn mpls_domain(&self) -> Option<Rc<MplsDomainConfig>> {
        match &*self.class.borrow() {
            SymClass::MplsDomain(d) => Some(d.clone()),
            _ => None,
        }
    }
    pub fn mpls_range(&self) -> Option<Rc<MplsRangeConfig>> {
        match &*self.class.borrow() {
            SymClass::MplsRange(r) => Some(r.clone()),
            _ => None,
        }
    }
}

/// Which names may be defined in a tree of scopes, by a part of the hash. Most names in a
/// configuration are keywords without any definition.
#[derive(Debug)]
struct Defined([Cell<u64>; Defined::WORDS]);

impl Defined {
    const WORDS: usize = 256;

    fn new() -> Defined {
        Defined([const { Cell::new(0) }; Defined::WORDS])
    }
    fn place(&self, hash: u32) -> (&Cell<u64>, u64) {
        (&self.0[hash as usize / 64 % Defined::WORDS], 1 << (hash % 64))
    }
    fn add(&self, hash: u32) {
        let (word, bit) = self.place(hash);
        word.set(word.get() | bit);
    }
    fn may_have(&self, hash: u32) -> bool {
        let (word, bit) = self.place(hash);
        word.get() & bit != 0
    }
}

/// Lexical scope: the root, a function or filter frame, or a block in it.
#[derive(Debug)]
pub struct Scope {
    pub parent: Option<ScopeRef>,
    /// Function or filter the scope belongs to.
    pub owner: Option<SymRef>,
    symbols: RefCell<HashTable<SymRef>>,
    /// Common to scopes with the same root
    defined: Rc<Defined>,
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
        Self::new(0)
    }
    /// Scope outside of the root one.
    pub(super) fn defaults() -> ScopeRef {
        Self::new(u32::MAX)
    }
    fn new(depth: u32) -> ScopeRef {
        Rc::new(Scope {
            parent: None,
            owner: None,
            symbols: Default::default(),
            defined: Rc::new(Defined::new()),
            order: Default::default(),
            depth,
            slots: Cell::new(0),
            block: false,
        })
    }
    /// Scope nested in this one.
    pub fn child(self: &Rc<Scope>, owner: Option<SymRef>, block: bool) -> ScopeRef {
        Rc::new(Scope {
            parent: Some(self.clone()),
            owner,
            symbols: Default::default(),
            defined: self.defined.clone(),
            order: Default::default(),
            depth: self.depth.wrapping_add(1),
            slots: Cell::new(0),
            block,
        })
    }
    /// Add a symbol, which must not exist in this scope.
    pub fn insert(&self, s: &SymRef) {
        self.defined.add(s.hash);
        self.symbols.borrow_mut().insert_unique(spread(s.hash), s.clone(), |s| spread(s.hash));
        self.order.borrow_mut().push(s.clone());
    }
    /// Find in this scope and enclosing ones (`cf_find_symbol`).
    pub fn find(&self, name: &str) -> Option<SymRef> {
        self.find_hashed(name, name_hash(name.as_bytes()))
    }
    pub(super) fn find_name(&self, name: &Name) -> Option<SymRef> {
        self.find_hashed(name, name.hash)
    }
    #[inline]
    fn find_hashed(&self, name: &str, hash: u32) -> Option<SymRef> {
        // Most names are keywords, which nobody defines.
        if self.defined.may_have(hash) { self.search(name, hash) } else { None }
    }
    fn search(&self, name: &str, hash: u32) -> Option<SymRef> {
        let mut scope = self;
        loop {
            if let Some(s) = scope.local(name, hash) {
                return Some(s);
            }
            scope = scope.parent.as_ref()?;
        }
    }
    fn local(&self, name: &str, hash: u32) -> Option<SymRef> {
        let symbols = self.symbols.borrow();
        if symbols.is_empty() {
            return None;
        }
        symbols.find(spread(hash), |s| s.hash == hash && *s.name == *name).cloned()
    }
    /// Symbol of this scope with the same name as another one.
    pub(crate) fn namesake(&self, s: &Symbol) -> Option<SymRef> {
        self.local(&s.name, s.hash)
    }
}
