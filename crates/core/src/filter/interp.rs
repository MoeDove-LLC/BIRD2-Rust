//! Executable form of filters (`filter/f-inst.c`).

use super::Ty;
use std::rc::Rc;

/// Compiled expression or block of commands; cheap to clone.
#[derive(Clone, Debug)]
pub struct Line(pub(crate) Rc<Code>);

#[derive(Debug)]
pub(crate) struct Code {
    // Representation of instructions is up to the implementation.
}

impl Line {
    /// Structural equality (`f_same`).
    pub fn same(&self, o: &Line) -> bool {
        Rc::ptr_eq(&self.0, &o.0) || todo!()
    }
    /// ROA and ASPA tables used by functions `roa_check` and `aspa_check`, even
    /// inside of called functions. Channels subscribe to their changes.
    pub fn roa_tables(&self) -> Vec<Rc<crate::table::TableConfig>> {
        todo!()
    }
}

/// Fragment of code computing a value, being built by the parser.
#[derive(Clone, Debug)]
pub struct Expr {
    /// Type of the value, `Void` if it is not known.
    pub ty: Ty,
}

impl Expr {
    /// Code ready for evaluation.
    pub fn line(self) -> Line {
        todo!()
    }
}

/// User defined function.
#[derive(Debug)]
pub struct Function {
    pub name: Rc<str>,
    pub args: Vec<(Rc<str>, Ty)>,
    /// Declared or inferred type of the result.
    pub ret: std::cell::Cell<Option<Ty>>,
    /// Set after the body is parsed.
    pub body: std::cell::OnceCell<Line>,
}
