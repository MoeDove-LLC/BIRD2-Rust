//! Sets of values as balanced trees of intervals (`filter/tree.c`).

use super::{Line, Val};
use std::rc::Rc;

/// Node of an interval tree; also the body of a `case` with commands.
#[derive(Clone, Debug)]
pub struct Tree {
    pub left: Option<Rc<Tree>>,
    pub right: Option<Rc<Tree>>,
    pub from: Val,
    pub to: Val,
    pub data: Option<Line>,
}

#[allow(unused_variables)]
impl Tree {
    /// Build a balanced tree from intervals, optionally merging overlapping
    /// ones (`build_tree`).
    pub fn build(items: Vec<Tree>, merge: bool) -> Option<Rc<Tree>> {
        todo!()
    }
    pub fn find(&self, v: &Val) -> Option<&Tree> {
        todo!()
    }
    pub fn same(a: Option<&Rc<Tree>>, b: Option<&Rc<Tree>>) -> bool {
        todo!()
    }
    /// `[1, 2..3]`
    pub fn format(t: Option<&Rc<Tree>>) -> String {
        todo!()
    }
}
