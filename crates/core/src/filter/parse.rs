//! Grammar of filters (`filter/config.Y`).

use super::interp::Expr;
use super::{Line, Ty};
use crate::conf::{CfResult, Parser};

/// Top-level definitions: `filter`, `function`, `attribute`, `eval`, `define`
/// is in the common grammar. Returns `false` when the current token starts
/// something else.
pub(crate) fn parse_definition(p: &mut Parser<'_>) -> CfResult<bool> {
    let _ = p;
    todo!()
}

/// Expression of the filter language (`term`).
pub(crate) fn term(p: &mut Parser<'_>) -> CfResult<Expr> {
    let _ = p;
    todo!()
}

/// Expression compiled for repeated evaluation, with its type if known.
pub(crate) fn term_line(p: &mut Parser<'_>) -> CfResult<(Line, Ty)> {
    let e = term(p)?;
    let ty = e.ty;
    Ok((e.line(), ty))
}

/// `filter NAME`, `filter { ... }` is in the common grammar and calls this for
/// the body in braces, with possible old-style declarations before it
/// (`filter_body`).
pub(crate) fn filter_body(p: &mut Parser<'_>) -> CfResult<Line> {
    let _ = p;
    todo!()
}

/// `where` clause without the keyword (`where_filter`).
pub(crate) fn where_filter(p: &mut Parser<'_>) -> CfResult<std::rc::Rc<super::Filter>> {
    let _ = p;
    todo!()
}
