//! Grammar of filters (`filter/config.Y`).

use crate::conf::{CfResult, Parser};

/// Top-level definitions: `filter`, `function`, `attribute`, `eval`, `define`
/// is in the common grammar. Returns `false` when the current token starts
/// something else.
pub(crate) fn parse_definition(p: &mut Parser<'_>) -> CfResult<bool> {
    let _ = p;
    todo!()
}
