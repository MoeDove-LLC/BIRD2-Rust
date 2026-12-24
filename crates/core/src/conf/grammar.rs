//! Top-level statements and common protocol options (`nest/config.Y`,
//! `sysdep/unix/config.Y`).

use super::{CfResult, Parser};

/// Parse the whole configuration.
pub(crate) fn parse_config(p: &mut Parser<'_>) -> CfResult {
    let _ = p;
    todo!()
}
