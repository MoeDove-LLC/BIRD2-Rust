//! Commands `show ospf`, `show ospf topology`, `show ospf state` and `show ospf
//! lsadb` (`ospf.c`). Owner: ospf-rt. Commands for interfaces and neighbors are
//! in their modules.

use crate::*;

/// Commands of the class defined here; [`crate::proto::OSPF`] adds the others.
pub const SHOW_OSPF: CliCommand = CliCommand {
    path: "show ospf",
    args: "[<name>]",
    help: "Show information about OSPF protocol",
    parse: |p| {
        let _name = p.opt_proto_name()?;
        todo!("ospf-rt")
    },
};
