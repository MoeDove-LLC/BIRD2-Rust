//! Library for protocols which compute paths through the network from the database of link
//! states ([`bird_core::linkstate`]): shortest paths, paths with constraints, lists of segments,
//! and the commands `show te`. It has no sockets, no timers and no state besides [`Graph`].
//!
//! What is computed depends only on the content of the database, never on the order in which it
//! has come.

mod config;
mod graph;
mod path;
mod segments;
mod show;
#[cfg(test)]
mod tests;
mod tree;

pub use config::{format_rate, parse_groups, parse_numbers, parse_rate, PathOptions};
pub use graph::{Effect, Graph, LinkIx, NodeIx};
pub use path::{Demand, GroupRules, Hop, NoPath, Path};
pub use segments::Segment;
pub use show::{describe_bandwidth, describe_blocks, describe_prefix, describe_te, COMMANDS};
pub use tree::{Avoid, Metric, Tree};
