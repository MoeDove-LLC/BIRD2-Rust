//! The walker: follows labels through the tables of all nodes and finds loops, wrong ends and
//! labels which nobody knows.

use super::{Net, NodeId};
use bird_core::lib::IpAddr;
use bird_core::prelude::Rtd;
use std::collections::HashSet;
use std::fmt;

/// Label of a service, such as a VPN, below those of the tested path. No table knows it, so the
/// packet has to stop where it is the outer one.
pub(super) const SERVICE: u32 = 0xf_ffff;

/// Why packets do not get where they should.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FaultKind {
    /// They come to a node again with the same labels, or never stop getting more of them.
    Loop,
    /// The path ends at another node than that with the address.
    WrongEnd,
    /// A label is left which the node does not know.
    UnknownLabel(u32),
    NoRoute,
    /// A route which drops packets, with its type
    Refused(&'static str),
    /// No next hop has a link which works.
    LinkDown,
    /// Nobody on the link has the address of the next hop.
    NoNeighbor(IpAddr),
}

/// What is wrong, and the way to that place: nodes with labels of the packet when it came there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Fault {
    pub kind: FaultKind,
    pub at: NodeId,
    pub way: String,
}
impl fmt::Display for Fault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} at the end of {}", self.kind, self.way)
    }
}

/// A packet at a node: its number and labels
type State = (NodeId, Vec<u32>);

struct Walk<'a> {
    net: &'a Net,
    to: IpAddr,
    way: Vec<State>,
    /// Everything which was found right already
    done: HashSet<State>,
    /// Nodes where the packet ends
    ends: HashSet<NodeId>,
}

impl Net {
    /// Follow a packet with these labels, from the outer one, and an address over all equal ways.
    /// Without labels it goes by the tables `master4` or `master6`. It has to get to the node with
    /// the address, whose number is returned.
    pub fn walk(&self, from: NodeId, labels: &[u32], to: IpAddr) -> Result<NodeId, Fault> {
        let mut w = Walk::new(self, to);
        w.follow(from, labels.to_vec(), None)?;
        Ok(w.ends.into_iter().next().unwrap_or(from))
    }
    /// Follow packets of any service which are sent by a route of a table of paths. What is below the
    /// labels of the path has to come to the node with the address, and to nobody else. Returns the
    /// number of nodes on the way.
    pub fn walk_path(&self, from: NodeId, table: &str, to: IpAddr) -> Result<usize, Fault> {
        let mut w = Walk::new(self, to);
        w.follow(from, vec![], Some(table))?;
        let nodes: HashSet<_> = w.done.iter().map(|s| s.0).collect();
        Ok(nodes.len())
    }
    /// Follow all paths of a table in all nodes, which are its routes to single addresses. Returns
    /// their number, as a missing path is not a fault here.
    ///
    /// # Panics
    /// When something is wrong with one of them, or no node has such a table.
    pub fn check_paths(&self, table: &str) -> usize {
        let mut count = 0;
        let mut faults = vec![];
        let mut is_known = false;
        for (n, node) in self.nodes.iter().enumerate() {
            let Some((_, t)) = node.lab.core.tables.iter().find(|t| t.1.name == table) else { continue };
            is_known = true;
            for net in t.fib.iter() {
                let is_used = net.best().is_some_and(|r| r.attrs.dest == Rtd::Unicast);
                let to = net.addr.prefix();
                if !is_used || net.addr.pxlen() != to.max_pxlen() {
                    continue;
                }
                count += 1;
                faults.extend(self.walk_path(n, table, to).err().map(|f| format!("{}: {f}", net.addr)));
            }
        }
        assert!(is_known, "no table {table}");
        assert!(faults.is_empty(), "paths of {table}:\n{}\nevents:\n{}", faults.join("\n"), self.events());
        count
    }
}

impl<'a> Walk<'a> {
    fn new(net: &'a Net, to: IpAddr) -> Walk<'a> {
        Walk { net, to, way: vec![], done: HashSet::new(), ends: HashSet::new() }
    }
    fn fault(&self, kind: FaultKind, at: NodeId) -> Fault {
        let step = |(n, labels): &State| {
            let labels: Vec<_> =
                labels.iter().map(|l| if *l == SERVICE { "service".into() } else { l.to_string() }).collect();
            format!("{} [{}]", self.net.addr(*n), labels.join(" "))
        };
        Fault { kind, at, way: self.way.iter().map(step).collect::<Vec<_>>().join(" -> ") }
    }
    /// Follow a packet from a node. The first one looks into `table` and puts the label of a service
    /// below those of the route.
    fn follow(&mut self, n: NodeId, labels: Vec<u32>, table: Option<&str>) -> Result<(), Fault> {
        let state = (n, labels);
        if self.done.contains(&state) {
            return Ok(());
        }
        let is_endless = self.way.contains(&state) || self.way.len() > 255;
        self.way.push(state.clone());
        if is_endless {
            return Err(self.fault(FaultKind::Loop, n));
        }
        let hops = self.net.next_hops(n, &state.1, self.to, table).map_err(|kind| self.fault(kind, n))?;
        if hops.is_empty() {
            if !self.net.has_addr(n, self.to) {
                return Err(self.fault(FaultKind::WrongEnd, n));
            }
            self.ends.insert(n);
        }
        for mut h in hops {
            if table.is_some() {
                h.labels.push(SERVICE);
            }
            self.follow(h.node, h.labels, None)?;
        }
        self.way.pop();
        self.done.insert(state);
        Ok(())
    }
}
