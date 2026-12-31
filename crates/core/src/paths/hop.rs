//! Next hops of routes and of paths, as protocols know them without the tables.

use crate::attrs::Nexthop;
use bird_lib::IpAddr;

/// Next hop of a route, as the routing table has it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct RouteHop {
    pub gateway: IpAddr,
    pub iface: u32,
    /// Less one, as in [`Nexthop`].
    pub weight: u8,
    pub onlink: bool,
}
impl RouteHop {
    /// `None` without an interface.
    pub fn of(nh: &Nexthop) -> Option<RouteHop> {
        let iface = nh.iface.as_ref()?.index.get();
        Some(RouteHop { gateway: nh.gw, iface, weight: nh.weight, onlink: nh.onlink })
    }
}

/// Where packets with a label of ours go. The next router gets its own label. Without one, ours is removed, and
/// it gets what is below: it has asked for that, or it does not switch labels.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PathHop {
    pub to: RouteHop,
    pub label: Option<u32>,
}

/// What to do with packets which have a label of ours.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum PathEntry {
    /// The packet is for us, or for a network of ours. What is below the label decides.
    Local,
    Forward(Vec<PathHop>),
}
