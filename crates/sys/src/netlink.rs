//! Access to interfaces, addresses, routes and bridges of the Linux kernel by
//! rtnetlink (`sysdep/linux/netlink.c`).
//!
//! * [`msg`] builds and parses messages and attributes with checked bounds,
//! * [`sock`] exchanges messages with the kernel,
//! * [`link`], [`route`] and [`bridge`] translate messages from and to plain
//!   structures.
//!
//! Nothing here knows protocols or routing tables of the daemon and nothing is
//! logged, errors are returned as values.

pub mod bridge;
pub mod link;
pub mod msg;
pub mod route;
pub mod sock;

pub use bridge::{Fdb, FdbKind, PortVlans, VlanInfo, VlanTunnel};
pub use link::{Address, Link, LinkKind, VxlanInfo};
pub use msg::{Msg, ParseError, Request};
pub use route::{
    Family, Metric, Nexthop, NexthopObject, Route, RouteError, RouteNexthop, RouteNexthops, RouteOp,
};
pub use sock::{Batch, DumpError, EventSocket, Events, NlError, NlSocket};

/// Any message understood by this module.
#[derive(Clone, PartialEq, Debug)]
pub enum Event {
    Link {
        new: bool,
        link: Link,
    },
    Addr {
        new: bool,
        addr: Address,
    },
    Route {
        new: bool,
        route: Route,
    },
    /// Change of a next hop object; `None` when it was deleted.
    Nexthop {
        id: u32,
        obj: Option<NexthopObject>,
    },
    Fdb {
        new: bool,
        fdb: Fdb,
    },
    /// VLANs of one bridge port.
    Vlans {
        new: bool,
        port: PortVlans,
    },
}

/// Why a message was not translated to an [`Event`].
#[derive(Clone, PartialEq, Debug)]
pub enum EventError {
    Parse(ParseError),
    Route(RouteError),
    /// Link message without mandatory attributes.
    BadLink,
}
impl From<ParseError> for EventError {
    fn from(e: ParseError) -> Self {
        EventError::Parse(e)
    }
}
impl From<RouteError> for EventError {
    fn from(e: RouteError) -> Self {
        EventError::Route(e)
    }
}

impl Event {
    /// Translate a message. Returns `None` for messages which are correct but
    /// not interesting.
    pub fn parse(m: &Msg<'_>) -> Result<Option<Event>, EventError> {
        Ok(match m.ty {
            libc::RTM_NEWLINK | libc::RTM_DELLINK => {
                let new = m.ty == libc::RTM_NEWLINK;
                match m.data.first().map(|f| *f as i32) {
                    Some(libc::AF_BRIDGE) => PortVlans::parse(m.data)?.map(|port| Event::Vlans { new, port }),
                    Some(libc::AF_UNSPEC) => Link::parse(m.data)?.map(|link| Event::Link { new, link }),
                    Some(_) => None,
                    None => return Err(ParseError::Underrun(link::LINK_HEADER).into()),
                }
            }
            libc::RTM_NEWADDR | libc::RTM_DELADDR => {
                Address::parse(m.data)?.map(|addr| Event::Addr { new: m.ty == libc::RTM_NEWADDR, addr })
            }
            libc::RTM_NEWROUTE | libc::RTM_DELROUTE => {
                Route::parse(m)?.map(|route| Event::Route { new: m.ty == libc::RTM_NEWROUTE, route })
            }
            route::RTM_NEWNEXTHOP | route::RTM_DELNEXTHOP => Nexthop::parse(m.data)?.map(|n| {
                Event::Nexthop { id: n.id, obj: (m.ty == route::RTM_NEWNEXTHOP).then_some(n.object) }
            }),
            libc::RTM_NEWNEIGH | libc::RTM_DELNEIGH => {
                Fdb::parse(m.data)?.map(|fdb| Event::Fdb { new: m.ty == libc::RTM_NEWNEIGH, fdb })
            }
            _ => None,
        })
    }
}
