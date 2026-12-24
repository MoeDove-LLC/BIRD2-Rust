//! Known locations of ethernet addresses.
//!
//! An address may be reachable through several other routers, each of which may
//! announce it with several IP addresses, and it may be local too. For every route
//! distinguisher, the best route is announced to the ethernet table.

use crate::mobility::{Remote, Tracker};
use bird_core::prelude::*;
use bird_vpn::{bgp_compare, Mobility};
use std::cmp::Ordering;

/// A local route from the ethernet table.
#[derive(Clone, Copy)]
pub struct Local {
    /// Number of its source.
    pub source: u32,
    pub preference: u16,
    /// The address was configured, not learned.
    pub is_static: bool,
}

/// A route from the EVPN table.
pub struct Location {
    pub rd: Rd,
    pub ip: Option<IpAddr>,
    pub mobility: Mobility,
    /// Attributes for the ethernet table.
    pub attrs: Rc<Rta>,
}

impl Location {
    fn router(&self) -> IpAddr {
        router(&self.attrs)
    }
}

/// Everything about one address.
#[derive(Default)]
pub struct Address {
    pub locals: Vec<Local>,
    pub locations: Vec<Location>,
    pub tracker: Tracker,
    /// The local address was announced with this number.
    pub announced: Option<Mobility>,
    /// Preference of remote routes which have to win over a local one.
    pub raised: Option<u16>,
}

impl Address {
    pub fn is_unused(&self) -> bool {
        self.locals.is_empty() && self.locations.is_empty()
    }
    pub fn set_local(&mut self, source: u32, new: Option<Local>) {
        self.locals.retain(|l| l.source != source);
        self.locals.extend(new);
    }
    pub fn set_location(&mut self, rd: Rd, ip: Option<IpAddr>, new: Option<Location>) {
        self.locations.retain(|l| (l.rd, l.ip) != (rd, ip));
        self.locations.extend(new);
    }
    /// The best local route.
    pub fn local(&self) -> Option<Local> {
        self.locals.iter().copied().max_by_key(|l| (l.preference, l.is_static))
    }
    /// The last known location in the network.
    pub fn remote(&self) -> Option<Remote> {
        let list = self.locations.iter().map(|l| Remote { mobility: l.mobility, router: l.router() });
        list.min_by(|a, b| b.mobility.cmp(&a.mobility).then(a.router.cmp(&b.router)))
    }
    /// The best route with a distinguisher.
    pub fn best(&self, rd: Rd) -> Option<&Location> {
        let order = |a: &&Location, b: &&Location| {
            compare(&a.attrs, a.mobility, &b.attrs, b.mobility).then(a.ip.cmp(&b.ip))
        };
        self.locations.iter().filter(|l| l.rd == rd).min_by(order)
    }
    /// All distinguishers, without repetition.
    pub fn distinguishers(&self) -> Vec<Rd> {
        let mut list: Vec<Rd> = self.locations.iter().map(|l| l.rd).collect();
        list.sort();
        list.dedup();
        list
    }
}

fn router(a: &Rta) -> IpAddr {
    a.nh.first().map_or(IpAddr::NONE, |nh| nh.gw)
}

/// Order of routes for one address, the better one is less: the last location, rules
/// of BGP and the lowest address of the router (RFC 7432 7.7).
pub fn compare(a: &Rta, a_mobility: Mobility, b: &Rta, b_mobility: Mobility) -> Ordering {
    b_mobility.cmp(&a_mobility).then_with(|| bgp_compare(a, b)).then_with(|| router(a).cmp(&router(b)))
}
