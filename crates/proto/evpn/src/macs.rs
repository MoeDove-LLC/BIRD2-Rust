//! Known locations of ethernet addresses.
//!
//! An address may be reachable through several other routers, each of which may
//! announce it with several IP addresses, and it may be local too. For every route
//! distinguisher, the best route is announced to the ethernet table.

use crate::convert::communities;
use crate::mobility::{Remote, Tracker};
use bird_core::prelude::*;
use bird_vpn::{bgp_compare, Mobility};
use smallvec::{smallvec, SmallVec};
use std::cmp::Ordering;

/// Ethernet address in a VLAN, in the form of a number.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Key(u64);

impl Key {
    pub fn new(vid: u16, mac: MacAddr) -> Key {
        let [a, b, c, d, e, f] = mac.0;
        let [x, y] = vid.to_be_bytes();
        Key(u64::from_be_bytes([x, y, a, b, c, d, e, f]))
    }
    pub fn vid(self) -> u16 {
        (self.0 >> 48) as u16
    }
    pub fn mac(self) -> MacAddr {
        let [_, _, a, b, c, d, e, f] = self.0.to_be_bytes();
        MacAddr([a, b, c, d, e, f])
    }
}

/// A local route from the ethernet table.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Local {
    /// Number of its source.
    pub source: u32,
    pub preference: u16,
    /// The address was configured, not learned.
    pub is_static: bool,
}
impl Local {
    /// Number of an address which has never been elsewhere.
    pub fn first_mobility(&self) -> Mobility {
        Mobility { is_static: self.is_static, seq: 0 }
    }
}

/// A route from the EVPN table.
pub struct Location {
    pub rd: Rd,
    pub ip: Option<IpAddr>,
    /// Attributes for the ethernet table, interned.
    pub attrs: Rc<Rta>,
}

impl Location {
    fn router(&self) -> IpAddr {
        router(&self.attrs)
    }
    fn mobility(&self) -> Mobility {
        Mobility::new(communities(&self.attrs))
    }
}

/// Everything about one address.
#[derive(Default)]
pub struct Address {
    pub locals: SmallVec<[Local; 1]>,
    pub locations: SmallVec<[Location; 1]>,
    pub state: State,
}

/// What does not follow from the present routes.
#[derive(Default, PartialEq, Eq, Debug)]
pub struct State {
    pub tracker: Tracker,
    /// The local address was announced with this number.
    pub announced: Option<Mobility>,
    /// Preference of remote routes which have to win over a local one.
    pub raised: Option<u16>,
}

impl State {
    /// The address has always been here, or always elsewhere.
    fn settled(local: Option<&Local>) -> State {
        let m = local.map(Local::first_mobility);
        State { tracker: Tracker::settled(m), announced: m, raised: None }
    }
}

/// [`Address`] in a table. Most of them have one route and have never moved, then
/// nothing else is kept.
pub enum Stored {
    Local(Local),
    /// Without an IP address or with an IPv4 one.
    Remote {
        rd: Rd,
        ip: Option<Ip4>,
        attrs: Rc<Rta>,
    },
    Other(Box<Address>),
}

impl From<Address> for Stored {
    fn from(mut a: Address) -> Stored {
        if a.state == State::settled(a.locals.first()) {
            match (&a.locals[..], &a.locations[..]) {
                ([l], []) => return Stored::Local(*l),
                ([], [l]) if l.ip.is_none_or(|ip| ip.is_ip4()) => {
                    let l = a.locations.remove(0);
                    return Stored::Remote { rd: l.rd, ip: l.ip.map(|ip| ip.to_ip4()), attrs: l.attrs };
                }
                _ => {}
            }
        }
        Stored::Other(a.into())
    }
}
impl From<Stored> for Address {
    fn from(s: Stored) -> Address {
        match s {
            Stored::Local(l) => {
                Address { locals: smallvec![l], locations: SmallVec::new(), state: State::settled(Some(&l)) }
            }
            Stored::Remote { rd, ip, attrs } => {
                let l = Location { rd, ip: ip.map(IpAddr::from), attrs };
                Address { locations: smallvec![l], ..Address::default() }
            }
            Stored::Other(a) => *a,
        }
    }
}
impl Stored {
    /// The address is in one place, which is not here.
    pub fn remote(l: Location) -> Stored {
        Address { locations: smallvec![l], ..Address::default() }.into()
    }
    /// Is this the only route for the address?
    pub fn is_just(&self, with: Rd, ip: Option<IpAddr>) -> bool {
        matches!(self, Stored::Remote { rd, ip: i, .. } if *rd == with && i.map(IpAddr::from) == ip)
    }
    /// Time since which the address is duplicate.
    pub fn duplicate(&self) -> Option<Btime> {
        match self {
            Stored::Other(a) => a.state.tracker.duplicate,
            _ => None,
        }
    }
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
        let list = self.locations.iter().map(|l| Remote { mobility: l.mobility(), router: l.router() });
        list.min_by(|a, b| b.mobility.cmp(&a.mobility).then(a.router.cmp(&b.router)))
    }
    /// The best route with a distinguisher.
    pub fn best(&self, rd: Rd) -> Option<&Location> {
        let order = |a: &&Location, b: &&Location| {
            compare(&a.attrs, a.mobility(), &b.attrs, b.mobility()).then(a.ip.cmp(&b.ip))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keys() {
        let mac = MacAddr([1, 2, 3, 4, 5, 0xff]);
        let key = Key::new(0xabc, mac);
        assert_eq!((key.vid(), key.mac()), (0xabc, mac));
        assert_ne!(Key::new(0, mac), Key::new(1, mac));
    }

    #[test]
    fn compact_form() {
        let local = |is_static| Local { source: 1, preference: 100, is_static };
        let location = || Location {
            rd: Rd(1),
            ip: None,
            attrs: Rta::new(Rts::Evpn, Scope::Universe, Rtd::Unicast).into(),
        };
        let kind = |a: Address| match Stored::from(a) {
            Stored::Local(_) => "local",
            Stored::Remote { .. } => "remote",
            Stored::Other(_) => "other",
        };
        for is_static in [false, true] {
            let l = local(is_static);
            let new =
                || Address { locals: smallvec![l], state: State::settled(Some(&l)), ..Address::default() };
            let again: Address = Stored::from(new()).into();
            assert_eq!((&again.locals[..], &again.state), (&[l][..], &State::settled(Some(&l))));
            assert_eq!(kind(new()), "local");
            assert_eq!(kind(Address { locations: smallvec![location()], ..new() }), "other");
            assert_eq!(kind(Address { state: State::default(), ..new() }), "other");
            let state = State { raised: Some(1), ..State::settled(Some(&l)) };
            assert_eq!(kind(Address { state, ..new() }), "other");
        }
        let one = || Address { locations: smallvec![location()], ..Address::default() };
        assert_eq!(kind(one()), "remote");
        for (ip, expected) in [("192.0.2.1", "remote"), ("2001:db8::1", "other")] {
            let l = Location { ip: IpAddr::parse(ip), ..location() };
            let again: Address =
                Stored::from(Address { locations: smallvec![l], ..Address::default() }).into();
            assert_eq!(again.locations[0].ip, IpAddr::parse(ip));
            assert_eq!(kind(again), expected);
        }
        assert_eq!(kind(Address { locations: smallvec![location(), location()], ..one() }), "other");
        assert_eq!(kind(Address { state: State::settled(Some(&local(false))), ..one() }), "other");
        // A large table has mostly these entries.
        assert_eq!(size_of::<(Key, Stored)>(), 32);
    }
}
