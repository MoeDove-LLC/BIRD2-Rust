//! Known locations of ethernet addresses.
//!
//! An address may be reachable through several other routers, each of which may
//! announce it with several IP addresses, and it may be local too. For every route
//! distinguisher, the best route is announced to the ethernet table.

use crate::convert::communities;
use crate::mobility::{Remote, Tracker};
use bird_core::prelude::*;
use bird_vpn::{bgp_compare, flaws, is_stale, select, Mobility};
use smallvec::{smallvec, SmallVec};
use std::cmp::Ordering;
use std::collections::BTreeMap;

/// Ethernet address in a VLAN, in the form of a number.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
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

fn mobility(a: &Rta) -> Mobility {
    Mobility::new(communities(a))
}

/// Routes for one address from the EVPN table. A host has a few of them, but a neighbor may
/// send as many as it wants, each with another distinguisher or IP address.
pub enum Locations {
    /// At most [`Locations::FEW`]
    Few(SmallVec<[Location; 1]>),
    Many(BTreeMap<(Rd, Option<IpAddr>), Rc<Rta>>),
}
impl Default for Locations {
    fn default() -> Locations {
        Locations::Few(SmallVec::new())
    }
}
impl From<Location> for Locations {
    fn from(l: Location) -> Locations {
        Locations::Few(smallvec![l])
    }
}
impl Locations {
    const FEW: usize = 16;

    pub fn len(&self) -> usize {
        match self {
            Locations::Few(list) => list.len(),
            Locations::Many(map) => map.len(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    /// Are there more of them than a host needs?
    pub fn are_many(&self) -> bool {
        self.len() > Self::FEW
    }
    pub fn clear(&mut self) {
        *self = Locations::default();
    }
    fn iter(&self) -> impl Iterator<Item = (Rd, Option<IpAddr>, &Rc<Rta>)> {
        let (few, many) = match self {
            Locations::Few(list) => (Some(list), None),
            Locations::Many(map) => (None, Some(map)),
        };
        let few = few.into_iter().flatten().map(|l| (l.rd, l.ip, &l.attrs));
        few.chain(many.into_iter().flatten().map(|((rd, ip), attrs)| (*rd, *ip, attrs)))
    }
    /// Those with a distinguisher.
    fn with_rd(&self, rd: Rd) -> impl Iterator<Item = (Option<IpAddr>, &Rc<Rta>)> {
        let (few, many) = match self {
            Locations::Few(list) => (Some(list), None),
            Locations::Many(map) => (None, Some(map.range((rd, None)..).take_while(move |(k, _)| k.0 == rd))),
        };
        let few = few.into_iter().flatten().filter(move |l| l.rd == rd).map(|l| (l.ip, &l.attrs));
        few.chain(many.into_iter().flatten().map(|((_, ip), attrs)| (*ip, attrs)))
    }
    fn set(&mut self, rd: Rd, ip: Option<IpAddr>, new: Option<Location>) {
        match self {
            Locations::Few(list) => {
                list.retain(|l| (l.rd, l.ip) != (rd, ip));
                list.extend(new);
                if list.len() > Self::FEW {
                    *self = Locations::Many(list.drain(..).map(|l| ((l.rd, l.ip), l.attrs)).collect());
                }
            }
            Locations::Many(map) => {
                match new {
                    Some(l) => map.insert((rd, ip), l.attrs),
                    None => map.remove(&(rd, ip)),
                };
                if map.len() <= Self::FEW / 2 {
                    let list = std::mem::take(map).into_iter();
                    *self = Locations::Few(list.map(|((rd, ip), attrs)| Location { rd, ip, attrs }).collect());
                }
            }
        }
    }
}

/// Everything about one address.
#[derive(Default)]
pub struct Address {
    pub locals: SmallVec<[Local; 1]>,
    pub locations: Locations,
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
    /// The address was learned here although it is static at another router (RFC 7432 15.2).
    pub is_intruder: bool,
}

impl State {
    /// The address has always been here, or always elsewhere.
    fn settled(local: Option<&Local>) -> State {
        let m = local.map(Local::first_mobility);
        State { tracker: Tracker::settled(m), announced: m, ..State::default() }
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
            match (&a.locals[..], &mut a.locations) {
                ([l], locations) if locations.is_empty() => return Stored::Local(*l),
                ([], Locations::Few(list)) if matches!(&list[..], [l] if l.ip.is_none_or(|ip| ip.is_ip4())) => {
                    let l = list.remove(0);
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
                Address { locals: smallvec![l], locations: Locations::default(), state: State::settled(Some(&l)) }
            }
            Stored::Remote { rd, ip, attrs } => {
                let l = Location { rd, ip: ip.map(IpAddr::from), attrs };
                Address { locations: l.into(), ..Address::default() }
            }
            Stored::Other(a) => *a,
        }
    }
}
impl Stored {
    /// The address is in one place, which is not here.
    pub fn remote(l: Location) -> Stored {
        Address { locations: l.into(), ..Address::default() }.into()
    }
    /// The address, when it has more routes than usual.
    pub fn as_large(&mut self) -> Option<&mut Address> {
        match self {
            Stored::Other(a) if a.locations.are_many() => Some(a),
            _ => None,
        }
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
        self.locations.set(rd, ip, new);
    }
    /// The best local route.
    pub fn local(&self) -> Option<Local> {
        self.locals.iter().copied().max_by_key(|l| (l.preference, l.is_static))
    }
    /// The last known location in the network.
    pub fn remote(&self) -> Option<Remote> {
        let remote = |a: &Rta| {
            let mobility = mobility(a);
            Remote { mobility, router: router(a), is_stale: is_stale(a), last: mobility }
        };
        self.locations.iter().map(|(_, _, a)| remote(a)).reduce(Remote::better)
    }
    /// The best route with a distinguisher.
    pub fn best(&self, rd: Rd) -> Option<&Rc<Rta>> {
        let list = self.locations.with_rd(rd).map(|(ip, a)| (ip, a, mobility(a)));
        select::best(list, |l| l.1, |a, b| compare(a.1, a.2, b.1, b.2).then(a.0.cmp(&b.0))).map(|(_, a, _)| a)
    }
    /// All distinguishers, without repetition.
    pub fn distinguishers(&self) -> Vec<Rd> {
        let mut list: Vec<Rd> = self.locations.iter().map(|(rd, ..)| rd).collect();
        list.sort();
        list.dedup();
        list
    }
}

fn router(a: &Rta) -> IpAddr {
    a.nh.first().map_or(IpAddr::NONE, |nh| nh.gw)
}

/// Order of routes for one address, the better one is less: the last location, rules
/// of BGP and the lowest address of the router (RFC 7432 7.7). A stale route is the last
/// choice even if it is that of the last location.
fn compare(a: &Rta, a_mobility: Mobility, b: &Rta, b_mobility: Mobility) -> Ordering {
    flaws(a)
        .cmp(&flaws(b))
        .then_with(|| b_mobility.compare(a_mobility))
        .then_with(|| bgp_compare(a, b))
        .then_with(|| router(a).cmp(&router(b)))
}
/// The same when the community was not read yet.
pub fn compare_routes(a: &Rta, b: &Rta) -> Ordering {
    compare(a, mobility(a), b, mobility(b))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bird_vpn::EA_BGP_LOCAL_PREF;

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
            assert_eq!(kind(Address { locations: location().into(), ..new() }), "other");
            assert_eq!(kind(Address { state: State::default(), ..new() }), "other");
            let state = State { raised: Some(1), ..State::settled(Some(&l)) };
            assert_eq!(kind(Address { state, ..new() }), "other");
        }
        let one = || Address { locations: location().into(), ..Address::default() };
        assert_eq!(kind(one()), "remote");
        for (ip, expected) in [("192.0.2.1", "remote"), ("2001:db8::1", "other")] {
            let l = Location { ip: IpAddr::parse(ip), ..location() };
            let again: Address =
                Stored::from(Address { locations: l.into(), ..Address::default() }).into();
            assert_eq!(again.locations.iter().next().unwrap().1, IpAddr::parse(ip));
            assert_eq!(kind(again), expected);
        }
        let two = || Address { locations: Locations::Few(smallvec![location(), location()]), ..one() };
        assert_eq!(kind(two()), "other");
        assert_eq!(kind(Address { state: State::settled(Some(&local(false))), ..one() }), "other");
        // A large table has mostly these entries.
        assert_eq!(size_of::<(Key, Stored)>(), 32);
    }

    /// The form of a large list does not matter for the result.
    #[test]
    fn many_locations() {
        let new = |rd: u64, i: u32, pref: u32| {
            let mut a = Rta::new(Rts::Evpn, Scope::Universe, Rtd::Unicast);
            a.eattrs.set_int(EA_BGP_LOCAL_PREF, 0, EaType::Int, pref);
            Location { rd: Rd(rd), ip: Some(Ip4(i).into()), attrs: a.into() }
        };
        let pref = |a: &Address, rd| a.best(Rd(rd))?.eattrs.get_int(EA_BGP_LOCAL_PREF, 0).into();
        let mut a = Address::default();
        for i in 0..100 {
            let l = new(u64::from(i % 3), i, 100 + i);
            a.set_location(l.rd, l.ip, Some(l));
            assert_eq!(a.locations.len(), i as usize + 1);
            assert_eq!(pref(&a, u64::from(i % 3)), Some(100 + i));
            assert_eq!(a.locations.are_many(), i >= 16);
        }
        assert_eq!(a.distinguishers(), [Rd(0), Rd(1), Rd(2)]);
        // A new version of a route
        a.set_location(Rd(0), Some(Ip4(0).into()), Some(new(0, 0, 500)));
        assert_eq!((pref(&a, 0), a.locations.len()), (Some(500), 100));
        for i in (1..100).rev() {
            a.set_location(Rd(u64::from(i % 3)), Some(Ip4(i).into()), None);
            a.set_location(Rd(7), None, None);
            assert_eq!(a.locations.len(), i as usize);
            assert_eq!(pref(&a, 0), Some(500));
            assert_eq!(pref(&a, 2), (i > 2).then(|| 100 + (i - 3) / 3 * 3 + 2), "{i}");
        }
        assert!(matches!(a.locations, Locations::Few(_)));
        a.set_location(Rd(0), Some(Ip4(0).into()), None);
        assert!(a.is_unused() && a.best(Rd(0)).is_none());
    }
}
