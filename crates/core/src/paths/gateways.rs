//! Next hops of routes for state machines which have to know who is behind each of them.
//!
//! Many routes have the same next hops. So these are in one list, and what is behind them is found once for all. A route
//! finds the labels of its next hops without any search then.

use super::RouteHop;
use bird_lib::bits::Bmap;
use bird_lib::IpAddr;
use hashbrown::HashMap;

/// Next hop of a route in the list.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct GatewayHop {
    /// Its number
    pub gateway: u32,
    pub weight: u8,
    pub onlink: bool,
}

pub struct Gateway<W> {
    pub address: IpAddr,
    pub iface: u32,
    /// Who is behind it. Before the first [`Gateways::resolve`], this is the default value.
    pub way: W,
    /// Number of next hops of routes
    users: u32,
}

pub struct Gateways<W> {
    list: Vec<Gateway<W>>,
    free: Vec<u32>,
    index: HashMap<(IpAddr, u32), u32>,
    /// Those without a route since [`Gateways::drop_unused`]
    unused: Vec<u32>,
    /// Those which are not resolved yet
    new: Vec<u32>,
}
impl<W> Default for Gateways<W> {
    fn default() -> Gateways<W> {
        Gateways { list: vec![], free: vec![], index: HashMap::new(), unused: vec![], new: vec![] }
    }
}

impl<W: Default + PartialEq> Gateways<W> {
    /// A route has this next hop. It has to be returned by [`Gateways::leave`].
    pub fn hop(&mut self, h: &RouteHop) -> GatewayHop {
        let RouteHop { gateway: address, iface, weight, onlink } = *h;
        if let Some(g) = self.index.get(&(address, iface)) {
            self.list[*g as usize].users += 1;
            return GatewayHop { gateway: *g, weight, onlink };
        }
        let new = Gateway { address, iface, way: W::default(), users: 1 };
        let g = self.free.pop().unwrap_or(self.list.len() as u32);
        match self.list.get_mut(g as usize) {
            Some(place) => *place = new,
            None => self.list.push(new),
        }
        self.index.insert((address, iface), g);
        self.new.push(g);
        GatewayHop { gateway: g, weight, onlink }
    }
    /// The route has other next hops now, or is gone. The number stays valid until [`Gateways::drop_unused`].
    pub fn leave(&mut self, h: &GatewayHop) {
        let g = &mut self.list[h.gateway as usize];
        g.users -= 1;
        if g.users == 0 {
            self.unused.push(h.gateway);
        }
    }
    /// Nobody refers to gateways without a route any more.
    pub fn drop_unused(&mut self) {
        for g in std::mem::take(&mut self.unused) {
            let Gateway { address, iface, users: 0, .. } = self.list[g as usize] else { continue };
            // It may be here twice.
            if self.index.get(&(address, iface)) == Some(&g) {
                self.index.remove(&(address, iface));
                self.free.push(g);
            }
        }
    }
    #[inline]
    pub fn get(&self, h: &GatewayHop) -> &Gateway<W> {
        &self.list[h.gateway as usize]
    }
    pub fn route_hop(&self, h: &GatewayHop) -> RouteHop {
        let g = self.get(h);
        RouteHop { gateway: g.address, iface: g.iface, weight: h.weight, onlink: h.onlink }
    }
    pub fn iter(&self) -> impl Iterator<Item = &Gateway<W>> {
        self.list.iter()
    }
    pub fn is_empty(&self) -> bool {
        self.list.len() == self.free.len()
    }
    /// Find out who is behind new gateways, or behind all of them. The result has the numbers of those where that has
    /// changed, `None` stands for nothing.
    pub fn resolve(&mut self, all: bool, mut way: impl FnMut(IpAddr, u32) -> W) -> Option<Bmap> {
        let mut changed = None;
        let mut look = |n: u32, g: &mut Gateway<W>| {
            let new = way(g.address, g.iface);
            if g.way != new {
                g.way = new;
                changed.get_or_insert_with(Bmap::new).set(n);
            }
        };
        let new = std::mem::take(&mut self.new);
        if all {
            (0..).zip(&mut self.list).for_each(|(n, g)| look(n, g));
        } else {
            new.into_iter().for_each(|n| look(n, &mut self.list[n as usize]));
        }
        changed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bird_lib::Ip4;

    fn hop(k: u32) -> RouteHop {
        RouteHop { gateway: Ip4::new(10, 0, k as u8, 1).into(), iface: k, weight: k as u8, onlink: false }
    }

    #[test]
    fn next_hops_of_several_routes() {
        let mut g = Gateways::<u32>::default();
        let hops: Vec<_> = [1, 2, 1].map(|k| g.hop(&hop(k))).into();
        assert!(hops[0] == hops[2] && hops[0] != hops[1]);
        assert!([0, 1].iter().all(|i| g.route_hop(&hops[*i]) == hop(*i as u32 + 1)));
        // New ones are resolved once, then only when all of them are.
        let changed = g.resolve(false, |_, iface| iface * 10).unwrap();
        assert_eq!(changed.iter().collect::<Vec<_>>(), [hops[0].gateway, hops[1].gateway]);
        assert!(g.resolve(false, |_, _| 0).is_none() && g.resolve(true, |_, iface| iface * 10).is_none());
        let changed = g.resolve(true, |_, iface| if iface == 2 { 7 } else { 10 }).unwrap();
        assert_eq!(changed.iter().collect::<Vec<_>>(), [hops[1].gateway]);
        assert_eq!((g.get(&hops[0]).way, g.get(&hops[1]).way), (10, 7));
        // One without a route keeps its number until nobody refers to it, also when it gets routes meanwhile.
        for _ in 0..2 {
            g.leave(&hops[1]);
            assert!(g.hop(&hop(2)) == hops[1]);
        }
        g.drop_unused();
        assert_eq!((g.get(&hops[1]).way, g.is_empty()), (7, false));
        [0, 1, 2].iter().for_each(|i| g.leave(&hops[*i]));
        assert_eq!(g.route_hop(&hops[1]), hop(2));
        g.drop_unused();
        assert!(g.is_empty());
        let new = g.hop(&hop(3));
        assert!(new.gateway < 2 && g.get(&new).way == 0);
    }
}
