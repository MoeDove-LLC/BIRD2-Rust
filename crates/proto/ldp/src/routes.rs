//! From routes of the IGP to classes, and from the speaker to the tables.

use crate::database::Route;
use crate::options::{Entry, Hop, RouteHop};
use crate::proto::Ldp;
use bird_core::paths::{path_attributes, OwnAddresses, Way};
use bird_core::prelude::*;

impl Ldp {
    /// Tell the speaker and neighbors about addresses which are new or gone.
    pub(crate) fn update_addresses(&mut self, core: &Core) {
        let new = OwnAddresses::find(core);
        let old = std::mem::replace(&mut self.own, new);
        for a in self.own.differences(&old) {
            self.speaker.set_address(a, self.own.all.contains(&a));
            self.update_route(core, &NetAddr::host(a.into()));
        }
    }

    /// Tell the speaker about the present route to a network.
    pub(crate) fn update_route(&mut self, core: &Core, n: &NetAddr) {
        let route = self.route_of(core, n);
        // Our own networks do not depend on what the IGP finds.
        if route == Some(Route::Local) || !self.recovery.holds(n) {
            self.speaker.set_route(n, route.as_ref());
        }
    }
    /// The route of a network which should have a label.
    fn route_of(&self, core: &Core, n: &NetAddr) -> Option<Route> {
        core.path_way(self.channels.igp, &self.own, n).map(|way| match way {
            Way::Local => Route::Local,
            Way::Via(r) => Route::Via {
                hops: r.attrs.nh.iter().filter_map(RouteHop::of).collect(),
                metric: core.rt_get_igp_metric(n, r),
            },
        })
    }

    // Tables

    /// The path to a router, for services which are resolved by it.
    pub(crate) fn put_path(
        &mut self,
        core: &mut Core,
        net: NetAddr,
        metric: u32,
        label: Option<u32>,
        hops: Vec<Hop>,
    ) {
        let attrs = self.tables.forward(core, hops);
        self.tables.put_path(core, net, attrs.map(|a| path_attributes(a, metric, label)));
    }
    /// What to do with packets which have a label of ours.
    pub(crate) fn put_entry(&mut self, core: &mut Core, label: u32, entry: Option<Entry>) {
        let attrs = entry.and_then(|e| self.tables.entry(core, e));
        self.tables.put_entry(core, label, attrs);
    }
}
