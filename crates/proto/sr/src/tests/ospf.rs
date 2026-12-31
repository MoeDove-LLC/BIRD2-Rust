//! Three routers with the real OSPF and the real database of link states between them. The part of the daemon which
//! will connect the speaker to both is played here, as the head of the crate describes it.

use super::*;
use bird_core::attrs::{ea_code, EaCode};
use bird_core::iface::Iface;
use bird_core::prelude::{Core, ProtoClass, ProtoClassId, Rtd};
use bird_testkit::net::Net;
use bird_testkit::DUMMY;
use std::cell::RefCell;

static READER: ProtoClass = DUMMY;
/// `ospf_router_id`: the router which has announced a network of the area.
const OSPF_ROUTER_ID: EaCode = ea_code(ProtoClassId::Ospf, 3);

struct Node {
    lab: super::Lab,
    changes: Rc<RefCell<Vec<LsKey>>>,
    neighbors: Vec<(u32, IpAddr)>,
}

/// Node n of the network has the router ID and the loopback of router n + 1.
struct Network {
    net: Net,
    nodes: Vec<Node>,
}

impl Network {
    /// Routers in a row, each link of the given type. Their blocks begin at 16000, 17000 and 18000.
    fn new(ty: &str) -> Network {
        let mut net = Net::new(1);
        let ids: Vec<_> = (0..3).map(|_| net.node(&[&READER, &bird_proto_ospf::OSPF])).collect();
        ids.windows(2).for_each(|pair| _ = net.link(pair));
        let labels = [EgressLabel::Implicit, EgressLabel::Explicit, EgressLabel::Own];
        let nodes = ids.into_iter().map(|n| {
            net.configure(
                n,
                &format!(
                    "protocol dummy sr1 {{ }}
                    protocol ospf v2 ospf1 {{ ipv4 {{ import all; }}; area 0 {{
                        interface \"lo\" {{ stub; }}; interface \"l*\" {{ type {ty}; hello 1; wait 2; }}; }}; }}"
                ),
            );
            let global = blocks(&[(16000 + 1000 * n as u32, 1000)]);
            let own = OwnPrefix {
                net: loopback(n as u32 + 1),
                index: n as u32 + 1,
                egress_label: labels[n],
                anycast: false,
            };
            let options = crate::Options::new(router(n as u32 + 1), global, blocks(LOCAL));
            let lab = super::Lab::with(crate::Options { prefixes: vec![own], ..options });
            let changes = Rc::<RefCell<Vec<LsKey>>>::default();
            let (reader, heard) = (net.lab(n).proto("sr1").id, changes.clone());
            let hook = move |_: &mut Core, c: &LsChanges| heard.borrow_mut().extend(&c.nodes);
            net.lab_mut(n).run(|core| core.ls_subscribe(reader, &"ospf1".into(), Rc::new(hook)));
            Node { lab, changes, neighbors: vec![] }
        });
        let nodes = nodes.collect();
        Network { net, nodes }
    }

    /// Tell the speaker of a node what has changed, and do what it wants. Returns whether there was anything.
    fn exchange(&mut self, n: usize) -> bool {
        let daemon = self.net.lab(n);
        let Node { lab, changes, neighbors } = &mut self.nodes[n];
        let area = LsArea { proto: daemon.proto("ospf1").id, area: 0 };
        let Some(area) = daemon.core.ls_area(area) else { return false };
        for key in changes.take() {
            lab.speaker.set_record(key, area.node(key));
        }
        let place = |(i, address, _): (&Rc<Iface>, IpAddr, u32)| (i.index.get(), address);
        let present: Vec<_> = area.neighbors().map(place).collect();
        for (iface, address) in neighbors.iter().filter(|p| !present.contains(p)) {
            lab.speaker.set_neighbor(*iface, *address, None);
        }
        for (iface, address, id) in area.neighbors() {
            lab.speaker.set_neighbor(iface.index.get(), address, Some(id));
        }
        *neighbors = present;
        for r in 1..=3 {
            let route = daemon.table("master4").find_valid(&loopback(r)).and_then(|n| n.best());
            let route = route.filter(|r| r.attrs.dest == Rtd::Unicast).map(|r| {
                let hops = r.attrs.nh.iter().map(|h| RouteHop {
                    gateway: h.gw,
                    iface: h.iface.as_ref().map_or(0, |i| i.index.get()),
                    weight: h.weight,
                    onlink: h.onlink,
                });
                let hops: smallvec::SmallVec<[RouteHop; 1]> = hops.collect();
                let is_local = hops.iter().any(|h| h.gateway == IpAddr::NONE);
                if is_local {
                    Route::Local
                } else {
                    let origin = r.attrs.eattrs.find(OSPF_ROUTER_ID).map(|a| a.val.int());
                    Route::Via { hops, metric: r.attrs.igp_metric, origin }
                }
            });
            if let Some(Route::Via { origin, .. }) = &route {
                assert_eq!(*origin, Some(router(r)));
            }
            lab.speaker.set_route(&loopback(r), route.as_ref());
        }
        let actions = lab.settle();
        for a in &actions {
            let Action::Announce(announcement) = a else { continue };
            let reader = daemon.proto("sr1").id;
            let announcement = announcement.clone();
            self.net.lab_mut(n).run(|core| {
                let wish = announcement.map(|a| Rc::new(a.into_wish(|i| core.if_find_by_index(i))));
                core.ls_set_wish(reader, &"ospf1".into(), wish);
            });
            break;
        }
        !actions.is_empty()
    }
    /// Until nothing happens for ten seconds.
    fn converge(&mut self) {
        for _ in 0..20 {
            self.net.run(secs(10));
            let is_changed: Vec<_> = (0..3).map(|n| self.exchange(n)).collect();
            if !is_changed.contains(&true) {
                return;
            }
        }
        panic!("it never ends");
    }
    fn path(&self, from: usize, to: u32) -> Option<Vec<Hop>> {
        self.nodes[from].lab.path(&loopback(to)).map(<[Hop]>::to_vec)
    }
}

#[test]
fn real_ospf() {
    for ty in ["ptp", "broadcast"] {
        let mut network = Network::new(ty);
        network.converge();
        // Node n on link l
        let to = |net: &Net, n: usize, l: usize, label| {
            let iface = net.lab(n).core.ifaces.list.iter().find(|i| i.name == net.iface(l)).unwrap();
            let to =
                RouteHop { gateway: net.addr_on(n, l), iface: iface.index.get(), weight: 0, onlink: false };
            Some(vec![Hop { to, label }])
        };
        // Labels are in the block of the next router, and the last one before the end follows the flags.
        let (net, block) = (&network.net, |n: u32| 16000 + 1000 * n);
        assert_eq!(network.path(0, 3), to(net, 1, 0, Some(block(1) + 3)));
        assert_eq!(network.path(1, 3), to(net, 2, 1, Some(block(2) + 3)));
        assert_eq!(network.path(2, 2), to(net, 1, 1, Some(0)));
        assert_eq!(network.path(0, 2), to(net, 1, 0, Some(0)));
        assert_eq!(network.path(1, 1), to(net, 0, 0, None));
        assert_eq!(network.nodes[2].lab.entry(block(2) + 3), Some(&Entry::Local));

        // Everybody has heard of all SIDs, also of those of adjacencies.
        let area = LsArea { proto: net.lab(0).proto("ospf1").id, area: 0 };
        let area = net.lab(0).core.ls_area(area).unwrap();
        for (n, node) in network.nodes.iter().enumerate() {
            let record = area.node(LsKey::Router(router(n as u32 + 1))).unwrap();
            let heard: BTreeSet<_> =
                record.links.iter().flat_map(|l| &l.sids).map(|s| (s.neighbor, s.label)).collect();
            let sids = node.lab.speaker.adjacencies().filter_map(|(.., sid)| sid);
            assert_eq!(heard, sids.map(|s| (s.neighbor, s.label)).collect(), "{ty} {n}");
            assert_eq!(record.sr.as_ref().unwrap().global, blocks(&[(block(n as u32), 1000)]));
            assert_eq!(node.lab.speaker.sids().filter(|s| s.label.is_ok()).count(), 3);
        }

        // The link behind the middle fails, and there are no labels left for the last router.
        network.net.cut(1, true);
        network.converge();
        assert_eq!((network.path(0, 3), network.path(1, 3)), (None, None));
        assert_eq!(network.nodes[0].lab.unused(3, &loopback(3)), Some(Unused::Unreachable));
        network.net.cut(1, false);
        network.converge();
        assert_eq!(network.path(0, 3), to(&network.net, 1, 0, Some(block(1) + 3)));
    }
}
