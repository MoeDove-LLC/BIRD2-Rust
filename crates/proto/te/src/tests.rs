//! Tests with networks which are published to the real database.

mod bench;
mod commands;
mod fixed;
mod random;

use crate::*;
use bird_core::linkstate::*;
use bird_core::prelude::*;
use bird_testkit::{Lab, DUMMY};
use std::cell::RefCell;

static IGP: ProtoClass = DUMMY;

fn ip(text: &str) -> IpAddr {
    IpAddr::parse(text).unwrap()
}
/// Address of a router which does not depend on interfaces. Its last number is the router ID.
fn loopback(router: u32) -> IpAddr {
    Ip4(0xc000_0200 + router).into()
}

/// Any path which the rules allow.
fn demand<'a>(from: NodeIx, to: NodeIx, groups: &'a GroupRules, avoid: &'a Avoid) -> Demand<'a> {
    Demand {
        from,
        to,
        metric: Metric::Igp,
        bandwidth: None,
        priority: 0,
        groups,
        avoid,
        held: &|_| 0.0,
        max_hops: 255,
    }
}

/// A database with one area and a graph which follows it.
struct World {
    lab: Lab,
    area: LsArea,
    graph: Rc<RefCell<Graph>>,
    effects: Rc<RefCell<Vec<Effect>>>,
}

impl World {
    fn new() -> World {
        let mut lab = Lab::new(&[&IGP]);
        lab.core.libraries = &[COMMANDS];
        lab.configure("protocol dummy ospf1 { } protocol dummy sr1 { }");
        let area = LsArea { proto: lab.proto("ospf1").id, area: 0 };
        let (graph, effects) = (Rc::<RefCell<Graph>>::default(), Rc::<RefCell<Vec<Effect>>>::default());
        let (g, e, reader) = (graph.clone(), effects.clone(), lab.proto("sr1").id);
        let hook = move |core: &mut Core, c: &LsChanges| {
            e.borrow_mut().push(g.borrow_mut().update(core.ls_area(c.area), c));
        };
        lab.core.ls_subscribe(reader, &"ospf1".into(), Rc::new(hook));
        assert!(lab.core.ls_begin_area(area));
        World { lab, area, graph, effects }
    }
    /// Publish records together and return what they have changed.
    fn put(&mut self, nodes: impl IntoIterator<Item = LsNode>) -> Vec<Effect> {
        nodes.into_iter().for_each(|n| self.lab.core.ls_put(self.area, n.key, Some(Rc::new(n))));
        self.done()
    }
    fn remove(&mut self, key: LsKey) -> Vec<Effect> {
        self.lab.core.ls_put(self.area, key, None);
        self.done()
    }
    fn done(&mut self) -> Vec<Effect> {
        self.lab.core.ls_done(self.area);
        self.lab.settle();
        self.effects.take()
    }
    fn topology(&self) -> &LsTopology {
        self.lab.core.ls_area(self.area).unwrap()
    }
}
