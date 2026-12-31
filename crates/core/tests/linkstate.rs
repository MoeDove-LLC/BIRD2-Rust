//! The database of link states, with an IGP which publishes a chain of routers and with protocols
//! which read it.

use bird_core::linkstate::*;
use bird_core::prelude::*;
use bird_testkit::{Lab, DUMMY};
use std::cell::RefCell;

thread_local! {
    static EVENTS: RefCell<Vec<String>> = const { RefCell::new(vec![]) };
}
fn note(text: String) {
    EVENTS.with_borrow_mut(|e| e.push(text));
}
/// What protocols have heard since the last call.
fn events() -> Vec<String> {
    EVENTS.take()
}

static IGP: ProtoClass = ProtoClass {
    name: "IGP",
    template: "igp",
    start_keywords: &["igp"],
    parse_start: |_, cf, _| {
        cf.spec = Box::new(0u32);
        Ok(())
    },
    parse_item: |p, cf| {
        let is_known = p.eat_kw("limit")?;
        if is_known {
            *cf.spec_mut::<u32>() = p.expr()?;
        }
        Ok(is_known)
    },
    init: |_, id, cf| Box::new(Igp { id, routers: *cf.spec::<u32>() }),
    ..DUMMY
};
static READER: ProtoClass = ProtoClass {
    name: "Reader",
    template: "reader",
    start_keywords: &["reader"],
    init: |_, id, _| Box::new(Reader { id }),
    ..DUMMY
};

struct Igp {
    id: ProtoId,
    routers: u32,
}
impl Igp {
    /// As an IGP should do it: everything when somebody begins to read.
    fn publish(&mut self, core: &mut Core) {
        let is_wanted = core.ls_is_wanted(self.id);
        let index = core.ls_wish(self.id).map(|w| w.prefixes.len());
        note(format!("igp: wanted {is_wanted}, prefixes {index:?}"));
        let area = LsArea { proto: self.id, area: 0 };
        if core.ls_begin_area(area) {
            (1..=self.routers).for_each(|r| put(core, self.id, node(r, 10)));
            core.ls_done(area);
        }
    }
}
impl Proto for Igp {
    proto_common!();
    fn start(&mut self, core: &mut Core) -> PState {
        core.ls_watch_wishes(self.id, proto_hook(self.id, Igp::publish));
        self.publish(core);
        PState::Up
    }
    fn reconfigure(&mut self, _: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        *new.spec::<u32>() == self.routers
    }
}

struct Reader {
    id: ProtoId,
}
impl Proto for Reader {
    proto_common!();
    fn start(&mut self, core: &mut Core) -> PState {
        let id = self.id;
        let hook = move |core: &mut Core, c: &LsChanges| {
            // No hook of the instance is running.
            core.with_proto::<Reader, _>(id, |_, _| {});
            let name = |k: &LsKey| match k {
                LsKey::Router(r) => r.to_string(),
                LsKey::Network { dr, id } => format!("{dr}-{id}"),
            };
            let metric = |k: &LsKey| {
                let node = core.ls_area(c.area)?.node(*k)?;
                Some(node.links.first().map_or(0, |l| l.metric))
            };
            let text =
                |k: &LsKey| format!("{}:{}", name(k), metric(k).map_or("gone".into(), |m| m.to_string()));
            let nodes: Vec<_> = c.nodes.iter().map(text).collect();
            let neighbors = if c.neighbors { " and neighbors" } else { "" };
            note(format!("reader: {}{neighbors}", nodes.join(" ")));
        };
        core.ls_subscribe(self.id, &"igp1".into(), Rc::new(hook));
        PState::Up
    }
    fn reconfigure(&mut self, _: &mut Core, _: &Rc<ProtoConfig>) -> bool {
        true
    }
}
/// Router with a link to the next one.
fn node(router: u32, metric: u32) -> LsNode {
    let link = LsLink::new(LsKey::Router(router + 1), metric);
    LsNode { links: vec![link], ..LsNode::new(LsKey::Router(router)) }
}
fn put(core: &mut Core, igp: ProtoId, node: LsNode) {
    core.ls_put(LsArea { proto: igp, area: 0 }, node.key, Some(Rc::new(node)));
}
fn area(l: &Lab) -> LsArea {
    LsArea { proto: l.proto("igp1").id, area: 0 }
}
fn lab(text: &str) -> Lab {
    let mut l = Lab::new(&[&IGP, &READER]);
    l.configure(text);
    l
}

/// Whoever starts first, a reader hears about everything.
#[test]
fn published_while_somebody_reads() {
    let mut l = lab("protocol igp igp1 { limit 2; } protocol reader r1 { disabled; }");
    assert_eq!(events(), ["igp: wanted false, prefixes None"]);
    let a = area(&l);
    l.run(|core| {
        assert!(!core.ls_begin_area(a));
        put(core, a.proto, node(1, 10));
    });
    assert_eq!(l.core.ls_areas().count(), 0, "nothing is stored without a reader");

    l.command("enable r1");
    assert_eq!(events(), ["igp: wanted true, prefixes None", "reader: 1:10 2:10"]);
    // The last reader leaves, and the memory is free.
    l.command("disable r1");
    assert_eq!(events(), ["igp: wanted false, prefixes None"]);
    assert_eq!(l.core.ls_areas().count(), 0);
    l.command("enable r1");
    assert_eq!(events(), ["igp: wanted true, prefixes None", "reader: 1:10 2:10"]);

    let mut l = lab("protocol reader r1 { } protocol igp igp1 { limit 1; }");
    assert_eq!(events(), ["igp: wanted true, prefixes None", "reader: 1:10"]);
    l.configure("protocol reader r1 { } protocol igp igp1 { limit 1; } protocol igp igp2 { limit 1; }");
    assert_eq!(events(), ["igp: wanted false, prefixes None"], "nobody reads the other one");
    l.command("disable r1");
    assert_eq!(events(), ["igp: wanted false, prefixes None"], "the other one is not concerned");
}

/// A later reader is told about everything, the first one about nothing.
#[test]
fn second_reader() {
    let mut l = lab("protocol igp igp1 { limit 1; } protocol reader r1 { }");
    events();
    l.configure("protocol igp igp1 { limit 1; } protocol reader r1 { } protocol reader r2 { }");
    assert_eq!(events(), ["reader: 1:10 and neighbors"]);
    let a = area(&l);
    l.run(|core| {
        put(core, a.proto, node(1, 5));
        core.ls_done(a);
    });
    l.settle();
    assert_eq!(events(), ["reader: 1:5", "reader: 1:5"]);
    l.command("disable r1");
    assert_eq!(l.core.ls_areas().count(), 1);
    assert_eq!(events().len(), 1);
}

#[test]
fn changes() {
    let mut l = lab("protocol igp igp1 { limit 3; } protocol reader r1 { }");
    events();
    let a = area(&l);
    l.run(|core| {
        put(core, a.proto, node(1, 10));
        core.ls_done(a);
    });
    l.settle();
    assert!(events().is_empty(), "the same record");
    l.run(|core| {
        put(core, a.proto, node(2, 1));
        put(core, a.proto, node(2, 2));
        core.ls_put(a, LsKey::Router(3), None);
        core.ls_put(a, LsKey::Router(4), None);
        put(core, a.proto, LsNode::new(LsKey::Network { dr: 1, id: 7 }));
    });
    l.settle();
    assert!(events().is_empty(), "the IGP has not finished");
    l.run(|core| core.ls_done(a));
    l.settle();
    assert_eq!(events(), ["reader: 2:2 3:gone 1-7:0"]);
    let keys: Vec<_> = l.core.ls_area(a).unwrap().nodes().map(|n| n.key).collect();
    assert_eq!(keys, [LsKey::Router(1), LsKey::Router(2), LsKey::Network { dr: 1, id: 7 }]);
    l.run(|core| core.ls_done(a));
    l.settle();
    assert!(events().is_empty());

    l.run(|core| {
        core.ls_put(a, LsKey::Router(1), None);
        core.ls_remove_area(a);
        core.ls_remove_area(a);
    });
    l.settle();
    assert_eq!(events(), ["reader: 1:gone 2:gone 1-7:gone and neighbors"]);

    // A single change is no whole area, so the IGP still knows that it has to publish it.
    let i = l.iface("eth0", 1, &["10.0.0.1/24"]);
    l.run(|core| {
        put(core, a.proto, node(1, 10));
        core.ls_put_neighbor(a, &i, IpAddr::parse("10.0.0.2").unwrap(), Some(2));
        core.ls_done(a);
        assert!(core.ls_area(a).is_none());
        assert_eq!([core.ls_begin_area(a), core.ls_begin_area(a)], [true, false]);
        assert_eq!(core.ls_area(a).unwrap().nodes().count(), 0);
    });
}

/// A new instance has another identifier but the same name.
#[test]
fn restart_of_the_igp() {
    let mut l = lab("protocol igp igp1 { limit 1; } protocol reader r1 { }");
    let old = area(&l);
    events();
    l.configure("protocol igp igp1 { limit 2; } protocol reader r1 { }");
    assert_ne!(area(&l), old);
    assert_eq!(
        events(),
        ["reader: 1:gone and neighbors", "igp: wanted true, prefixes None", "reader: 1:10 2:10"]
    );
    l.command("restart igp1");
    assert_eq!(
        events(),
        ["reader: 1:gone 2:gone and neighbors", "igp: wanted true, prefixes None", "reader: 1:10 2:10"]
    );
    l.configure("protocol reader r1 { }");
    assert_eq!(events(), ["reader: 1:gone 2:gone and neighbors"]);
    assert_eq!(l.core.ls_areas().count(), 0);
}

#[test]
fn neighbors() {
    let mut l = lab("protocol igp igp1 { limit 1; } protocol reader r1 { }");
    events();
    let (e0, e1) = (l.iface("eth0", 1, &["10.0.0.1/24"]), l.iface("eth1", 2, &["10.0.1.1/24"]));
    let (a, addr) = (area(&l), IpAddr::parse("fe80::2").unwrap());
    let other = LsArea { area: 1, ..a };
    l.run(|core| assert!(core.ls_begin_area(other)));
    let mut set = |a, i: &Rc<Iface>, router| {
        l.run(|core| {
            core.ls_put_neighbor(a, i, addr, router);
            core.ls_done(a);
        });
        l.settle();
        let known = [&e0, &e1].map(|i| l.core.ls_neighbor("igp1", i, addr));
        (known, events().len())
    };
    assert_eq!(set(a, &e0, None), ([None, None], 0));
    assert_eq!(set(a, &e0, Some(2)), ([Some(2), None], 1));
    assert_eq!(set(a, &e0, Some(2)), ([Some(2), None], 0));
    assert_eq!(set(a, &e1, Some(3)), ([Some(2), Some(3)], 1));
    // The same neighbor in two areas
    assert_eq!(set(other, &e1, Some(3)), ([Some(2), Some(3)], 1));
    assert_eq!(set(a, &e1, None), ([Some(2), Some(3)], 1));
    assert_eq!(set(other, &e1, None), ([Some(2), None], 1));
    assert_eq!(l.core.ls_neighbor("igp2", &e0, addr), None);
    let all: Vec<_> = l.core.ls_area(a).unwrap().neighbors().map(|(i, x, r)| (&*i.name, x, r)).collect();
    assert_eq!(all, [("eth0", addr, 2)]);
}

fn wish(prefixes: usize) -> Option<Rc<SrWish>> {
    let net = NetAddr::host(IpAddr::parse("192.0.2.1").unwrap());
    let prefix = LsPrefix { net, flags: PrefixFlags::NODE, sids: Default::default() };
    Some(Rc::new(SrWish { prefixes: vec![prefix; prefixes], ..SrWish::default() }))
}

#[test]
fn wishes() {
    let mut l = lab("protocol igp igp1 { limit 1; } protocol reader r1 { } protocol reader r2 { }");
    events();
    let (r1, r2, igp): (_, _, Rc<str>) = (l.proto("r1").id, l.proto("r2").id, "igp1".into());
    let mut set = |pid, w: Option<Rc<SrWish>>| {
        l.run(|core| core.ls_set_wish(pid, &igp, w));
        l.settle();
        events()
    };
    assert!(set(r1, None).is_empty());
    assert_eq!(set(r1, wish(1)), ["igp: wanted true, prefixes Some(1)"]);
    assert_eq!(set(r1, wish(2)), ["igp: wanted true, prefixes Some(2)"]);
    assert_eq!(set(r2, wish(3)), ["igp: wanted true, prefixes Some(2)"], "the first one wins");
    // A new instance of the IGP finds them, and they end with those who have them.
    l.command("restart igp1");
    let of_igp: Vec<_> = events().into_iter().filter(|e| e.starts_with("igp")).collect();
    assert_eq!(of_igp, ["igp: wanted true, prefixes Some(2)"]);
    l.command("disable r1");
    assert_eq!(events(), ["igp: wanted true, prefixes Some(3)"]);
    l.command("disable r2");
    assert_eq!(events(), ["igp: wanted false, prefixes None"]);
}

#[test]
fn states_of_interfaces() {
    let mut l = lab("protocol igp igp1 { limit 1; } protocol reader ldp { } protocol reader rsvp { }");
    events();
    let (ldp, rsvp) = (l.proto("ldp").id, l.proto("rsvp").id);
    let (e0, e1) = (l.iface("eth0", 1, &["10.0.0.1/24"]), l.iface("eth1", 2, &["10.0.1.1/24"]));
    let users = Rc::strong_count(&e0);
    let ready = IfaceState { ldp_ready: true, bandwidth: None };
    let of_rsvp = |free: f32| {
        let bandwidth = Bandwidth { maximum: 1e9, reservable: 1e9, unreserved: [free; 8] };
        IfaceState { ldp_ready: false, bandwidth: Some(bandwidth) }
    };
    let mut set = |pid, i: &Rc<Iface>, s: IfaceState| {
        l.run(|core| core.ls_set_iface(pid, i, s));
        l.settle();
        (l.core.ls_iface(i), events().len())
    };
    assert_eq!(set(ldp, &e0, IfaceState::default()), (IfaceState::default(), 0));
    assert_eq!(set(ldp, &e0, ready), (ready, 1));
    assert_eq!(set(ldp, &e0, ready), (ready, 0));
    let both = |free| IfaceState { ldp_ready: true, ..of_rsvp(free) };
    assert_eq!(set(rsvp, &e0, of_rsvp(5.0)), (both(5.0), 1));
    assert_eq!(set(rsvp, &e0, of_rsvp(4.0)), (both(4.0), 1));
    assert_eq!(set(rsvp, &e1, of_rsvp(3.0)), (of_rsvp(3.0), 1));
    l.command("disable ldp");
    assert_eq!(l.core.ls_iface(&e0), of_rsvp(4.0));
    assert_eq!(events(), ["igp: wanted true, prefixes None"], "one call for both changes");
    l.command("disable rsvp");
    assert_eq!([&e0, &e1].map(|i| l.core.ls_iface(i)), [IfaceState::default(); 2]);
    assert_eq!(Rc::strong_count(&e0), users, "nothing is kept for the interface");
}
