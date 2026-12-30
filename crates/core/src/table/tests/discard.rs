//! Discard routes, such as those of OSPF for address ranges.

use super::model::pipe;
use super::*;

/// They get to other tables and to the kernel, but no other protocol announces them.
#[test]
fn discard_routes_are_for_forwarding() {
    static KERNEL: ProtoClass = ProtoClass { name: "Kernel", id: ProtoClassId::Kernel, ..DUMMY };
    let mut w = World::new();
    let [t1, t2] = ["t1", "t2"].map(|name| w.table(name, NetType::Ip4, |_| {}));
    let (a, n) = (w.source(t1, "a"), net(1));
    pipe(&mut w, "pipe", t1, t2);
    let modes = [RaMode::Optimal, RaMode::Accepted, RaMode::Any];
    let listeners = [t1, t2].map(|t| modes.map(|mode| w.listener(t, mode)));
    let (p, record) = w.proto(&KERNEL, "kernel");
    let kernel = Listener { ch: add_channel(&mut w.core, p, t2, RaMode::Optimal), record };
    w.start_export(&kernel);
    w.finish_feed(&kernel);

    let (from, src) = (a, w.src(a, 0));
    let set = |w: &mut World, a: Option<Rta>| {
        w.core.rte_update(from, &n, a.map(|a| Rte::new(a, &src)), &src);
        w.core.run_deferred();
        let known = |l: &Listener| l.record.borrow().known.len();
        (known(&kernel), listeners.iter().flatten().map(known).sum::<usize>())
    };
    assert_eq!(set(&mut w, Some(Rta::new_discard(Rts::OspfIa))), (1, 0));
    // Other unreachable routes and those with this scope are exported as always.
    assert_eq!(set(&mut w, Some(Rta::new(Rts::Static, Scope::Universe, Rtd::Unreachable))), (1, 6));
    assert_eq!(set(&mut w, Some(Rta { scope: Scope::Host, ..route(1, 1) })), (1, 6));
    assert_eq!(set(&mut w, Some(Rta::new_discard(Rts::OspfIa))), (1, 0));
    assert_eq!(set(&mut w, None), (0, 0));
}
