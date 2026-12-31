//! Time for the records of a large area. Run it by
//! `cargo test --release -p bird-proto-ospf --lib bench -- --ignored --nocapture`

use super::records::*;
use super::*;
use std::time::Instant;

/// Mean time of one of them
fn time<T>(what: &str, count: u32, mut f: impl FnMut(u32) -> T) {
    let start = Instant::now();
    (0..count).for_each(|i| _ = f(i));
    println!("{what}: {:?}", start.elapsed() / count);
}

#[test]
#[ignore = "just measures"]
fn bench() {
    const SIDE: u32 = 40;
    let mut n = TestNet::v2(&format!("{ONE} }} protocol static reader {{ ipv4;"));
    let eth1 = n.iface(1, IfaceState::Ptp);
    n.neighbor(eth1, r(2), "10.1.1.2", 0);
    // Router 2 is the first one of a grid. All links have addresses of their own.
    let router_at = |x: u32, y: u32| r(2 + y * SIDE + x);
    let addr = |x: u32, y: u32, side: u32| Ip4(0x0b00_0000 | (y * SIDE + x) << 3 | side).to_string();
    let neighbors = |x: u32, y: u32| {
        let all = [(x + 1, y, 0), (x, y + 1, 1), (x.wrapping_sub(1), y, 2), (x, y.wrapping_sub(1), 3)];
        all.into_iter().filter(|(x, y, _)| *x < SIDE && *y < SIDE).collect::<Vec<_>>()
    };
    let places = || (0..SIDE).flat_map(|y| (0..SIDE).map(move |x| (x, y)));
    for (x, y) in places() {
        let rt = router_at(x, y);
        let mut links: Vec<_> = neighbors(x, y)
            .iter()
            .map(|(a, b, side)| ptp(router_at(*a, *b), &addr(x, y, *side), 10))
            .collect();
        links.extend((rt == r(2)).then(|| ptp(r(1), "10.1.1.2", 10)));
        n.rt_lsa(0, rt, 0, &links);
        opaque(&mut n, LsaType::RI_AREA, 0, rt, 0, info_body(&info()));
        opaque(&mut n, LsaType::EXT_PREFIX_AREA, 0, rt, 1, prefix_body(&prefix("192.0.2.2/32", rt & 0xffff)));
        for (a, b, side) in neighbors(x, y) {
            let (to, local) = (router_at(a, b), addr(x, y, side));
            opaque(&mut n, LsaType::TE_AREA, 0, rt, side, te_body(te_ptp(to, &local, "10.0.0.9", 5)));
            let sids = [label(None, 15000 + side)];
            opaque(&mut n, LsaType::EXT_LINK_AREA, 0, rt, side, ext_link(1, to, &local, &sids));
        }
    }
    n.converge();
    println!("{} routers, {} LSAs", SIDE * SIDE, n.proto().lsdb.len());
    let spf = |n: &mut TestNet| n.with(|p, core| p.rt_spf(core));
    time("calculation of routes", 50, |_| spf(&mut n));
    let start = Instant::now();
    let reader = n.lab.proto("reader").id;
    n.lab.run(|core| core.ls_subscribe(reader, &"o".into(), Rc::new(|_, _| {})));
    n.lab.settle();
    n.with(|p, core| p.ls_publish(core));
    println!("all records: {:?}", start.elapsed());
    n.lab.settle();
    let a = LsArea { proto: n.lab.proto("o").id, area: 0 };
    assert_eq!(n.lab.core.ls_area(a).unwrap().nodes().count(), (SIDE * SIDE + 1) as usize);
    time("calculation of routes with a reader", 50, |_| spf(&mut n));
    let (rt, to, local) = (router_at(5, 5), router_at(6, 5), addr(5, 5, 0));
    time("changed attribute of a link", 1000, |i| {
        opaque(&mut n, LsaType::TE_AREA, 0, rt, 0, te_body(te_ptp(to, &local, "10.0.0.9", i + 100)));
        n.with(|p, core| p.ls_publish(core));
    });
}
