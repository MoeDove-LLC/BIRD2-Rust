//! Formats of opaque LSAs, records made of them, and our own LSAs.

mod bench;
mod formats;
mod own;
mod records;

use super::sr::*;
use super::te::TeLink;
use super::*;
use crate::body::*;
use crate::iface::{IfaceId, IfaceState};
use crate::testnet::*;
use bird_core::linkstate::*;

/// Octets of a text such as `0002 0004 01` with comments behind `#`.
fn octets(text: &str) -> Vec<u8> {
    let digits: String = text.lines().map(|l| l.split('#').next().unwrap_or_default()).collect();
    let digits: Vec<u8> = digits.chars().filter_map(|c| c.to_digit(16)).map(|d| d as u8).collect();
    assert_eq!(digits.len() % 2, 0, "{text}");
    digits.chunks(2).map(|d| d[0] << 4 | d[1]).collect()
}
fn ip4(text: &str) -> u32 {
    ip(text).to_ip4().0
}

/// Router 1 with some items of configuration and a protocol which reads its link states.
fn router(items: &str) -> TestNet {
    let mut n = TestNet::v2(&format!("{items} }} protocol static reader {{ ipv4;"));
    let reader = n.lab.proto("reader").id;
    n.lab.run(|core| core.ls_subscribe(reader, &"o".into(), Rc::new(|_, _| {})));
    n.lab.settle();
    n
}
fn set_wish(n: &mut TestNet, wish: Option<SrWish>) {
    let reader = n.lab.proto("reader").id;
    n.lab.run(|core| core.ls_set_wish(reader, &"o".into(), wish.map(Rc::new)));
    n.lab.settle();
}
/// Changes which do not need a calculation of routes are published.
fn publish(n: &mut TestNet) {
    bird_testkit::Lab::skip_time(DELAY * 2);
    n.lab.wait(Btime::millis(1));
}
/// Everything that is published, after changes had time to be noticed.
fn records(n: &mut TestNet, area: u32) -> Vec<Rc<LsNode>> {
    publish(n);
    let a = LsArea { proto: n.lab.proto("o").id, area };
    n.lab.core.ls_area(a).into_iter().flat_map(LsTopology::nodes).cloned().collect()
}
fn record(n: &mut TestNet, area: u32, key: LsKey) -> Option<Rc<LsNode>> {
    records(n, area).into_iter().find(|n| n.key == key)
}
/// The same records as if somebody had begun to read just now.
fn check(n: &mut TestNet) {
    publish(n);
    let all = |n: &TestNet| -> Vec<_> {
        n.lab.core.ls_areas().flat_map(|(a, t)| t.nodes().map(move |x| (a.area, x.clone()))).collect()
    };
    let old = all(n);
    n.with(|p, core| {
        for oa in p.area_list.clone() {
            core.ls_remove_area(p.ls_area(oa));
        }
        let (own, timer) = (std::mem::take(&mut p.ls.own), p.ls.timer);
        p.ls = LinkStates { own, timer, ..LinkStates::new() };
        p.ls_review(core);
        p.ls_publish(core);
    });
    n.lab.settle();
    assert_eq!(old, all(n));
}

/// Opaque LSA of another router
fn opaque(n: &mut TestNet, ty: LsaType, domain: u32, rt: u32, id: u32, body: Vec<u8>) -> LsaId {
    n.lsa(LsaKey { domain, ty, id: (ty.opaque_type() as u32) << 24 | id, rt }, OPT_E, body)
}
/// Router information with the algorithm 0 and 8000 labels from 16000
fn info() -> SrCaps {
    SrCaps {
        algorithms: [0].into_iter().collect(),
        global: LabelBlocks::new([LabelBlock { start: 16000, length: 8000 }]),
        ..SrCaps::default()
    }
}
fn info_body(c: &SrCaps) -> Vec<u8> {
    router_info(c).concat()
}
fn index(i: u32) -> PrefixSid {
    PrefixSid { algorithm: 0, flags: SidFlags::empty(), sid: SidValue::Index(i), count: 1 }
}
fn prefix(text: &str, i: u32) -> ExtPrefix {
    let sids = [(false, index(i))].into_iter().collect();
    ExtPrefix { net: net(text), range: None, flags: PrefixFlags::empty(), sids }
}

/// Numbers which are the same in every run
struct Random(u64);
impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1_442_695_040_888_963_407);
        (self.0 >> 33) as usize % n
    }
    fn pick<T: Copy>(&mut self, list: &[T]) -> T {
        list[self.below(list.len())]
    }
}
