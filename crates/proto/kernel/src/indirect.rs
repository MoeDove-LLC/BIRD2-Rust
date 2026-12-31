//! Routes with `gateway indirect`: their next hops lead through `lo` to label routes of egress routers
//! (`bird_core::egress`). The kernel gets them as next hop objects (`bird_core::krt`), as `lo` is not
//! possible otherwise for IPv6 and slow for IPv4.

use crate::attrs::EA_KRT_SCOPE;
use bird_core::prelude::*;
use bird_core::sys::netlink::route::RTAX_MTU;
use bird_core::sys::netlink::{Family, Metric, Route};

/// Number of an object which does not exist yet
const NEW_OBJECT: u32 = 0;

/// Change a route with the attributes `a` when it leads to egress routers. [`create_object`] has to
/// be called before it is installed.
pub(crate) fn refer_to_object(core: &Core, mut r: Route, a: &Rta) -> Route {
    let leads_there = |nh: &Nexthop| core.egress_leads_to(nh);
    let Some(family) = r.family().filter(|_| a.is_reachable() && a.nh.iter().any(leads_there)) else {
        return r;
    };
    let has_others = !a.nh.iter().all(leads_there);
    if has_others && family == Family::Ip6 {
        // The kernel cannot mix them. All packets have a way without the others.
        let mut kept = a.nh.iter().map(leads_there);
        r.nexthops.retain(|_| kept.next().unwrap_or(false));
    }
    if a.eattrs.find(EA_KRT_SCOPE).is_none() {
        // The network is not on a link. The kernel chooses source addresses by that.
        r.scope = libc::RT_SCOPE_UNIVERSE;
    }
    // The kernel sees just the MTU of `lo`, and would drop larger packets without a word at the end.
    let place = r.metrics.partition_point(|(id, _)| *id < RTAX_MTU);
    if let Some(mtu) = core.egress_mtu().filter(|_| r.metrics.get(place).is_none_or(|m| m.0 != RTAX_MTU)) {
        r.metrics.insert(place, (RTAX_MTU, Metric::Num(mtu)));
    }
    if !has_others || family == Family::Ip6 {
        r.nh_id = Some(core.krt_find_object(family, &r.nexthops).unwrap_or(NEW_OBJECT));
        // Next hops have it, and objects have none.
        r.realm = 0;
    }
    r
}
/// The object is requested before the route when there is none.
pub(crate) fn create_object(core: &mut Core, r: &mut Route) {
    if let Some(family) = r.family().filter(|_| r.nh_id.is_some()) {
        // Without an object, the kernel refuses the route and it waits for the next scan.
        r.nh_id = Some(core.krt_object(family, &r.nexthops).unwrap_or(NEW_OBJECT));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::attrs::{metric_code, EA_KRT_REALM};
    use crate::convert::to_kernel;
    use bird_core::mpls::MplsKernel;
    use bird_testkit::Lab;

    #[test]
    fn routes_for_the_kernel() {
        let mut l = Lab::new(&[&bird_proto_indirect::INDIRECT, &bird_proto_static::STATIC]);
        l.iface_flags("lo", 1, IfFlags::ADMIN_UP | IfFlags::LINK_UP | IfFlags::LOOPBACK, &["192.0.2.1/32"]);
        l.iface("eth0", 2, &["10.0.0.1/24"]);
        l.configure(
            "mpls domain d; mpls table m; protocol indirect { mpls { table m; }; mtu 1600; }
             protocol static { ipv4; route 192.0.2.9/32 via 10.0.0.9; route 10.2.0.0/16 via \"lo\" mpls 77; }
             protocol static { ipv4; gateway indirect; route 10.1.0.0/16 recursive 192.0.2.9 mpls 300; }",
        );
        let attrs = |l: &Lab, net: &str| {
            let nets = &mut l.table("master4").fib.iter();
            (*nets.find(|n| n.addr.to_string() == net).unwrap().best().unwrap().attrs).clone()
        };
        let show = |l: &Lab, a: &Rta, n: NetAddr| {
            let r = refer_to_object(&l.core, to_kernel(&n, 254, 32, a, MplsKernel::default()).unwrap(), a);
            let hops: Vec<_> = r.nexthops.iter().map(|h| (h.ifindex, h.labels.clone())).collect();
            (r.nh_id, r.scope, r.realm, r.metrics.to_vec(), hops)
        };
        let (v4, v6) = (NetAddr::ip4(Ip4::new(10, 1, 0, 0), 16), NetAddr::ip6(Ip6::NONE, 0));
        let mtu = |v| vec![(RTAX_MTU, Metric::Num(v))];
        let (new, universe) = (Some(NEW_OBJECT), libc::RT_SCOPE_UNIVERSE);
        let mut a = attrs(&l, "10.1.0.0/16");
        a.eattrs.set_int(EA_KRT_REALM, 0, EaType::Int, 5);
        let label = a.nh[0].labels[0];
        let hop = (1, vec![label, 300]);
        for n in [&v4, &v6] {
            assert_eq!(show(&l, &a, n.clone()), (new, universe, 0, mtu(1600), vec![hop.clone()]));
        }
        // Attributes of the user are stronger.
        a.eattrs.set_int(EA_KRT_SCOPE, 0, EaType::Int, 200);
        a.eattrs.set_int(metric_code(RTAX_MTU), 0, EaType::Int, 1400);
        a.eattrs.set_int(metric_code(1), 0, EaType::Int, 7);
        let metrics = vec![(1, Metric::Num(7)), (RTAX_MTU, Metric::Num(1400))];
        assert_eq!(show(&l, &a, v4.clone()), (new, 200, 0, metrics, vec![hop.clone()]));

        // Only IPv4 can have other next hops beside those with labels for `lo`.
        let mut mixed = attrs(&l, "10.1.0.0/16");
        let other = attrs(&l, "192.0.2.9/32").nh[0].clone();
        mixed.nh = nexthops_of([mixed.nh[0].clone(), other]);
        let (id, scope, _, metrics, hops) = show(&l, &mixed, v4.clone());
        assert_eq!((id, scope, metrics, hops.len()), (None, universe, mtu(1600), 2));
        assert_eq!(show(&l, &mixed, v6), (new, universe, 0, mtu(1600), vec![hop]));

        // Others stay as they are, also one which goes to `lo` with a label.
        for (net, scope) in [("192.0.2.9/32", universe), ("10.2.0.0/16", libc::RT_SCOPE_LINK)] {
            let (id, got, _, metrics, hops) = show(&l, &attrs(&l, net), v4.clone());
            assert_eq!((id, got, metrics, hops.len()), (None, scope, vec![], 1), "{net}");
        }
    }
}
