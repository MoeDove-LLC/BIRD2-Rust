//! Translation of routes between routing tables and the kernel.

use crate::attrs::*;
use bird_core::mpls::MplsKernel;
use bird_core::prelude::*;
use bird_core::sys::netlink::route::{METRICS_MAX, RTAX_CC_ALGO, RTAX_FEATURES, RTAX_LOCK, RTAX_MTU};
use bird_core::sys::netlink::{Metric, NexthopObject, Route, RouteNexthop, RouteNexthops};
use smallvec::SmallVec;

/// Route to be installed with the given kernel metric (`nl_send_route`).
/// `None` for destinations unknown to the kernel. Its MPLS routes are only unicast, and `labels` is
/// what it can do with them.
pub(crate) fn to_kernel(n: &NetAddr, table: u32, metric: u32, a: &Rta, labels: MplsKernel) -> Option<Route> {
    let mut r = Route::new(n.clone(), table);
    r.priority = metric;
    r.ty = match a.dest {
        Rtd::Unicast => libc::RTN_UNICAST,
        _ if n.net_type() == NetType::Mpls => return None,
        Rtd::Blackhole => libc::RTN_BLACKHOLE,
        Rtd::Unreachable => libc::RTN_UNREACHABLE,
        Rtd::Prohibit => libc::RTN_PROHIBIT,
        Rtd::None => return None,
    };
    if a.dest == Rtd::Unicast {
        r.nexthops.reserve_exact(a.nh.len());
        for nh in &a.nh {
            r.nexthops.push(RouteNexthop {
                gw: nh.gw,
                ifindex: nh.iface.as_ref()?.index.get(),
                onlink: nh.onlink,
                weight: nh.weight,
                labels: nh.labels.to_vec(),
                ..Default::default()
            });
        }
    }
    // Default scope is LINK for device routes, UNIVERSE otherwise. The kernel
    // refuses gateways in routes with the former.
    let direct = a.dest == Rtd::Unicast && a.nh.iter().all(|nh| nh.gw.is_zero());
    let scope = if direct { libc::RT_SCOPE_LINK } else { libc::RT_SCOPE_UNIVERSE };
    r.scope = a.eattrs.get_int(EA_KRT_SCOPE, scope.into()) as u8;
    r.prefsrc = a.eattrs.find(EA_KRT_PREFSRC).map(|e| e.val.ip());
    r.realm = a.eattrs.get_int(EA_KRT_REALM, 0);
    for e in a.eattrs.range(EA_KRT_METRICS + 1, METRICS_MAX as u16 - 1) {
        let id = (e.id - EA_KRT_METRICS) as u8;
        r.metrics
            .push((id, if id == RTAX_CC_ALGO { Metric::Text(string(e)) } else { Metric::Num(e.val.int()) }));
    }
    if n.net_type() == NetType::Mpls {
        simplify(&mut r, labels);
    }
    Some(r)
}

/// Leave just what the kernel can do in a label route.
fn simplify(r: &mut Route, labels: MplsKernel) {
    // From the headers of the shortest packet of IPv4 to the largest value which it reports
    const MTUS: std::ops::RangeInclusive<u32> = 68..=65520;
    r.metrics
        .retain(|(id, v)| labels.mtu && *id == RTAX_MTU && matches!(v, Metric::Num(v) if MTUS.contains(v)));
    let hops = &mut r.nexthops;
    let has_weights = hops.iter().any(|h| h.weight != hops[0].weight);
    if has_weights && !labels.weights {
        let weights: Vec<u32> = hops.iter().map(|h| u32::from(h.weight) + 1).collect();
        let list = std::mem::take(hops).into_iter().zip(repetitions(&weights));
        *hops = list.flat_map(|(h, n)| std::iter::repeat_n(h, n as usize)).collect();
    }
    if !has_weights || !labels.weights {
        hops.iter_mut().for_each(|h| h.weight = 0);
    }
}

/// Largest number of next hops of a label route to which repeated ones are added
const MAX_REPEATED: u32 = 16;

/// How many times each next hop has to be there so that packets are divided by the weights as well as
/// possible.
fn repetitions(weights: &[u32]) -> SmallVec<[u32; 16]> {
    let (hops, sum) = (weights.len(), weights.iter().sum::<u32>());
    let mut best = SmallVec::from_elem(1, hops);
    let mut least = deviation(&best, weights);
    for total in hops as u32 + 1..=MAX_REPEATED {
        // Each next hop is used, and one more is always given to that which lacks most.
        let mut list: SmallVec<[u32; 16]> = SmallVec::from_elem(1, hops);
        for _ in hops as u32..total {
            let lack = |i: &usize| i64::from(weights[*i] * total) - i64::from(list[*i] * sum);
            let i = (0..hops).max_by_key(lack).unwrap_or(0);
            list[i] += 1;
        }
        let error = deviation(&list, weights);
        if error < least {
            (best, least) = (list, error);
        }
    }
    best
}
/// Part of packets which do not go where the weights want them
fn deviation(numbers: &[u32], weights: &[u32]) -> f64 {
    let sum = |list: &[u32]| f64::from(list.iter().sum::<u32>());
    let (all, all_weights) = (sum(numbers), sum(weights));
    let shares = numbers.iter().zip(weights).map(|(n, w)| (f64::from(*n) / all, f64::from(*w) / all_weights));
    shares.map(|(is, should)| (is - should).abs()).sum::<f64>() / 2.0
}

/// Text of an attribute, which may have a final zero.
fn string(e: &Eattr) -> String {
    let data = e.val.data();
    bird_core::lib::text::decode(data.strip_suffix(&[0]).unwrap_or(data)).into_owned()
}

/// Attributes for a route learned from the kernel (`nl_parse_route`). `None`
/// when it cannot be used, with a message when that is unexpected.
///
/// `gone` is for a route which was removed. Its next hops may be unusable or
/// unreachable already.
pub(crate) fn from_kernel(core: &mut Core, pid: ProtoId, r: &Route, gone: bool) -> Option<Rta> {
    let dest = match r.ty {
        libc::RTN_UNICAST => Rtd::Unicast,
        libc::RTN_BLACKHOLE => Rtd::Blackhole,
        libc::RTN_UNREACHABLE => Rtd::Unreachable,
        libc::RTN_PROHIBIT => Rtd::Prohibit,
        _ => return None,
    };
    let mut a = Rta::new(Rts::Inherit, Scope::Universe, dest);
    if dest == Rtd::Unicast {
        let (dest, hops) = match r.nh_id {
            Some(id) if r.nexthops.is_empty() => nexthops_of_object(core, id)?,
            _ => (dest, r.nexthops.clone()),
        };
        a.dest = dest;
        a.nh = import_nexthops(core, pid, &r.net, &hops, gone)?;
        if dest == Rtd::Unicast && a.nh.is_empty() {
            return None;
        }
    }
    let mut int = |id, ty, v: u32| a.eattrs.set_int(id, 0, ty, v);
    int(EA_KRT_SOURCE, EaType::Int, r.protocol.into());
    int(EA_KRT_METRIC, EaType::Int, r.priority);
    if r.scope != libc::RT_SCOPE_UNIVERSE {
        int(EA_KRT_SCOPE, EaType::Int, r.scope.into());
    }
    if r.realm != 0 {
        int(EA_KRT_REALM, EaType::Int, r.realm);
    }
    for (id, v) in &r.metrics {
        match v {
            Metric::Num(v) => {
                let bits = matches!(*id, RTAX_LOCK | RTAX_FEATURES);
                a.eattrs.set_int(metric_code(*id), 0, if bits { EaType::Bitfield } else { EaType::Int }, *v);
            }
            Metric::Text(s) => a.eattrs.set_data(metric_code(*id), 0, EaType::String, &c_string(s)),
        }
    }
    if let Some(ip) = r.prefsrc {
        a.eattrs.set_data(EA_KRT_PREFSRC, 0, EaType::IpAddress, &ip.octets());
    }
    Some(a)
}

/// Strings in attributes include the final zero.
fn c_string(s: &str) -> Vec<u8> {
    s.bytes().chain([0]).collect()
}

/// Next hops of an object which a route refers to.
fn nexthops_of_object(core: &mut Core, id: u32) -> Option<(Rtd, RouteNexthops)> {
    match core.krt_nexthop(id)? {
        NexthopObject::Blackhole => Some((Rtd::Blackhole, RouteNexthops::new())),
        NexthopObject::Single(nh) => Some((Rtd::Unicast, RouteNexthops::from_iter([nh]))),
        NexthopObject::Group(members) => {
            let mut list = RouteNexthops::new();
            for (id, weight) in members {
                // Groups cannot be nested. A group with a blackhole has no
                // other members.
                match core.krt_nexthop(id)? {
                    NexthopObject::Single(nh) => list.push(RouteNexthop { weight, ..nh }),
                    NexthopObject::Blackhole => return Some((Rtd::Blackhole, RouteNexthops::new())),
                    _ => return None,
                }
            }
            if let [nh] = &mut list[..] {
                nh.weight = 0;
            }
            Some((Rtd::Unicast, list))
        }
        NexthopObject::Other => None,
    }
}

/// Sorted next hops, without those which are not used by the kernel.
fn import_nexthops(
    core: &mut Core,
    pid: ProtoId,
    n: &NetAddr,
    hops: &[RouteNexthop],
    gone: bool,
) -> Option<Nexthops> {
    let multipath = hops.len() > 1;
    let mut list = Vec::with_capacity(hops.len());
    for h in hops.iter().filter(|h| !h.dead || gone) {
        let Some(iface) = core.if_find_by_index(h.ifindex) else {
            if gone {
                return None;
            }
            log_err!("KRT: Received route {n} with unknown ifindex {}", h.ifindex);
            return None;
        };
        // The kernel reports that an interface is down before it marks its next hops. The
        // others can be used meanwhile.
        if multipath && !gone && !iface.has(IfFlags::ADMIN_UP) {
            continue;
        }
        if !h.gw.is_zero() && !gone {
            // Silently skip strange 6to4 routes.
            if !multipath && is_compat(h.gw) {
                return None;
            }
            let flags = if h.onlink { NeighFlags::ONLINK } else { NeighFlags::empty() };
            let nbr = core.neigh_lookup(pid, h.gw, Some(&iface), flags);
            if nbr.is_none_or(|(scope, _)| scope == Scope::Host) {
                log_err!("KRT: Received route {n} with strange next-hop {}", h.gw);
                return None;
            }
        }
        if let Some(ty) = h.unknown_encap {
            if multipath {
                log_warn!("KRT: Received route {n} with unknown encapsulation method {ty}");
            }
            return None;
        }
        list.push(Nexthop {
            gw: h.gw,
            iface: Some(iface),
            onlink: h.onlink,
            weight: h.weight,
            labels: h.labels.iter().copied().collect(),
            ..Nexthop::default()
        });
    }
    Some(nexthops_of(list))
}

/// Address with an embedded IPv4 address, `::a.b.c.d`.
fn is_compat(a: IpAddr) -> bool {
    a.is_ip6() && a.to_ip6().in_net(Ip6::NONE, 96)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn iface(core: &mut Core, name: &str, index: u32) -> Rc<Iface> {
        core.if_update(IfaceUpdate {
            name: name.into(),
            index,
            flags: IfFlags::ADMIN_UP | IfFlags::MULTIACCESS,
            mtu: 1500,
            master_index: 0,
            lladdr: MacAddr::default(),
            attrs: None,
        })
    }
    fn ip(s: &str) -> IpAddr {
        IpAddr::parse(s).unwrap()
    }
    fn net() -> NetAddr {
        NetAddr::ip4(Ip4::new(10, 0, 0, 0), 8)
    }
    const USUAL: MplsKernel = MplsKernel {
        present: true,
        limit: 1000,
        weights: false,
        mtu: false,
        loopback: false,
        is_ready: true,
    };
    const ENHANCED: MplsKernel = MplsKernel { weights: true, mtu: true, ..USUAL };

    #[test]
    fn export() {
        let mut core = Core::new(vec![]);
        let eth0 = iface(&mut core, "eth0", 7);
        let mut a = Rta::new(Rts::Static, Scope::Universe, Rtd::Unicast);
        a.nh.push(Nexthop { iface: Some(eth0), weight: 3, ..Default::default() });
        let r = to_kernel(&net(), 1000, 32, &a, USUAL).unwrap();
        assert_eq!((r.ty, r.scope, r.table, r.priority), (1, libc::RT_SCOPE_LINK, 1000, 32));
        assert_eq!((r.nexthops[0].ifindex, r.nexthops[0].weight), (7, 3));

        a.nh[0].gw = ip("192.0.2.1");
        a.nh[0].labels = [100, 200].into_iter().collect();
        a.eattrs.set_int(EA_KRT_REALM, 0, EaType::Int, 5);
        a.eattrs.set_int(metric_code(2), 0, EaType::Int, 1400);
        a.eattrs.set_data(metric_code(RTAX_CC_ALGO), 0, EaType::String, b"bbr\0");
        a.eattrs.set_data(EA_KRT_PREFSRC, 0, EaType::IpAddress, &ip("192.0.2.9").octets());
        // Attributes of other protocols do not matter.
        a.eattrs.set_int(ea_code(ProtoClassId::L3vpn, 0), 0, EaType::Int, 1);
        a.eattrs.set_int(ea_code(ProtoClassId::Bgp, 2), 0, EaType::Int, 1);
        let r = to_kernel(&net(), 254, 0, &a, USUAL).unwrap();
        assert_eq!((r.scope, r.realm, r.prefsrc), (0, 5, Some(ip("192.0.2.9"))));
        assert_eq!(r.metrics[..], [(2, Metric::Num(1400)), (16, Metric::Text("bbr".into()))]);
        assert_eq!(r.nexthops[0].labels, [100, 200]);

        // One hop of several without a gateway
        a.nh.insert(0, Nexthop { gw: IpAddr::NONE, ..a.nh[0].clone() });
        assert_eq!(to_kernel(&net(), 254, 0, &a, USUAL).unwrap().scope, 0);
        a.eattrs.set_int(EA_KRT_SCOPE, 0, EaType::Int, 200);
        a.dest = Rtd::Prohibit;
        let r = to_kernel(&net(), 254, 0, &a, USUAL).unwrap();
        assert_eq!((r.ty, r.scope), (libc::RTN_PROHIBIT, 200));
        a.dest = Rtd::None;
        assert_eq!(to_kernel(&net(), 254, 0, &a, USUAL), None);

        // The kernel refuses labels with other destinations than a next hop.
        let label = NetAddr::Mpls { label: 100 };
        for dest in [Rtd::Blackhole, Rtd::Unreachable, Rtd::Prohibit] {
            a.dest = dest;
            assert!(
                to_kernel(&label, 254, 0, &a, USUAL).is_none()
                    && to_kernel(&net(), 254, 0, &a, USUAL).is_some()
            );
        }
        a.dest = Rtd::Unicast;
        assert!(to_kernel(&label, 254, 0, &a, USUAL).is_some());
    }

    #[test]
    fn import_of_attributes_reverses_export() {
        let mut core = Core::new(vec![]);
        let mut r = Route::new(net(), 254);
        r.ty = libc::RTN_UNREACHABLE;
        (r.protocol, r.priority, r.scope, r.realm) = (libc::RTPROT_STATIC, 100, 253, 6);
        r.prefsrc = Some(ip("192.0.2.9"));
        r.metrics = vec![(1, Metric::Num(4)), (2, Metric::Num(1400)), (16, Metric::Text("cubic".into()))].into();
        let a = from_kernel(&mut core, ProtoId::NONE, &r, false).unwrap();
        assert_eq!((a.source, a.dest), (Rts::Inherit, Rtd::Unreachable));
        assert_eq!(a.eattrs.get_int(EA_KRT_SOURCE, 0), 4);
        assert_eq!(a.eattrs.get_int(EA_KRT_METRIC, 0), 100);
        assert_eq!(a.eattrs.find(metric_code(1)).unwrap().ty, EaType::Bitfield);
        r.protocol = 12;
        assert_eq!(to_kernel(&net(), 254, 100, &a, USUAL), Some(r.clone()));
        r.ty = libc::RTN_THROW;
        assert_eq!(from_kernel(&mut core, ProtoId::NONE, &r, false), None);
    }

    /// What the usual module refuses is not sent to it.
    #[test]
    fn label_routes() {
        let mut core = Core::new(vec![]);
        let eth0 = iface(&mut core, "eth0", 7);
        let mut a = Rta::new(Rts::Static, Scope::Universe, Rtd::Unicast);
        let mut route = |weights: &[u8], mtu: u32, k| {
            let hop = |(i, w): (usize, &u8)| {
                let gw = IpAddr::from(Ip4::new(192, 0, 2, i as u8 + 1));
                Nexthop { gw, iface: Some(eth0.clone()), weight: *w, ..Nexthop::default() }
            };
            a.nh = weights.iter().enumerate().map(hop).collect();
            a.eattrs.set_int(metric_code(RTAX_MTU), 0, EaType::Int, mtu);
            a.eattrs.set_int(metric_code(3), 0, EaType::Int, 5);
            let r = to_kernel(&NetAddr::Mpls { label: 100 }, 254, 0, &a, k).unwrap();
            // The kernel shows it as it is, so a scan finds no difference.
            let shown = r.clone().as_reported();
            assert!(r.same_dest(&shown) && r.same_attrs(&shown), "{r:?}");
            let hops: Vec<_> =
                r.nexthops.iter().map(|h| (h.gw.octets().last().copied().unwrap(), h.weight)).collect();
            (hops, r.metrics.to_vec())
        };
        let mtu = |v| vec![(RTAX_MTU, Metric::Num(v))];
        assert_eq!(route(&[0, 2], 1400, USUAL), (vec![(1, 0), (2, 0), (2, 0), (2, 0)], vec![]));
        assert_eq!(route(&[0, 2], 1400, ENHANCED), (vec![(1, 0), (2, 2)], mtu(1400)));
        // Equal weights are none.
        for k in [USUAL, ENHANCED] {
            assert_eq!(route(&[4, 4], 67, k), (vec![(1, 0), (2, 0)], vec![]));
            assert_eq!(route(&[4], 65521, k), (vec![(1, 0)], vec![]));
        }
        assert_eq!((route(&[1], 68, ENHANCED).1, route(&[1], 65520, ENHANCED).1), (mtu(68), mtu(65520)));
    }

    #[test]
    fn weights_as_repetitions() {
        let list = |w: &[u32]| repetitions(w).to_vec();
        assert_eq!((list(&[1, 3]), list(&[30, 10]), list(&[256, 1])), (vec![1, 3], vec![3, 1], vec![15, 1]));
        assert_eq!((list(&[10, 20, 30]), list(&[7, 7])), (vec![1, 2, 3], vec![1, 1]));
        assert_eq!(list(&[1; 300]).len(), 300);
        assert_eq!(list(&[1, 2].repeat(8)), [1; 16]);
        // Nothing else would be better.
        for w in [
            &[3, 200][..],
            &[5, 11, 17],
            &[1, 17, 133],
            &[33, 34, 35],
            &[23, 20, 141, 2],
            &[80, 142, 207, 7, 2],
            &[9, 2, 15, 1, 2, 50],
        ] {
            let best = all_repetitions(w.len(), MAX_REPEATED).map(|n| deviation(&n, w)).fold(1.0, f64::min);
            let ours = list(w);
            assert!(ours.iter().sum::<u32>() <= MAX_REPEATED, "{w:?} {ours:?}");
            assert!(deviation(&ours, w) < best + 1e-9, "{w:?} {ours:?} {best}");
        }
    }
    /// All lists of `len` positive numbers with at most the given sum
    fn all_repetitions(len: usize, sum: u32) -> Box<dyn Iterator<Item = Vec<u32>>> {
        if len == 0 {
            return Box::new(std::iter::once(vec![]));
        }
        let with = move |n| all_repetitions(len - 1, sum - n).map(move |rest| [vec![n], rest].concat());
        Box::new((1..=(sum + 1).saturating_sub(len as u32)).flat_map(with))
    }
}
