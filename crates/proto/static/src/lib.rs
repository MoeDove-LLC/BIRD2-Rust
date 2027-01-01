//! Protocol `static`: routes given by the configuration (`proto/static`).
//!
//! A unicast route is announced with those of its next hops which are active: the
//! neighbor is reachable, its link is up (unless `check link` is off) and its BFD
//! session is up (with the option `bfd`). When something of that changes, the
//! route is marked as dirty and announced or withdrawn from an event. Routes with
//! another destination are announced all the time.
//!
//! During a reconfiguration, the lists of routes are compared and just differences
//! are announced.

mod config;

use bird_core::bfd::{BfdOptions, BfdRequest, BfdRequestId, BfdState, BfdStatus};
use bird_core::hostcache::{rta_apply_hostentry, Vias};
use bird_core::mpls::LabelPolicy;
use bird_core::prelude::*;
use config::{Dest, Hop, Recursive, StaticConfig, StaticRoute};
use smallvec::SmallVec;
use std::cmp::Ordering;
use std::fmt::Write;

/// Class to be registered in the core.
pub static STATIC: ProtoClass = ProtoClass {
    name: "Static",
    template: "static",
    id: ProtoClassId::Static,
    preference: DEF_PREF_STATIC,
    channel_mask: &NetType::ALL,
    start_keywords: &["static"],
    attrs: &[],
    parse_start: |_, cf, _| {
        cf.spec = Box::new(StaticConfig::new());
        Ok(())
    },
    parse_item: config::parse_item,
    postconfig: config::postconfig,
    init: |core, pid, cf| Box::new(Static::new(core, pid, cf)),
    rte: RteHooks {
        better: Some(|_, _, new, old| igp_metric(new) < igp_metric(old)),
        mergable: Some(|_, a, b| igp_metric(a) == igp_metric(b)),
        route_info: Some(route_info),
        ..RteHooks::EMPTY
    },
    commands: &[CliCommand {
        path: "show static",
        args: "[<name>]",
        help: "Show details of static protocol",
        parse: |p| {
            let name = p.opt_proto_name()?;
            Ok(Box::new(move |core, cli| {
                core.proto_walk_cmd(cli, name.as_deref(), ProtoClassId::Static, |core, pid| {
                    if let Some(p) = core.proto_ref::<Static>(pid) {
                        p.show(cli);
                    }
                });
            }))
        },
    }],
    parse_global: None,
    with_copy: None,
};

fn igp_metric(r: &Rte) -> u32 {
    r.attrs.eattrs.get_int(EA_GEN_IGP_METRIC, IGP_METRIC_UNKNOWN)
}
fn route_info(_: &Core, r: &Rte, out: &mut String) {
    let _ = match r.attrs.eattrs.find(EA_GEN_IGP_METRIC) {
        Some(e) => write!(out, " ({}/{})", r.attrs.pref, e.val.int()),
        None => write!(out, " ({})", r.attrs.pref),
    };
}

/// `SRS_*`
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
enum State {
    /// Not announced.
    #[default]
    Down,
    /// The table knows the current version.
    Clean,
    /// Something has changed since the last announcement.
    Dirty,
    /// Only policy is being re-evaluated after a next hop change.
    Recheck,
}

/// State of a route, at the same position as the route in the configuration.
#[derive(Default)]
struct RouteState {
    state: State,
    hops: SmallVec<[HopState; 1]>,
}
#[derive(Default)]
struct HopState {
    neigh: Option<Rc<Neighbor>>,
    active: bool,
    bfd: Option<BfdRequestId>,
}

impl RouteState {
    fn is_same_active(&self, o: &RouteState) -> bool {
        self.hops.iter().map(|h| h.active).eq(o.hops.iter().map(|h| h.active))
    }
}

/// Position of a next hop: indices of the route and of the hop. There is one for every
/// next hop of a route, so it is small.
type Place = (u32, u32);

/// Other protocols process that many announced routes before the next ones.
const TOGETHER: usize = 64;

struct Static {
    id: ProtoId,
    cf: Rc<ProtoConfig>,
    routes: Vec<RouteState>,
    /// Users of neighbors. `Neighbor::data` is an index into it plus one.
    neighbors: Vec<Vec<Place>>,
    /// Announces dirty routes.
    event: EventId,
    /// Dirty routes to be announced by the event, unless all are.
    marked: Vec<usize>,
    marked_all: bool,
    /// The last announced routes in the present series and their attributes, see
    /// [`Static::recent_place`]. The next ones often have the same destination.
    recent: [Option<(usize, Rc<Rta>)>; RECENT],
}
/// Routes often go to several routers in turn.
const RECENT: usize = 16;

fn initial_state(cf: &ProtoConfig) -> Vec<RouteState> {
    let routes = cf.spec::<StaticConfig>().routes.iter();
    routes
        .map(|r| RouteState { hops: r.hops().iter().map(|_| HopState::default()).collect(), ..Default::default() })
        .collect()
}

/// Tables used by recursive next hops.
fn igp_tables(cf: &ProtoConfig) -> Vias {
    cf.spec::<StaticConfig>().igp_tables.vias(false)
}

fn direct_labels(cf: &ProtoConfig) -> impl Iterator<Item = u32> + '_ {
    let routes = &cf.spec::<StaticConfig>().routes;
    let direct = if cf.net_type == Some(NetType::Mpls) { &routes[..] } else { &[] };
    direct.iter().filter_map(|r| match r.net {
        NetAddr::Mpls { label } if r.index == 0 => Some(label),
        _ => None,
    })
}

impl Static {
    fn new(core: &mut Core, id: ProtoId, cf: &Rc<ProtoConfig>) -> Static {
        for c in [cf.main_channel(), cf.mpls_channel()].into_iter().flatten() {
            let ch = core.proto_add_channel(id, c);
            core.channels[ch].reloadable = true;
        }
        if !cf.disabled {
            for label in direct_labels(cf) {
                core.mpls_reserve_direct(id, label);
            }
        }
        core.protos[id].wants = Wants::empty();
        Static {
            id,
            cf: cf.clone(),
            routes: initial_state(cf),
            neighbors: vec![],
            event: EventId::NONE,
            marked: vec![],
            marked_all: false,
            recent: Default::default(),
        }
    }

    // Changes of state

    /// Announce the route later (`static_mark_rte`).
    fn mark(&mut self, core: &mut Core, i: usize, reason: State) {
        if !matches!(std::mem::replace(&mut self.routes[i].state, reason), State::Dirty | State::Recheck) {
            self.marked.push(i);
            self.schedule(core);
        }
    }
    /// An event which is scheduled already keeps its place among others. The order
    /// in which protocols announce their routes decides between equal ones.
    fn schedule(&self, core: &mut Core) {
        if !core.event_active(self.event) {
            core.event_schedule(self.event);
        }
    }
    /// `static_announce_marked`
    fn announce_marked(&mut self, core: &mut Core) {
        let mut marked = std::mem::take(&mut self.marked);
        let all = std::mem::take(&mut self.marked_all);
        if all {
            marked = (0..self.routes.len()).collect();
        }
        if all || marked.len() > 1 && marked.iter().any(|i| self.routes[*i].state == State::Recheck) {
            let routes = &self.cf.spec::<StaticConfig>().routes;
            let commands = routes.iter().filter_map(|r| r.cmds.as_ref());
            if let Some(ch) =
                core.protos[self.id].main_channel.filter(|ch| core.recheck_imports_first(*ch, commands))
            {
                core.order_imports(ch, &mut marked, |i| {
                    let r = &routes[*i];
                    Some((&r.net, r.index.into()))
                });
            }
        }
        for part in marked.chunks(TOGETHER) {
            for i in part {
                if matches!(self.routes[*i].state, State::Dirty | State::Recheck) {
                    self.announce(core, *i);
                }
            }
            core.run_announcements();
        }
        self.recent = Default::default();
    }
    /// Recompute whether a next hop can be used, tells whether that has changed
    /// (`static_decide`).
    fn decide(&mut self, core: &Core, place: Place) -> bool {
        let (i, j) = (place.0 as usize, place.1 as usize);
        let check_link = self.cf.spec::<StaticConfig>().check_link;
        let h = &mut self.routes[i].hops[j];
        let is_reachable = h.neigh.as_ref().is_some_and(|n| {
            n.is_reachable() && (!check_link || n.iface().is_some_and(|i| core.if_has_link(&i)))
        });
        let is_alive = h
            .bfd
            .and_then(|b| core.bfd.requests.get(b))
            .is_none_or(|b| b.status.state == BfdState::Up);
        let active = is_reachable && is_alive;
        std::mem::replace(&mut h.active, active) != active
    }
    /// Create or cancel the BFD request according to the state of the neighbor
    /// (`static_update_bfd`).
    fn update_bfd(&mut self, core: &mut Core, place: Place) {
        let (i, j) = (place.0 as usize, place.1 as usize);
        let hop = &self.cf.spec::<StaticConfig>().routes[i].hops()[j];
        let state = &mut self.routes[i].hops[j];
        let Some(n) = &state.neigh else { return };
        let iface = n.iface();
        // A session with an own address makes no sense.
        let wanted = hop.bfd && n.scope.get().is_some_and(|s| s > Scope::Host);
        match (wanted, state.bfd, iface) {
            (true, None, Some(iface)) => {
                state.bfd = Some(core.bfd_request(BfdRequest {
                    owner: Owner::Proto(self.id),
                    addr: hop.via,
                    local: local_address(n, &iface),
                    iface: Some(iface),
                    vrf: core.protos[self.id].vrf.clone(),
                    opts: BfdOptions::default(),
                    status: BfdStatus::default(),
                    session: None,
                    hook: bfd_hook(self.id, place),
                }));
            }
            (false, Some(b), _) => {
                core.bfd_release(b);
                state.bfd = None;
            }
            _ => {}
        }
    }

    // Routes

    /// Begin to maintain a route and announce it (`static_add_rte`).
    fn add(&mut self, core: &mut Core, i: usize) {
        self.find_neighbors(core, i);
        self.announce(core, i);
    }
    fn find_neighbors(&mut self, core: &mut Core, i: usize) {
        let cf = self.cf.clone();
        let r = &cf.spec::<StaticConfig>().routes[i];
        // Remote ends of VXLAN tunnels are not in networks of the interface.
        let is_onlink = cf.net_type == Some(NetType::Eth);
        for (j, h) in r.hops().iter().enumerate() {
            let place = (i as u32, j as u32);
            let mut flags = NeighFlags::STICKY;
            flags.set(NeighFlags::ONLINK, h.onlink || is_onlink);
            flags.set(NeighFlags::IFACE, h.via.is_zero());
            let iface = h.iface.as_ref().map(|i| i.published());
            let Some(n) = core.neigh_find(self.id, h.via, iface.as_ref(), flags) else {
                log_warn!("Invalid next hop {} of static route {}", h.via, r.net);
                continue;
            };
            self.add_user(&n, place);
            self.routes[i].hops[j].neigh = Some(n);
            self.update_bfd(core, place);
            self.decide(core, place);
        }
    }
    /// Announce the current version of a route, unless it is clean
    /// (`static_announce_rte`).
    fn announce(&mut self, core: &mut Core, i: usize) {
        if self.routes[i].state == State::Clean {
            return;
        }
        let cf = self.cf.clone();
        let r = &cf.spec::<StaticConfig>().routes[i];
        // A route command can query a previous update before the next import.
        // Drain it before taking references to the channel or its source.
        if r.net.net_type().is_validation() && r.cmds.is_some() {
            core.run_announcements();
        }
        let Some(src) = self.source(core, r) else { return };
        let Some(ch) = core.protos[self.id].main_channel else { return };
        if let NetAddr::Mpls { label } = r.net {
            if !core.mpls_reserve_direct(self.id, label) {
                log_warn!("{}: MPLS label {label} is already reserved", cf.name);
                self.routes[i].state = State::Clean;
                return;
            }
        }
        let attrs = self.shared_attributes(core, i, r);
        let state = &mut self.routes[i].state;
        if *state == State::Recheck {
            core.damping_refresh_route(ch, &r.net, &src);
        }
        let (new, missing) = match attrs {
            Some(a) => {
                *state = State::Clean;
                core.track_policy(|| run_commands(core, r, Rte::new(a, &src)))
            }
            None if *state == State::Down => return,
            None => {
                *state = State::Down;
                (None, None)
            }
        };
        core.policy_wait(ch, &r.net, &src, missing);
        core.rte_update_later(ch, r.net.clone(), new, src);
    }
    /// `static_remove_rte`
    fn withdraw(&self, core: &mut Core, r: &StaticRoute) {
        let ch = core.protos[self.id].main_channel;
        if let (Some(ch), Some(src)) = (ch, self.source(core, r)) {
            core.policy_wait(ch, &r.net, &src, None);
            core.rte_update_later(ch, r.net.clone(), None, src);
        }
    }
    /// `static_get_source`
    fn source(&self, core: &mut Core, r: &StaticRoute) -> Option<Rc<RteSrc>> {
        match r.index {
            0 => core.protos[self.id].main_source.clone(),
            i => Some(core.rt_get_source(self.id, i.into())),
        }
    }

    /// Attributes of a route, which are those of a recent one when it goes to the same
    /// place. Hooks which announce more routes forget them at the end, as the state of
    /// neighbors and channels may be different then.
    fn shared_attributes(&mut self, core: &mut Core, i: usize, r: &StaticRoute) -> Option<Rc<Rta>> {
        let place = self.recent_place(i);
        let recent = self.recent[place].as_ref();
        if let Some((last, attrs)) = recent.filter(|(last, _)| self.is_same_place(core, *last, i)) {
            debug_assert_ne!(*last, i);
            return Some(attrs.clone());
        }
        let a = self.attributes(core, i, r)?;
        let a = core.rta_intern(a);
        self.recent[place] = Some((i, a.clone()));
        Some(a)
    }
    /// Routes to the same neighbor share one place. Others use it only when there are more than
    /// [`RECENT`] of them.
    fn recent_place(&self, i: usize) -> usize {
        let first = self.routes[i].hops.first().and_then(|h| h.neigh.as_ref());
        first.map_or(0, |n| n.data.get() as usize % RECENT)
    }
    fn is_same_place(&self, core: &Core, i: usize, j: usize) -> bool {
        let same_state = |a: &HopState, b: &HopState| {
            let same_neighbor = match (&a.neigh, &b.neigh) {
                (Some(a), Some(b)) => Rc::ptr_eq(a, b),
                (a, b) => a.is_none() && b.is_none(),
            };
            same_neighbor && a.active == b.active
        };
        let routes = &self.cf.spec::<StaticConfig>().routes;
        let (hops, others) = (&self.routes[i].hops, &self.routes[j].hops);
        matches!(routes[i].dest, Dest::Unicast(_) | Dest::Special(_))
            && routes[i].dest.is_same(&routes[j].dest)
            && hops.len() == others.len()
            && hops.iter().zip(others).all(|(a, b)| same_state(a, b))
            && core.protos[self.id].mpls_channel.is_none()
    }
    /// Attributes of a route, `None` when it cannot be announced now.
    fn attributes(&self, core: &mut Core, i: usize, r: &StaticRoute) -> Option<Rta> {
        let p = &core.protos[self.id];
        let (main, mpls) = (p.main_channel?, p.mpls_channel);
        let mut a = Rta::new(Rts::Static, Scope::Universe, Rtd::None);
        a.pref = core.channels[main].preference;
        match &r.dest {
            Dest::Unicast(hops) => {
                a.dest = Rtd::Unicast;
                a.nh = self.nexthops(i, hops);
                if a.nh.is_empty() {
                    return None;
                }
            }
            Dest::Recursive(r) => {
                let Recursive { via, labels } = &**r;
                let cf = self.cf.spec::<StaticConfig>();
                let (igp, table) = (cf.igp_tables.vias(cf.is_indirect), core.channels[main].table);
                let he = core.rt_get_hostentry_via(igp.of(*via), *via, IpAddr::NONE, table)?;
                rta_apply_hostentry(&mut a, &he, labels);
            }
            Dest::Special(dest) => a.dest = *dest,
            Dest::Providers(list) => {
                let list = bird_core::sets::from_iter(list.iter().copied());
                a.eattrs.set_data(EA_ASPA_PROVIDERS, 0, EaType::IntSet, &list);
            }
            Dest::None => {
                if let NetAddr::Aspa { asn } = r.net {
                    log_warn!(
                        "{}: ASPA {asn} configured with no provider list, ignoring the whole rule",
                        p.name
                    );
                    return None;
                }
            }
        }
        if let Some(m) = mpls.and_then(|ch| core.channels[ch].mpls) {
            let policy = if r.mpls_label.is_some() { LabelPolicy::Static } else { m.label_policy };
            a.eattrs.set_int(EA_MPLS_POLICY, 0, EaType::Int, policy as u32);
            if let Some(label) = r.mpls_label {
                a.eattrs.set_int(EA_MPLS_LABEL, 0, EaType::Int, label);
            }
        }
        Some(a)
    }
    /// Active next hops.
    fn nexthops(&self, i: usize, hops: &[Hop]) -> Nexthops {
        let active = hops.iter().zip(&self.routes[i].hops).filter(|(_, s)| s.active);
        nexthops_of(active.map(|(h, state)| Nexthop {
            gw: h.via,
            iface: state.neigh.as_ref().and_then(|n| n.iface()),
            onlink: h.onlink,
            weight: h.weight,
            labels_orig: 0,
            implicit_null: false,
            labels: h.labels[..].into(),
        }))
    }

    // Reconfiguration

    /// Forget neighbors and requests of an old route.
    fn release(core: &mut Core, old: &RouteState) {
        old.hops.iter().filter_map(|h| h.bfd).for_each(|b| core.bfd_release(b));
    }
    /// Replace an old route by the new one with the same key
    /// (`static_reconfigure_rte`).
    fn replace(&mut self, core: &mut Core, i: usize, is_same: bool, old: &RouteState) {
        // The new BFD request takes over the session of the old one, which is
        // released afterwards.
        self.find_neighbors(core, i);
        let new = &mut self.routes[i];
        new.state = old.state;
        if matches!(old.state, State::Clean | State::Recheck) && !(is_same && new.is_same_active(old)) {
            new.state = State::Dirty;
        }
        self.announce(core, i);
        Self::release(core, old);
    }
    /// An unchanged route at the same position keeps its next hops. Returns `false` when
    /// there is something to do for it.
    fn keep(&mut self, i: usize, old: &mut RouteState) -> bool {
        if old.state != State::Clean || old.hops.iter().any(|h| h.neigh.is_none()) {
            return false;
        }
        for (j, h) in old.hops.iter().enumerate() {
            if let Some(n) = &h.neigh {
                self.add_user(n, (i as u32, j as u32));
            }
        }
        self.routes[i] = std::mem::take(old);
        true
    }
    /// Note that a next hop depends on a neighbor.
    fn add_user(&mut self, n: &Rc<Neighbor>, place: Place) {
        if n.data.get() == 0 {
            self.neighbors.push(vec![]);
            n.data.set(self.neighbors.len() as u64);
        }
        self.neighbors[n.data.get() as usize - 1].push(place);
    }
    fn switch_routes(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) {
        for n in self.routes.iter().flat_map(|r| &r.hops).filter_map(|h| h.neigh.as_ref()) {
            n.data.set(0);
        }
        self.neighbors.clear();
        // Everything dirty is announced now.
        self.marked.clear();
        self.marked_all = false;
        let old_cf = std::mem::replace(&mut self.cf, new.clone());
        let mut old_state = std::mem::replace(&mut self.routes, initial_state(new));
        let (old, new) = (old_cf.spec::<StaticConfig>(), new.spec::<StaticConfig>());
        let same_options = old.check_link == new.check_link;
        let same_gateway = old.is_indirect == new.is_indirect;
        let is_same_route = |o: &StaticRoute, n: &StaticRoute| {
            o.same(n) && (same_gateway || !matches!(n.dest, Dest::Recursive(_)))
        };
        let (old, new) = (&old.routes, &new.routes);

        // Lists usually begin with the same routes; these need no sorting.
        let same = old.iter().zip(new).take_while(|(o, n)| o.key() == n.key()).count();
        for i in 0..same {
            let is_same = is_same_route(&old[i], &new[i]);
            if !(is_same && same_options && self.keep(i, &mut old_state[i])) {
                self.replace(core, i, is_same, &old_state[i]);
            }
        }
        let sorted = |routes: &[StaticRoute]| {
            let mut list: Vec<usize> = (same..routes.len()).collect();
            list.sort_by_key(|i| routes[*i].key());
            list.into_iter().peekable()
        };
        let (mut os, mut ns) = (sorted(old), sorted(new));
        loop {
            let order = match (os.peek(), ns.peek()) {
                (Some(o), Some(n)) => old[*o].key().cmp(&new[*n].key()),
                (Some(_), None) => Ordering::Less,
                (None, Some(_)) => Ordering::Greater,
                (None, None) => break,
            };
            let o = if order != Ordering::Greater { os.next() } else { None };
            let n = if order != Ordering::Less { ns.next() } else { None };
            match (o, n) {
                (Some(o), Some(n)) => self.replace(core, n, is_same_route(&old[o], &new[n]), &old_state[o]),
                (Some(o), None) => {
                    if let NetAddr::Mpls { label } = old[o].net {
                        if old[o].index == 0 {
                            core.mpls_release_direct(self.id, label);
                        }
                    }
                    if old_state[o].state != State::Down {
                        self.withdraw(core, &old[o]);
                    }
                    Self::release(core, &old_state[o]);
                }
                (None, Some(n)) => self.add(core, n),
                (None, None) => {}
            }
        }
        self.recent = Default::default();
    }

    // Output

    fn show(&self, cli: &CliRef) {
        let cf = self.cf.spec::<StaticConfig>();
        for (r, state) in cf.routes.iter().zip(&self.routes) {
            let label = r.mpls_label.map_or(String::new(), |l| format!(" (label {l})"));
            match &r.dest {
                Dest::Unicast(hops) => {
                    cli_msg!(cli, -1009, "{}{label}", r.net);
                    for (h, s) in hops.iter().zip(&state.hops) {
                        // There may be a lot of them.
                        cli.msg_with(-1009, |out| {
                            out.push('\t');
                            show_hop(out, h, s);
                            true
                        });
                    }
                }
                Dest::Recursive(d) => {
                    cli_msg!(cli, -1009, "{}\trecursive {}{}{label}", r.net, d.via, show_labels(&d.labels));
                }
                Dest::Providers(list) if list == &[0] => cli_msg!(cli, -1009, "{}\ttransit", r.net),
                Dest::Providers(list) => {
                    let list: Vec<_> = list.iter().map(u32::to_string).collect();
                    cli_msg!(cli, -1009, "{}\tproviders {}", r.net, list.join(", "));
                }
                Dest::None => cli_msg!(cli, -1009, "{}\t{label}", r.net),
                Dest::Special(dest) => cli_msg!(cli, -1009, "{}\t{}{label}", r.net, dest.name()),
            }
        }
    }
}

/// Own address for a BFD session.
fn local_address(n: &Neighbor, iface: &Iface) -> IpAddr {
    if let Some(a) = &*n.ifa.borrow() {
        return a.ip;
    }
    // Neighbors of an interface without a common network.
    let ifa = if n.addr.is_ip4() { iface.addr4.borrow() } else { iface.addr6.borrow() };
    ifa.as_ref().map_or(IpAddr::NONE, |a| a.ip)
}
/// `static_bfd_notify`
fn bfd_hook(pid: ProtoId, place: Place) -> bird_core::bfd::BfdHook {
    Rc::new(move |core, _| {
        core.with_proto(pid, |p: &mut Static, core| {
            if p.decide(core, place) {
                p.mark(core, place.0 as usize, State::Dirty);
            }
        });
    })
}

/// Run commands of a route. `accept` ends them, `reject` or an error means that
/// the route is not announced.
fn run_commands(core: &Core, r: &StaticRoute, mut new: Rte) -> Option<Rte> {
    let Some(cmds) = &r.cmds else { return Some(new) };
    match core.f_eval_rte(cmds, Some((&r.net, &mut new)), &[]) {
        Ok(_) | Err(FilterResult::Accept) => Some(new),
        Err(FilterResult::Reject | FilterResult::Error) => None,
    }
}

fn show_labels(labels: &[u32]) -> String {
    if labels.is_empty() {
        String::new()
    } else {
        format!(" mpls {}", format_labels(labels))
    }
}
fn show_hop(out: &mut String, h: &Hop, s: &HopState) {
    let dormant = if s.active { "" } else { " (dormant)" };
    match &h.iface {
        Some(i) if h.via.is_zero() => ["dev ", &i.name, dormant].iter().for_each(|t| out.push_str(t)),
        iface => {
            let _ = write!(out, "via {}", h.via);
            if let Some(i) = iface {
                out.push('%');
                out.push_str(&i.name);
            }
            let onlink = if h.onlink { " onlink" } else { "" };
            let bfd = if s.bfd.is_some() { " (bfd)" } else { "" };
            [onlink, bfd, dormant].iter().for_each(|t| out.push_str(t));
        }
    }
    if !h.labels.is_empty() {
        out.push_str(&show_labels(&h.labels));
    }
    if h.weight > 0 {
        let _ = write!(out, " weight {}", h.weight as u32 + 1);
    }
}

impl Proto for Static {
    proto_common!();

    fn visit_ifaces(&self, visit: &mut dyn FnMut(&Rc<IfaceRef>)) {
        let routes = &self.cf.spec::<StaticConfig>().routes;
        routes.iter().flat_map(StaticRoute::hops).filter_map(|h| h.iface.as_ref()).for_each(visit);
    }

    fn start(&mut self, core: &mut Core) -> PState {
        igp_tables(&self.cf).tables().for_each(|t| core.rt_lock_table(t));
        self.event = core
            .event_new(Owner::Proto(self.id), proto_hook(self.id, |p: &mut Static, core| p.announce_marked(core)));
        core.proto_setup_mpls_map(self.id, Rts::Static);
        core.proto_set_check_link(self.id, self.cf.spec::<StaticConfig>().check_link);
        // Routes may be imported only when the protocol is up.
        core.proto_notify_state(self.id, PState::Up);
        for i in 0..self.routes.len() {
            self.add(core, i);
            if i % TOGETHER == TOGETHER - 1 {
                core.run_announcements();
            }
        }
        self.recent = Default::default();
        PState::Up
    }
    fn shutdown(&mut self, core: &mut Core) -> PState {
        core.proto_shutdown_mpls_map(self.id);
        // Routes are flushed by the core.
        for r in std::mem::replace(&mut self.routes, initial_state(&self.cf)) {
            Self::release(core, &r);
        }
        self.neighbors.clear();
        self.marked.clear();
        self.marked_all = false;
        PState::Down
    }
    fn cleanup(&mut self, core: &mut Core) {
        for label in direct_labels(&self.cf) {
            core.mpls_release_direct(self.id, label);
        }
        igp_tables(&self.cf).tables().for_each(|t| core.rt_unlock_table(t));
    }
    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        let id = self.id;
        if igp_tables(&self.cf) != igp_tables(new) || !core.proto_configure_channels(self, id, new) {
            return false;
        }
        core.proto_setup_mpls_map(id, Rts::Static);
        core.proto_set_check_link(id, new.spec::<StaticConfig>().check_link);
        self.switch_routes(core, new);
        true
    }

    fn neigh_notify(&mut self, core: &mut Core, n: &Rc<Neighbor>) {
        let Some(users) = (n.data.get() as usize).checked_sub(1).and_then(|i| self.neighbors.get(i)) else {
            return;
        };
        // The last user goes first, as in the original.
        for place in users.clone().into_iter().rev() {
            self.update_bfd(core, place);
            if self.decide(core, place) {
                self.mark(core, place.0 as usize, State::Dirty);
            }
        }
    }
    fn retry_routes(&mut self, core: &mut Core, paths: &dyn Fn(&NetAddr, u64) -> bool) {
        let cf = self.cf.clone();
        for (i, r) in cf.spec::<StaticConfig>().routes.iter().enumerate() {
            if self.routes[i].state == State::Clean && paths(&r.net, r.index.into()) {
                self.mark(core, i, State::Recheck);
            }
        }
    }
    /// Announce all routes again (`static_mark_all`), from the event if that was asked for
    /// by a command. After a change of the configuration, other protocols should see the
    /// result before they are changed themselves.
    fn reload_routes(&mut self, core: &mut Core, _: ChannelId) {
        trace!(core, self.id, D_EVENTS, "Scheduling route reload");
        for r in self.routes.iter_mut().filter(|r| r.state == State::Clean) {
            r.state = State::Dirty;
        }
        self.marked.clear();
        self.marked_all = true;
        if core.conf.configuring {
            self.announce_marked(core);
        } else {
            self.schedule(core);
        }
    }

    fn dump(&self, _: &Core, out: &mut Dump<'_>) {
        out.push_str("Static routes:\n");
        for r in &self.cf.spec::<StaticConfig>().routes {
            let _ = write!(out, "{} ({}): ", r.net, r.index);
            let _ = match r.hops().first() {
                Some(Hop { via, iface: Some(i), .. }) if via.is_zero() => writeln!(out, "dev {}", i.name),
                Some(h) => {
                    let iface = h.iface.as_ref().map_or(String::new(), |i| format!("%{}", i.name));
                    writeln!(out, "via {}{iface}", h.via)
                }
                None => match &r.dest {
                    Dest::Special(d) => writeln!(out, "{}", d.name()),
                    Dest::Recursive(d) => writeln!(out, "recursive {}", d.via),
                    _ => writeln!(out),
                },
            };
        }
    }
}
