//! Labels in the kernel: what its module can do, the settings which decide which labels it accepts
//! and from where, and labels of the previous daemon.
//!
//! BIRD does not change settings of the system, so usually there is just a message with the command
//! which is missing. With the option `mpls setup`, the protocol does it, and restores what it has
//! changed when it removes its routes.

use bird_core::krt::KernelTable;
use bird_core::lib::bits::Bmap;
use bird_core::mpls::{MplsHook, MplsKernel};
use bird_core::prelude::*;
use bird_core::sys::mpls::{self, LABEL_LIMIT, MAX_LABEL_LIMIT};
use bird_core::sys::netlink::route::RTPROT_BIRD;
use bird_core::sys::netlink::{Family, Route, RouteOp};
use bird_core::sys::{errno_of, strerror};
use std::collections::{BTreeMap, BTreeSet};

/// The only table of the kernel with label routes
pub(crate) const LABEL_TABLE: KernelTable = (Family::Mpls, libc::RT_TABLE_MAIN as u32);
/// When a label of ours is above other ones, the packet comes from here again.
const LOOPBACK: &str = "lo";
/// Attempts to get a complete list of routes
const DUMP_ATTEMPTS: usize = 5;

/// Part of a protocol `kernel` which installs label routes
pub(crate) struct Labels {
    pid: ProtoId,
    /// Option `mpls setup`
    has_setup: bool,
    /// The first scan is over, and from now on label routes are installed when they change.
    is_ready: bool,
    kernel: MplsKernel,
    /// Present limit of labels
    limit: u32,
    extras: Extras,
    /// The limit of labels has to be at least this one for routes out of all ranges.
    limit_needed: u32,
    /// The limit which the administrator has to set, as we may not. Protocols return their labels until then, but will
    /// need as many again.
    limit_refused: u32,
    /// Problems about which the administrator knows
    problems: BTreeSet<String>,
    /// Labels which had a route of the previous daemon at the last scan. The kernel refuses to add
    /// another one, so it has to be replaced.
    kept: Bmap,
}

/// Does the kernel take label routes with weights or an MTU?
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Extras {
    Untried,
    Accepted,
    /// Although the module is an enhanced one
    Refused,
}

/// Settings changed by `mpls setup` in this order. They outlive a protocol whose successor gets the
/// routes.
#[derive(Default)]
struct Changes(Vec<Change>);
struct Change {
    setting: String,
    /// Number of the interface to which it belongs
    iface: Option<u32>,
    old: u32,
    new: u32,
}
impl Changes {
    fn add(&mut self, setting: &str, iface: Option<u32>, old: u32, new: u32) {
        match self.0.iter_mut().find(|c| c.setting == setting) {
            Some(c) if c.new == old => (c.iface, c.new) = (iface, new),
            // Somebody else has changed it meanwhile, or this is another interface of the same name.
            Some(c) => (c.iface, c.old, c.new) = (iface, old, new),
            None => self.0.push(Change { setting: setting.into(), iface, old, new }),
        }
    }
}
/// A setting goes with its interface when that gets another name.
fn follow_names(core: &mut Core) {
    let mut list = std::mem::take(&mut core.shared_state::<Changes>().0);
    for c in &mut list {
        if let Some(i) = c.iface.and_then(|index| core.if_find_by_index(index)) {
            c.setting = mpls::input(&i.name);
        }
    }
    core.shared_state::<Changes>().0 = list;
}

impl Labels {
    pub fn new(pid: ProtoId, has_setup: bool) -> Labels {
        Labels {
            pid,
            has_setup,
            is_ready: false,
            kernel: MplsKernel::default(),
            limit: 0,
            extras: Extras::Untried,
            limit_needed: 0,
            limit_refused: 0,
            problems: BTreeSet::new(),
            kept: Bmap::new(),
        }
    }
    /// Tell others what the kernel can do. It may be before the start of this protocol, so nothing is
    /// changed yet.
    pub fn serve(&mut self, core: &mut Core, hook: MplsHook) {
        self.look(core);
        core.mpls_serve(self.pid, self.kernel, hook);
    }
    pub fn kernel(&self) -> MplsKernel {
        self.kernel
    }
    pub fn has_setup(&self) -> bool {
        self.has_setup
    }
    pub fn set_ready(&mut self, core: &mut Core) {
        if !std::mem::replace(&mut self.is_ready, true) {
            self.look(core);
        }
    }
    pub fn configure(&mut self, core: &mut Core, has_setup: bool) {
        self.has_setup = has_setup;
        self.check(core);
    }
    fn look(&mut self, core: &mut Core) {
        let limit = mpls::get(LABEL_LIMIT);
        let is_enhanced = limit.is_some() && mpls::enhanced_version().is_some();
        let has_extras = is_enhanced && self.extras != Extras::Refused;
        self.limit = limit.unwrap_or(0);
        // It is raised when labels are needed, so nobody has to wait for that, unless it was refused.
        let is_raised = self.has_setup && limit.is_some() && self.limit >= self.limit_refused;
        self.kernel = MplsKernel {
            present: limit.is_some(),
            limit: if is_raised { MAX_LABEL_LIMIT } else { self.limit },
            weights: has_extras,
            mtu: has_extras,
            loopback: mpls::get(&mpls::input(LOOPBACK)).is_some_and(|v| v != 0),
            is_ready: self.is_ready,
        };
        core.mpls_kernel_changed(self.pid, self.kernel);
    }

    // Settings

    /// Compare all settings with what is needed. Anybody may have changed them.
    pub fn check(&mut self, core: &mut Core) {
        follow_names(core);
        let wanted = self.wanted(core);
        if self.has_setup {
            restore(core, self.pid, |c| !wanted.contains_key(&c.setting));
        } else {
            // What was changed before is left to the administrator. Packets are not lost then.
            core.shared_state::<Changes>().0.clear();
        }
        let list = wanted.iter().filter_map(|(setting, value)| self.require(core, setting, *value));
        let list: BTreeSet<_> = list.collect();
        list.iter().for_each(|p| self.warn(core, p));
        self.problems = list;
        self.look(core);
    }
    fn warn(&self, core: &Core, problem: &str) {
        if !self.problems.contains(problem) {
            log_warn!("{}: {problem}", core.protos[self.pid].name);
        }
    }
    /// The same for an interface which has changed, or with other protocols which use it.
    pub fn check_iface(&mut self, core: &mut Core, i: &Iface) {
        follow_names(core);
        // It may have another name now.
        let present = core.if_find_by_index(i.index.get());
        let name = present.as_ref().map_or(&i.name, |i| &i.name);
        let setting = mpls::input(name);
        if !self.wanted_ifaces(core).any(|wanted| *wanted == **name) {
            return restore(core, self.pid, |c| c.setting == setting);
        }
        if let Some(problem) = self.require(core, &setting, 1) {
            self.warn(core, &problem);
            self.problems.insert(problem);
        }
        self.look(core);
    }
    /// Can the kernel have a route for the label? The limit is raised if possible.
    pub fn has_room(&mut self, core: &mut Core, n: &NetAddr) -> bool {
        let NetAddr::Mpls { label } = *n else { return true };
        if label >= self.limit && label >= self.limit_needed {
            // There may be many more of them.
            self.limit_needed = (label + 1).next_power_of_two();
            self.check(core);
        }
        label < self.limit
    }

    /// Settings with their lowest useful values
    fn wanted(&self, core: &Core) -> BTreeMap<String, u32> {
        let ifaces = self.wanted_ifaces(core).map(|name| (mpls::input(name), 1));
        ifaces.chain([(LABEL_LIMIT.to_string(), self.wanted_limit(core))]).collect()
    }
    /// The limit of labels is just as high as necessary, because the kernel looks at all lower ones
    /// for each list of routes and each failed link.
    fn wanted_limit(&self, core: &Core) -> u32 {
        // Protocols do not take labels before the administrator has allowed any.
        let is_waiting = !self.has_setup && self.limit == 0;
        let ranges = core.mpls_domains.iter().flat_map(|(_, d)| d.ranges());
        let ends = ranges.filter(|r| r.has_labels() || is_waiting).map(|r| r.hi);
        let others = [self.limit_needed, self.limit_refused, core.mpls_needed_labels()];
        ends.chain(others).max().unwrap_or(0).min(MAX_LABEL_LIMIT)
    }
    fn wanted_ifaces<'a>(&self, core: &'a Core) -> impl Iterator<Item = &'a str> {
        // Without the option, it is not known whether it is necessary.
        let loopback = self.has_setup.then_some(LOOPBACK);
        core.mpls_used_ifaces().map(|(i, _)| &i.name[..]).chain(loopback)
    }
    /// See that a setting has at least the given value. The result is a problem for the
    /// administrator.
    fn require(&mut self, core: &mut Core, setting: &str, value: u32) -> Option<String> {
        let Some(old) = mpls::get(setting) else {
            let is_missing = setting == LABEL_LIMIT;
            return is_missing.then(|| "Kernel has no MPLS, run: modprobe mpls_router".into());
        };
        if old >= value {
            return None;
        }
        let mut problem = match setting {
            LABEL_LIMIT if old == 0 => "Kernel accepts no labels".to_string(),
            LABEL_LIMIT => format!("Kernel accepts only labels below {old}"),
            _ => format!("Kernel drops packets with labels from {}", mpls::iface_of(setting)),
        };
        if self.has_setup {
            let result = change(core, self.pid, setting, value);
            if setting == LABEL_LIMIT {
                self.limit_refused = if result.is_err() { value } else { 0 };
            }
            match result {
                Ok(()) => {
                    let iface = core.if_find_by_name(mpls::iface_of(setting)).map(|i| i.index.get());
                    core.shared_state::<Changes>().add(setting, iface, old, value);
                    return None;
                }
                Err(e) => problem += &format!(" and does not let us change that ({e})"),
            }
        }
        Some(format!("{problem}, run: {}", mpls::command(setting, value)))
    }
    /// Routes are removed for good, and so is what they needed.
    pub fn restore_settings(&self, core: &mut Core) {
        follow_names(core);
        let limit = core.shared_state::<Changes>().0.iter().find(|c| c.setting == LABEL_LIMIT).map(|c| c.old);
        if limit.is_some_and(|limit| others_have_labels(core, limit)) {
            let name = &core.protos[self.pid].name;
            log_info!("{name}: Other programs have label routes, so the limit of labels stays");
            core.shared_state::<Changes>().0.retain(|c| c.setting != LABEL_LIMIT);
        }
        restore(core, self.pid, |_| true);
    }

    // Routes

    /// Find the right operation to install a route. The first one with weights or an MTU tells whether
    /// the module knows them, whatever its version is. When it does not, `route` is replaced by what
    /// `make` gives for the usual module.
    pub fn prepare(
        &mut self,
        core: &mut Core,
        route: &mut Route,
        op: RouteOp,
        make: impl Fn(MplsKernel) -> Option<Route>,
    ) -> RouteOp {
        // A route of the previous daemon is still there.
        let op = if label_of(route).is_some_and(|l| self.kept.test(l)) { RouteOp::Replace } else { op };
        let has_extras = !route.metrics.is_empty() || route.nexthops.iter().any(|n| n.weight != 0);
        if !has_extras || self.extras != Extras::Untried {
            return op;
        }
        // When a request succeeds, the caller repeats it to note the result as usual.
        if core.krt_try_request(route.install_request(op)).is_ok() {
            self.extras = Extras::Accepted;
            return RouteOp::Replace;
        }
        let plain = make(MplsKernel { weights: false, mtu: false, ..self.kernel });
        let Some(plain) = plain.filter(|r| core.krt_try_request(r.install_request(op)).is_ok()) else {
            // There is another reason.
            return op;
        };
        *route = plain;
        self.extras = Extras::Refused;
        self.look(core);
        let name = &core.protos[self.pid].name;
        log_warn!("{name}: Kernel refuses weights and MTU of label routes, next hops are repeated instead");
        RouteOp::Replace
    }

    // Labels of the previous daemon

    /// Neighbors use them until they get new ones, so nobody else may have them and the routes stay
    /// (RFC 4781 5, RFC 3478 3.2).
    pub fn find_old(&mut self, core: &mut Core) {
        if !self.kernel.present {
            return;
        }
        for _ in 0..DUMP_ATTEMPTS {
            let result = core.krt_dump_routes(Some(LABEL_TABLE), |_, routes| {
                let ours = routes.iter().filter(|r| r.protocol == RTPROT_BIRD);
                ours.filter_map(label_of).for_each(|label| self.kept.set(label));
            });
            if result.is_ok() {
                break;
            }
        }
        self.kept.iter().for_each(|label| core.mpls_label_found(label));
    }
    /// Does the unknown route have to stay?
    pub fn must_keep(&mut self, core: &Core, r: &Route) -> bool {
        let is_kept = core.mpls_recovers();
        if let Some(label) = label_of(r).filter(|_| is_kept) {
            self.kept.set(label);
        }
        is_kept
    }
    /// A scan has compared all routes. After the recovery, no unknown ones are left.
    pub fn old_are_removed(&mut self, core: &Core) {
        if !core.mpls_recovers() {
            self.kept = Bmap::new();
        }
    }
}

fn label_of(r: &Route) -> Option<u32> {
    match r.net {
        NetAddr::Mpls { label } => Some(label),
        _ => None,
    }
}

/// A lower limit would remove routes of other programs.
fn others_have_labels(core: &mut Core, limit: u32) -> bool {
    let mut is_found = false;
    let result = core.krt_dump_routes(Some(LABEL_TABLE), |_, routes| {
        let others = routes.iter().filter(|r| r.protocol != RTPROT_BIRD);
        is_found |= others.filter_map(label_of).any(|label| label >= limit);
    });
    is_found || result.is_err()
}

fn change(core: &Core, pid: ProtoId, setting: &str, value: u32) -> Result<(), String> {
    mpls::set(setting, value).map_err(|e| strerror(errno_of(&e)))?;
    log_info!("{}: {}", core.protos[pid].name, mpls::command(setting, value));
    Ok(())
}
/// Take back chosen changes, unless somebody else has changed the setting, too.
fn restore(core: &mut Core, pid: ProtoId, is_chosen: impl Fn(&Change) -> bool) {
    let Changes(list) = core.shared_state();
    let chosen: Vec<Change> = list.extract_if(.., |c| is_chosen(c)).collect();
    for c in chosen.iter().rev().filter(|c| mpls::get(&c.setting) == Some(c.new)) {
        if let Err(e) = change(core, pid, &c.setting, c.old) {
            log_warn!("{}: {} failed: {e}", core.protos[pid].name, mpls::command(&c.setting, c.old));
        }
    }
}
