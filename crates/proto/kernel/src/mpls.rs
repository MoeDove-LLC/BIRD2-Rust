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
use std::os::linux::net::SocketAddrExt;
use std::os::unix::net::{SocketAddr, UnixDatagram};

/// The only table of the kernel with label routes
pub(crate) const LABEL_TABLE: KernelTable = (Family::Mpls, libc::RT_TABLE_MAIN as u32);
/// When a label of ours is above other ones, the packet comes from here again.
const LOOPBACK: &str = "lo";
/// Attempts to get a complete list of routes
const DUMP_ATTEMPTS: usize = 5;

/// Part of a protocol `kernel` which installs label routes
pub(crate) struct Labels {
    pid: ProtoId,
    /// The Linux abstract socket namespace is shared by all processes in
    /// this network namespace. Closing the last descriptor releases the name.
    writer: Writer,
    known: bool,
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
    /// Problems about which the administrator knows
    problems: BTreeSet<String>,
    /// Pre-existing routes, including those whose protocol number is ours.
    kept: Bmap,
}

/// A successor holding the same lock can finish an interrupted update.
/// A candidate still needs a complete dump verifying its current owner.
struct Writer {
    _lock: UnixDatagram,
    candidates: Bmap,
    /// Prefer the exact export when it was still available at handover.
    routes: BTreeMap<u32, Route>,
}

/// The same daemon can hand confirmed routes to a successor without
/// relinquishing the namespace between the two protocol instances.
#[derive(Default)]
struct Handover {
    writer: Option<Writer>,
    /// A previous daemon could have announced these labels. Removing its
    /// kernel route alone gives no evidence that peers stopped using it.
    unclaimed: Bmap,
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
    generation: Option<u64>,
    old: u32,
    new: u32,
}
fn iface_generation(core: &Core, setting: &str) -> Option<u64> {
    core.if_find_by_name(mpls::iface_of(setting)).map(|i| i.generation())
}
impl Changes {
    fn add(&mut self, change: Change) {
        match self.0.iter_mut().find(|c| c.setting == change.setting) {
            Some(c) if c.generation == change.generation && c.new == change.old => c.new = change.new,
            // Somebody else has changed it meanwhile, or this is another interface of the same name.
            Some(c) => *c = change,
            None => self.0.push(change),
        }
    }
}
/// Transfer only the settings of the link we just saw change name. An
/// observed deletion ends its lifetime even if Linux reuses the index.
pub(super) fn follow_rename(core: &mut Core, previous: u64, iface: &Iface) {
    for c in &mut core.shared_state::<Changes>().0 {
        if c.generation == Some(previous) {
            c.setting = mpls::input(&iface.name);
            c.generation = Some(iface.generation());
        }
    }
}

impl Labels {
    pub fn acquire(core: &mut Core, pid: ProtoId, has_setup: bool) -> Option<Labels> {
        core.mpls_platform_wait();
        let acquire = || -> std::io::Result<Writer> {
            let addr = SocketAddr::from_abstract_name(b"bird-af-mpls")?;
            Ok(Writer {
                _lock: UnixDatagram::bind_addr(&addr)?,
                candidates: Bmap::new(),
                routes: BTreeMap::new(),
            })
        };
        let writer = match core.shared_state::<Handover>().writer.take().map_or_else(acquire, Ok) {
            Ok(writer) => writer,
            Err(e) => {
                log_err!(
                    "{}: Cannot acquire MPLS writer for this network namespace: {e}",
                    core.protos[pid].name
                );
                return None;
            }
        };
        Some(Labels {
            pid,
            writer,
            known: false,
            has_setup,
            is_ready: false,
            kernel: MplsKernel::default(),
            limit: 0,
            extras: Extras::Untried,
            limit_needed: 0,
            problems: BTreeSet::new(),
            kept: Bmap::new(),
        })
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
        // The first label raises the limit, so nobody has to wait for that.
        let is_raised = self.has_setup && limit.is_some() && self.limit >= self.wanted_limit(core);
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
        let ends = ranges.filter(|r| r.label_count > 0 || is_waiting).map(|r| r.hi);
        ends.chain([self.limit_needed]).max().unwrap_or(0).min(MAX_LABEL_LIMIT)
    }
    fn wanted_ifaces<'a>(&self, core: &'a Core) -> impl Iterator<Item = &'a str> {
        // Without the option, it is not known whether it is necessary.
        let loopback = self.has_setup.then_some(LOOPBACK);
        core.mpls_used_ifaces().map(|(i, _)| &i.name[..]).chain(loopback)
    }
    /// See that a setting has at least the given value. The result is a problem for the
    /// administrator.
    fn require(&self, core: &mut Core, setting: &str, value: u32) -> Option<String> {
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
            match change(core, self.pid, setting, value) {
                Ok(()) => {
                    let generation = iface_generation(core, setting);
                    core.shared_state::<Changes>().add(Change {
                        setting: setting.into(),
                        generation,
                        old,
                        new: value,
                    });
                    return None;
                }
                Err(e) => problem += &format!(" and does not let us change that ({e})"),
            }
        }
        Some(format!("{problem}, run: {}", mpls::command(setting, value)))
    }
    /// Routes are removed for good, and so is what they needed.
    pub fn restore_settings(&self, core: &mut Core) {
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
    /// `make` gives for the usual module. `None` means the probe installed it.
    pub fn prepare(
        &mut self,
        core: &mut Core,
        route: &mut Route,
        op: RouteOp,
        make: impl Fn(MplsKernel) -> Option<Route>,
    ) -> Option<RouteOp> {
        // Even the probe may install a route whose receipt never arrives.
        if let Some(label) = label_of(route) {
            self.writer.candidates.set(label);
        }
        let has_extras = !route.metrics.is_empty() || route.nexthops.iter().any(|n| n.weight != 0);
        if !has_extras || self.extras != Extras::Untried {
            return Some(op);
        }
        if core.krt_try_request(route.install_request(op)).is_ok() {
            self.extras = Extras::Accepted;
            return None;
        }
        let plain = make(MplsKernel { weights: false, mtu: false, ..self.kernel });
        let Some(plain) = plain.filter(|r| core.krt_try_request(r.install_request(op)).is_ok()) else {
            // There is another reason.
            return Some(op);
        };
        *route = plain;
        self.extras = Extras::Refused;
        self.look(core);
        let name = &core.protos[self.pid].name;
        log_warn!("{name}: Kernel refuses weights and MTU of label routes, next hops are repeated instead");
        None
    }

    // Labels of the previous daemon

    pub fn hand_over(mut self, core: &mut Core, routes: impl Iterator<Item = Route>) {
        // A successor whose initial dump failed has no new evidence.
        if self.known {
            self.writer.routes = routes.filter_map(|r| Some((label_of(&r)?, r))).collect();
        }
        core.shared_state::<Handover>().writer = Some(self.writer);
    }

    /// A pre-existing label alone does not establish ownership of its route.
    pub fn reserved(&self, n: &NetAddr) -> Option<u32> {
        let NetAddr::Mpls { label } = *n else { return None };
        (!self.known || self.kept.test(label)).then_some(label)
    }

    /// Include routes installed by other programs in the occupied label set.
    pub fn observe(&self, route: &Route) -> Option<u32> {
        if route.protocol == RTPROT_BIRD {
            self.reserved(&route.net)
        } else {
            label_of(route)
        }
    }

    /// For RTPROT_BIRD rows of a complete dump. The first successful
    /// dump after handover may be the one that flushes a disabled protocol.
    pub fn owns(&self, r: &Route) -> bool {
        let Some(label) = label_of(r) else { return false };
        if self.known {
            return !self.kept.test(label);
        }
        self.writer
            .routes
            .get(&label)
            .map_or_else(|| self.writer.candidates.test(label), |old| r.same_dest(old) && r.same_attrs(old))
    }

    /// A protocol number alone does not prove that a previous process
    /// served our routes. Reserve all existing labels before any allocation.
    pub fn find_old(&mut self, core: &mut Core) -> bool {
        if self.known || !self.kernel.present {
            return true;
        }
        if !core.krt_open() {
            return false;
        }
        for _ in 0..DUMP_ATTEMPTS {
            let mut occupied = Bmap::new();
            let mut unclaimed = Bmap::new();
            let mut inherited = Bmap::new();
            let result = core.krt_dump_routes(Some(LABEL_TABLE), |_, routes| {
                for r in routes {
                    let Some(label) = label_of(r) else { continue };
                    if r.protocol == RTPROT_BIRD {
                        if self.owns(r) {
                            inherited.set(label);
                            continue;
                        }
                        unclaimed.set(label);
                    }
                    occupied.set(label);
                }
            });
            if result.is_ok() {
                let previous = core.shared_state::<Handover>();
                self.writer.routes.clear();
                self.writer.candidates = inherited;
                unclaimed.iter().for_each(|l| previous.unclaimed.set(l));
                self.publish(core, occupied);
                return true;
            }
        }
        log_warn!(
            "{}: Incomplete label scan, blocking allocations until a successful scan",
            core.protos[self.pid].name
        );
        false
    }

    /// Only a complete scan can confirm that a reserved label is gone.
    pub fn keep(&mut self, core: &mut Core, labels: Bmap, own: Bmap) {
        if self.kernel.present {
            debug_assert!(self.known);
            self.writer.candidates = own;
            self.publish(core, labels);
        }
    }

    fn publish(&mut self, core: &mut Core, mut labels: Bmap) {
        let previous = &core.shared_state::<Handover>().unclaimed;
        if !previous.is_subset(&labels) {
            previous.iter().for_each(|l| labels.set(l));
        }
        if !self.known || !labels.is_subset(&self.kept) {
            let count = labels.iter().count();
            if count != 0 {
                log_info!(
                    "{}: Leaving {count} pre-existing MPLS labels untouched",
                    core.protos[self.pid].name
                );
            }
            if core.mpls_recovers() {
                labels.iter().for_each(|l| core.mpls_label_found(l));
            }
        }
        self.known = true;
        self.kept = labels;
        core.mpls_platform_ready(&self.kept);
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
        is_found |= routes.iter().filter_map(label_of).any(|label| label >= limit);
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
    for c in chosen.iter().rev() {
        if c.generation != iface_generation(core, &c.setting) || mpls::get(&c.setting) != Some(c.new) {
            continue;
        }
        if let Err(e) = change(core, pid, &c.setting, c.old) {
            log_warn!("{}: {} failed: {e}", core.protos[pid].name, mpls::command(&c.setting, c.old));
        }
    }
}
