//! Labels of a path protocol, and its routes in the table of paths and in that for MPLS.

use super::{PathChannels, PathEntry, PathHop};
use crate::attrs::*;
use crate::channel::ChannelId;
use crate::conf::ProtoConfig;
use crate::mpls::{LabelShortage, RangeId};
use crate::proto::{DownCode, PState, ProtoId};
use crate::table::Rte;
use crate::{log_warn, Core};
use bird_lib::{Btime, NetAddr, NetType, Scope};

/// Pause between looks at the number of used labels. Those which rest have to be counted one by one.
const PAUSE: Btime = Btime::secs(1);

/// Tables and labels of a path protocol while it is up.
pub struct PathTables {
    source: Rts,
    pub channels: PathChannels,
    /// The channel for labels
    pub mpls: ChannelId,
    range: Option<RangeId>,
    /// There are changes since [`PathTables::finish`].
    has_changed: bool,
    /// The number of used labels has not changed since [`PathTables::check_labels`], which looked at them at that
    /// time, and none will be free without a change, as a resting one.
    is_counted: bool,
    counted_at: Btime,
    shortage: LabelShortage,
}

impl PathTables {
    /// For the hook `init`: create the channels for IPv4 and for labels, which the parser has seen to.
    pub fn new(core: &mut Core, pid: ProtoId, cf: &ProtoConfig, source: Rts) -> PathTables {
        let channels = core.path_channels_add(pid, cf, NetType::Ip4).expect("no channel for paths");
        let mpls = core.proto_add_channel(pid, cf.mpls_channel().expect("no channel for labels"));
        core.channels[mpls].reloadable = true;
        let slot = &mut core.protos[pid];
        slot.rejects_own = true;
        slot.any_order = true;
        PathTables {
            source,
            channels,
            mpls,
            range: None,
            has_changed: false,
            is_counted: true,
            counted_at: Btime::ZERO,
            shortage: LabelShortage::default(),
        }
    }
    /// The protocol is up from now on.
    pub fn begin(&mut self, core: &mut Core) {
        for ch in [self.channels.paths, self.mpls] {
            // They only import.
            core.channel_disable_export(ch);
        }
        core.proto_notify_state(core.channels[self.mpls].proto, PState::Up);
        *self = PathTables {
            range: core.mpls_range(self.mpls, None),
            is_counted: false,
            counted_at: Btime::ZERO,
            shortage: LabelShortage::default(),
            ..*self
        };
    }
    /// The configuration of the MPLS channel may have changed. `false` when our labels do not fit into its range
    /// any more, so the protocol has to be restarted.
    pub fn reconfigure(&mut self, core: &mut Core) -> bool {
        self.is_counted = false;
        core.mpls_range(self.mpls, None) == self.range
    }

    pub fn new_label(&mut self, core: &mut Core) -> Option<u32> {
        self.is_counted = false;
        core.mpls_label_new(self.mpls, self.range?)
    }
    /// Its entry has to be withdrawn before. Nobody gets the label before the time has passed.
    pub fn free_label(&mut self, core: &mut Core, label: u32, rest: Btime) {
        self.is_counted = false;
        core.mpls_label_free(self.mpls, label, rest);
    }
    /// Labels which nobody can get now, and the size of the range.
    pub fn label_usage(&self, core: &Core) -> Option<(u32, u32)> {
        core.mpls_range_usage(self.mpls, self.range?)
    }
    /// See [`Core::mpls_why_no_label`].
    pub fn why_no_label(&self, core: &Core, consequence: &str) -> String {
        self.range.map_or(String::new(), |r| core.mpls_why_no_label(self.mpls, r, consequence))
    }
    /// Tell the administrator in time that there will be no labels. To be called after each piece of work.
    pub fn check_labels(&mut self, core: &Core) {
        if self.is_counted || core.now() < self.counted_at + PAUSE {
            return;
        }
        (self.is_counted, self.counted_at) = (true, core.now());
        if let Some(range) = self.range {
            self.shortage.check(core, self.mpls, range);
            self.is_counted = !core.mpls_range_rests(self.mpls, range);
        }
    }

    /// To be called when protocol `kernel` has something new to say while this one is up. When the kernel does not
    /// accept all labels below `end` any more, which neighbors have from us, the protocol goes down, which tells them,
    /// and begins again when it can. Returns whether it goes on.
    pub fn kernel_changed(&self, core: &mut Core, end: u32) -> bool {
        let pid = core.channels[self.mpls].proto;
        if core.mpls_obstacle(end).is_none() {
            self.warn_without_kernel(core);
            return true;
        }
        // There may be more changes until the end.
        if !core.protos[pid].restart_scheduled() {
            log_warn!("{}: Kernel does not accept our labels", core.protos[pid].name);
            core.proto_schedule_down(pid, true, DownCode::None);
        }
        false
    }
    /// The number behind the highest label of ours, for [`PathTables::kernel_changed`].
    pub fn labels_end(&self, core: &Core) -> u32 {
        core.mpls_labels_end(self.mpls)
    }
    pub fn warn_without_kernel(&self, core: &Core) {
        if core.mpls_kernel().is_none() {
            log_warn!(
                "{}: Packets with our labels are dropped, as no protocol kernel has the channel 'mpls'",
                core.protos[core.channels[self.mpls].proto].name
            );
        }
    }

    /// Attributes of a path or an entry with these next hops, `None` when their interfaces are gone.
    pub fn forward(&self, core: &Core, hops: impl IntoIterator<Item = PathHop>) -> Option<Rta> {
        let nexthop = |PathHop { to, label }: PathHop| {
            Some(Nexthop {
                gw: to.gateway,
                iface: Some(core.if_find_by_index(to.iface)?),
                onlink: to.onlink,
                weight: to.weight,
                labels: label.into_iter().collect(),
                ..Nexthop::default()
            })
        };
        let nh = nexthops_of(hops.into_iter().filter_map(nexthop));
        (!nh.is_empty()).then(|| Rta { nh, ..Rta::new(self.source, Scope::Universe, Rtd::Unicast) })
    }
    /// Attributes of an entry for packets whose path ends at this router. It looks at what is below the label.
    pub fn local(&self, core: &Core) -> Option<Rta> {
        let lo = core.path_loopback()?.clone();
        let nh = Nexthops::from_iter([Nexthop { iface: Some(lo), ..Nexthop::default() }]);
        Some(Rta { nh, ..Rta::new(self.source, Scope::Universe, Rtd::Unicast) })
    }
    pub fn entry(&self, core: &Core, entry: PathEntry) -> Option<Rta> {
        match entry {
            PathEntry::Local => self.local(core),
            PathEntry::Forward(hops) => self.forward(core, hops),
        }
    }
    pub fn put_path(&mut self, core: &mut Core, net: NetAddr, attrs: Option<Rta>) {
        self.put(core, self.channels.paths, net, attrs);
    }
    /// What to do with packets which have a label of ours.
    pub fn put_entry(&mut self, core: &mut Core, label: u32, attrs: Option<Rta>) {
        self.put(core, self.mpls, NetAddr::Mpls { label }, attrs);
    }
    fn put(&mut self, core: &mut Core, ch: ChannelId, net: NetAddr, attrs: Option<Rta>) {
        let Some(src) = core.protos[core.channels[ch].proto].main_source.clone() else { return };
        self.has_changed = true;
        let pref = core.channels[ch].preference;
        core.rte_update_later(ch, net, attrs.map(|a| Rte::new(Rta { pref, ..a }, &src)), src);
    }
    /// Entries have to be in the kernel before neighbors hear about their labels, as they begin to use them at
    /// once.
    pub fn finish(&mut self, core: &mut Core) {
        if std::mem::take(&mut self.has_changed) {
            core.run_announcements();
            core.krt_flush();
        }
    }
}

/// Attributes of the path to a router: those of [`PathTables::forward`] with the metric of the IGP, and with our label
/// for the path, which others may announce as that of the router.
pub fn path_attributes(mut a: Rta, metric: u32, label: Option<u32>) -> Rta {
    if metric != IGP_METRIC_UNKNOWN {
        a.eattrs.set_int(EA_GEN_IGP_METRIC, 0, EaType::Int, metric);
    }
    if let Some(label) = label {
        a.eattrs.set_int(EA_MPLS_LABEL, 0, EaType::Int, label);
    }
    a
}
