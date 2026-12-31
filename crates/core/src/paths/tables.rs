//! Labels of a path protocol, and its routes in the table of paths and in that for MPLS.

use super::PathChannels;
use crate::attrs::{nexthops_of, Nexthop, Nexthops, Rta, Rtd, Rts};
use crate::channel::ChannelId;
use crate::iface::IfFlags;
use crate::mpls::RangeId;
use crate::proto::PState;
use crate::table::Rte;
use crate::{log_warn, Core};
use bird_lib::{Btime, IpAddr, NetAddr, Scope};

/// Warn when so many per cent of the range of labels are used, and again after it was less than the second one.
const FEW_LEFT: u64 = 90;
const ENOUGH_LEFT: u64 = 80;
/// Pause between looks at them. Labels which rest have to be counted one by one.
const PAUSE: Btime = Btime::secs(1);

/// Where packets of a path go.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PathHop {
    pub gateway: IpAddr,
    pub iface: u32,
    pub onlink: bool,
    /// Less one, as in [`Nexthop`].
    pub weight: u8,
    /// Label of the next router. Without one, it gets what is below that of the path.
    pub label: Option<u32>,
}

/// Tables and labels of a path protocol while it is up.
pub struct PathTables {
    source: Rts,
    paths: ChannelId,
    mpls: ChannelId,
    range: Option<RangeId>,
    /// There are changes since [`PathTables::finish`].
    has_changed: bool,
    /// The number of used labels has not changed since [`PathTables::check_labels`], which looked at them at that
    /// time.
    is_counted: bool,
    counted_at: Btime,
    /// It was reported that there are few free labels.
    is_short: bool,
}

impl PathTables {
    pub fn new(source: Rts, channels: PathChannels, mpls: ChannelId) -> PathTables {
        let paths = channels.paths;
        PathTables {
            source,
            paths,
            mpls,
            range: None,
            has_changed: false,
            is_counted: true,
            counted_at: Btime::ZERO,
            is_short: false,
        }
    }
    /// The protocol is up from now on.
    pub fn begin(&mut self, core: &mut Core) {
        for ch in [self.paths, self.mpls] {
            // They only import.
            core.channel_disable_export(ch);
        }
        core.proto_notify_state(core.channels[self.mpls].proto, PState::Up);
        *self = PathTables {
            range: core.mpls_range(self.mpls, None),
            is_counted: false,
            counted_at: Btime::ZERO,
            is_short: false,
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
    /// Tell the administrator in time that there will be no labels. To be called after each piece of work.
    pub fn check_labels(&mut self, core: &Core) {
        if self.is_counted || core.now() < self.counted_at + PAUSE {
            return;
        }
        (self.is_counted, self.counted_at) = (true, core.now());
        let Some((used, size)) = self.label_usage(core) else { return };
        let is_above = |percent: u64| u64::from(used) * 100 >= u64::from(size) * percent;
        if is_above(FEW_LEFT) && !self.is_short {
            log_warn!(
                "{}: {used} of {size} labels are used, define a longer 'label range' in the MPLS domain",
                core.protos[core.channels[self.mpls].proto].name
            );
        }
        self.is_short = is_above(if self.is_short { ENOUGH_LEFT } else { FEW_LEFT });
    }

    /// Attributes of a path or an entry with these next hops, `None` when their interfaces are gone.
    pub fn forward(&self, core: &Core, hops: impl IntoIterator<Item = PathHop>) -> Option<Rta> {
        let nexthop = |h: PathHop| {
            Some(Nexthop {
                gw: h.gateway,
                iface: Some(core.if_find_by_index(h.iface)?),
                onlink: h.onlink,
                weight: h.weight,
                labels: h.label.into_iter().collect(),
                ..Nexthop::default()
            })
        };
        let nh = nexthops_of(hops.into_iter().filter_map(nexthop));
        (!nh.is_empty()).then(|| Rta { nh, ..Rta::new(self.source, Scope::Universe, Rtd::Unicast) })
    }
    /// Attributes of an entry for packets whose path ends at this router. It looks at what is below the label.
    pub fn local(&self, core: &Core) -> Option<Rta> {
        let mut ifaces = core.ifaces.list.iter();
        let lo = ifaces.find(|i| i.is_up() && i.has(IfFlags::LOOPBACK))?.clone();
        let nh = Nexthops::from_iter([Nexthop { iface: Some(lo), ..Nexthop::default() }]);
        Some(Rta { nh, ..Rta::new(self.source, Scope::Universe, Rtd::Unicast) })
    }
    pub fn put_path(&mut self, core: &mut Core, net: NetAddr, attrs: Option<Rta>) {
        self.put(core, self.paths, net, attrs);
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
