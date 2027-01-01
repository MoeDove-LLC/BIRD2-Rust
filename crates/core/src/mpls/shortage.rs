//! What the administrator hears about ranges without enough labels.

use super::{DomainId, RangeId, MPLS_MAX_LABEL};
use crate::channel::ChannelId;
use crate::{log_warn, Core};
use bird_lib::Btime;

/// Warn when so many per cent of a range of labels are used, and again after it was less than the second one.
const FEW_LEFT: u64 = 90;
const ENOUGH_LEFT: u64 = 80;
/// Labels which will be free so soon do not count. After a restart of LDP, those which it had before rest for 5 s.
const SOON: Btime = Btime::secs(10);

/// Whether the log says that a range has few free labels.
#[derive(Clone, Copy, Default)]
pub struct LabelShortage {
    is_reported: bool,
}

impl LabelShortage {
    /// Tell the administrator in time that there will be no labels in a range which the channel has got by
    /// [`Core::mpls_range`]. Labels which rest are counted one by one, so this is not for each change.
    pub fn check(&mut self, core: &Core, ch: ChannelId, range: RangeId) {
        let Some((used, size)) = core.mpls_range_usage_at(ch, range, core.now() + SOON) else { return };
        let is_above = |percent: u64| u64::from(used) * 100 >= u64::from(size) * percent;
        if is_above(FEW_LEFT) && !self.is_reported {
            log_warn!(
                "{}: {used} of {size} labels are used, define a longer 'label range' in the MPLS domain",
                core.protos[core.channels[ch].proto].name
            );
        }
        self.is_reported = is_above(if self.is_reported { ENOUGH_LEFT } else { FEW_LEFT });
    }
}

impl Core {
    /// Why [`Core::mpls_label_new`] has given no label from a range, for the log. The consequence follows the reason,
    /// from which a comma separates it.
    pub fn mpls_why_no_label(&self, ch: ChannelId, range: RangeId, consequence: &str) -> String {
        if let Some(why) = self.mpls_exceeded_limit(ch, range) {
            return format!("{why}{consequence}. Protocol kernel has logged the command");
        }
        let domain = self.channels.get(ch).and_then(|c| c.mpls).map(|m| m.domain);
        let why = domain.and_then(|d| self.mpls_blocker(d, range));
        format!("{}{consequence}", why.unwrap_or_else(|| "No free labels".into()))
    }
    /// Labels of a range belong to a protocol which had its block there before a change of the configuration. It gives them
    /// back when its neighbors do not use them any more.
    pub(super) fn mpls_blocker(&self, domain: DomainId, range: RangeId) -> Option<String> {
        let d = self.mpls_domains.get(domain)?;
        let holder = self.protos.get(self.channels.get(d.block_inside(range)?)?.proto)?;
        Some(format!("Labels of range {} still belong to the block of {}", d.range(range)?.name, holder.name))
    }
    /// What the kernel accepts, when that is why there is no label: the range has free ones above the limit.
    pub(crate) fn mpls_exceeded_limit(&self, ch: ChannelId, range: RangeId) -> Option<String> {
        let (used, size) = self.mpls_range_usage(ch, range)?;
        self.mpls_obstacle(MPLS_MAX_LABEL).filter(|_| used < size)
    }
}
