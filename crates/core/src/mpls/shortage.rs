//! What the administrator hears about ranges without enough labels.

use super::RangeId;
use crate::channel::ChannelId;
use crate::{log_warn, Core};

/// Warn when so many per cent of a range of labels are used, and again after it was less than the second one.
const FEW_LEFT: u64 = 90;
const ENOUGH_LEFT: u64 = 80;

/// Whether the log says that a range has few free labels.
#[derive(Clone, Copy, Default)]
pub struct LabelShortage {
    is_reported: bool,
}

impl LabelShortage {
    /// Tell the administrator in time that there will be no labels in a range which the channel has got by
    /// [`Core::mpls_range`]. Labels which rest are counted one by one, so this is not for each change.
    pub fn check(&mut self, core: &Core, ch: ChannelId, range: RangeId) {
        let Some((used, size)) = core.mpls_range_usage(ch, range) else { return };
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
