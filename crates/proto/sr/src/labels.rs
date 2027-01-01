//! Our labels in the MPLS domain. Both blocks are reserved as a whole, so a label in them never means anything else.
//! Those which have an entry are leased one by one as well: others keep away from them when the blocks change.

use crate::config::{block_of, SrConfig};
use crate::proto::Sr;
use bird_core::linkstate::LabelBlocks;
use bird_core::mpls::{RangeId, RangeTaken};
use bird_core::prelude::*;

/// Labels of others are looked at again after this time.
const RETRY: Btime = Btime::secs(1);

/// A reserved range with its name, and its labels when that was done.
struct Block {
    range: RangeId,
    name: String,
    labels: LabelBlocks,
}

/// Ranges of labels which we use.
pub(crate) struct Ranges {
    mpls: ChannelId,
    /// The global and the local block
    blocks: [Option<Block>; 2],
    /// For labels of adjacencies which are not configured
    pub dynamic: Option<RangeId>,
    /// Ranges which we have used before. They are returned when the last label from them is.
    former: Vec<RangeId>,
    /// Another block could not be reserved yet.
    pub retry: Option<Btime>,
}

impl Ranges {
    pub fn new(mpls: ChannelId) -> Ranges {
        Ranges { mpls, blocks: [None, None], dynamic: None, former: vec![], retry: None }
    }
    /// The global and the local block as far as they are ours, in place of those of the configuration.
    pub fn blocks(&self) -> [LabelBlocks; 2] {
        self.blocks.each_ref().map(|b| b.as_ref().map(|b| b.labels.clone()).unwrap_or_default())
    }

    /// Names of their ranges. The configuration may have others already.
    pub fn block_names(&self) -> [&str; 2] {
        self.blocks.each_ref().map(|b| b.as_ref().map_or("", |b| &b.name))
    }

    /// Our present labels which others know are below this one.
    pub fn end_of_blocks(&self) -> u32 {
        let blocks = self.blocks.iter().flatten().flat_map(|b| b.labels.iter());
        blocks.map(|b| b.start + b.length).max().unwrap_or(0)
    }

    /// Reserve the blocks of the configuration. When others have labels there, or the kernel does not accept them although
    /// protocol `kernel` has tried to change that, the error tells why, and the old blocks stay until it works.
    pub fn reserve(&mut self, core: &mut Core, cf: &SrConfig) -> Result<(), String> {
        let mut new = [None, None];
        for (name, block) in cf.block_names().into_iter().zip(&mut new) {
            match core.mpls_range_reserve(self.mpls, name) {
                Ok(range) => {
                    let labels = block_of(self.bounds(core, range));
                    *block = Some(Block { range, name: name.into(), labels });
                }
                Err(taken) => {
                    self.retry = Some(core.now() + RETRY);
                    self.give_up(core, new);
                    return Err(self.describe(core, name, taken));
                }
            }
        }
        if let Some(why) = core.mpls_obstacle(cf.end_of_blocks()) {
            self.give_up(core, new);
            return Err(why);
        }
        let old = std::mem::replace(&mut self.blocks, new);
        self.former.extend(old.into_iter().flatten().map(|b| b.range));
        Ok(())
    }
    /// We may wait for one of the new blocks for a long time, so others may have them.
    fn give_up(&mut self, core: &mut Core, new: [Option<Block>; 2]) {
        self.former.extend(new.into_iter().flatten().map(|b| b.range));
        self.return_former(core);
    }
    fn bounds(&self, core: &Core, range: RangeId) -> (u32, u32) {
        let domain = core.channels[self.mpls].mpls.map(|m| m.domain);
        domain.and_then(|d| core.mpls_domains[d].range(range)).map_or((0, 0), |r| (r.lo, r.hi))
    }
    /// Take the range for other labels which the channel has now. Returns whether it is another one than before.
    pub fn update_dynamic(&mut self, core: &mut Core) -> bool {
        let old = std::mem::replace(&mut self.dynamic, core.mpls_range(self.mpls, None));
        self.former.extend(old.filter(|r| self.dynamic != Some(*r)));
        old.is_some() && old != self.dynamic
    }
    /// Can the label be used for an adjacency: does it come from the present range for other labels, and does the kernel
    /// accept it?
    pub fn is_usable(&self, core: &Core, label: u32) -> bool {
        let (lo, hi) = self.dynamic.map_or((0, 0), |r| self.bounds(core, r));
        (lo..hi).contains(&label) && core.mpls_obstacle(label + 1).is_none()
    }
    /// Return ranges which are not used any more.
    pub fn return_former(&mut self, core: &mut Core) {
        let is_used =
            |r: &RangeId| self.dynamic == Some(*r) || self.blocks.iter().flatten().any(|b| b.range == *r);
        self.former.retain(|r| !is_used(r) && !core.mpls_range_return(self.mpls, *r));
    }

    /// An entry needs a lease of its label. `false` when somebody else has it.
    pub fn lease(&self, core: &mut Core, label: u32) -> bool {
        let blocks = self.blocks.iter().flatten().map(|b| b.range);
        core.mpls_has_label(self.mpls, label)
            || blocks
                .chain(self.former.iter().copied())
                .any(|r| core.mpls_label_take(self.mpls, r, label).is_ok())
    }
    /// The entry is gone. Others do not get the label before the rest is over.
    pub fn free(&self, core: &mut Core, label: u32, rest: Btime) {
        if core.mpls_has_label(self.mpls, label) {
            core.mpls_label_free(self.mpls, label, rest);
        }
    }
    /// Why an adjacency has no label
    pub fn why_no_label(&self, core: &Core) -> String {
        let consequence = ", some adjacencies have none";
        self.dynamic.map_or(String::new(), |r| core.mpls_why_no_label(self.mpls, r, consequence))
    }
    /// A label for an adjacency
    pub fn new_label(&self, core: &mut Core) -> Option<u32> {
        core.mpls_label_new(self.mpls, self.dynamic?)
    }
    /// Number of labels in use and that of all, of the blocks and of the other range
    pub fn usage(&self, core: &Core) -> [Option<(u32, u32)>; 3] {
        let blocks = self.blocks.each_ref().map(|b| b.as_ref().map(|b| b.range));
        [blocks[0], blocks[1], self.dynamic].map(|r| core.mpls_range_usage(self.mpls, r?))
    }
}

impl Ranges {
    /// Why a range is not ours
    fn describe(&self, core: &Core, range: &str, taken: RangeTaken) -> String {
        let who = taken.by.and_then(|p| core.protos.get(p)).map(|p| p.name.clone());
        match (taken.label, who) {
            (Some(label), Some(who)) => format!("Label {label} of range {range} is still used by {who}"),
            // It was returned by a protocol which has ended, and its neighbors may not know it yet.
            (Some(label), None) => format!("Label {label} of range {range} was used just now"),
            (None, Some(who)) => {
                // Another instance keeps its blocks until it gets the new ones, as we do.
                let other = taken.by.and_then(|p| core.proto_ref::<Sr>(p)).filter(|o| o.waits_for.is_some());
                let is_ours = |name: &&str| self.block_names().contains(name);
                let waits_for_us = other.is_some_and(|o| o.conf().block_names().iter().any(is_ours));
                let advice =
                    if waits_for_us { ", which waits for one of ours: restart one of them" } else { "" };
                format!("Label range {range} is used by {who}{advice}")
            }
            (None, None) => format!("There is no label range {range}"),
        }
    }
}
