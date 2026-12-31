//! Ranges of labels which one protocol has for itself, such as the blocks of segment routing. Its
//! neighbors know them, so a label there never means anything else, and overlapping ranges are an error
//! and not just a warning.

use super::{CfResult, Parser, ProtoConfig};
use crate::mpls::{MplsChannelSpec, MplsDomainConfig, MplsRangeConfig};
use std::rc::Rc;

impl Parser<'_> {
    /// Range of a domain with a usual name. It is added with these bounds when the user has not defined it.
    pub fn usual_mpls_range(
        &self,
        d: &MplsDomainConfig,
        name: &str,
        start: u32,
        length: u32,
    ) -> Rc<MplsRangeConfig> {
        let mut ranges = d.ranges.borrow_mut();
        if let Some(r) = ranges.iter().find(|r| r.name == name) {
            return r.clone();
        }
        let (domain, name) = (d.name.clone(), name.to_string());
        let r = MplsRangeConfig { domain, name, start: Some(start), length: Some(length), implicit: true };
        ranges.push(Rc::new(r));
        ranges[ranges.len() - 1].clone()
    }

    /// Does the range belong to one protocol alone? To be asked at the end of the configuration, see
    /// [`Parser::check_at_end`].
    pub fn check_own_mpls_range(&self, user: &ProtoConfig, own: &MplsRangeConfig) -> CfResult {
        let is_it = |r: &MplsRangeConfig| r.domain == own.domain && r.name == own.name;
        let channels = self.cf.protos.iter().flat_map(|p| p.channels.iter().map(move |c| (p, c)));
        for (p, c) in channels {
            let range = c.spec_opt::<MplsChannelSpec>().and_then(|s| s.range.as_ref());
            if range.is_some_and(|r| is_it(r)) {
                return self.err(format!(
                    "Label range {} belongs to protocol {} alone, so the channel 'mpls' of {} needs another one",
                    own.name, user.name, p.name
                ));
            }
        }
        let text = |r: &MplsRangeConfig| {
            let (lo, hi) = r.bounds();
            format!("{} ({lo}-{})", r.name, hi.saturating_sub(1))
        };
        let (lo, hi) = own.bounds();
        let domain = self.cf.mpls_domains.iter().find(|d| d.name == own.domain);
        for r in domain.iter().flat_map(|d| d.ranges.borrow().clone()).filter(|r| !is_it(r)) {
            let (start, end) = r.bounds();
            if start < hi && lo < end {
                return self.err(format!(
                    "Label range {} belongs to protocol {} alone, but overlaps with range {}. Change one of them in \
                     MPLS domain {}: 'label range {} {{ start <n>; length <n>; }};'",
                    text(own),
                    user.name,
                    text(&r),
                    own.domain,
                    own.name
                ));
            }
        }
        Ok(())
    }
}
