//! Restrictions shared by all groups of one aggregate prefix.

use crate::group::Routes;
use crate::{Bucket, Store};
use bird_core::attrs::{Propagation, EA_BGP_MED, EA_BGP_OTC, PROPAGATION_LIMITS};
use bird_core::prelude::*;
use std::collections::{BTreeMap, BTreeSet};

/// Missing and present with value zero are different for both attributes.
#[derive(Clone, Copy, Eq, PartialEq, Ord, PartialOrd)]
struct Values {
    med: Option<u32>,
    otc: Option<u32>,
    confed: Option<u32>,
}

impl Values {
    fn of(r: &Rte, ip: bool) -> Option<Self> {
        let attrs = &r.attrs.eattrs;
        let ip = ip && r.src.uses_unicast_otc();
        if ip && attrs.otc_changed() {
            return None;
        }
        Some(Self {
            med: attrs.received_med(),
            otc: ip.then(|| attrs.received_otc()).flatten(),
            confed: ip.then(|| attrs.otc_confed()).flatten(),
        })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Policy {
    values: Values,
    limits: Propagation,
}

impl Policy {
    /// With a single group per prefix there is no sibling index to maintain.
    pub fn single(routes: &Routes, ip: bool) -> Option<Self> {
        let mut members = routes.iter();
        let first = members.next()?;
        let values = Values::of(first, ip)?;
        let mut limits = first.attrs.eattrs.propagation();
        for r in members {
            if Values::of(r, ip)? != values {
                return None;
            }
            limits.merge(&r.attrs.eattrs);
        }
        Some(Self { values, limits })
    }

    pub fn seed(self, attrs: &mut EaList) {
        if let Some(med) = self.values.med {
            attrs.set_int(EA_BGP_MED, 0x80, EaType::Int, med);
        } else {
            attrs.remove(EA_BGP_MED);
        }
        if let Some(otc) = self.values.otc {
            attrs.set_int(EA_BGP_OTC, 0xc0, EaType::Int, otc);
            if let Some(id) = self.values.confed {
                attrs.record_confed_otc(id);
            }
        }
    }

    /// Ordinary communities can be rewritten by the merge. OTC cannot.
    pub fn finish(self, attrs: &mut EaList) -> Option<()> {
        if self.values.otc.is_some() && attrs.bgp_otc() != self.values.otc {
            return None;
        }
        self.limits.save(attrs);
        Some(())
    }
}

/// Most prefixes have no siblings even when the configuration allows them.
/// Start keeping counts when a second group first appears and keep them
/// until the prefix is withdrawn, to avoid rescanning a large first group.
pub(super) enum Groups {
    One(u32),
    Shared(Box<Prefix>),
}

impl Groups {
    pub fn add(&mut self, id: u32, buckets: &Store<Bucket>) {
        if let Self::One(first) = *self {
            let mut prefix = Box::<Prefix>::default();
            prefix.groups.insert(first);
            let b = &buckets[first];
            for r in b.routes.iter() {
                prefix.adjust(b.key.net.net_type().is_ip(), r, true);
            }
            *self = Self::Shared(prefix);
        }
        if let Self::Shared(prefix) = self {
            prefix.groups.insert(id);
        }
    }

    pub fn remove_last(&mut self, id: u32) -> bool {
        let Self::Shared(prefix) = self else { return true };
        prefix.groups.remove(&id);
        prefix.groups.is_empty()
    }
}

/// Counts let us revisit siblings only when their shared policy changes.
#[derive(Default)]
pub(super) struct Prefix {
    pub groups: BTreeSet<u32>,
    limits: [u32; PROPAGATION_LIMITS.len()],
    values: BTreeMap<Option<Values>, u32>,
}

impl Prefix {
    pub fn policy(&self) -> Option<Policy> {
        if self.values.len() != 1 {
            return None;
        }
        let values = (*self.values.first_key_value()?.0)?;
        let limits = PROPAGATION_LIMITS
            .into_iter()
            .zip(self.limits)
            .filter_map(|(code, n)| (n != 0).then_some(code))
            .collect();
        Some(Policy { values, limits })
    }

    fn adjust(&mut self, ip: bool, r: &Rte, add: bool) {
        let attrs = &r.attrs.eattrs;
        let limits = attrs.propagation();
        let update = |count: &mut u32| if add { *count += 1 } else { *count -= 1 };
        for (code, count) in PROPAGATION_LIMITS.into_iter().zip(&mut self.limits) {
            if limits.contains(code) {
                update(count);
            }
        }
        let values = Values::of(r, ip);
        let count = self.values.entry(values).or_default();
        update(count);
        if *count == 0 {
            self.values.remove(&values);
        }
    }

    pub fn replace(&mut self, ip: bool, old: Option<&Rte>, new: Option<&Rte>) -> bool {
        let previous = self.policy();
        if let Some(r) = old {
            self.adjust(ip, r, false);
        }
        if let Some(r) = new {
            self.adjust(ip, r, true);
        }
        self.policy() != previous
    }
}
