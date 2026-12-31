//! Restrictions carried by BGP attributes, including across protocol boundaries.

use super::*;

pub const COMM_NO_EXPORT: u32 = 0xffff_ff01;
pub const COMM_NO_ADVERTISE: u32 = 0xffff_ff02;
pub const COMM_NO_EXPORT_SUBCONFED: u32 = 0xffff_ff03;
pub const EA_BGP_OTC: EaCode = ea_code(ProtoClassId::Bgp, 35);

const LIMITS: [u32; 4] = [COMM_NO_EXPORT, COMM_NO_ADVERTISE, COMM_NO_EXPORT_SUBCONFED, COMM_LLGR_STALE];

/// Union of restrictions on a route or its contributors. Other communities
/// remain ordinary policy data.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Propagation(u32);

impl FromIterator<u32> for Propagation {
    fn from_iter<I: IntoIterator<Item = u32>>(iter: I) -> Self {
        Self(iter.into_iter().fold(0, |bits, value| bits | Self::bit(value)))
    }
}

impl Propagation {
    fn bit(community: u32) -> u32 {
        match community {
            COMM_NO_EXPORT => 1,
            COMM_NO_ADVERTISE => 2,
            COMM_NO_EXPORT_SUBCONFED => 4,
            COMM_LLGR_STALE => 8,
            _ => 0,
        }
    }

    pub fn contains(self, community: u32) -> bool {
        self.0 & Self::bit(community) != 0
    }

    pub fn communities(self) -> impl Iterator<Item = u32> {
        LIMITS.into_iter().filter(move |&c| self.contains(c))
    }

    pub fn merge(&mut self, attrs: &EaList) {
        self.0 |= attrs.propagation().0;
    }

    /// Restore inherited restrictions without dropping other policy decisions.
    pub fn save(self, attrs: &mut EaList) {
        let present = attrs.community_restrictions();
        let missing = Self(self.0 & !present.0);
        if missing.0 == 0 {
            return;
        }
        let old = attrs.get_data(EA_BGP_COMMUNITY).map_or(&[][..], |d| d);
        let union = sets::from_iter(sets::iter::<u32>(old).chain(missing.communities()));
        let flags = attrs.find(EA_BGP_COMMUNITY).map_or(0xc0, |a| a.flags);
        attrs.set(Eattr::new(EA_BGP_COMMUNITY, flags, EaType::IntSet, union.into()));
    }
}

impl EaList {
    fn community_restrictions(&self) -> Propagation {
        self.get_data(EA_BGP_COMMUNITY).map(|data| sets::iter::<u32>(data).collect()).unwrap_or_default()
    }

    pub fn propagation(&self) -> Propagation {
        Propagation(self.get_int(EA_PROPAGATION, 0) | self.community_restrictions().0)
    }

    pub fn llgr_stale(&self) -> bool {
        Propagation(self.get_int(EA_PROPAGATION, 0)).contains(COMM_LLGR_STALE)
            || self.get_data(EA_BGP_COMMUNITY).is_some_and(|list| sets::contains(list, COMM_LLGR_STALE))
    }

    pub fn bgp_otc(&self) -> Option<u32> {
        self.find(EA_BGP_OTC).map(|a| a.val.int())
    }

    pub fn otc_added_by_filter(&self) -> bool {
        self.find(EA_RECEIVED_OTC).is_none() && self.find(EA_BGP_OTC).is_some_and(|a| a.fresh)
    }

    pub fn received_otc(&self) -> Option<u32> {
        self.find(EA_RECEIVED_OTC).map(|a| a.val.int()).or_else(|| self.bgp_otc())
    }

    pub fn otc_changed(&self) -> bool {
        self.find(EA_RECEIVED_OTC).is_some_and(|a| Some(a.val.int()) != self.bgp_otc())
    }

    /// Confederation in which this OTC is known to be a member AS number.
    pub fn otc_confed(&self) -> Option<u32> {
        self.find(EA_OTC_CONFED).map(|a| a.val.int())
    }

    pub fn record_confed_otc(&mut self, confed: u32) {
        self.set_int(EA_OTC_CONFED, 0, EaType::Int, confed);
    }

    /// Save only facts which a policy write could erase. Fresh attributes
    /// come from the current filter, not from its input.
    pub(crate) fn preserve_propagation(&mut self, code: EaCode) {
        const ORIGINATOR: EaCode = ea_code(ProtoClassId::Bgp, 9);
        const CLUSTERS: EaCode = ea_code(ProtoClassId::Bgp, 10);
        match code {
            ORIGINATOR | CLUSTERS => {
                // A policy-edited reflection path is no proof that the
                // contributors shared the same originator and clusters.
                if let Some(peer) = self.iter_mut().find(|a| a.id == EA_BGP_INPUT) {
                    peer.flags |= INPUT_RR_CHANGED;
                }
            }
            EA_BGP_COMMUNITY if self.find(code).is_some_and(|a| !a.fresh) => {
                let restrictions = self.propagation();
                if restrictions.0 != 0 {
                    self.set_int(EA_PROPAGATION, 0, EaType::Int, restrictions.0);
                }
            }
            EA_BGP_OTC if self.find(EA_RECEIVED_OTC).is_none() => {
                if let Some(a) = self.find(code).filter(|a| !a.fresh) {
                    self.set_int(EA_RECEIVED_OTC, 0, EaType::Int, a.val.int());
                }
            }
            _ => {}
        }
    }
}
