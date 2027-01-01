//! MPLS label domains and forwarding equivalence classes (`nest/mpls.c`).
//!
//! A *domain* is a space of labels, usually one for the whole router. It has named
//! *ranges*, from which protocols allocate labels. Both are defined by the
//! configuration and stay until all labels are released.
//!
//! A protocol which distributes labels has an MPLS channel and a map of classes
//! ([`FecMap`]) set up by [`Core::proto_setup_mpls_map`]. The table passes its
//! accepted routes to [`Core::mpls_handle_rte`], which finds a class of a route
//! according to its attribute `mpls_policy`, stores the label of the class in the
//! attribute `mpls_label` and announces the respective route in the MPLS channel.
//! A class exists as long as some route in the table uses it.
//!
//! Protocols which need labels without such routes, or given ones from several ranges, take them
//! directly by [`Core::mpls_label_new`] and [`Core::mpls_label_take`].
//!
//! Protocol `kernel` installs routes of MPLS tables. [`Core::mpls_kernel`] says what the kernel can do.

mod domain;
mod fec;
mod lease;
mod path;
mod setup;
mod shortage;
mod show;

pub use domain::{DomainId, MplsDomain, MplsRange, RangeId};
pub use fec::FecMap;
pub use lease::{LabelTaken, RangeTaken};
pub use path::SHOW_MPLS_PATH;
pub use setup::{MplsHook, MplsKernel, MplsNotice, MplsSetup};
pub use shortage::LabelShortage;
pub use show::{SHOW_MPLS_LABELS, SHOW_MPLS_RANGES};

use crate::attrs::Rta;
use bird_lib::ip::MPLS_NULL;
use std::cell::RefCell;
use std::rc::Rc;

/// Labels must be lower.
pub const MPLS_MAX_LABEL: u32 = 1 << 20;
/// Labels below this one have a special meaning (RFC 3032) and are never
/// allocated.
pub const MPLS_FIRST_LABEL: u32 = 16;
/// The router wants to see this label in place of one of its own, for IPv4 and IPv6 below it, or none at all (RFC 3032
/// 2.1).
pub const EXPLICIT_NULL: u32 = 0;
pub const EXPLICIT_NULL6: u32 = 2;
pub const IMPLICIT_NULL: u32 = MPLS_NULL;

/// `MPLS_POLICY_*`
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[repr(u8)]
pub enum LabelPolicy {
    None = 0,
    Static = 1,
    #[default]
    Prefix = 2,
    Aggregate = 3,
    Vrf = 4,
}

#[derive(Debug)]
pub struct MplsDomainConfig {
    pub name: String,
    pub ranges: RefCell<Vec<Rc<MplsRangeConfig>>>,
}
impl MplsDomainConfig {
    /// Range by name; one of the predefined ones, `static` and `dynamic`, always
    /// exists.
    pub fn range(&self, name: &str) -> Rc<MplsRangeConfig> {
        let ranges = self.ranges.borrow();
        ranges.iter().find(|r| r.name == name).unwrap_or(&ranges[1]).clone()
    }
}
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct MplsRangeConfig {
    pub domain: String,
    pub name: String,
    pub start: Option<u32>,
    pub length: Option<u32>,
    pub implicit: bool,
}

/// Options of an MPLS channel.
#[derive(Clone, Debug)]
pub struct MplsChannelSpec {
    pub domain: Rc<MplsDomainConfig>,
    /// `None` is the range `dynamic`.
    pub range: Option<Rc<MplsRangeConfig>>,
    pub label_policy: LabelPolicy,
}
impl MplsChannelSpec {
    fn range_name(&self) -> &str {
        self.range.as_ref().map_or("dynamic", |r| &r.name)
    }
}

/// State of an MPLS channel (`struct mpls_channel`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct MplsChannel {
    pub domain: DomainId,
    pub range: RangeId,
    /// Policy which the protocol should put into its routes as the attribute
    /// `mpls_policy`.
    pub label_policy: LabelPolicy,
    /// Number of times the range was changed after it had run out of labels.
    /// Routes refused before have to be tried again.
    pub(crate) range_changes: u32,
}

/// Label stack stored in `EA_MPLS_LABEL`, top label first.
pub fn mpls_label(a: &Rta) -> Option<u32> {
    a.eattrs.find(crate::attrs::EA_MPLS_LABEL).map(|e| e.val.int())
}
