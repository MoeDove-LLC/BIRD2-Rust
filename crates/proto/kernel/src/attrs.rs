//! Attributes of kernel routes, `krt_*` in filters.

use bird_core::prelude::*;
use bird_core::sys::netlink::route::{METRICS_MAX, RTAX_CC_ALGO, RTAX_FEATURES, RTAX_LOCK};

const fn code(id: u8) -> EaCode {
    ea_code(ProtoClassId::Kernel, id)
}

/// Origin of a learned route, `RTPROT_*`.
pub const EA_KRT_SOURCE: EaCode = code(0);
pub const EA_KRT_METRIC: EaCode = code(1);
pub const EA_KRT_PREFSRC: EaCode = code(0x10);
pub const EA_KRT_REALM: EaCode = code(0x11);
pub const EA_KRT_SCOPE: EaCode = code(0x12);
/// Code of the route metric with number zero (`RTAX_*`).
const METRICS_OFFSET: u8 = 0x20;

pub(crate) const fn metric_code(rtax: u8) -> EaCode {
    code(METRICS_OFFSET + rtax)
}
pub(crate) const EA_KRT_METRICS: EaCode = metric_code(0);
const EA_KRT_LOCK: EaCode = metric_code(RTAX_LOCK);
const EA_KRT_FEATURES: EaCode = metric_code(RTAX_FEATURES);

const fn int(name: &'static str, id: EaCode) -> AttrDef {
    AttrDef::new(name, EaType::Int, Ty::Int, id)
}
const fn rtax(name: &'static str, id: u8) -> AttrDef {
    int(name, metric_code(id))
}
/// Is the metric locked against changes by the kernel?
const fn lock(name: &'static str, id: u8) -> AttrDef {
    AttrDef::new(name, EaType::Bitfield, Ty::Bool, EA_KRT_LOCK).bit(id)
}
const fn feature(name: &'static str, bit: u8) -> AttrDef {
    AttrDef::new(name, EaType::Bitfield, Ty::Bool, EA_KRT_FEATURES).bit(bit)
}

pub(crate) const ATTRS: &[AttrDef] = &[
    int("krt_source", EA_KRT_SOURCE),
    int("krt_metric", EA_KRT_METRIC),
    AttrDef::new("krt_prefsrc", EaType::IpAddress, Ty::Ip, EA_KRT_PREFSRC),
    int("krt_realm", EA_KRT_REALM),
    int("krt_scope", EA_KRT_SCOPE),
    int("krt_mtu", EA_KRT_MTU),
    rtax("krt_window", 3),
    rtax("krt_rtt", 4),
    rtax("krt_rttvar", 5),
    rtax("krt_ssthresh", 6),
    rtax("krt_sstresh", 6).typo_of("krt_ssthresh"),
    rtax("krt_cwnd", 7),
    rtax("krt_advmss", 8),
    rtax("krt_reordering", 9),
    rtax("krt_hoplimit", 10),
    rtax("krt_initcwnd", 11),
    rtax("krt_rto_min", 13),
    rtax("krt_initrwnd", 14),
    rtax("krt_quickack", 15),
    AttrDef::new("krt_congctl", EaType::String, Ty::String, metric_code(RTAX_CC_ALGO)),
    rtax("krt_fastopen_no_cookie", 17),
    lock("krt_lock_mtu", 2),
    lock("krt_lock_window", 3),
    lock("krt_lock_rtt", 4),
    lock("krt_lock_rttvar", 5),
    lock("krt_lock_ssthresh", 6),
    lock("krt_lock_sstresh", 6).typo_of("krt_lock_ssthresh"),
    lock("krt_lock_cwnd", 7),
    lock("krt_lock_advmss", 8),
    lock("krt_lock_reordering", 9),
    lock("krt_lock_hoplimit", 10),
    lock("krt_lock_initcwnd", 11),
    lock("krt_lock_rto_min", 13),
    lock("krt_lock_initrwnd", 14),
    lock("krt_lock_quickack", 15),
    lock("krt_lock_congctl", 16),
    lock("krt_lock_fastopen_no_cookie", 17),
    feature("krt_feature_ecn", 0),
    feature("krt_feature_allfrag", 3),
];

/// Names of metrics by number (`krt_metrics_names`).
const METRIC_NAMES: [&str; METRICS_MAX as usize] = [
    "",
    "lock",
    "mtu",
    "window",
    "rtt",
    "rttvar",
    "ssthresh",
    "cwnd",
    "advmss",
    "reordering",
    "hoplimit",
    "initcwnd",
    "features",
    "rto_min",
    "initrwnd",
    "quickack",
    "congctl",
    "fastopen_no_cookie",
];
const FEATURE_NAMES: [&str; 4] = ["ecn", "", "", "allfrag"];

/// `krt_get_attr`, `krt_sys_get_attr`
pub(crate) fn attr_text(_: &Core, e: &Eattr) -> AttrText {
    let name = match e.id {
        EA_KRT_SOURCE => "source",
        EA_KRT_METRIC => "metric",
        EA_KRT_PREFSRC => "prefsrc",
        EA_KRT_REALM => "realm",
        EA_KRT_SCOPE => "scope",
        EA_KRT_LOCK => {
            let bits = ea_format_bitfield(e.val.int(), &METRIC_NAMES, 2, METRIC_NAMES.len());
            return AttrText::Full(format!("lock:{bits}"));
        }
        EA_KRT_FEATURES => {
            let bits = ea_format_bitfield(e.val.int(), &FEATURE_NAMES, 0, FEATURE_NAMES.len());
            return AttrText::Full(format!("features:{bits}"));
        }
        id => match ea_id(id).checked_sub(METRICS_OFFSET).filter(|i| *i > 0) {
            Some(i) if i < METRICS_MAX => METRIC_NAMES[i as usize],
            _ => return AttrText::Unknown,
        },
    };
    AttrText::Name(name.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(e: Eattr) -> String {
        match attr_text(&Core::default(), &e) {
            AttrText::Unknown => "unknown".into(),
            AttrText::Name(s) => format!("{s}: "),
            AttrText::Full(s) => s,
            AttrText::Hidden => "hidden".into(),
        }
    }

    #[test]
    fn names_of_attributes() {
        let int = |id, v| text(Eattr::int(id, 0, EaType::Int, v));
        assert_eq!(int(EA_KRT_SOURCE, 4), "source: ");
        assert_eq!(int(metric_code(2), 1400), "mtu: ");
        assert_eq!(int(metric_code(17), 1), "fastopen_no_cookie: ");
        assert_eq!(int(EA_KRT_METRICS, 1), "unknown");
        assert_eq!(int(metric_code(18), 1), "unknown");
        assert_eq!(int(code(2), 1), "unknown");
        let bits = |id, v| text(Eattr::int(id, 0, EaType::Bitfield, v));
        assert_eq!(bits(EA_KRT_LOCK, 1 << 2 | 1 << 17), "lock: mtu fastopen_no_cookie");
        assert_eq!(bits(EA_KRT_LOCK, 1 << 2 | 1 << 20), "lock: mtu 00100000");
        assert_eq!(bits(EA_KRT_FEATURES, 0b1011), "features: ecn allfrag 00000002");
    }

    #[test]
    fn filter_names_match_shown_names() {
        for a in ATTRS.iter().filter(|a| a.use_instead.is_none()) {
            let name = a.name.strip_prefix("krt_").unwrap();
            let shown = text(Eattr::int(a.attr.code, 0, a.attr.ty, a.attr.bit.map_or(1, |b| 1 << b)));
            let same = match a.attr.bit {
                None => shown == format!("{name}: "),
                // lock_mtu, feature_ecn
                Some(_) => shown.replace("s: ", ": ") == name.replacen('_', ": ", 1),
            };
            assert!(same, "{name} {shown}");
        }
    }
}
