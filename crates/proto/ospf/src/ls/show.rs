//! Opaque LSAs in words, for `show ospf state` and `show ospf lsadb`. This is what an LSA says, whether
//! it is used or not.

use super::sr::{self, ExtLink, ExtPrefix, RouterInfo};
use super::te::{self, TeLink};
use super::tlv::Parsed;
use crate::body::tlv_u32;
use crate::lsa::{LsaType, LSA_RI_RIC};
use crate::lsdb::LsaEntry;
use crate::*;
use bird_core::linkstate::{Bandwidth, LsPrefix, PrefixFlags, SidFlags, SidValue};
use bird_te::{describe_bandwidth, describe_blocks, describe_prefix, describe_te};

/// Bits of the TLV with capabilities (RFC 7770 2.5) from the highest one
const CAPABILITIES: [&str; 4] =
    ["graceful restart", "help with graceful restart", "stub router", "traffic engineering"];

/// Lines about an opaque LSA of OSPFv2, `None` for types which are not known.
pub fn describe(e: &LsaEntry) -> Option<Vec<String>> {
    let body = e.body();
    let lines = match e.ty {
        LsaType::TE_AREA => te::parse(body).map(|lsa| {
            let addr = lsa.router_addr.map(|a| format!("te address {}", Ip4(a)));
            addr.into_iter().chain(lsa.link.iter().map(te_link)).collect()
        }),
        LsaType::TE_LINK => {
            te::parse_link_local(body).map(|id| id.iter().map(|id| format!("te interface {id}")).collect())
        }
        LsaType::RI_LINK | LsaType::RI_AREA | LsaType::RI_AS => router_info(body),
        LsaType::EXT_PREFIX_AREA | LsaType::EXT_PREFIX_AS => {
            sr::parse_prefixes(body).map(|list| list.iter().map(prefix).collect())
        }
        LsaType::EXT_LINK_AREA => sr::parse_link(body).map(|l| l.iter().flat_map(link).collect()),
        _ => return None,
    };
    Some(lines.unwrap_or_else(|dsc| vec![format!("unusable, {dsc}")]))
}

/// The end of a link as in the router-LSA
fn end(is_ptp: bool, id: u32) -> String {
    format!("{} {}", if is_ptp { "router" } else { "network" }, RouterId(id))
}
fn te_link(l: &TeLink) -> String {
    let mut s = format!("te link {}", end(l.is_ptp, l.id));
    for (what, list) in [("local", &l.local), ("remote", &l.remote)] {
        list.iter().for_each(|a| s += &format!(" {what} {}", Ip4(*a)));
    }
    for (what, id) in [("interface", l.local_id), ("remote interface", l.remote_id)] {
        s += &if id != 0 { format!(" {what} {id}") } else { String::new() };
    }
    let mut parts = describe_te(&l.attrs);
    if l.attrs.bandwidth != Bandwidth::default() {
        parts.push(describe_bandwidth(&l.attrs.bandwidth));
    }
    parts.iter().for_each(|p| s += &format!(", {p}"));
    s
}
fn router_info(body: &[u8]) -> Parsed<Vec<String>> {
    let sr = RouterInfo::parse(body)?.caps();
    let bits = tlv_u32(body, LSA_RI_RIC);
    let able = CAPABILITIES.iter().enumerate().filter(|(i, _)| bits << i & 1 << 31 != 0);
    let able: Vec<_> = able.map(|(_, name)| *name).collect();
    let mut lines = vec![];
    if !able.is_empty() {
        lines.push(format!("capabilities {}", able.join(", ")));
    }
    if let Some(sr) = sr {
        let list = |l: &[u8]| l.iter().map(u8::to_string).collect::<Vec<_>>().join(" ");
        let preference = sr.server_preference.map_or(String::new(), |p| format!(", server preference {p}"));
        let labels = describe_blocks(&sr);
        lines.push(format!("sr algorithms {}, {labels}{preference}", list(&sr.algorithms)));
    }
    Ok(lines)
}
fn prefix(p: &ExtPrefix) -> String {
    let mut flags = p.flags;
    flags.set(PrefixFlags::MAPPED, p.sids.iter().any(|(is_mapped, _)| *is_mapped));
    let what = if p.range.is_some() { "prefix range" } else { "prefix" };
    let p = LsPrefix { net: p.net.clone(), flags, sids: p.sids.iter().map(|(_, s)| *s).collect() };
    format!("{what} {}", describe_prefix(&p))
}
fn link(l: &ExtLink) -> Vec<String> {
    let to = end(l.ty == body::LinkType::Ptp as u8, l.id);
    let depth = l.max_depth.map(|d| format!("link {to} stack limit {d}"));
    let sid = |s: &sr::LinkSid| {
        let mut text = match s.neighbor {
            Some(n) => format!("adjacency {to} neighbor {}", RouterId(n)),
            None => format!("adjacency {to}"),
        };
        text += &match s.sid {
            SidValue::Label(l) => format!(" label {l}"),
            SidValue::Index(i) => format!(" index {i}"),
        };
        let names = [
            (SidFlags::PROTECTED, "protected"),
            (SidFlags::GROUP, "group"),
            (SidFlags::PERSISTENT, "persistent"),
        ];
        names.iter().filter(|(f, _)| s.flags.contains(*f)).for_each(|(_, name)| text += &format!(" {name}"));
        if s.weight != 0 {
            text += &format!(" weight {}", s.weight);
        }
        text
    };
    depth.into_iter().chain(l.sids.iter().map(sid)).collect()
}
