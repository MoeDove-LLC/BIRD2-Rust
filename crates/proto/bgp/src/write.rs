//! Bodies of UPDATE messages.
//!
//! Nothing here depends on a running session. Besides the session itself, MRT and
//! BMP use it to describe routes which were received or are in a table.

use crate::af::{AfDesc, Afi};
use crate::attrs::*;
use crate::config::LlnhFormat;
use crate::nexthop::NextHop;
use crate::nlri::{write_nlri, LabelField};
use crate::proto::{BgpChannel, HEADER_LENGTH, MAX_MESSAGE_LENGTH};
use bird_core::lib::bytes::{put_u16, PutBytes};
use bird_core::prelude::*;

/// How messages of a channel are written (`struct bgp_write_state`).
#[derive(Clone, Copy, Debug)]
pub struct UpdateFormat {
    pub af: &'static AfDesc,
    /// Use multiprotocol extensions even for IPv4.
    pub mp: bool,
    pub as4: bool,
    pub add_path: bool,
    pub llnh: LlnhFormat,
    /// Limit of the length of a message with its header.
    pub max_length: usize,
}

/// Source of networks for a message. It appends some of them with the labels to
/// the buffer, up to the given number of octets.
pub type WriteNets<'a> = &'a mut dyn FnMut(&mut Vec<u8>, LabelField, usize);

impl UpdateFormat {
    pub fn new(af: &'static AfDesc) -> UpdateFormat {
        UpdateFormat {
            af,
            mp: af.afi != Afi::IPV4,
            as4: true,
            add_path: false,
            llnh: LlnhFormat::Native,
            max_length: MAX_MESSAGE_LENGTH,
        }
    }

    pub(crate) fn for_channel(c: &BgpChannel, as4: bool, max_length: usize) -> Self {
        Self {
            af: c.desc,
            mp: c.afi != Afi::IPV4 || c.ext_next_hop,
            as4,
            add_path: c.add_path_tx,
            llnh: c.conf.llnh_format,
            max_length,
        }
    }

    fn needs_mp(attrs: &EaList) -> bool {
        attrs.get_data(EA_NEXT_HOP).is_some_and(|d| !NextHop::from_attr(d).is_ipv4())
    }

    /// A table view can contain an IPv6 next hop even when the monitored
    /// IPv4 session would not send one. Adapt just this announcement.
    pub fn for_observation(mut self, attrs: Option<&EaList>) -> Self {
        if !self.mp && self.af.afi == Afi::IPV4 {
            self.mp = attrs.is_some_and(Self::needs_mp);
        }
        self
    }

    /// Ordinary updates are far below the limit. For a close call use the
    /// writer itself, including next hops, two-octet AS conversion and ADD-PATH.
    pub(crate) fn fits(&self, n: &NetAddr, attrs: &EaList) -> bool {
        // Overestimate headers, MP_REACH and a single NLRI. EVPN has a one
        // octet payload length. FlowSpec has its own, longer length encoding.
        let network = match n {
            NetAddr::Flow4(f) | NetAddr::Flow6(f) => f.data().len(),
            _ => 2 + usize::from(u8::MAX),
        };
        // UPDATE lengths, MP_REACH header and fields, two VPNv6 next
        // hops and the optional path ID. Each regular attribute has at
        // most four header bytes and a number takes at most four bytes.
        const OVERHEAD: usize = HEADER_LENGTH + 4 + 4 + 5 + 2 * (8 + 16) + 4;
        let attributes: usize = attrs.iter().map(|a| 4 + a.val.data().len().max(4)).sum();
        OVERHEAD + network + attributes <= self.max_length
            || self.write_route(&mut Vec::new(), n, 0, Some(attrs))
    }

    /// Append a body which announces networks with the given attributes
    /// (`bgp_create_ip_reach`, `bgp_create_mp_reach`). Fails without a change when
    /// there are too many attributes.
    pub fn write_reach(&self, out: &mut Vec<u8>, attrs: &EaList, nets: WriteNets) -> bool {
        // Standalone writers do not necessarily go through BGP export.
        // A legacy UPDATE would omit the mandatory NEXT_HOP in this case.
        if !self.mp && Self::needs_mp(attrs) {
            return false;
        }
        let start = out.len();
        let end = start + self.max_length - HEADER_LENGTH;
        // Labels are kept only by channels which use them.
        let labels = attrs.get_data(EA_LABEL_STACK).map_or(vec![], |d| label_stack(d));
        let labels = if self.af.mpls { LabelField::Stack(&labels) } else { LabelField::None };

        // No withdrawn networks, length of attributes
        out.p16(0);
        out.p16(0);
        let mut list = vec![];
        encode_attrs(if self.mp { &mut list } else { out }, attrs, self.as4, !self.mp);
        // Allow one network to use all remaining space. Its actual size
        // depends on the address family and negotiated capabilities.
        if out.len() + list.len() >= end {
            out.truncate(start);
            return false;
        }
        if self.mp {
            write_long_attr(out, BA_MP_REACH_NLRI, BAF_OPTIONAL, |out| {
                out.put(&self.af.afi.to_bytes3());
                let len_pos = out.len();
                out.p8(0);
                if let Some(nh) = attrs.get_data(EA_NEXT_HOP) {
                    NextHop::from_attr(nh).encode(out, self.af, self.llnh);
                }
                out[len_pos] = (out.len() - len_pos - 1) as u8;
                // Reserved
                out.p8(0);
                let room = end.saturating_sub(out.len() + list.len());
                nets(out, labels, room);
            });
        }
        out.put(&list);
        let len = (out.len() - start - 4) as u16;
        put_u16(&mut out[start + 2..], len);
        if !self.mp {
            let room = end.saturating_sub(out.len());
            nets(out, labels, room);
        }
        true
    }

    /// Append a body which withdraws networks (`bgp_create_ip_unreach`,
    /// `bgp_create_mp_unreach`).
    pub fn write_unreach(&self, out: &mut Vec<u8>, nets: WriteNets) {
        let start = out.len();
        let end = start + self.max_length - HEADER_LENGTH;
        let labels = if self.af.mpls { LabelField::Withdraw } else { LabelField::None };
        out.p16(0);
        if self.mp {
            out.p16(0);
            write_long_attr(out, BA_MP_UNREACH_NLRI, BAF_OPTIONAL, |out| {
                out.put(&self.af.afi.to_bytes3());
                let room = end.saturating_sub(out.len());
                nets(out, labels, room);
            });
            let len = (out.len() - start - 4) as u16;
            put_u16(&mut out[start + 2..], len);
        } else {
            let room = end.saturating_sub(out.len() + 2);
            nets(out, labels, room);
            let len = (out.len() - start - 2) as u16;
            put_u16(&mut out[start..], len);
            out.p16(0);
        }
    }

    /// Append a body describing a single route, or its withdrawal when there are no
    /// attributes (`bgp_bmp_encode_rte`). Fails without a change when the route does
    /// not fit into a message.
    pub fn write_route(
        &self,
        out: &mut Vec<u8>,
        net: &NetAddr,
        path_id: u32,
        attrs: Option<&EaList>,
    ) -> bool {
        let start = out.len();
        let id = self.add_path.then_some(path_id);
        let none = EaList::new();
        let mut fits = false;
        let mut nets = |out: &mut Vec<u8>, labels: LabelField, room| {
            fits = write_nlri(out, net, id, labels, attrs.unwrap_or(&none), room);
        };
        let is_ok = match attrs {
            Some(a) => self.write_reach(out, a, &mut nets),
            None => {
                self.write_unreach(out, &mut nets);
                true
            }
        };
        if !(is_ok && fits) {
            out.truncate(start);
        }
        is_ok && fits
    }
}

/// Append attributes of a route in the form of table dumps in MRT, RFC 6396 4.3.4.
///
/// A next hop which has no place in the attribute NEXT_HOP is written as a shortened
/// MP_REACH_NLRI with just the length and the address. C does that for networks of
/// IPv6 only and leaves the IPv6 next hop of an IPv4 network out, which RFC 8950
/// allows.
pub fn write_mrt_attrs(out: &mut Vec<u8>, attrs: &EaList, ipv4: bool) {
    encode_attrs(out, attrs, true, ipv4);
    let Some(nh) = attrs.get_data(EA_NEXT_HOP).map(|d| NextHop::from_attr(d)) else { return };
    if ipv4 && nh.is_ipv4() {
        return;
    }
    let len = if nh.link.is_zero() { 16 } else { 32 };
    out.put(&[BAF_OPTIONAL, BA_MP_REACH_NLRI, 1 + len, len]);
    out.p_ip6(nh.global.to_ip6());
    if !nh.link.is_zero() {
        out.p_ip6(nh.link.to_ip6());
    }
}

/// Append the body of an End-of-RIB marker, RFC 4724 2 (`bgp_create_end_mark_`).
pub fn create_end_mark(afi: Afi, buf: &mut Vec<u8>) {
    if afi == Afi::IPV4 {
        buf.put(&[0; 4]);
    } else {
        // An empty MP_UNREACH_NLRI
        buf.put(&[0, 0, 0, 6, BAF_OPTIONAL, BA_MP_UNREACH_NLRI, 3]);
        buf.put(&afi.to_bytes3());
    }
}
