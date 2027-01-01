//! Properties of the contributing BGP routes that a merge cannot discard.

use crate::group::Routes;
use bird_core::attrs::{
    ea_code, BGP_PEER_SIZE, EA_AGG_INPUTS, EA_AGG_REFLECTION, EA_BGP_INPUT, EA_BGP_ORIGIN, EA_OTC_MEMBERS,
    INPUT_INTERNAL, INPUT_ORIGIN, INPUT_RR_CHANGED, INPUT_RR_CLIENT,
};
use bird_core::prelude::*;
use bird_core::sets;

const ORIGINATOR: EaCode = ea_code(ProtoClassId::Bgp, 9);
const CLUSTERS: EaCode = ea_code(ProtoClassId::Bgp, 10);
const INCOMPLETE: u32 = 2;

fn speaker(attrs: &EaList) -> Option<(u8, &[u8])> {
    let peer = attrs.find(EA_BGP_INPUT)?;
    Some((peer.flags, peer.val.data().get(..BGP_PEER_SIZE)?))
}

pub(super) fn inherit(new: &mut Rte, routes: &Routes) {
    let mut speakers = Vec::new();
    let mut members = Vec::new();
    let mut unknown = false;
    let mut internal = None;
    let mut ambiguous = false;
    let mut origin = 0;
    for r in routes.iter() {
        let attrs = &r.attrs.eattrs;
        if let Some(data) = attrs.get_data(EA_OTC_MEMBERS) {
            members.extend(sets::iter::<u64>(data));
        }
        let Some((flags, key)) = speaker(attrs) else {
            if r.src.class.id == ProtoClassId::Bgp || r.attrs.is_from_bgp_neighbor() {
                unknown = true;
                origin = INCOMPLETE;
            }
            continue;
        };
        // A policy may make the origin less certain, never more certain.
        origin = origin.max(u32::from(flags & INPUT_ORIGIN));
        origin = origin.max(attrs.get_int(EA_BGP_ORIGIN, INCOMPLETE));
        speakers.push(key);
        if flags & INPUT_INTERNAL != 0 {
            ambiguous |= flags & INPUT_RR_CHANGED != 0;
            let path = (key, flags & INPUT_RR_CLIENT, attrs.get_int(ORIGINATOR, 0), attrs.get_data(CLUSTERS));
            ambiguous |= internal.replace(path).is_some_and(|old| old != path);
        }
    }
    if speakers.is_empty() && !unknown {
        // Policy::finish may have built the community list from scratch.
        // Keep local origins local even after conversion through a VPN.
        if let Some(a) = new.attrs_mut().eattrs.iter_mut().find(|a| a.id == EA_BGP_COMMUNITY) {
            a.originated = true;
        }
        return;
    }

    let attrs = &mut new.attrs_mut().eattrs;
    if !members.is_empty() {
        members.sort_unstable();
        members.dedup();
        attrs.set(Eattr::new(EA_OTC_MEMBERS, 0, EaType::Opaque, sets::from_iter(members).into()));
    }
    if attrs.find(EA_BGP_ORIGIN).is_none_or(|a| a.val.int() < origin) {
        attrs.set_int(EA_BGP_ORIGIN, 0x40, EaType::Int, origin);
    }
    // An empty list represents an input whose identity cannot be proved.
    if unknown {
        speakers.clear();
    }
    speakers.sort_unstable();
    speakers.dedup();
    let keys: Adata = speakers.concat().into();
    attrs.set(Eattr::new(EA_AGG_INPUTS, origin as u8, EaType::Opaque, keys.into()));
    if let Some((_, flags, id, clusters)) = internal.filter(|_| !ambiguous) {
        let mut path = id.to_be_bytes().to_vec();
        if let Some(data) = clusters {
            path.extend_from_slice(data);
        }
        attrs.set(Eattr::new(EA_AGG_REFLECTION, flags, EaType::Opaque, Adata::from(path).into()));
    }
}
