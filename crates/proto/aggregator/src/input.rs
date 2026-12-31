//! Properties of the contributing BGP routes that a merge cannot discard.

use crate::group::Routes;
use bird_core::attrs::{
    ea_code, EA_AGG_INPUTS, EA_AGG_REFLECTION, EA_BGP_INPUT, EA_BGP_ORIGIN, INPUT_INTERNAL, INPUT_ORIGIN,
    INPUT_RR_CHANGED, INPUT_RR_CLIENT,
};
use bird_core::prelude::*;

const ORIGINATOR: EaCode = ea_code(ProtoClassId::Bgp, 9);
const CLUSTERS: EaCode = ea_code(ProtoClassId::Bgp, 10);
const INCOMPLETE: u32 = 2;

pub(super) fn inherit(new: &mut Rte, routes: &Routes) {
    let mut speakers = Vec::new();
    let mut unknown = false;
    let mut internal = None;
    let mut ambiguous = false;
    let mut origin = 0;
    for r in routes.iter() {
        let attrs = &r.attrs.eattrs;
        let Some(peer) = attrs.find(EA_BGP_INPUT) else {
            if r.src.class.id == ProtoClassId::Bgp || r.attrs.is_from_bgp_neighbor() {
                unknown = true;
                origin = INCOMPLETE;
            }
            continue;
        };
        // A policy may make the origin less certain, never more certain.
        origin = origin.max(u32::from(peer.flags & INPUT_ORIGIN));
        origin = origin.max(attrs.get_int(EA_BGP_ORIGIN, INCOMPLETE));
        speakers.push(peer.val.data());
        if peer.flags & INPUT_INTERNAL != 0 {
            ambiguous |= peer.flags & INPUT_RR_CHANGED != 0;
            let path = (
                peer.val.data(),
                peer.flags & INPUT_RR_CLIENT,
                attrs.get_int(ORIGINATOR, 0),
                attrs.get_data(CLUSTERS),
            );
            ambiguous |= internal.replace(path).is_some_and(|old| old != path);
        }
    }
    if speakers.is_empty() && !unknown {
        return;
    }

    let attrs = &mut new.attrs_mut().eattrs;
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
