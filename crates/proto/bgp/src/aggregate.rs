//! Split horizon and reflection apply to the inputs of an aggregate, even
//! though the aggregate has a source of its own.

use crate::attrs::*;
use crate::export::reflect;
use crate::proto::BgpProto;
use bird_core::attrs::{
    bgp_input_data, BGP_PEER_SIZE as SIZE, EA_AGG_INPUTS, EA_AGG_REFLECTION, EA_BGP_INPUT, INPUT_INTERNAL,
    INPUT_RR_CLIENT,
};
use bird_core::prelude::*;
use bird_core::sets;

impl BgpProto {
    fn peer_identity(&self) -> [u8; SIZE] {
        let mut key = [0; SIZE];
        key[..8].copy_from_slice(&self.id.identity().to_be_bytes());
        key[8..12].copy_from_slice(&self.remote_as.to_be_bytes());
        key[12..16].copy_from_slice(&self.remote_id.to_be_bytes());
        key[16..32].copy_from_slice(&self.remote_ip.octets());
        if self.is_internal {
            key[32..36].copy_from_slice(&self.local_as.to_be_bytes());
            key[36..].copy_from_slice(&self.rr_cluster_id.to_be_bytes());
        }
        key
    }

    pub(crate) fn input_identity(&self) -> Adata {
        let role = self.conf.local_role;
        let negotiated = role.zip(self.established()).is_some_and(|(local, conn)| {
            conn.local_caps.role == Some(local as u8)
                && conn.remote_caps.role.is_some_and(|r| local.matches(r))
        });
        bgp_input_data(
            &self.peer_identity(),
            self.stats.established_transitions,
            role,
            negotiated,
            self.is_interior,
        )
    }

    pub(crate) fn record_input(&self, attrs: &mut EaList) {
        let mut flags = attrs.get_int(bgp_ea(BA_ORIGIN), ORIGIN_INCOMPLETE) as u8;
        if self.is_internal {
            flags |= INPUT_INTERNAL;
        }
        if self.rr_client {
            flags |= INPUT_RR_CLIENT;
        }
        attrs.set(Eattr::new(EA_BGP_INPUT, flags, EaType::Opaque, self.input_peer.clone().into()));
    }

    fn reflection(&self, attrs: &EaList) -> Result<Option<(u32, u32)>, ()> {
        let Some(peers) = attrs.get_data(EA_AGG_INPUTS) else { return Ok(None) };
        if peers.is_empty() || !peers.len().is_multiple_of(SIZE) {
            return Err(());
        }
        let key = self.peer_identity();
        let mut input = None;
        for peer in peers.chunks_exact(SIZE) {
            // Also catch a replacement instance and parallel sessions with
            // the same speaker. Router IDs are scoped to the neighbor AS.
            if peer[8..12] == [0; 4]
                || peer[12..16] == [0; 4]
                || peer[..8] == key[..8]
                || (peer[8..12] == key[8..12] && (peer[12..16] == key[12..16] || peer[16..32] == key[16..32]))
            {
                return Err(());
            }
            if self.is_internal && peer[32..36] == key[32..36] {
                let rr = attrs.find(EA_AGG_REFLECTION).ok_or(())?;
                if !self.rr_client && rr.flags & INPUT_RR_CLIENT == 0 {
                    return Err(());
                }
                let path = rr.val.data();
                if path.len() < 4
                    || path[..4] == key[12..16]
                    || self.rr_cluster_id != 0 && sets::contains(&path[4..], self.rr_cluster_id)
                {
                    return Err(());
                }
                let id = u32::from_be_bytes(peer[12..16].try_into().unwrap());
                let cluster = u32::from_be_bytes(peer[36..].try_into().unwrap());
                input = Some((id, cluster));
            }
        }
        Ok(input)
    }

    pub(crate) fn aggregate_exportable(&self, r: &Rte) -> bool {
        self.reflection(&r.attrs.eattrs).is_ok()
    }

    pub(crate) fn export_aggregate(&self, attrs: &mut EaList) -> Result<(), String> {
        let Some(peers) = attrs.find(EA_AGG_INPUTS) else { return Ok(()) };
        let origin = u32::from(peers.flags);
        if attrs.find(bgp_ea(BA_ORIGIN)).is_none_or(|a| a.val.int() < origin) {
            set_int(attrs, BA_ORIGIN, 0, origin);
        }
        if let Some((id, cluster)) = self.reflection(attrs).map_err(|()| "Cannot reflect aggregate")? {
            let path = attrs.get_data(EA_AGG_REFLECTION).unwrap().clone();
            let originator = u32::from_be_bytes(path[..4].try_into().unwrap());
            attrs.remove(bgp_ea(BA_ORIGINATOR_ID));
            attrs.remove(bgp_ea(BA_CLUSTER_LIST));
            if originator != 0 {
                set_int(attrs, BA_ORIGINATOR_ID, 0, originator);
            }
            if path.len() > 4 {
                set_data(attrs, BA_CLUSTER_LIST, 0, &path[4..]);
            }
            reflect(&self.info, id, cluster, attrs);
        }
        Ok(())
    }
}
