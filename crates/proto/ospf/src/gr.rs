//! Graceful restart (RFC 3623, RFC 5187) in both roles. Owner: ospf-adj.

use crate::lsdb::LsaId;
use crate::proto::OspfProto;
use crate::*;

impl OspfProto {
    /// The database has changed: stop to help neighbors in the flooding scope of
    /// the LSA (`ospf_neigh_lsadb_changed`). To be called when the content of a
    /// topology LSA changes.
    pub fn neigh_lsadb_changed(&mut self, _core: &mut Core, _en: LsaId) {
        todo!("ospf-adj")
    }
}
