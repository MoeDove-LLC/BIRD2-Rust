//! Link state updates and flooding (`lsupd.c`).

use crate::lsdb::LsaId;
use crate::neighbor::NeighId;
use crate::proto::OspfProto;
use crate::*;

impl OspfProto {
    /// Send an LSA to neighbors (`ospf_flood_lsa`), `from` is the neighbor who sent
    /// it to us. Returns whether it was flooded back to the network it came from.
    pub fn flood_lsa(&mut self, _core: &mut Core, _en: LsaId, _from: Option<NeighId>) -> bool {
        todo!("ospf-adj")
    }
}
