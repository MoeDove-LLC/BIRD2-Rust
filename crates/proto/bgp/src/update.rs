//! UPDATE messages.

use crate::af::Afi;
use crate::error::{BgpError, ERR_UPDATE};
use crate::proto::{BgpProto, HEADER_LENGTH};
use bird_core::prelude::*;

impl BgpProto {
    /// Process a received UPDATE, given with its header (`bgp_rx_update`). The
    /// caller has traced and counted it and checked the state of the session.
    pub(crate) fn rx_update(&mut self, _core: &mut Core, pkt: &[u8]) -> Result<(), BgpError> {
        if pkt.len() < HEADER_LENGTH + 4 {
            return Err(BgpError::new(ERR_UPDATE, 1));
        }
        Ok(())
    }

    /// Append the body of the next UPDATE of a channel to the buffer, which may
    /// contain other messages already. The body may have at most `max` octets.
    /// Returns false when there is nothing to send. The caller traces and counts
    /// the message (`bgp_create_update`).
    pub(crate) fn create_update(
        &mut self,
        _core: &mut Core,
        _channel: usize,
        _buf: &mut Vec<u8>,
        _max: usize,
    ) -> bool {
        false
    }
}

/// Append the body of an End-of-RIB marker (`bgp_create_end_mark_`).
pub fn create_end_mark(afi: Afi, buf: &mut Vec<u8>) {
    if afi == Afi::IPV4 {
        buf.extend([0; 4]);
    } else {
        // Empty MP_UNREACH_NLRI.
        buf.extend([0, 0, 0, 6, 0x80, 15, 3]);
        buf.extend(afi.to_bytes3());
    }
}
