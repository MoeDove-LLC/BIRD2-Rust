//! Export of routes: processing before the export filter and queues of routes
//! waiting for transmission.

use crate::proto::BgpProto;
use bird_core::prelude::*;

/// Routes of a channel to be sent, grouped by their attributes.
#[derive(Default)]
pub struct TxQueue {}

impl TxQueue {
    /// Forget everything, as the session is closed.
    pub fn clear(&mut self) {
        *self = TxQueue::default();
    }
}

impl BgpProto {
    /// `bgp_preexport`
    pub(crate) fn preexport_route(
        &mut self,
        _core: &mut Core,
        _channel: usize,
        _n: &NetAddr,
        _r: &mut Rte,
    ) -> PreExport {
        PreExport::Process
    }
    /// Put a changed route to the queue (`bgp_rt_notify`).
    pub(crate) fn export_route(
        &mut self,
        core: &mut Core,
        channel: usize,
        _n: &NetAddr,
        _new: Option<&Rte>,
        _old: Option<&Rte>,
    ) {
        self.schedule_update(core, channel);
    }
}
