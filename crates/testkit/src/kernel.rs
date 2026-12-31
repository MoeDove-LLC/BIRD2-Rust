//! Stands for protocol `kernel` with label routes. The log says when requests about a label have been sent, and the
//! kernel accepts labels below the option `limit`. With the option `read only`, it turns out when somebody needs labels
//! that `mpls setup` cannot change settings, as in a container, and that the kernel accepts none.
//!
//! ```text
//! protocol forwarder { mpls { table mtab; export all; }; limit 100000; }
//! ```

use crate::DUMMY;
use bird_core::krt::Accepted;
use bird_core::mpls::{MplsKernel, MplsNotice};
use bird_core::prelude::*;
use bird_core::sys::netlink::Request;

#[derive(Clone)]
struct ForwarderConfig {
    limit: u32,
    is_read_only: bool,
}
pub static FORWARDER: ProtoClass = ProtoClass {
    name: "Forwarder",
    template: "forwarder",
    id: ProtoClassId::Kernel,
    start_keywords: &["forwarder"],
    parse_start: |_, cf, _| {
        cf.spec = Box::new(ForwarderConfig { limit: 1 << 20, is_read_only: false });
        Ok(())
    },
    parse_item: |p, cf| {
        let cf = cf.spec_mut::<ForwarderConfig>();
        if p.eat_kw("limit")? {
            cf.limit = p.expr()?;
        } else if p.eat_kws(&["read", "only"])? {
            cf.is_read_only = p.bool()?;
        } else {
            return Ok(false);
        }
        Ok(true)
    },
    postconfig: |_, cf| {
        // It is the main channel, as that of the real protocol.
        cf.net_type = Some(NetType::Mpls);
        Ok(())
    },
    init: |core, id, cf| {
        core.proto_add_channel(id, cf.channel(NetType::Mpls).expect("no channel for labels"));
        // It is known before any protocol starts.
        if !cf.disabled && core.mpls_kernel().is_none() {
            serve(core, id, cf);
        }
        Box::new(Forwarder { id, cf: cf.clone() })
    },
    ..DUMMY
};

fn kernel(cf: &ProtoConfig) -> MplsKernel {
    let limit = cf.spec::<ForwarderConfig>().limit;
    MplsKernel { present: limit > 0, limit, ..MplsKernel::default() }
}
fn serve(core: &mut Core, id: ProtoId, cf: &Rc<ProtoConfig>) {
    let state = kernel(cf);
    let cf = cf.clone();
    let hook = move |core: &mut Core, n: &MplsNotice| {
        if matches!(n, MplsNotice::Range) && cf.spec::<ForwarderConfig>().is_read_only {
            core.mpls_kernel_changed(id, MplsKernel { limit: 0, ..kernel(&cf) });
        }
    };
    core.mpls_serve(id, state, Rc::new(hook));
}

struct Forwarder {
    id: ProtoId,
    cf: Rc<ProtoConfig>,
}
impl Proto for Forwarder {
    proto_common!();
    fn start(&mut self, core: &mut Core) -> PState {
        serve(core, self.id, &self.cf);
        PState::Up
    }
    fn shutdown(&mut self, core: &mut Core) -> PState {
        core.mpls_serve_no_more(self.id);
        PState::Down
    }
    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        let id = self.id;
        self.cf = new.clone();
        serve(core, id, new);
        core.proto_configure_channels(self, id, new)
    }
    fn rt_notify(&mut self, core: &mut Core, _: ChannelId, n: &NetAddr, new: Option<&Rte>, _: Option<&Rte>) {
        let text = format!("{} label {}", if new.is_some() { "installed" } else { "removed" }, n);
        let sent = Accepted::Hook(Rc::new(move |_| log_info!("{text}")));
        core.krt_request_later(Request::new(0, 0, &[]), Some(sent), true);
    }
}
