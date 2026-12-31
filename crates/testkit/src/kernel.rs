//! Stands for protocol `kernel` with label routes. The log says when requests about a label have been sent, and the
//! kernel accepts labels below the option `limit`.
//!
//! ```text
//! protocol forwarder { mpls { table mtab; export all; }; limit 100000; }
//! ```

use crate::DUMMY;
use bird_core::krt::Accepted;
use bird_core::mpls::MplsKernel;
use bird_core::prelude::*;
use bird_core::sys::netlink::Request;

pub static FORWARDER: ProtoClass = ProtoClass {
    name: "Forwarder",
    template: "forwarder",
    id: ProtoClassId::Kernel,
    start_keywords: &["forwarder"],
    parse_start: |_, cf, _| {
        cf.spec = Box::new(1u32 << 20);
        Ok(())
    },
    parse_item: |p, cf| {
        let is_limit = p.eat_kw("limit")?;
        if is_limit {
            *cf.spec_mut() = p.expr()?;
        }
        Ok(is_limit)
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
    let limit = *cf.spec::<u32>();
    MplsKernel { present: limit > 0, limit, ..MplsKernel::default() }
}
fn serve(core: &mut Core, id: ProtoId, cf: &ProtoConfig) {
    core.mpls_serve(id, kernel(cf), Rc::new(|_, _| {}));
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
        core.mpls_kernel_changed(id, kernel(new));
        core.proto_configure_channels(self, id, new)
    }
    fn rt_notify(&mut self, core: &mut Core, _: ChannelId, n: &NetAddr, new: Option<&Rte>, _: Option<&Rte>) {
        let text = format!("{} label {}", if new.is_some() { "installed" } else { "removed" }, n);
        let sent = Accepted::Hook(Rc::new(move |_| log_info!("{text}")));
        core.krt_request_later(Request::new(0, 0, &[]), Some(sent), true);
    }
}
