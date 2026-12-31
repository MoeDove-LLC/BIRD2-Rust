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
    init: |core, id, cf| {
        core.proto_add_channel(id, cf.mpls_channel().expect("no channel for labels"));
        core.mpls_serve(id, kernel(cf), Rc::new(|_, _| {}));
        Box::new(Forwarder { id })
    },
    ..DUMMY
};

fn kernel(cf: &ProtoConfig) -> MplsKernel {
    let limit = *cf.spec::<u32>();
    MplsKernel { present: limit > 0, limit, ..MplsKernel::default() }
}

struct Forwarder {
    id: ProtoId,
}
impl Proto for Forwarder {
    proto_common!();
    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        let id = self.id;
        core.mpls_kernel_changed(id, kernel(new));
        core.proto_configure_channels(self, id, new)
    }
    fn rt_notify(&mut self, core: &mut Core, _: ChannelId, n: &NetAddr, new: Option<&Rte>, _: Option<&Rte>) {
        let text = format!("{} label {}", if new.is_some() { "installed" } else { "removed" }, n);
        let sent = Accepted::Hook(Rc::new(move |_| log_info!("{text}")));
        core.krt_request_later(Request::new(0, 0, &[]), Some(sent), true);
    }
}
