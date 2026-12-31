//! A protocol of label switched paths for tests of those who use them. It has the source `RTS_LDP`, and its
//! paths are in the configuration:
//!
//! ```text
//! protocol paths { ipv4 { table lsp4; }; path 192.0.2.9/32 via 10.0.0.2 mpls 100 metric 20 label 17; }
//! ```
//!
//! `label` is the one of this router for others. There is no route in an MPLS table for it.

use crate::DUMMY;
use bird_core::prelude::*;

pub static PATHS: ProtoClass = ProtoClass {
    name: "Paths",
    template: "paths",
    id: ProtoClassId::Ldp,
    preference: DEF_PREF_LDP,
    start_keywords: &["paths"],
    parse_start: |_, cf, _| {
        cf.spec = Box::new(Vec::<Path>::new());
        Ok(())
    },
    parse_item: |p, cf| {
        if !p.eat_kw("path")? {
            return Ok(false);
        }
        let net = p.net_any()?;
        p.expect_kw("via")?;
        let mut path = Path { net, gw: p.ipa()?, labels: vec![], metric: 10, own_label: None };
        if p.eat_kw("mpls")? {
            path.labels = p.label_stack()?;
        }
        if p.eat_kw("metric")? {
            path.metric = p.expr()?;
        }
        if p.eat_kw("label")? {
            path.own_label = Some(p.expr()?);
        }
        cf.spec_mut::<Vec<Path>>().push(path);
        Ok(true)
    },
    postconfig: |_, cf| {
        cf.net_type = cf.channels.first().map(|c| c.net_type);
        Ok(())
    },
    init: |core, id, cf| {
        cf.channels.iter().for_each(|c| {
            core.proto_add_channel(id, c);
        });
        Box::new(Paths { id, cf: cf.clone() })
    },
    ..DUMMY
};

#[derive(Clone, PartialEq)]
struct Path {
    net: NetAddr,
    gw: IpAddr,
    labels: Vec<u32>,
    metric: u32,
    own_label: Option<u32>,
}

struct Paths {
    id: ProtoId,
    cf: Rc<ProtoConfig>,
}
impl Paths {
    fn paths(&self) -> &[Path] {
        self.cf.spec::<Vec<Path>>()
    }
    fn announce(&self, core: &mut Core) {
        for p in self.paths() {
            let found = core.neigh_lookup(self.id, p.gw, None, NeighFlags::empty());
            let iface = found.and_then(|(_, i)| i).expect("gateway on no link");
            let mut a = Rta::new(Rts::Ldp, Scope::Universe, Rtd::Unicast);
            a.pref = DEF_PREF_LDP;
            a.eattrs.set_int(EA_GEN_IGP_METRIC, 0, EaType::Int, p.metric);
            if let Some(label) = p.own_label {
                a.eattrs.set_int(EA_MPLS_LABEL, 0, EaType::Int, label);
            }
            a.nh.push(Nexthop {
                gw: p.gw,
                iface: Some(iface),
                labels: p.labels[..].into(),
                ..Nexthop::default()
            });
            core.rte_update_main(self.id, &p.net, Some(a));
        }
    }
}
impl Proto for Paths {
    proto_common!();

    fn start(&mut self, core: &mut Core) -> PState {
        core.proto_notify_state(self.id, PState::Up);
        self.announce(core);
        PState::Up
    }
    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        let id = self.id;
        if !core.proto_configure_channels(self, id, new) {
            return false;
        }
        let old = std::mem::replace(&mut self.cf, new.clone());
        let is_gone = |p: &&Path| self.paths().iter().all(|new| new.net != p.net);
        for p in old.spec::<Vec<Path>>().iter().filter(is_gone) {
            core.rte_update_main(id, &p.net, None);
        }
        self.announce(core);
        true
    }
    fn path_describe(&self, _: &Core, a: IpAddr) -> Option<String> {
        let is_there = self.paths().iter().any(|p| p.net == NetAddr::host(a));
        Some(if is_there { "announced".into() } else { format!("nobody has a label for {a}") })
    }
}
