//! Protocol which does what its configuration says and reports its hooks.

use bird_core::locks::{LockSpec, LockType};
use bird_core::prelude::*;
pub use bird_testkit::Lab;
use std::cell::RefCell;

thread_local! {
    static HOOKS: RefCell<Vec<String>> = const { RefCell::new(vec![]) };
}
fn note(text: String) {
    HOOKS.with_borrow_mut(|h| h.push(text));
}
/// Hooks called since the last call, such as `f1: start`.
pub fn hooks() -> Vec<String> {
    HOOKS.take()
}
/// Hooks of one kind.
pub fn hooks_with(text: &str) -> Vec<String> {
    hooks().into_iter().filter(|h| h.contains(text)).collect()
}

pub static FAKE: ProtoClass = ProtoClass {
    name: "Fake",
    template: "fake",
    start_keywords: &["fake"],
    parse_start: |_, cf, _| {
        cf.spec = Box::new(FakeConfig::default());
        Ok(())
    },
    parse_item,
    postconfig: |_, cf| {
        let first = cf.channels.iter().find(|c| c.net_type != NetType::Mpls);
        cf.net_type = first.or(cf.channels.first()).map(|c| c.net_type);
        Ok(())
    },
    init: |core, id, cf| {
        for c in &cf.channels {
            let ch = core.proto_add_channel(id, c);
            core.channels[ch].reloadable = !cf.spec::<FakeConfig>().fixed;
        }
        if !cf.spec::<FakeConfig>().interfaces {
            core.protos[id].wants = Wants::ROUTES;
        }
        Box::new(Fake { id, cf: cf.clone() })
    },
    ..bird_testkit::DUMMY
};

#[derive(Clone, Default)]
pub struct FakeConfig {
    /// Starting and stopping ends by `Lab::finish`.
    slow_start: bool,
    slow_stop: bool,
    /// Routes cannot be reloaded.
    fixed: bool,
    /// Refuse any reconfiguration.
    refuse: bool,
    /// Disable itself when it stops.
    once: bool,
    /// Number of announced routes 10.X.0.0/16.
    routes: u32,
    neighbors: Vec<(IpAddr, Option<Rc<IfaceRef>>, NeighFlags)>,
    interfaces: bool,
    lock: Option<IpAddr>,
    /// Take part in the recovery after a graceful restart.
    recover: bool,
    /// Refuse routes in the hook `preexport`.
    preexport: bool,
    /// Not used by the protocol.
    pub patterns: Vec<IfacePatt>,
}

fn parse_item(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult<bool> {
    let c = cf.spec_mut::<FakeConfig>();
    if p.eat_kws(&["slow", "start"])? {
        c.slow_start = true;
    } else if p.eat_kws(&["slow", "stop"])? {
        c.slow_stop = true;
    } else if p.eat_kw("fixed")? {
        c.fixed = true;
    } else if p.eat_kw("refuse")? {
        c.refuse = true;
    } else if p.eat_kw("once")? {
        c.once = true;
    } else if p.eat_kw("interfaces")? {
        c.interfaces = true;
    } else if p.eat_kw("recover")? {
        c.recover = true;
    } else if p.eat_kw("preexport")? {
        c.preexport = true;
    } else if p.eat_kw("pattern")? {
        c.patterns.push(p.iface_patt(true)?);
    } else if p.eat_kw("routes")? {
        c.routes = p.expr()?;
    } else if p.eat_kw("lock")? {
        c.lock = Some(p.ipa()?);
    } else if p.eat_kw("neighbor")? {
        let a = p.ipa()?;
        let (mut iface, mut flags) = (p.ipa_scope()?, NeighFlags::empty());
        loop {
            if p.eat_kw("dev")? {
                let name = p.text()?;
                iface = Some(p.iface_ref(name));
                if a.is_zero() {
                    flags |= NeighFlags::IFACE;
                }
            } else if p.eat_kw("sticky")? {
                flags |= NeighFlags::STICKY;
            } else if p.eat_kw("onlink")? {
                flags |= NeighFlags::ONLINK;
            } else {
                break;
            }
        }
        c.neighbors.push((a, iface, flags));
    } else {
        return Ok(false);
    }
    Ok(true)
}

pub struct Fake {
    id: ProtoId,
    cf: Rc<ProtoConfig>,
}

impl Fake {
    fn note(&self, core: &Core, text: &str) {
        note(format!("{}: {text}", core.protos[self.id].name));
    }
    fn note_channel(&self, core: &Core, ch: ChannelId, text: &str) {
        self.note(core, &format!("{} {text}", core.channels[ch].name));
    }
    fn announce(&self, core: &mut Core) {
        for i in 0..self.cf.spec::<FakeConfig>().routes {
            let n = NetAddr::ip4(Ip4(0x0a00_0000 + (i << 16)), 16);
            let mut a = Rta::new(Rts::Rip, Scope::Universe, Rtd::Blackhole);
            a.pref = 100;
            core.rte_update_main(self.id, &n, Some(a));
        }
    }
}

/// Finish a slow start or stop.
#[allow(dead_code, reason = "each test program uses a part of this module")]
pub fn finish(lab: &mut Lab, name: &str) {
    let pid = lab.core.find_proto(name).expect("unknown protocol");
    let state = if lab.core.protos[pid].state == PState::Start { PState::Up } else { PState::Down };
    lab.run(|core| {
        core.with_proto(pid, |p: &mut Fake, core| {
            core.proto_notify_state(pid, state);
            if state == PState::Up {
                p.announce(core);
            }
        });
    });
    lab.settle();
}

impl Proto for Fake {
    proto_common!();

    fn start(&mut self, core: &mut Core) -> PState {
        self.note(core, "start");
        let cf = self.cf.clone();
        let c = cf.spec::<FakeConfig>();
        for (a, iface, flags) in &c.neighbors {
            let iface = iface.as_ref().map(|i| i.published());
            let found = core.neigh_find(self.id, *a, iface.as_ref(), *flags);
            let text = found.as_ref().map_or("none".into(), |n| reach(n));
            self.note(core, &format!("neighbor {a} {text}"));
        }
        if let Some(addr) = c.lock {
            let spec = LockSpec {
                ty: LockType::Tcp,
                addr,
                addr_local: IpAddr::NONE,
                port: 179,
                inst: 0,
                iface: None,
                vrf: None,
            };
            let hook = proto_hook(self.id, |p: &mut Fake, core| p.note(core, "locked"));
            core.olock_acquire(Owner::Proto(self.id), spec, hook);
        }
        if c.recover {
            for ch in core.protos[self.id].channels.clone() {
                core.channel_graceful_restart_lock(ch);
                core.channels[ch].gr_wait = core.channels[ch].gr_lock;
            }
        }
        if c.slow_start {
            return PState::Start;
        }
        core.proto_notify_state(self.id, PState::Up);
        self.announce(core);
        PState::Up
    }
    fn shutdown(&mut self, core: &mut Core) -> PState {
        let p = &core.protos[self.id];
        self.note(core, &format!("shutdown {:?}{}", p.down_code, if p.restart_scheduled() { " restart" } else { "" }));
        core.protos[self.id].disabled |= self.cf.spec::<FakeConfig>().once;
        if self.cf.spec::<FakeConfig>().slow_stop {
            PState::Stop
        } else {
            PState::Down
        }
    }
    fn cleanup(&mut self, core: &mut Core) {
        self.note(core, "cleanup");
    }
    fn reconfigure(&mut self, core: &mut Core, new: &Rc<ProtoConfig>) -> bool {
        self.note(core, "reconfigure");
        let id = self.id;
        if new.spec::<FakeConfig>().refuse || !core.proto_configure_channels(self, id, new) {
            return false;
        }
        self.cf = new.clone();
        for ch in core.protos[id].channels.clone() {
            core.channels[ch].reloadable = !new.spec::<FakeConfig>().fixed;
        }
        true
    }

    fn visit_ifaces(&self, visit: &mut dyn FnMut(&Rc<IfaceRef>)) {
        self.cf.spec::<FakeConfig>().neighbors.iter().filter_map(|(_, i, _)| i.as_ref()).for_each(visit);
    }
    fn if_notify(&mut self, core: &mut Core, c: IfChange, i: &Rc<Iface>) {
        self.note(core, &format!("iface {} {}", i.name, changes(c)));
    }
    fn ifa_notify(&mut self, core: &mut Core, c: IfChange, a: &Rc<Ifa>) {
        self.note(core, &format!("addr {} {}", a.ip, changes(c)));
    }
    fn neigh_notify(&mut self, core: &mut Core, n: &Rc<Neighbor>) {
        self.note(core, &format!("neighbor {} {}", n.addr, reach(n)));
    }

    fn rt_notify(&mut self, core: &mut Core, ch: ChannelId, n: &NetAddr, new: Option<&Rte>, old: Option<&Rte>) {
        let text = match (new, old) {
            (Some(_), Some(_)) => "update",
            (Some(_), None) => "add",
            _ => "remove",
        };
        self.note_channel(core, ch, &format!("{text} {n}"));
    }
    fn preexport(&mut self, core: &mut Core, _: ChannelId, _: &NetAddr, r: &Rte) -> PreExport {
        if r.sender_proto(core) == self.id || self.cf.spec::<FakeConfig>().preexport {
            debug_assert!(core.protos.contains(r.sender_proto(core)));
            return PreExport::Reject;
        }
        PreExport::Process
    }
    fn reload_routes(&mut self, core: &mut Core, ch: ChannelId) {
        self.note_channel(core, ch, "reload");
        self.announce(core);
    }
    fn refill_routes(&mut self, core: &mut Core, ch: ChannelId) {
        self.note_channel(core, ch, "refill");
        self.announce(core);
    }
    fn feed_begin(&mut self, core: &mut Core, ch: ChannelId, initial: bool) {
        self.note_channel(core, ch, if initial { "feed" } else { "refeed" });
    }
    fn feed_end(&mut self, core: &mut Core, ch: ChannelId) {
        self.note_channel(core, ch, "fed");
    }
    fn channel_start(&mut self, core: &mut Core, ch: ChannelId) {
        self.note_channel(core, ch, "start");
    }
    fn channel_shutdown(&mut self, core: &mut Core, ch: ChannelId) {
        self.note_channel(core, ch, "shutdown");
    }
    fn channel_cleanup(&mut self, core: &mut Core, ch: ChannelId) {
        self.note_channel(core, ch, "cleanup");
    }
}

fn reach(n: &Neighbor) -> String {
    match (n.scope.get(), n.iface()) {
        (Some(s), Some(i)) => format!("{s:?} on {}", i.name),
        (Some(s), None) => format!("{s:?}"),
        (None, _) => "lost".into(),
    }
}
fn changes(c: IfChange) -> String {
    c.iter_names().map(|(n, _)| n.to_lowercase()).collect::<Vec<_>>().join("+")
}
