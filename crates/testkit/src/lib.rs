//! A daemon inside of a unit test: real configuration, tables, main loop and
//! commands, but no kernel, no control socket and simulated interfaces.
//!
//! ```
//! use bird_testkit::Lab;
//! # static STATIC: bird_core::proto::ProtoClass = bird_testkit::DUMMY;
//! let mut lab = Lab::new(&[&STATIC]);
//! lab.configure("ipv4 table t; protocol dummy d1 { }");
//! assert!(lab.cli("show protocols").contains("d1"));
//! ```

pub mod kernel;
pub mod net;
pub mod path;
pub mod segments;

use bird_core::cli::CliRef;
use bird_core::attrs::ea_code;
use bird_core::conf::{CommitResult, Reconfig};
use bird_core::log::{log_capture, Level};
use bird_core::prelude::*;
use std::time::{Duration, Instant};

/// Longest time a test waits for something.
const PATIENCE: Duration = Duration::from_secs(10);

pub struct Lab {
    pub core: Core,
    log: Vec<(Level, String)>,
    /// Added to every configuration
    router_id: String,
    /// Place in a simulated network, otherwise sockets are those of the system.
    host: Option<net::Host>,
}

impl Lab {
    pub fn new(classes: &[&'static ProtoClass]) -> Lab {
        Lab { core: Core::new(classes.to_vec()), log: vec![], router_id: "10.0.0.1".into(), host: None }
    }
    /// Run something and keep messages it logs.
    pub fn run<R>(&mut self, f: impl FnOnce(&mut Core) -> R) -> R {
        let core = &mut self.core;
        let _running = self.host.as_ref().map(|h| h.enter(core));
        let (r, msgs) = log_capture(|| f(core));
        if let Some(h) = &self.host {
            h.trace(&msgs);
        }
        self.log.extend(msgs);
        r
    }

    /// Use a new configuration and wait for its results. It gets a router ID.
    ///
    /// # Panics
    /// When there is an error in the configuration.
    pub fn configure(&mut self, text: &str) -> CommitResult {
        let r = self.commit(text, Reconfig::Hard);
        self.settle();
        r
    }
    /// The same without waiting.
    pub fn commit(&mut self, text: &str, ty: Reconfig) -> CommitResult {
        let cf = self.parse(text).unwrap_or_else(|e| panic!("{e}\n{text}"));
        self.run(|core| core.config_commit(cf, ty, Btime::ZERO))
    }
    fn parse(&mut self, text: &str) -> CfResult<bird_core::conf::Config> {
        let text = format!("router id {}; {text}", self.router_id);
        self.run(|core| core.config_parse_str("test.conf", &text))
    }
    /// Message about an error in a configuration.
    ///
    /// # Panics
    /// When there is none.
    pub fn config_error(&mut self, text: &str) -> String {
        match self.parse(text) {
            Ok(_) => panic!("no error in {text}"),
            Err(e) => e.msg,
        }
    }

    /// Run the main loop until nothing is planned except for timers.
    pub fn settle(&mut self) {
        self.run_until("events to finish", |core| core.is_idle());
    }
    /// Run the main loop for some time.
    pub fn wait(&mut self, t: Btime) {
        let end = Btime::now_mono() + t;
        self.run(|core| {
            // On a very busy computer, all the time may pass during the first round.
            let mut rounds = 0;
            while Btime::now_mono() < end || rounds < t.to_ms().min(20) {
                core.run_once(Btime::millis(1));
                rounds += 1;
            }
        });
    }
    /// Advance the shared clock of this thread, then process due timers
    /// and the work they enqueue in this daemon. A jump visits only its end.
    /// Use smaller steps for repeated timers, or `wait` for real I/O.
    pub fn advance(&mut self, t: Btime) {
        Self::skip_time(t);
        self.settle();
    }
    /// Move the clock of all daemons of this thread. Their timers fire when they run next
    /// time.
    pub fn skip_time(t: Btime) {
        bird_lib::time::test_clock::advance(t);
    }
    /// Run the main loop until a condition is met.
    ///
    /// # Panics
    /// When it takes too long.
    pub fn run_until(&mut self, what: &str, cond: impl Fn(&Core) -> bool) {
        let start = Instant::now();
        let in_time = self.run(|core| loop {
            core.run_once(Btime::ZERO);
            if cond(core) {
                return true;
            }
            if start.elapsed() > PATIENCE {
                return false;
            }
        });
        assert!(in_time, "waiting for {what}; log: {:#?}", self.log);
    }

    /// Run a command and return its output. The main loop is not run after it.
    pub fn cli(&mut self, command: &str) -> String {
        self.run(|core| core.cli_run(command))
    }
    /// The same with a wait for consequences of the command.
    pub fn command(&mut self, command: &str) -> String {
        let r = self.cli(command);
        self.settle();
        r
    }
    /// Messages logged since the last call.
    pub fn log(&mut self) -> Vec<String> {
        std::mem::take(&mut self.log).into_iter().map(|(_, m)| m).collect()
    }
    /// The same for messages of one level.
    pub fn log_level(&mut self, level: Level) -> Vec<String> {
        std::mem::take(&mut self.log).into_iter().filter(|m| m.0 == level).map(|(_, m)| m).collect()
    }

    /// Create or change an interface with the given addresses such as
    /// `10.0.0.1/24`.
    pub fn iface(&mut self, name: &str, index: u32, addrs: &[&str]) -> Rc<Iface> {
        self.iface_flags(name, index, IfFlags::ADMIN_UP | IfFlags::LINK_UP | IfFlags::MULTICAST, addrs)
    }
    pub fn iface_flags(&mut self, name: &str, index: u32, flags: IfFlags, addrs: &[&str]) -> Rc<Iface> {
        let new: Vec<_> = addrs.iter().map(|a| address(a)).collect();
        let i = self.run(|core| {
            let i = core.if_update(IfaceUpdate {
                name: name.into(),
                index,
                flags,
                mtu: 1500,
                master_index: 0,
                lladdr: MacAddr::default(),
                attrs: None,
            });
            let gone: Vec<_> =
                i.addrs.borrow().iter().filter(|a| !new.iter().any(|n| n.ip == a.ip)).cloned().collect();
            gone.iter().for_each(|a| core.ifa_delete(&i, &a.prefix, a.ip));
            new.into_iter().for_each(|a| {
                core.ifa_update(&i, a);
            });
            core.if_end_partial_update(&i);
            i
        });
        self.settle();
        i
    }
    pub fn iface_delete(&mut self, name: &str) {
        self.run(|core| {
            if let Some(i) = core.if_find_by_name(name) {
                core.if_delete(&i);
            }
        });
        self.settle();
    }

    pub fn proto(&self, name: &str) -> &ProtoSlot {
        let pid = self.core.find_proto(name).unwrap_or_else(|| panic!("no protocol {name}"));
        &self.core.protos[pid]
    }
    /// State of a protocol, as shown by `show protocols`.
    pub fn state(&self, name: &str) -> &'static str {
        self.proto(name).state_name()
    }
    /// First channel of a protocol.
    pub fn channel(&self, proto: &str) -> &Channel {
        &self.core.channels[self.proto(proto).channels[0]]
    }
    /// Table by its name.
    pub fn table(&self, name: &str) -> &bird_core::table::Table {
        let mut tables = self.core.tables.iter().map(|(_, t)| t);
        tables.find(|t| t.name == name).unwrap_or_else(|| panic!("no table {name}"))
    }
    /// Content of a table ordered by networks: lines such as `10.0.0.0/8 unicast
    /// 10.1.1.1%eth0 [static1]`, the best route of a network first.
    pub fn routes(&self, table: &str) -> Vec<String> {
        let mut nets: Vec<_> = self.table(table).fib.iter().collect();
        nets.sort_by(|a, b| a.addr.cmp(&b.addr));
        nets.iter().flat_map(|n| n.routes.iter().map(|r| show_route(&n.addr, r))).collect()
    }
}

/// Text of a route used by [`Lab::routes`].
pub fn show_route(n: &NetAddr, r: &Rte) -> String {
    let mut s = n.to_string();
    if r.attrs.dest != Rtd::None {
        s += &format!(" {}", r.attrs.dest.name());
    }
    for nh in r.attrs.nh.iter().filter(|_| r.attrs.dest == Rtd::Unicast) {
        s.push(' ');
        if !nh.gw.is_zero() {
            s += &nh.gw.to_string();
        }
        if let Some(i) = &nh.iface {
            s += &format!("%{}", i.name);
        }
        if !nh.labels.is_empty() {
            s += &format!(" mpls {}", format_labels(&nh.labels));
        }
    }
    s += &format!(" [{}]", r.src.proto_name.borrow());
    if r.is_filtered() {
        s += " filtered";
    }
    if r.is_damped() {
        s += " damped";
    }
    s
}

/// Session for functions which print something.
pub fn session() -> CliRef {
    bird_core::cli::Cli::detached()
}

/// `10.1.1.1/24`, or `10.1.1.1 peer 10.1.1.2/32` as in `ip address`.
fn address(text: &str) -> IfaUpdate {
    if let Some((ip, peer)) = text.split_once(" peer ") {
        let peer = address(peer);
        let ip = IpAddr::parse(ip).expect("bad address");
        return IfaUpdate { ip, opposite: peer.ip, flags: IfFlags::IA_PEER, ..peer };
    }
    let (ip, len) = text.split_once('/').expect("address without a prefix length");
    let ip = IpAddr::parse(ip).expect("bad address");
    let len: u8 = len.parse().expect("bad prefix length");
    let mut prefix = NetAddr::from_ipa(ip, len);
    prefix.normalize();
    let mut flags = IfFlags::empty();
    flags.set(IfFlags::IA_HOST, NetAddr::host(ip) == prefix);
    let scope = ip.host_scope().unwrap_or(Scope::Universe);
    let brd = match prefix {
        NetAddr::Ip4 { prefix, pxlen } if pxlen < 31 => Ip4(prefix.0 | u32::MAX >> pxlen).into(),
        _ => IpAddr::NONE,
    };
    IfaUpdate { prefix, ip, brd, opposite: IpAddr::NONE, scope, flags }
}

const fn bgp_attr(name: &'static str, ty: EaType, f_type: Ty, id: u8, flags: u8) -> AttrDef {
    AttrDef::new(name, ty, f_type, ea_code(ProtoClassId::Bgp, id)).flags(flags)
}
/// Attributes of BGP for filters, without the protocol itself.
pub static BGP_ATTRS: ProtoClass = ProtoClass {
    name: "BGP",
    template: "bgp",
    id: ProtoClassId::Bgp,
    start_keywords: &["bgp"],
    attrs: &[
        bgp_attr("bgp_origin", EaType::Int, Ty::EnumBgpOrigin, 1, 0x40),
        bgp_attr("bgp_path", EaType::AsPath, Ty::Path, 2, 0x40),
        bgp_attr("bgp_next_hop", EaType::IpAddress, Ty::Ip, 3, 0x40),
        bgp_attr("bgp_med", EaType::Int, Ty::Int, 4, 0x80),
        bgp_attr("bgp_local_pref", EaType::Int, Ty::Int, 5, 0x40),
        bgp_attr("bgp_community", EaType::IntSet, Ty::Clist, 8, 0xc0),
        bgp_attr("bgp_ext_community", EaType::EcSet, Ty::Eclist, 16, 0xc0),
        bgp_attr("bgp_large_community", EaType::LcSet, Ty::Lclist, 32, 0xc0),
    ],
    ..DUMMY
};

/// Class of a protocol which does nothing.
pub const DUMMY: ProtoClass = ProtoClass {
    name: "Dummy",
    template: "dummy",
    id: ProtoClassId::Perf,
    preference: 100,
    channel_mask: &NetType::ALL,
    start_keywords: &["dummy"],
    attrs: &[],
    parse_start: |_, _, _| Ok(()),
    parse_item: |_, _| Ok(false),
    postconfig: |_, _| Ok(()),
    init: |_, id, _| Box::new(Dummy { id }),
    rte: RteHooks {
        better: None,
        mergable: None,
        recalculate: None,
        modify: None,
        igp_metric: None,
        route_info: None,
        attr_text: None,
    },
    commands: &[],
    parse_global: None,
    with_copy: None,
};
struct Dummy {
    id: ProtoId,
}
impl Proto for Dummy {
    proto_common!();
}
