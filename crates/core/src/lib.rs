//! Core of the daemon: event loop, configuration, filters, routing tables,
//! channels, protocol instances, interfaces and the CLI.
//!
//! All state lives in one [`Core`] owned by the main thread. See
//! `docs/ARCHITECTURE.md` for the rules which hooks have to follow.

pub mod arena;
pub mod aspath;
pub mod attrs;
pub mod bfd;
pub mod bgpwatch;
pub mod bus;
pub mod channel;
pub mod cli;
pub mod cmds;
pub mod conf;
pub mod damping;
pub mod dump;
pub mod egress;
pub mod evloop;
pub mod fib;
pub mod filter;
pub mod hostcache;
pub mod iface;
pub mod krt;
pub mod linkstate;
pub mod locks;
pub mod log;
pub mod mpls;
pub mod neighbor;
pub mod password;
pub mod paths;
pub mod proto;
pub mod rtshow;
pub mod sets;
pub mod sock;
pub mod sysdep;
pub mod table;
#[cfg(test)]
mod testutil;
pub mod trie;

pub use bird_lib as lib;
pub use bird_sys as sys;

/// Just digits and dots, as clients expect them in the greeting. This is our own number; on the branch `main`, it is that of
/// the original.
pub const BASE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Version shown to users. Without the environment variable `BIRD_VERSION` when the program is
/// built, it is just the number of `Cargo.toml`; `tools/version.sh` tells the whole one.
pub const VERSION: &str = match option_env!("BIRD_VERSION") {
    Some(v) => v,
    None => BASE_VERSION,
};

/// Everything commonly needed by a protocol implementation.
pub mod prelude {
    pub use crate::attrs::*;
    pub use crate::channel::*;
    pub use crate::cli::{Cli, CliAction, CliCommand, CliRef};
    pub use crate::conf::{CfError, CfResult, Parser, ProtoConfig, Tok};
    pub use crate::dump::Dump;
    pub use crate::evloop::{proto_hook, EventId, Hook, Owner, TimerId};
    pub use crate::filter::{AttrDef, DynAttr, FilterRef, FilterResult, Ty, Val};
    pub use crate::iface::*;
    pub use crate::neighbor::{NeighFlags, Neighbor};
    pub use crate::proto::*;
    pub use crate::sock::*;
    pub use crate::table::{LaterUpdates, Net, RaMode, Routes, Rte, RteFlags, TableConfig, TableId};
    pub use crate::Core;
    pub use crate::{
        cli_msg, log_auth, log_err, log_info, log_remote, log_trace, log_warn, proto_common, trace,
    };
    pub use bird_lib::*;
    pub use std::rc::Rc;
}

use arena::Arena;
use proto::{ProtoClass, ProtoId, ProtoSlot};
use std::any::{Any, TypeId};
use std::collections::{HashMap, VecDeque};
use std::rc::Rc;

/// Is most of the memory of a list or a map unused, as after a peak? It does not matter for
/// small ones.
pub(crate) fn is_sparse(len: usize, capacity: usize) -> bool {
    capacity > 4 * len.max(1024)
}

/// Work postponed until the running hook returns, processed in order.
struct Postponed {
    work: Deferred,
    /// Only protocols which were running at that time are concerned. Others do not
    /// have to wait for it.
    is_private: bool,
}
enum Deferred {
    /// Announcement of a change of a table with the given number. Older changes
    /// always go first, so a different one is announced if some of them wait.
    Announce(table::TableId, u64),
    /// Notification for one protocol; dropped when the protocol is gone.
    Call(ProtoId, Box<dyn FnOnce(&mut Core)>),
    /// Work of the core itself.
    Core(Box<dyn FnOnce(&mut Core)>),
}

/// Whole state of the daemon.
#[derive(Default)]
pub struct Core {
    pub evloop: evloop::EvLoop,
    pub socks: Arena<sock::Sock>,
    pub(crate) sched: sock::Sched,
    pub ifaces: iface::IfaceTable,
    pub neighbors: neighbor::NeighCache,
    pub rtas: attrs::RtaCache,
    pub srcs: attrs::SrcTable,
    pub custom_attrs: attrs::CustomAttrs,
    pub tables: Arena<table::Table>,
    /// Tables in order of creation.
    pub table_order: Vec<table::TableId>,
    pub channels: Arena<channel::Channel>,
    pub protos: Arena<ProtoSlot>,
    /// Protocols in the order of configuration.
    pub proto_order: Vec<ProtoId>,
    /// Private state of the management of protocols.
    pub(crate) pstate: proto::ProtoState,
    /// Registered protocol classes.
    pub classes: Vec<&'static ProtoClass>,
    /// Commands of libraries which are common to several classes.
    pub libraries: &'static [&'static [cli::CliCommand]],
    pub locks: locks::Locks,
    pub bfd: bfd::BfdRegistry,
    pub bus: bus::Bus,
    /// File of the option `mrtdump`.
    pub(crate) mrtdump: Option<bgpwatch::MrtLog>,
    pub mpls_domains: Arena<mpls::MplsDomain>,
    /// MPLS domains in the order of configuration.
    pub(crate) mpls_order: Vec<mpls::DomainId>,
    pub(crate) mpls_setup: mpls::MplsSetup,
    pub cli: cli::CliState,
    pub krt: krt::KernelLink,
    pub(crate) egress: egress::Egresses,
    linkstate: linkstate::LinkState,
    /// Running configuration.
    pub config: Option<Rc<conf::Config>>,
    pub conf: conf::ConfState,
    /// Parts of a configuration change done by the process around the core.
    pub sysdep: conf::SysdepHooks,
    deferred: VecDeque<Postponed>,
    /// Number of the first items of the queue which are not processed now, see
    /// [`Core::run_announcements`].
    kept: usize,
    /// Number of items of the queue which are not private.
    common_work: usize,
    /// The rest of the queue while an item of it is processed; the next one is
    /// the last.
    unfinished: VecDeque<Postponed>,
    /// Tracing of routes was switched on somewhere since the start. Until then a
    /// single test is enough for every route.
    traces_routes: bool,
    /// Routes which are processed together.
    batch: table::Batch,
    /// Private state of routing tables.
    pub(crate) rt: table::RtState,
    /// See [`Core::shared_state`].
    shared: HashMap<TypeId, Box<dyn Any>>,
    /// Set to leave the main loop.
    pub exit: bool,
    /// Why nothing can run with the first configuration.
    pub start_error: Option<&'static str>,
    pub params: Params,
}

/// Command line options and other parameters of the process.
#[derive(Clone, Debug, Default)]
pub struct Params {
    pub config_name: std::path::PathBuf,
    pub control_socket: std::path::PathBuf,
    pub debug: bool,
    /// Run only to parse the configuration.
    pub parse_only: bool,
    /// Started with `-R`: recover from a graceful restart.
    pub graceful_recovery: bool,
    /// The computer was started just before the daemon. When the kernel has no routes of a previous one, they are lost.
    pub is_new_start: bool,
    /// Serve requests delivered by signals to this process.
    pub signals: bool,
}

impl Core {
    pub fn new(classes: Vec<&'static ProtoClass>) -> Core {
        let mut core = Core { classes, ..Core::default() };
        core.update_time();
        core.evloop.boot_time = core.now();
        core
    }

    /// Process all deferred work. Called by the main loop after every hook; must
    /// not be called from hooks.
    ///
    /// Work caused by an item is done before the next item, as if the calls were
    /// nested: a change of a table passes through all pipes before the next change
    /// of the same table is announced. Changes of one table are always announced in
    /// the order in which they were made.
    pub fn run_deferred(&mut self) {
        self.rte_updates_done();
        self.run_queue(|_, _| true)
    }
    /// Let other protocols process changes of tables made by the running hook so
    /// far. A hook which announces many routes should call it often, otherwise all
    /// of the changes would be in memory at once.
    ///
    /// Hooks of other protocols are called here, so the caller must not rely on a
    /// state of the core from before the call. Work which concerns running hooks
    /// stays in the queue.
    pub fn run_announcements(&mut self) {
        /// More postponed items are not searched for announcements.
        const DEPTH: usize = 16;
        self.rte_updates_done();
        // A protocol cannot be told about changes before its own calls.
        let is_ready = |core: &Core, d: &Postponed| {
            (matches!(d.work, Deferred::Announce(..)) || d.is_private) && core.is_independent(&d.work)
        };
        // Work from before a hook which was called from here belongs to the outer call.
        let outer = self.kept;
        let find = |core: &Core| {
            let mut recent = core.deferred.iter().skip(outer).take(DEPTH);
            recent.position(|d| is_ready(core, d)).map(|i| outer + i)
        };
        while let Some(i) = find(self) {
            self.kept = self.deferred.len() - 1;
            // Consequences are processed right after it.
            if let Some(d) = self.deferred.remove(i) {
                self.deferred.push_back(d);
            }
            self.run_queue(Self::is_independent);
        }
        self.kept = outer;
    }
    /// The work does not call an instance which is running a hook.
    fn is_independent(&self, d: &Deferred) -> bool {
        match d {
            Deferred::Announce(t, _) => self.rt_can_process_announce(*t),
            Deferred::Call(p, _) => !self.is_running(*p),
            Deferred::Core(_) => false,
        }
    }
    /// The instance is running a hook.
    fn is_running(&self, p: ProtoId) -> bool {
        self.protos.get(p).is_some_and(|p| p.inst.is_none())
    }
    /// Process the queue except for the first `self.kept` items, up to an item which
    /// may not run now.
    fn run_queue(&mut self, may_run: impl Fn(&Core, &Deferred) -> bool) {
        let kept = self.kept;
        // Below is work postponed by hooks which are running now.
        let base = self.unfinished.len();
        loop {
            self.unfinished.extend(self.deferred.drain(kept..).rev());
            self.count_common_work();
            if self.unfinished.len() == base {
                return self.shrink_queues();
            }
            self.put_in_order(base);
            if !self.unfinished.back().is_some_and(|d| may_run(self, &d.work)) {
                self.deferred.extend(self.unfinished.drain(base..).rev());
                self.count_common_work();
                return;
            }
            let Some(d) = self.unfinished.pop_back() else { return };
            match d.work {
                Deferred::Announce(t, _) => self.rt_process_announce(t),
                Deferred::Call(pid, f) => {
                    let Some(p) = self.protos.get_mut(pid) else { continue };
                    p.own_calls -= d.is_private as u32;
                    f(self)
                }
                Deferred::Core(f) => f(self),
            }
            self.rte_updates_done();
        }
    }
    /// A hook which has made many changes at once leaves long lists.
    fn shrink_queues(&mut self) {
        for q in [&mut self.deferred, &mut self.unfinished] {
            if q.is_empty() && q.capacity() > table::QUEUE_KEPT {
                q.shrink_to(table::QUEUE_KEPT);
            }
        }
    }
    /// Find the right work to be done next among items above `base`.
    fn put_in_order(&mut self, base: usize) {
        while let Some(&Deferred::Announce(t, seq)) = self.unfinished.back().map(|d| &d.work) {
            // Older changes of the same table have to pass through others with all
            // consequences first, so this one goes behind them.
            let is_older = |d: &Postponed| matches!(d.work, Deferred::Announce(x, s) if x == t && s < seq);
            if self.rt_oldest_change(t).is_some_and(|s| s < seq) {
                if let Some(i) = self.unfinished.range(base..).position(is_older) {
                    let d = self.unfinished.pop_back();
                    d.into_iter().for_each(|d| self.unfinished.insert(base + i, d));
                    continue;
                }
            }
            // A protocol whose hook has postponed calls for itself needs them before it
            // is told about changes.
            let Some(pid) = self.rt_receiver_with_calls(t) else { return };
            let is_own = |d: &Postponed| d.is_private && matches!(d.work, Deferred::Call(p, _) if p == pid);
            if let Some(i) = self.unfinished.range(base..).rposition(is_own) {
                let d = self.unfinished.remove(base + i);
                self.unfinished.extend(d);
            }
            return;
        }
    }
    fn count_common_work(&mut self) {
        self.common_work = self.deferred.iter().filter(|d| !d.is_private).count();
    }
    fn postpone(&mut self, work: Deferred, is_private: bool) {
        self.common_work += !is_private as usize;
        self.deferred.push_back(Postponed { work, is_private });
    }
    /// Postpone a call into a protocol instance.
    pub fn defer_proto(&mut self, pid: ProtoId, f: impl FnOnce(&mut dyn proto::Proto, &mut Core) + 'static) {
        self.defer_for(pid, move |core| {
            core.with_inst(pid, f);
        })
    }
    /// The same for a call which has to come before the protocol is told about changes of
    /// tables, whoever has caused it.
    pub(crate) fn defer_before_changes(
        &mut self,
        pid: ProtoId,
        f: impl FnOnce(&mut dyn proto::Proto, &mut Core) + 'static,
    ) {
        self.defer_own(pid, move |core| {
            core.with_inst(pid, f);
        })
    }
    /// Postpone work related to a protocol until no hook of it is running. Dropped
    /// when the protocol is gone.
    pub(crate) fn defer_for(&mut self, pid: ProtoId, f: impl FnOnce(&mut Core) + 'static) {
        if self.is_running(pid) {
            return self.defer_own(pid, f);
        }
        self.postpone(Deferred::Call(pid, Box::new(f)), false);
    }
    fn defer_own(&mut self, pid: ProtoId, f: impl FnOnce(&mut Core) + 'static) {
        if let Some(p) = self.protos.get_mut(pid) {
            p.own_calls += 1;
        }
        self.postpone(Deferred::Call(pid, Box::new(f)), true);
    }
    pub fn defer(&mut self, f: impl FnOnce(&mut Core) + 'static) {
        self.postpone(Deferred::Core(Box::new(f)), false);
    }
    /// Object shared by all instances of a protocol class, such as its listening
    /// sockets. It is created at the first use and identified by its type.
    pub fn shared_state<T: Any + Default>(&mut self) -> &mut T {
        let object = self.shared.entry(TypeId::of::<T>()).or_insert_with(|| Box::new(T::default()));
        object.downcast_mut().expect("object of another type")
    }
    /// Leave the main loop.
    pub fn request_exit(&mut self) {
        self.exit = true;
    }
}
