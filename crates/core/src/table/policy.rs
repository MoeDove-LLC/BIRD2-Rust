//! Re-evaluate policy when a gateway moves or becomes reachable.
//! A failed initial assignment may leave no installed route to watch.
//! Keep the key of its input, never a copy of old attributes or policy.

use super::{log_limited, update::Reason, ChannelId, Core, NetAddr, Rc, Rta, Rte, RteFlags, RteSrc, TableId};
use crate::attrs::{EA_BGP_INPUT, EA_BGP_MED, EA_DAMPING};
use crate::channel::{ChState, InputState, LimitState};
use crate::cli::CliRef;
use crate::filter::{FilterRef, FilterResult};
use crate::iface::Iface;
use crate::neighbor::NeighFlags;
use crate::proto::{ProtoClassId, ProtoId};
use bird_lib::{IpAddr, Scope};
use hashbrown::{HashMap, HashSet};
use std::cell::Cell;
use std::collections::BTreeMap;

pub(crate) enum PolicyDecision {
    Use,
    Replay,
    Block,
    Rewrite(Rte),
}

impl Rte {
    /// Compare what survives in the table. Reassigning the same value
    /// leaves a temporary fresh mark, and removing an absent attribute
    /// leaves a temporary undefined value.
    pub(super) fn policy_rewritten(&mut self, mut input: Rc<Rta>) -> bool {
        if Rc::ptr_eq(&input, &self.attrs) {
            return false;
        }
        for a in [&mut input, &mut self.attrs] {
            if !a.eattrs.is_normal() {
                Rta::make_mut(a).eattrs.normalize();
            }
        }
        // The first MED assignment also records the received value.
        // Compare the same record on the input without stripping it from
        // the route we keep, even when the MED itself was unchanged.
        if input.eattrs.iter().len() + 1 == self.attrs.eattrs.iter().len()
            && input.eattrs.find(EA_BGP_INPUT).is_some()
            && input.eattrs.find(EA_BGP_MED) == self.attrs.eattrs.find(EA_BGP_MED)
        {
            Rta::make_mut(&mut input).eattrs.preserve_propagation(EA_BGP_MED);
        }
        input != self.attrs
    }
}

/// No reference to the source or to the old route is needed. The source
/// can be reclaimed and assigned a different global id before a withdrawal.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct GatewayPath {
    net: NetAddr,
    family: (u16, u8),
    path_id: Option<u32>,
}

impl GatewayPath {
    fn new(n: &NetAddr, src: &RteSrc) -> Option<Self> {
        let family = src.bgp_family()?;
        Some(Self { net: n.clone(), family, path_id: src.bgp_path_id() })
    }
}

pub(super) fn unicast_input(n: &NetAddr, src: &RteSrc) -> bool {
    n.net_type().is_ip() && matches!(src.bgp_family(), Some((1 | 2, 1)))
}

impl std::fmt::Display for GatewayPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}/{} path ", self.net, self.family.0, self.family.1)?;
        match self.path_id {
            Some(id) => write!(f, "{id}"),
            None => f.write_str("none"),
        }
    }
}

#[derive(Clone, Debug)]
struct GatewayGap {
    hop: MissingHop,
    generation: u64,
    sequence: u64,
    /// One request per recovery. Losing the same hop rearms it.
    requested: Cell<bool>,
}

/// Failed assignments need no slot in either routing table, so the
/// receive limit alone cannot bound the memory used for diagnostics.
pub(super) const MAX_GATEWAY_GAPS: usize = 1024;

#[derive(Clone, Debug, Default)]
pub(super) struct GatewayGaps {
    paths: BTreeMap<GatewayPath, GatewayGap>,
    /// Keep advancing the boundary even after losing the individual keys.
    overflow: Option<GatewayGap>,
}

/// Oldest request covered by an enhanced refresh of one channel.
pub struct InputRefresh {
    channel: ChannelId,
    generation: u64,
    through: u64,
}

/// A recoverable failure setting a next hop in the filter language.
#[derive(Clone, Debug)]
pub enum MissingHop {
    Gateway(IpAddr, Option<Rc<Iface>>, NeighFlags),
    Interface(Rc<str>),
    /// A previously installed route changed its outgoing interface or reachability.
    Changed,
}

struct Wait {
    src: Rc<RteSrc>,
    table: TableId,
    input: Option<TableId>,
    hop: MissingHop,
}

impl MissingHop {
    fn reason(&self) -> &'static str {
        match self {
            Self::Gateway(..) => "gateway assignment failed",
            Self::Interface(_) => "interface assignment failed",
            Self::Changed => "interface changed",
        }
    }

    fn ready(&self, core: &Core, pid: ProtoId) -> bool {
        match self {
            MissingHop::Gateway(gw, iface, flags) => {
                core.protos.contains(pid)
                    && core
                        .neigh_lookup(pid, *gw, iface.as_ref(), *flags)
                        .is_some_and(|(scope, _)| scope != Scope::Host)
            }
            MissingHop::Interface(name) => core.if_find_by_name(name).is_some(),
            MissingHop::Changed => true,
        }
    }
}

#[derive(Default)]
pub(super) struct Policy {
    capture: Cell<Option<Option<MissingHop>>>,
    pending: HashMap<ChannelId, HashMap<(NetAddr, u32), Rc<Wait>>>,
    queued: bool,
    changed: bool,
    gap_sequence: u64,
    /// Only channels with known missing paths take part in interface retries.
    missing: HashSet<ChannelId>,
}

impl Core {
    /// Only real imports, static route commands and Pipe exports collect
    /// failures. In particular, inspection and old-value trials do not.
    pub fn track_policy<T>(&self, f: impl FnOnce() -> T) -> (T, Option<MissingHop>) {
        let capture = &self.rt.policy.capture;
        let previous = capture.replace(Some(None));
        let result = f();
        (result, capture.replace(previous).flatten())
    }

    pub(crate) fn missing_hop(&self, hop: MissingHop) {
        let capture = &self.rt.policy.capture;
        if capture.take().is_some() {
            capture.set(Some(Some(hop)));
        }
    }

    /// Replace any earlier failure of the same input, including on
    /// rejection for another reason or withdrawal.
    pub fn policy_wait(&mut self, ch: ChannelId, n: &NetAddr, src: &Rc<RteSrc>, missing: Option<MissingHop>) {
        if let Some(hop) = missing {
            let c = &self.channels[ch];
            if !c.is_active() || c.disabled {
                return;
            }
            let wait = Wait { src: src.clone(), table: c.table, input: c.in_table, hop };
            let pending = &mut self.rt.policy.pending;
            pending.entry(ch).or_default().insert((n.clone(), src.global_id), Rc::new(wait));
        } else {
            self.take_policy_wait(ch, n, src);
        }
    }

    fn take_policy_wait(&mut self, ch: ChannelId, n: &NetAddr, src: &RteSrc) -> Option<Rc<Wait>> {
        let pending = &mut self.rt.policy.pending;
        let paths = pending.get_mut(&ch)?;
        let wait = paths.remove(&(n.clone(), src.global_id))?;
        if paths.is_empty() {
            pending.remove(&ch);
        } else if crate::is_sparse(paths.len(), paths.capacity()) {
            paths.shrink_to_fit();
        }
        Some(wait)
    }

    /// Without an import table the retry belongs to this filtered path.
    /// A real input supersedes it even when both policy results look alike.
    pub(super) fn cancel_filtered_retry(
        &mut self,
        ch: ChannelId,
        n: &NetAddr,
        src: &RteSrc,
    ) -> Option<MissingHop> {
        if self.rt.policy.pending.is_empty() {
            return None;
        }
        let c = &self.channels[ch];
        if c.in_table.is_some() || c.proto != src.proto || !unicast_input(n, src) {
            return None;
        }
        self.take_policy_wait(ch, n, src).map(|wait| wait.hop.clone())
    }

    pub(super) fn filtered_input_refused(&mut self, ch: ChannelId, n: &NetAddr, src: &RteSrc) {
        if let Some(hop) = self.cancel_filtered_retry(ch, n, src) {
            self.missing_gateway_input(ch, n, src, hop);
        }
    }

    pub(crate) fn policy_wait_clear(&mut self, ch: ChannelId) {
        self.rt.policy.pending.remove(&ch);
        self.rt.policy.missing.remove(&ch);
    }

    /// A local retry cannot supply an input discarded by policy. Keep
    /// these keys on the channel across disconnects and retries.
    pub(super) fn missing_gateway_input(
        &mut self,
        ch: ChannelId,
        n: &NetAddr,
        src: &RteSrc,
        hop: MissingHop,
    ) {
        let Some(path) = GatewayPath::new(n, src) else { return };
        let reason = hop.reason();
        let c = &mut self.channels[ch];
        let gaps = c.rt.gateway_gaps.get_or_insert_default();
        self.rt.policy.gap_sequence += 1;
        let sequence = self.rt.policy.gap_sequence;
        let generation = c.rt.input_generation;
        let gap = GatewayGap { hop, generation, sequence, requested: Cell::new(false) };
        if gaps.paths.len() >= MAX_GATEWAY_GAPS && !gaps.paths.contains_key(&path) {
            if gaps.overflow.replace(gap).is_none() {
                crate::log_warn!(
                    "{}.{}: Gateway policy input coverage unknown after {MAX_GATEWAY_GAPS} missing paths \
                     (generation {generation}, gap {sequence})",
                    self.protos[c.proto].name,
                    c.name
                );
            }
            return;
        }
        self.rt.policy.missing.insert(ch);
        gaps.paths.insert(path.clone(), gap);
        let c = &self.channels[ch];
        log_limited!(self, policy_log, log_warn,
            "{}.{}: Gateway policy needs input for {path} ({reason}, generation {generation}, gap {sequence})",
            self.protos[c.proto].name, c.name);
    }

    pub(super) fn cover_gateway_gap(&mut self, ch: ChannelId, n: &NetAddr, src: &RteSrc) {
        let c = &mut self.channels[ch];
        let Some(gaps) = &mut c.rt.gateway_gaps else { return };
        if c.proto != src.proto {
            return;
        }
        let Some(path) = GatewayPath::new(n, src) else { return };
        let Some(gap) = gaps.paths.remove(&path) else { return };
        self.prune_gateway_gaps(ch);
        let c = &self.channels[ch];
        log_limited!(
            self,
            policy_log,
            log_info,
            "{}.{}: Received input for {path} (gap {})",
            self.protos[c.proto].name,
            c.name,
            gap.sequence
        );
    }

    fn prune_gateway_gaps(&mut self, ch: ChannelId) {
        let c = &mut self.channels[ch];
        let Some(gaps) = &c.rt.gateway_gaps else { return };
        if gaps.paths.is_empty() {
            self.rt.policy.missing.remove(&ch);
            if gaps.overflow.is_none() {
                c.rt.gateway_gaps = None;
            }
        }
    }

    /// A migrated route is still in the main table. Resolve its current
    /// exit without retaining the route, its source or old attributes.
    fn moved_exit_ready(&self, ch: ChannelId, path: &GatewayPath) -> bool {
        let c = &self.channels[ch];
        let (afi, safi) = path.family;
        let key = RteSrc::bgp_source_key(afi, safi, path.path_id);
        let Some(src) = self.rt_find_source(c.proto, key) else { return false };
        let Some(r) = self.channel_input(ch, &path.net, &src) else { return false };
        self.tables[c.table].gateway_needs_input(r.id)
            && r.attrs.nh.iter().all(|nh| self.find_watched(r, nh).is_some())
    }

    /// Queue a trigger even during a feed. Rearm paths that have lost
    /// their exit again, leaving ready ones for the sender to claim.
    pub(crate) fn channel_recheck_refill(&mut self, ch: ChannelId) -> bool {
        self.check_refill(ch, None)
    }

    fn check_refill(&self, ch: ChannelId, sending: Option<(u16, u8)>) -> bool {
        let c = &self.channels[ch];
        if c.state != ChState::Up || c.disabled {
            return false;
        }
        if let Some(t) = c.in_table {
            return c.rx_limit.state != LimitState::Blocked
                && c.input_state.has_gap()
                && (sending.is_none() || c.input_state != InputState::Refilling)
                && c.rx_limit.config.admits(self.tables[t].rt_count);
        }
        // Check all known paths, including ones that lost their exit
        // again. Overflow alone cannot identify a still missing path.
        let Some(gaps) = &c.rt.gateway_gaps else { return false };
        let mut needed = false;
        for (path, gap) in &gaps.paths {
            if gap.generation != c.rt.input_generation || sending.is_some_and(|f| f != path.family) {
                continue;
            }
            let ready = match &gap.hop {
                MissingHop::Changed => self.moved_exit_ready(ch, path),
                hop => hop.ready(self, c.proto),
            };
            needed |= ready && !gap.requested.get();
            if sending.is_some() || !ready {
                gap.requested.set(ready);
            }
        }
        needed
    }

    /// Recheck automatic reasons at transmission. An ordinary refresh has
    /// no end marker, so it consumes the trigger but never the gap.
    pub fn channel_take_refill(&mut self, ch: ChannelId, family: (u16, u8)) -> bool {
        self.rte_updates_done();
        self.check_refill(ch, Some(family))
    }

    pub fn channel_has_input_gap(&self, ch: ChannelId) -> bool {
        let c = &self.channels[ch];
        c.input_state.has_gap() || c.rt.gateway_gaps.is_some()
    }

    pub(crate) fn channel_mark_input_gap(&mut self, ch: ChannelId, state: InputState) {
        self.rt.policy.gap_sequence += 1;
        let c = &mut self.channels[ch];
        c.rt.last_input_gap = self.rt.policy.gap_sequence;
        c.input_state = state;
    }

    /// Take this before sending the request, or at the beginning of an
    /// unsolicited refresh. New losses of the same path get a new sequence.
    pub fn channel_refresh_boundary(&mut self, ch: ChannelId) -> InputRefresh {
        self.rte_updates_done();
        InputRefresh {
            channel: ch,
            generation: self.channels[ch].rt.input_generation,
            through: self.rt.policy.gap_sequence,
        }
    }

    /// A loss between the request and the first begin marker must survive
    /// even when no more inputs are refused during the feed.
    pub fn channel_begin_refresh(&mut self, ch: ChannelId, request: Option<InputRefresh>) -> InputRefresh {
        self.rte_updates_done();
        let mark = request.unwrap_or_else(|| self.channel_refresh_boundary(ch));
        let c = &mut self.channels[ch];
        if mark.channel == ch
            && mark.generation == c.rt.input_generation
            && c.in_table.is_some()
            && c.rt.last_input_gap <= mark.through
        {
            c.input_state.begin_refresh();
        }
        mark
    }

    /// Called only for the matching end marker. A receive refusal might
    /// have hidden a new version of one of the missing paths.
    pub fn channel_complete_refresh(&mut self, ch: ChannelId, mark: InputRefresh) {
        self.rte_updates_done();
        let Some(c) = self.channels.get_mut(ch) else { return };
        if mark.channel != ch || mark.generation != c.rt.input_generation || c.state != ChState::Up {
            return;
        }
        c.input_state.finish_fill(true);
        if c.input_state.has_gap() {
            return;
        }
        let Some(gaps) = &mut c.rt.gateway_gaps else { return };
        let before = gaps.paths.len();
        gaps.paths.retain(|_, gap| gap.sequence > mark.through);
        let overflow = gaps.overflow.as_ref().is_some_and(|gap| gap.sequence <= mark.through);
        if overflow {
            gaps.overflow = None;
        }
        if overflow || before != gaps.paths.len() {
            let c = &self.channels[ch];
            log_limited!(
                self,
                policy_log,
                log_info,
                "{}.{}: Refreshed gateway input through gap {} (generation {})",
                self.protos[c.proto].name,
                c.name,
                mark.through,
                mark.generation
            );
            self.prune_gateway_gaps(ch);
        }
    }

    #[cfg(test)]
    pub(super) fn gateway_gap(&self, ch: ChannelId, n: &NetAddr, src: &RteSrc) -> Option<(u64, u64)> {
        let c = self.channels.get(ch).filter(|c| c.proto == src.proto)?;
        let gap = c.rt.gateway_gaps.as_ref()?.paths.get(&GatewayPath::new(n, src)?)?;
        Some((gap.generation, gap.sequence))
    }

    pub(crate) fn show_gateway_gaps(&self, cli: &CliRef, ch: ChannelId) {
        let c = &self.channels[ch];
        let gaps = c.rt.gateway_gaps.as_deref();
        if !c.net_type.is_ip()
            || self.protos[c.proto].class.id != ProtoClassId::Bgp
            || gaps.is_none() && !c.input_state.has_gap()
        {
            return;
        }
        let overflow = gaps.and_then(|g| g.overflow.as_ref());
        let coverage = if overflow.is_some() {
            "unknown (path details limited)"
        } else if c.in_table.is_some() && c.input_state == InputState::Complete {
            "complete"
        } else {
            "unknown"
        };
        let count = gaps.map_or(0, |g| g.paths.len());
        let suffix = if count == 1 { "" } else { "s" };
        crate::cli_msg!(
            cli,
            -1006,
            "    Gateway policy: {count} known missing input{suffix}, other coverage {coverage}"
        );
        if let Some((path, gap)) = gaps.and_then(|g| g.paths.first_key_value()) {
            crate::cli_msg!(
                cli,
                -1006,
                "      First:        {path} ({}, generation {}, gap {})",
                gap.hop.reason(),
                gap.generation,
                gap.sequence
            );
        }
        if let Some(gap) = overflow {
            crate::cli_msg!(
                cli,
                -1006,
                "      Last overflow: {} (generation {}, gap {})",
                gap.hop.reason(),
                gap.generation,
                gap.sequence
            );
        }
    }

    /// The rest of a filter can depend on ifname or ifindex. An old
    /// decision must not authorize forwarding on a new interface.
    pub(crate) fn policy_recheck(
        &mut self,
        t: TableId,
        n: &NetAddr,
        r: &Rte,
        attrs: Option<&Rc<Rta>>,
        moved: bool,
        usable: bool,
    ) -> PolicyDecision {
        use PolicyDecision::*;
        let ch = r.sender(self);
        let blocked = self.tables[t].gateway_blocked(r.id);
        let Some(c) = self
            .channels
            .get(ch)
            .filter(|c| c.table == t && !r.is_filtered() && c.is_active() && !c.disabled)
        else {
            return if blocked { Block } else { Use };
        };
        match self.protos[c.proto].class.id {
            ProtoClassId::Static | ProtoClassId::Pipe => {}
            ProtoClassId::Bgp => {
                let unicast = unicast_input(n, &r.src);
                let retained = c.in_table.is_some_and(|input| {
                    !unicast
                        || self.tables[input]
                            .fib
                            .find(n)
                            .and_then(|net| net.find_src(&r.src))
                            .is_some_and(|raw| raw.sender == ch)
                });
                if retained {
                    if !blocked && !matches!(c.in_filter, FilterRef::Filter(_)) {
                        return Use;
                    }
                } else {
                    let reads = matches!(&c.in_filter, FilterRef::Filter(f) if f.root.reads_interface());
                    if !unicast || !(blocked || moved && reads) {
                        return Use;
                    }
                    // A soft change can replace a writing filter by a read-only
                    // one. Only the installed path tells us if the input survived.
                    if self.tables[t].watched.rewritten(r.id) {
                        if !blocked || moved {
                            self.tables[t].watched.block(r.id, false);
                            self.missing_gateway_input(ch, n, &r.src, MissingHop::Changed);
                            self.rt.policy.changed = true;
                        }
                        return Block;
                    }
                    if !usable {
                        self.tables[t].watched.block(r.id, false);
                        return Block;
                    }
                    return self.recheck_unmodified(t, n, r, attrs.unwrap_or(&r.attrs));
                }
            }
            _ => return Use,
        }
        if !usable {
            return Use;
        }
        self.policy_wait(ch, n, &r.src, Some(MissingHop::Changed));
        self.rt.policy.changed = true;
        Replay
    }

    /// The installed route still holds the input. Evaluate policy on a
    /// private copy and apply the result in the current best-route pass.
    fn recheck_unmodified(&mut self, t: TableId, n: &NetAddr, r: &Rte, input: &Rc<Rta>) -> PolicyDecision {
        let ch = r.sender(self);
        let mut trial = Rte { attrs: input.clone(), ..r.clone() };
        trial.flags.remove(RteFlags::UNRESOLVED);
        let (result, missing) =
            self.track_policy(|| self.f_run(&self.channels[ch].in_filter, n, &mut trial, true));
        if result != FilterResult::Accept {
            self.tables[t].watched.block(r.id, missing.is_some());
            return PolicyDecision::Block;
        }
        let rewritten = trial.policy_rewritten(input.clone());
        if !rewritten && *input == trial.attrs {
            self.tables[t].watched.forget(r.id);
            return PolicyDecision::Use;
        }
        self.resolve_import(ch, &mut trial);
        let changed = rewritten && trial.flags.contains(RteFlags::WATCHED);
        let reason = if changed { Reason::Rewritten } else { Reason::Update };
        self.tables[t].watched.received(r.id, reason, &trial);
        trial.attrs = self.rta_lookup(trial.attrs);
        if self.channels[ch].damping.is_some() {
            self.damping_import(ch, n, &mut trial, None);
            // A new exemption must release the stored route via the usual
            // admission checks after this prefix has been put back.
            if trial.is_damped() && trial.attrs.eattrs.get_int(EA_DAMPING, 1) == 0 {
                let (n, src, attrs) = (n.clone(), trial.src.clone(), trial.attrs.clone());
                self.defer_for(src.proto, move |core| {
                    if core.channel_input(ch, &n, &src).is_some_and(|r| Rc::ptr_eq(&r.attrs, &attrs)) {
                        core.rte_release_damped(ch, &n, &src);
                    }
                });
            }
        }
        PolicyDecision::Rewrite(trial)
    }

    /// Group changes from a whole table walk. In particular Static need
    /// only visit its configuration once, not for each affected prefix.
    pub(crate) fn policy_recheck_done(&mut self) {
        if std::mem::take(&mut self.rt.policy.changed) {
            self.policy_changed();
        }
    }

    /// An interface event may precede the final address or neighbor
    /// notification. Coalesce the events and retry outside protocol hooks.
    pub(super) fn policy_changed(&mut self) {
        let policy = &mut self.rt.policy;
        if policy.queued || policy.pending.is_empty() && policy.missing.is_empty() {
            return;
        }
        policy.queued = true;
        self.defer(|core| {
            core.rt.policy.queued = false;
            let policy = &core.rt.policy;
            let mut channels: Vec<_> = policy.pending.keys().chain(&policy.missing).copied().collect();
            channels.sort_unstable();
            channels.dedup();
            for ch in channels {
                if let Some(c) = core.channels.get(ch) {
                    core.defer_for(c.proto, move |core| core.retry_policy(ch));
                }
            }
        });
    }

    fn retry_policy(&mut self, ch: ChannelId) {
        self.rte_updates_done();
        let Some(c) = self.channels.get(ch) else { return };
        if c.state != ChState::Up && !c.paused_with_input() {
            return;
        }
        let refill = c.in_table.is_none() && self.rt.policy.missing.contains(&ch);
        // The same interface change may disqualify an occupant. Wait for
        // its table walk to collect those paths before trying new ones.
        if (refill || c.needs_import_pass() || c.needs_receive_pass()) && !self.tables[c.table].nhu.is_idle()
        {
            self.rt.policy.changed = true;
            return;
        }
        self.retry_waiting_paths(ch);
        // Kept inputs and missing paths can share a channel. Request the
        // latter together after the walk and local retries have finished.
        if refill && self.channels.get(ch).is_some_and(|c| c.in_table.is_none()) {
            self.channel_request_refill(ch);
        }
    }

    fn retry_waiting_paths(&mut self, ch: ChannelId) {
        let Some(paths) = self.rt.policy.pending.get(&ch) else { return };
        let c = &self.channels[ch];
        let pid = c.proto;
        let class = self.protos[pid].class.id;
        // Static orders its marked routes at announcement. For Pipe and
        // BGP, check occupancy with the original source before replay.
        let limited = class != ProtoClassId::Static && c.needs_import_pass();
        let mut ready: Vec<_> = paths
            .iter()
            .filter(|(_, wait)| {
                c.table == wait.table && c.in_table == wait.input && wait.hop.ready(self, wait.src.proto)
            })
            .map(|((n, _), wait)| {
                let new = limited && !self.channel_input(ch, n, &wait.src).is_some_and(Rte::is_imported);
                ((new, n.clone()), wait.clone())
            })
            .collect();
        // Admission under route limits must not depend on hash table order.
        ready.sort_unstable_by(|(a, x), (b, y)| {
            (a, x.src.private_id, x.src.global_id).cmp(&(b, y.src.private_id, y.src.global_id))
        });
        let mut configured = HashSet::new();
        for ((_, n), wait) in ready {
            self.rte_updates_done();
            // An earlier replay can withdraw or replace a later path,
            // including a new failure of the very same source.
            let current =
                self.rt.policy.pending.get(&ch).and_then(|paths| paths.get(&(n.clone(), wait.src.global_id)));
            if !current.is_some_and(|x| Rc::ptr_eq(x, &wait)) {
                continue;
            }
            self.policy_wait(ch, &n, &wait.src, None);
            match class {
                ProtoClassId::Static => {
                    configured.insert((n, wait.src.private_id));
                }
                ProtoClassId::Pipe => self.replay_pipe_input(ch, &n, &wait.src),
                ProtoClassId::Bgp => self.replay_bgp_input(ch, &n, &wait),
                _ => {}
            }
        }
        if !configured.is_empty() {
            self.with_inst(pid, |p, core| {
                p.retry_routes(core, &|n, id| configured.contains(&(n.clone(), id)));
            });
        }
    }

    /// Only the current wait identifies a filtered path as an intact
    /// input. A route kept after a different rejection cannot be replayed.
    fn replay_bgp_input(&mut self, ch: ChannelId, n: &NetAddr, wait: &Wait) {
        let Some(c) = self.channels.get(ch) else { return };
        if c.disabled || !c.is_active() || c.table != wait.table || c.in_table != wait.input {
            return;
        }
        let Some(net) = self.tables[wait.input.unwrap_or(c.table)].fib.find(n) else { return };
        let Some(r) = net.find_src(&wait.src).filter(|r| r.sender == ch) else { return };
        if wait.input.is_none()
            && (c.state != ChState::Up
                || !r.is_filtered()
                || r.flags.intersects(RteFlags::DISCARD | RteFlags::MODIFY))
        {
            return;
        }
        self.replay_import(ch, n, r.clone());
    }
}
