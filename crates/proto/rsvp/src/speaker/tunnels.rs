//! Tunnels which begin here. Each has a list of paths, which are tried in order. A new path gets an LSP
//! of its own beside the present one, with the same session and another LSP ID, so they share their
//! reservations. Only when the new one is ready, it gets the traffic, and the old one ends (RFC 3209 2.5
//! and 4.6.4).

use super::path::check_demand;
use super::*;

/// While a tunnel is down, a path without an answer gets only this part of [`Options::setup_time`] when there is another
/// one behind it.
const HURRY: i64 = 4;
/// Packets on their way through a path which is not used any more need less than this time.
const UNDER_WAY: Btime = Btime::secs(2);
/// A tunnel which has worked for this time is repaired at once. Otherwise the time before the next attempt grows
/// each time.
const STABLE: Btime = Btime::secs(10);
/// The smallest packets of IP.
const MIN_PACKET: u32 = 20;

/// One LSP of a tunnel.
struct Trunk {
    /// LSP ID
    id: u16,
    /// Number of the path in the list.
    path: usize,
    /// The first router.
    hop: NextHop,
    is_complete: bool,
    /// It gets the traffic then, or has failed when it is not complete until then.
    until: Btime,
}

/// What can happen to an LSP of a tunnel.
pub(super) enum News {
    /// Its reservation or label may be another one.
    Change,
    /// Its first router should be another one now.
    OtherWay,
    End(Cause),
}

pub(super) struct Tunnel {
    options: TunnelOptions,
    /// It carries the traffic, since the time.
    active: Option<(Trunk, Btime)>,
    /// It is being set up, or waits for its time.
    next: Option<Trunk>,
    /// LSP IDs of those which had the traffic before, and when they end.
    old: Vec<(u16, Btime)>,
    /// When the next attempt begins, and with which path.
    attempt_at: Btime,
    path: usize,
    /// How often all paths have failed, one after another.
    failures: u32,
    /// How often, one after another, the tunnel was up just for a short time.
    flaps: u32,
    /// The active one should be replaced, even by one with the same path: options or routes have changed.
    is_outdated: bool,
    /// Recorded routes were too large.
    is_too_long: bool,
    last_failure: Option<Failure>,
    /// The first router of the last LSP which has failed. With several equal ways, the next one is tried then.
    failed_hop: Option<NextHop>,
    /// Without an active LSP: since when.
    down_since: Btime,
    /// Place in the queue of all tunnels.
    queued: Btime,
}
impl Tunnel {
    fn next_time(&self) -> Btime {
        let next = self.next.as_ref().map(|t| t.until);
        next.into_iter().chain(self.old.iter().map(|(_, t)| *t)).fold(self.attempt_at, Btime::min)
    }
    /// Paths which would be better than the present one.
    fn candidates(&self) -> usize {
        match &self.active {
            Some((t, _)) if !self.is_outdated => t.path,
            _ => self.options.paths.len(),
        }
    }
    pub(super) fn options(&self) -> &TunnelOptions {
        &self.options
    }
    /// LSP ID and path of the active LSP, and since when it is that.
    pub(super) fn active(&self) -> Option<(u16, usize, Btime)> {
        self.active.as_ref().map(|(t, since)| (t.id, t.path, *since))
    }
    pub(super) fn is_outdated(&self) -> bool {
        self.active.is_some() && self.is_outdated
    }
    /// LSP ID and path of the one which is being set up.
    pub(super) fn next(&self) -> Option<(u16, usize)> {
        self.next.as_ref().map(|t| (t.id, t.path))
    }
    pub(super) fn attempt_at(&self) -> Option<Btime> {
        Some(self.attempt_at).filter(|t| *t < Btime::INFINITY)
    }
    pub(super) fn last_failure(&self) -> Option<Failure> {
        self.last_failure
    }
    pub(super) fn down_since(&self) -> Btime {
        self.down_since
    }
}

impl Speaker {
    /// Begin a tunnel, change it, or end it. The number is its tunnel ID, which should stay the same as
    /// long as the tunnel has the same meaning. A tunnel with other options gets a new LSP before the old
    /// one ends.
    pub fn set_tunnel(
        &mut self,
        now: Btime,
        outside: &mut dyn Outside,
        id: u16,
        options: Option<TunnelOptions>,
    ) {
        let endpoint = self.tunnels.get(&id).map(|t| t.options.endpoint);
        if endpoint.is_some() && endpoint != options.as_ref().map(|o| o.endpoint) {
            self.end_tunnel(now, outside, id);
        }
        let Some(options) = options else { return };
        match self.tunnels.get_mut(&id) {
            Some(t) if t.options == options => return,
            Some(t) => {
                t.options = options;
                (t.is_outdated, t.is_too_long) = (true, false);
            }
            None => {
                let tunnel = Tunnel {
                    options,
                    active: None,
                    next: None,
                    old: vec![],
                    attempt_at: Btime::INFINITY,
                    path: 0,
                    failures: 0,
                    flaps: 0,
                    is_outdated: false,
                    is_too_long: false,
                    last_failure: None,
                    failed_hop: None,
                    down_since: now,
                    queued: Btime::INFINITY,
                };
                self.by_endpoint.insert((tunnel.options.endpoint, id));
                self.tunnels.insert(id, tunnel);
            }
        }
        self.begin_again(now, outside, id);
        self.settle(now, outside);
    }
    /// First the traffic goes elsewhere, then routers on the path hear the end.
    fn end_tunnel(&mut self, now: Btime, outside: &mut dyn Outside, id: u16) {
        let Some(t) = self.tunnels.remove(&id) else { return };
        self.by_endpoint.remove(&(t.options.endpoint, id));
        self.stuck.remove(&id);
        self.tunnel_times.remove(&(t.queued, id));
        if t.active.is_some() {
            self.changed_paths.insert(t.options.endpoint);
        }
        let current = t.active.map(|(t, _)| t).into_iter().chain(t.next).map(|t| t.id);
        for lsp in current.chain(t.old.into_iter().map(|(lsp, _)| lsp)).collect::<Vec<_>>() {
            self.end_trunk(now, outside, t.options.endpoint, id, lsp);
        }
    }
    /// Try all paths from the first one on, instead of the present attempt.
    fn begin_again(&mut self, now: Btime, outside: &mut dyn Outside, id: u16) {
        let Some(t) = self.tunnels.get_mut(&id) else { return };
        let (endpoint, attempt) = (t.options.endpoint, t.next.take());
        (t.path, t.failures, t.attempt_at) = (0, 0, now);
        if let Some(trunk) = attempt {
            self.end_trunk(now, outside, endpoint, id, trunk.id);
        }
        self.queue_tunnel(id);
    }
    fn queue_tunnel(&mut self, id: u16) {
        let Some(t) = self.tunnels.get_mut(&id) else { return };
        let time = t.next_time();
        if time != t.queued {
            self.tunnel_times.remove(&(t.queued, id));
            t.queued = time;
        }
        if time < Btime::INFINITY {
            self.tunnel_times.insert((time, id));
        }
    }

    fn session_of(&self, endpoint: Ip4, tunnel: u16) -> Session {
        Session { endpoint, tunnel, extended: self.options.router.0 }
    }
    fn find_trunk(&self, endpoint: Ip4, tunnel: u16, lsp: u16) -> Option<u32> {
        self.find(&self.session_of(endpoint, tunnel), &Sender { address: self.options.router, lsp })
    }
    fn end_trunk(&mut self, now: Btime, outside: &mut dyn Outside, endpoint: Ip4, tunnel: u16, lsp: u16) {
        if let Some(l) = self.find_trunk(endpoint, tunnel, lsp) {
            self.end_lsp(now, outside, l);
        }
    }

    // Attempts

    pub(super) fn tunnels_due(&mut self, now: Btime, outside: &mut dyn Outside) {
        while let Some((_, id)) = self.tunnel_times.first().copied().filter(|(t, _)| *t <= now) {
            self.tunnel_times.pop_first();
            self.end_old_trunks(now, outside, id);
            let Some(t) = self.tunnels.get_mut(&id) else { continue };
            t.queued = Btime::INFINITY;
            match t.next.as_ref().filter(|x| x.until <= now) {
                Some(trunk) if trunk.is_complete => self.switch(now, id),
                Some(_) => self.attempt_failed(now, outside, id, Cause::Timeout),
                None => {}
            }
            if self.tunnels.get(&id).is_some_and(|t| t.attempt_at <= now) {
                self.attempt(now, outside, id);
            }
            self.queue_tunnel(id);
        }
    }
    fn end_old_trunks(&mut self, now: Btime, outside: &mut dyn Outside, id: u16) {
        let Some(t) = self.tunnels.get_mut(&id) else { return };
        let endpoint = t.options.endpoint;
        let ended: Vec<u16> = t.old.extract_if(.., |(_, at)| *at <= now).map(|(lsp, _)| lsp).collect();
        ended.into_iter().for_each(|lsp| self.end_trunk(now, outside, endpoint, id, lsp));
    }

    /// Begin an LSP with the next path which is possible in this router.
    fn attempt(&mut self, now: Btime, outside: &mut dyn Outside, id: u16) {
        while let Some(t) = self.tunnels.get_mut(&id).filter(|t| t.attempt_at <= now) {
            t.attempt_at = Btime::INFINITY;
            if t.path >= t.candidates() {
                return;
            }
            let path = t.path;
            match self.begin_trunk(now, outside, id, path) {
                Ok((lsp, hop)) => {
                    self.stuck.remove(&id);
                    let Some(t) = self.tunnels.get_mut(&id) else { return };
                    let is_urgent = t.active.is_none() && path + 1 < t.candidates();
                    let time = self.options.setup_time;
                    let until = now + if is_urgent { time / HURRY } else { time };
                    t.next = Some(Trunk { id: lsp, path, hop, is_complete: false, until });
                }
                Err(error) => {
                    let error = ErrorSpec { node: self.options.router, flags: 0, error };
                    self.stuck.insert(id);
                    self.path_failed(now, id, path, Cause::Error(error));
                }
            }
        }
    }
    /// The state of a new LSP, as if its Path had come from a router before us.
    fn begin_trunk(
        &mut self,
        now: Btime,
        outside: &mut dyn Outside,
        id: u16,
        path: usize,
    ) -> Result<(u16, NextHop), Error> {
        let Some(t) = self.tunnels.get(&id) else { return Err(Error::SYSTEM) };
        let (o, endpoint) = (&t.options, t.options.endpoint);
        let mut route = vec![];
        o.paths.get(path).into_iter().flatten().for_each(|s| s.push(&mut route));
        let choice = t.failed_hop.map_or(Choice::Any, Choice::After);
        let d = self.follow(outside, endpoint, Some(&*route).filter(|r| !r.is_empty()), None, choice);
        let d = d.map_err(|bad| bad.error)?;
        // A tunnel to ourselves goes nowhere.
        let Next::Hop(hop) = d.next else { return Err(Error::NO_ROUTE) };

        let recording = if o.record_labels { Attribute::LABEL_RECORDING } else { 0 };
        let attribute = Attribute {
            setup: o.setup,
            hold: o.hold,
            flags: Attribute::SHARED | recording,
            name: o.name.as_bytes(),
            groups: None,
        };
        let mtu = self.ifaces.get(&hop.iface).map_or(MIN_PACKET, |i| i.mtu as u32);
        let bucket = Bucket {
            rate: o.bandwidth,
            // One second
            burst: o.bandwidth,
            peak: f32::INFINITY,
            min_packet: MIN_PACKET.min(mtu),
            max_packet: mtu,
        };
        let session = self.session_of(endpoint, id);
        let sender = self.new_sender(&session);
        let traffic = bucket.encode();
        outside.admit(&check_demand(hop.iface, session, sender, &traffic, &attribute))?;
        let input = Input {
            from: None,
            content: Content {
                ttl: TTL,
                l3pid: L3_IP4,
                attribute: Some(attribute.encode().into()),
                passed: Box::default(),
                traffic: traffic.into(),
                adspec: Some(first_advertisement().into()),
                route: (!route.is_empty()).then(|| route.into()),
                // Our address is put there like that of every other router.
                record: (o.record && !t.is_too_long).then(Box::default),
            },
            timing: Timing::default(),
            next: d.next,
            next_route: d.route.map(Into::into),
            asked: d.asked,
            before: None,
            label: None,
            style: Style::Shared,
            quiet_until: Btime::ZERO,
        };
        self.last_lsp = sender.lsp;
        let l = self.need_lsp(session, sender);
        self.put_input(now, l, input);
        self.update(now, outside, l, &Objects::default());
        Ok((sender.lsp, hop))
    }
    /// The LSP ID after the last one. All tunnels count together, as freeRtr does not look at the session when
    /// it searches for an LSP.
    fn new_sender(&self, session: &Session) -> Sender {
        let mut lsp = self.last_lsp;
        loop {
            lsp = lsp.wrapping_add(1);
            let sender = Sender { address: self.options.router, lsp };
            if self.find(session, &sender).is_none() {
                return sender;
            }
        }
    }

    /// The LSP which was being set up is given up.
    fn attempt_failed(&mut self, now: Btime, outside: &mut dyn Outside, id: u16, cause: Cause) {
        let Some(t) = self.tunnels.get_mut(&id) else { return };
        let endpoint = t.options.endpoint;
        let Some(trunk) = t.next.take() else { return };
        t.failed_hop = Some(trunk.hop);
        self.end_trunk(now, outside, endpoint, id, trunk.id);
        self.path_failed(now, id, trunk.path, cause);
    }
    /// Go to the next path of the list. After the last one, wait longer than the last time.
    fn path_failed(&mut self, now: Btime, id: u16, path: usize, cause: Cause) {
        let Some(t) = self.tunnels.get_mut(&id) else { return };
        t.last_failure = Some(Failure { at: now, path, cause });
        t.path = path + 1;
        t.attempt_at = now;
        let retry = (t.path >= t.candidates()).then(|| self.wait_longer(now, id)).flatten();
        self.report(Report::Failed { tunnel: id, path, cause, retry });
    }
    /// Try all paths again after a while.
    fn wait_longer(&mut self, now: Btime, id: u16) -> Option<Btime> {
        let (first, longest) = self.options.retry;
        let t = self.tunnels.get_mut(&id)?;
        let delay = (first * (1 << t.failures.min(16))).min(longest);
        // Many tunnels should not begin at the same time.
        let delay = self.random.around(delay);
        t.failures += 1;
        (t.path, t.attempt_at) = (0, now + delay);
        Some(delay)
    }

    /// The new LSP gets the traffic. The old one ends when its last packets have arrived.
    fn switch(&mut self, now: Btime, id: u16) {
        let Some(t) = self.tunnels.get_mut(&id) else { return };
        let Some(trunk) = t.next.take() else { return };
        let path = trunk.path;
        if let Some((old, _)) = t.active.replace((trunk, now)) {
            t.old.push((old.id, now + UNDER_WAY));
        }
        t.is_outdated = false;
        (t.path, t.attempt_at) = (0, Btime::INFINITY);
        self.changed_paths.insert(t.options.endpoint);
        self.report(Report::Up { tunnel: id, path });
        if path > 0 {
            // An earlier path of the list may become possible.
            self.wait_longer(now, id);
        }
    }

    // News about LSPs

    /// Something has changed for an LSP of ours, or it has ended.
    pub(super) fn tunnel_news(
        &mut self,
        now: Btime,
        outside: &mut dyn Outside,
        id: u16,
        lsp: u16,
        news: News,
    ) {
        match news {
            News::Change => self.trunk_changed(now, outside, id, lsp),
            News::OtherWay => self.trunk_rerouted(now, outside, id, lsp),
            News::End(Cause::Error(e)) if !e.error.is_fatal() => {
                if matches!(e.error, Error::RECORD_TOO_LARGE | Error::RECORD_NOTIFICATION) {
                    self.stop_recording(id);
                }
            }
            News::End(cause) => self.trunk_ended(now, outside, id, lsp, cause),
        }
        self.queue_tunnel(id);
    }
    fn trunk_changed(&mut self, now: Btime, outside: &mut dyn Outside, id: u16, lsp: u16) {
        let Some(t) = self.tunnels.get(&id) else { return };
        let l = self.find_trunk(t.options.endpoint, id, lsp).and_then(|l| self.lsps.get(l));
        let has_label = l.is_some_and(|l| !l.inputs.is_empty() && l.reservation_of(0).is_some());
        let Some(t) = self.tunnels.get_mut(&id) else { return };
        let is_active = t.active.as_ref().is_some_and(|(x, _)| x.id == lsp);
        if is_active && has_label {
            // Its label may be another one.
            self.changed_paths.insert(t.options.endpoint);
        } else if is_active {
            self.trunk_ended(now, outside, id, lsp, Cause::Lost);
        } else if let Some(trunk) = t.next.as_mut().filter(|x| x.id == lsp) {
            match (trunk.is_complete, has_label) {
                (true, false) => self.trunk_ended(now, outside, id, lsp, Cause::Lost),
                (false, true) => {
                    trunk.is_complete = true;
                    trunk.until = now + t.options.switch_delay;
                    if t.active.is_none() {
                        self.switch(now, id);
                    }
                }
                _ => {}
            }
        }
    }
    fn trunk_ended(&mut self, now: Btime, outside: &mut dyn Outside, id: u16, lsp: u16, cause: Cause) {
        let Some(t) = self.tunnels.get_mut(&id) else { return };
        if matches!(cause, Cause::NeighborLost) {
            self.stuck.insert(id);
        }
        let endpoint = t.options.endpoint;
        if t.next.as_ref().is_some_and(|x| x.id == lsp) {
            return self.attempt_failed(now, outside, id, cause);
        }
        t.old.retain(|(x, _)| *x != lsp);
        if let Some((ended, since)) = t.active.take_if(|(x, _)| x.id == lsp) {
            t.last_failure = Some(Failure { at: now, path: ended.path, cause });
            (t.down_since, t.failed_hop) = (now, Some(ended.hop));
            self.changed_paths.insert(endpoint);
            if t.next.as_ref().is_some_and(|x| x.is_complete) {
                self.switch(now, id);
            } else {
                let is_stable = now - since >= STABLE;
                let is_busy = t.next.is_some();
                // Attempts which had failed before it was up do not count any more, as when the IGP was not ready.
                t.flaps = if is_stable { 0 } else { t.flaps + 1 };
                t.failures = t.flaps.saturating_sub(1);
                // The first path has just failed, and routers may not agree about another way for it yet.
                let has_other = ended.path == 0 && t.options.paths.len() > 1;
                if (is_stable || has_other) && !is_busy {
                    (t.path, t.attempt_at) = (has_other.into(), now);
                } else if !is_busy {
                    self.wait_longer(now, id);
                }
                self.report(Report::Down { tunnel: id, cause });
            }
        }
        self.end_trunk(now, outside, endpoint, id, lsp);
    }
    /// A recorded route is too large for some link, so the ingress stops asking for it (RFC 3209 4.4.3).
    fn stop_recording(&mut self, id: u16) {
        let Some(t) = self.tunnels.get_mut(&id) else { return };
        t.is_too_long = true;
        let session = self.session_of(self.tunnels[&id].options.endpoint, id);
        for l in self.members(&session).map(|(l, _)| l).collect::<Vec<_>>() {
            let Some(input) = self.lsps.get_mut(l).and_then(|lsp| lsp.inputs.first_mut()) else { continue };
            if input.content.record.take().is_some() {
                let next = input.next;
                self.mark_output(l, next);
            }
        }
    }

    /// The active LSP gets another one beside it. One which is being set up begins again with the same path.
    fn trunk_rerouted(&mut self, now: Btime, outside: &mut dyn Outside, id: u16, lsp: u16) {
        let Some(t) = self.tunnels.get_mut(&id) else { return };
        if let Some(trunk) = t.next.take_if(|x| x.id == lsp) {
            (t.path, t.attempt_at) = (trunk.path, now);
            let endpoint = t.options.endpoint;
            self.end_trunk(now, outside, endpoint, id, lsp);
        } else if t.active.as_ref().is_some_and(|(x, _)| x.id == lsp) {
            t.is_outdated = true;
            if t.next.is_none() {
                (t.path, t.failures, t.attempt_at) = (0, 0, now);
            }
        }
    }
    /// Routes or links have changed: what was not possible in this router may be possible at this time. More
    /// changes until then make no difference.
    pub(super) fn wake_tunnels(&mut self, at: Btime) {
        for id in std::mem::take(&mut self.stuck) {
            let waiting = self.tunnels.get_mut(&id).filter(|t| t.attempt_at < Btime::INFINITY);
            if let Some(t) = waiting {
                t.attempt_at = t.attempt_at.min(at);
            }
            self.queue_tunnel(id);
        }
    }
    /// The next attempt of a tunnel which is down begins at this time at the latest.
    pub(super) fn hasten(&mut self, at: Btime, id: u16) {
        let waiting =
            self.tunnels.get_mut(&id).filter(|t| t.active.is_none() && t.attempt_at < Btime::INFINITY);
        if let Some(t) = waiting {
            t.attempt_at = t.attempt_at.min(at);
            self.queue_tunnel(id);
        }
    }
    /// The first step of a path which does not contain this router. Its way there decides about the next router.
    pub fn first_step(&self, options: &TunnelOptions, path: usize) -> Prefix {
        let steps = options.paths.get(path).into_iter().flatten();
        let mut nets = steps.filter_map(|s| match s {
            Step::Node { to, .. } => Some(*to),
            // The parser makes no others.
            _ => None,
        });
        nets.find(|p| !self.is_in(p)).unwrap_or(Prefix::host(options.endpoint))
    }

    // The path to an egress router

    /// All tunnels to an egress router which can be used, as next hops of one route.
    pub(super) fn tunnel_hops(&self, to: Ip4) -> Vec<TunnelHop> {
        let tunnels = self.by_endpoint.range((to, 0)..=(to, u16::MAX));
        let ready = tunnels.filter_map(|(_, id)| {
            let t = self.tunnels.get(id)?;
            let (trunk, _) = t.active.as_ref()?;
            let lsp = self.lsps.get(self.find_trunk(to, *id, trunk.id)?)?;
            let (output, r) = lsp.reservation_of(0)?;
            let mtu = Flow::parse(&r.flow)?.bucket.max_packet;
            Some((t.options.bandwidth, TunnelHop { tunnel: *id, hop: hop_of(output, r)?, weight: 0, mtu }))
        });
        let ready: Vec<(f32, TunnelHop)> = ready.collect();
        let shares = shares(&ready.iter().map(|(b, _)| *b).collect::<Vec<_>>());
        ready.into_iter().zip(shares).map(|((_, h), weight)| TunnelHop { weight, ..h }).collect()
    }
}

/// Weights, less one, in proportion to bandwidths. The smallest one is 1 unless others are more than 256
/// times as large. Without a bandwidth, a tunnel counts as the smallest one.
fn shares(bandwidths: &[f32]) -> Vec<u8> {
    let real = || bandwidths.iter().copied().filter(|b| *b > 0.0);
    let (min, max) = (real().fold(f32::INFINITY, f32::min), real().fold(0.0, f32::max));
    let unit = min.max(max / 256.0);
    let weight = |b: &f32| (b / unit).round().clamp(1.0, 256.0) as u32 - 1;
    bandwidths.iter().map(|b| if *b > 0.0 { weight(b) as u8 } else { 0 }).collect()
}
