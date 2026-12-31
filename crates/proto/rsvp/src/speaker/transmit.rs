//! Messages are made when they can be sent, from the states at that time. Only those which end a state or say
//! what is wrong are made at once.

use super::*;

/// A message for the network.
#[derive(Clone, PartialEq, Debug)]
pub struct Datagram {
    /// Where it is sent. There is no search for a route, and the destination in the IP header may be another one.
    pub to: NextHop,
    /// One packet with its IP header, or several ones when the message does not fit into it.
    pub packets: Vec<Vec<u8>>,
}

/// What waits for the socket of an interface. One which is full, as its neighbors do not answer the kernel, does
/// not hold up others.
#[derive(Default)]
pub(super) struct Outbox {
    pub messages: VecDeque<Out>,
    /// [`Action::Write`] was given or is due, and there may be something left.
    is_writing: bool,
}

pub(super) enum Out {
    /// The state at the time of sending counts. When its ticket is another one, there is nothing to send.
    State {
        side: Side,
        neighbor: u32,
        ticket: u32,
    },
    Message(Box<Datagram>),
}

/// Refreshes are sent at multiples of this time, so many of them need one timer only.
const TICK: Btime = Btime::millis(50);
/// The highest growth of the time between messages from one to the next, in percent (Slew.Max in RFC 2205
/// 3.7).
const MAX_GROWTH: u64 = 30;
/// The next router may just be starting, and nobody hears about messages which it has lost. So Path without an answer is
/// sent again after this part of [`Options::first_refresh`] for the first time, and when the LSP begins here, always after
/// so many times it at the latest.
const HURRY: i64 = 4;
const MAX_SILENCE: i64 = 4;
/// PathErr about a route which is too large is sent once in this time, or less often (RFC 3209 4.4.3).
const QUIET_TIME: Btime = Btime::secs(15);
/// The longest IP header of our messages.
const IP_HEADER: usize = 24;
/// The longest message. One which was longer than usual when it came can become too long here.
const MAX_MESSAGE: usize = u16::MAX as usize - IP_HEADER;
/// Answers and news are dropped when more messages wait for the same interface. They come again when they matter.
const MAX_WAITING: usize = 10_000;

impl Speaker {
    /// The next packet for an interface. Nothing means that everything was sent, and [`Action::Write`] will tell
    /// when there is more. All actions have to be taken before, and requests to the kernel to be finished, also
    /// when the socket was full in the meantime: [`Action::Write`] is not repeated then.
    pub fn transmit(&mut self, now: Btime, iface: u32) -> Option<Datagram> {
        while let Some(out) = self.outboxes.get_mut(&iface)?.messages.pop_front() {
            let made = match out {
                Out::Message(d) => Some(*d),
                Out::State { side, neighbor, ticket } => self.make(now, side, neighbor, ticket),
            };
            if made.is_some() {
                return made;
            }
        }
        if !self.ifaces.contains_key(&iface) {
            self.outboxes.remove(&iface);
        } else if let Some(o) = self.outboxes.get_mut(&iface) {
            o.is_writing = false;
        }
        None
    }
    fn put(&mut self, iface: u32, out: Out) {
        let outbox = self.outboxes.entry(iface).or_default();
        outbox.messages.push_back(out);
        if !std::mem::replace(&mut outbox.is_writing, true) {
            self.unwritten.push_back(iface);
        }
    }
    /// Nothing can be sent there any more. When [`Action::Write`] was given, [`Self::transmit`] will be called.
    pub(super) fn drop_messages(&mut self, iface: u32) {
        let Some(o) = self.outboxes.get_mut(&iface) else { return };
        if o.is_writing {
            o.messages = VecDeque::new();
        } else {
            self.outboxes.remove(&iface);
        }
    }

    // Messages which are made at once

    /// Send an answer or news to a neighbor, unless too many messages wait.
    pub(super) fn send_answer(&mut self, to: NextHop, message: &[u8]) {
        let datagram = self.direct(to, None, TTL, message);
        self.send(datagram);
    }
    pub(super) fn send(&mut self, datagram: Option<Datagram>) {
        let waiting = |d: &Datagram| self.outboxes.get(&d.to.iface).map_or(0, |o| o.messages.len());
        let datagram = datagram.filter(|d| waiting(d) < MAX_WAITING);
        self.send_tear(datagram);
    }
    /// Send the end of a state in any case. There is at most one for each state of which a neighbor has
    /// heard ([`Timing::is_known`]), so their number is limited, too.
    pub(super) fn send_tear(&mut self, datagram: Option<Datagram>) {
        if let Some(d) = datagram {
            self.put(d.to.iface, Out::Message(Box::new(d)));
        }
    }
    /// A message for the neighbor itself. `source` is the address of the interface when it is not given.
    pub(super) fn direct(
        &mut self,
        to: NextHop,
        source: Option<Ip4>,
        ttl: u8,
        message: &[u8],
    ) -> Option<Datagram> {
        let source = source.or_else(|| self.ifaces.get(&to.iface).map(|i| i.address))?;
        self.datagram(to, source, to.address, ttl, message, false)
    }
    /// A message to somebody behind the neighbor, which has to look at it nevertheless.
    pub(super) fn alert(
        &mut self,
        to: NextHop,
        source: Ip4,
        destination: Ip4,
        ttl: u8,
        message: &[u8],
    ) -> Option<Datagram> {
        self.datagram(to, source, destination, ttl, message, true)
    }
    fn datagram(
        &mut self,
        to: NextHop,
        source: Ip4,
        destination: Ip4,
        ttl: u8,
        message: &[u8],
        has_alert: bool,
    ) -> Option<Datagram> {
        let mtu = self.ifaces.get(&to.iface).filter(|_| message.len() <= MAX_MESSAGE)?.mtu;
        self.packet_id = self.packet_id.checked_add(1).unwrap_or(1);
        let packets = ip_packets(source, destination, ttl, self.packet_id, message, mtu, has_alert);
        Some(Datagram { to, packets })
    }

    // Messages from states

    /// Let the message about a state wait. Before the queue grows, places are given back of messages which
    /// are not needed any more. So its length depends on what is needed, not on the number of changes.
    pub(super) fn wait_for_socket(&mut self, side: Side, neighbor: u32, ticket: u32) {
        let Some(iface) = self.neighbors.get(neighbor).map(|n| n.address.iface) else { return };
        let Speaker { outboxes, lsps, .. } = self;
        let messages = &mut outboxes.entry(iface).or_default().messages;
        if messages.len() == messages.capacity() {
            messages.retain(|out| {
                let Out::State { side, neighbor, ticket } = out else { return true };
                let timing = lsps.get_mut(side.lsp).and_then(|l| l.timing(side.is_output, *neighbor));
                timing.is_some_and(|t| t.ticket == *ticket)
            });
            messages.reserve(messages.len().max(16));
        }
        self.put(iface, Out::State { side, neighbor, ticket });
    }

    fn make(&mut self, now: Btime, side: Side, n: u32, ticket: u32) -> Option<Datagram> {
        let to = self.neighbors.get(n)?.address;
        let iface = *self.ifaces.get(&to.iface)?;
        let lsp = self.lsps.get_mut(side.lsp)?;
        let timing = lsp.timing(side.is_output, n)?;
        if timing.ticket != ticket {
            return None;
        }
        if side.is_output {
            self.make_path(now, side, n, to, &iface)
        } else {
            self.make_resv(now, side.lsp, n, to, &iface)
        }
    }

    /// A message was made: when does the next one follow? Returns the time between messages which it tells.
    fn sent(&mut self, now: Btime, side: Side, n: u32, iface: &InterfaceOptions) -> u32 {
        let first = self.options.first_refresh;
        let Some(lsp) = self.lsps.get_mut(side.lsp) else { return 0 };
        let begins_here = lsp.inputs.first().is_some_and(|i| i.from.is_none());
        let output = lsp.output_to(n).filter(|_| side.is_output);
        let has_no_answer = output.is_some_and(|o| lsp.outputs[o].reservation.is_none());
        let Some(timing) = lsp.timing(side.is_output, n) else { return 0 };
        let wanted = u32::try_from(iface.refresh.to_ms()).unwrap_or(u32::MAX);
        let limit = u64::from(timing.period) * (100 + MAX_GROWTH) / 100;
        if timing.period != 0 && u64::from(wanted) > limit {
            // The neighbor has a lifetime for the old value.
            timing.period = limit as u32;
        } else {
            timing.period = wanted;
        }
        let period = timing.period;
        let usual = Btime::millis(period.into());
        let early = first * (1 << timing.early.min(20));
        let early = if has_no_answer { early / HURRY } else { early };
        let early = if has_no_answer && begins_here { early.min(first * MAX_SILENCE) } else { early };
        let time = if Btime::ZERO < early && early < usual {
            timing.early += 1;
            early
        } else {
            usual
        };
        let next = (now + self.random.around(time)).0;
        (timing.ticket, timing.is_known) = (0, true);
        timing.refresh = Btime(next + TICK.0 - next % TICK.0);
        self.hurry(side, n);
        period
    }

    fn make_path(
        &mut self,
        now: Btime,
        side: Side,
        n: u32,
        to: NextHop,
        iface: &InterfaceOptions,
    ) -> Option<Datagram> {
        let lsp = self.lsps.get_mut(side.lsp)?;
        let Some(i) = lsp.chosen(Next::Hop(to)).filter(|i| lsp.inputs[*i].content.ttl > 0) else {
            // It goes no further.
            lsp.timing(true, n)?.ticket = 0;
            return None;
        };
        let refresh = self.sent(now, side, n, iface);
        let lsp = self.lsps.get(side.lsp)?;
        let (session, sender) = (lsp.session, lsp.sender);
        let input = &lsp.inputs[i];
        let c = &input.content;
        let record = c.record.as_deref().map(|r| record_us(iface.address, input, r));
        let adspec = c.adspec.as_deref().and_then(|a| advertise(a, iface.mtu as u32));
        let ttl = c.ttl;
        let path = Path {
            ttl,
            session,
            hop: self.our_hop(n)?,
            refresh,
            route: input.next_route.as_deref(),
            l3pid: c.l3pid,
            attribute: c.attribute.as_deref(),
            passed: Objects::new(&c.passed),
            sender,
            traffic: &c.traffic,
            adspec: adspec.as_deref(),
            record: record.as_deref(),
        };
        let mut message = path.encode();
        if path.record.is_some() && message.len() + IP_HEADER > iface.mtu {
            message = Path { record: None, ..path }.encode();
            if self.may_complain(now, side.lsp, i, refresh) {
                self.send_path_err(side.lsp, i, Error::RECORD_TOO_LARGE, &Objects::default());
            }
        }
        self.alert(to, sender.address, session.endpoint, ttl, &message)
    }
    /// A recorded route which does not fit into the message is left out. Others hear it from time to time
    /// (RFC 3209 4.4.3).
    fn may_complain(&mut self, now: Btime, l: u32, i: usize, refresh: u32) -> bool {
        let Some(input) = self.lsps.get_mut(l).and_then(|lsp| lsp.inputs.get_mut(i)) else { return false };
        let is_time = now >= input.quiet_until;
        if is_time {
            input.quiet_until = now + QUIET_TIME.max(Btime::millis(refresh.into()));
        }
        is_time
    }

    /// Resv for a previous hop. A shared reservation has all LSPs of the session with this previous hop
    /// (RFC 3209 4.6.4), as far as they fit into a packet.
    fn make_resv(
        &mut self,
        now: Btime,
        l: u32,
        n: u32,
        to: NextHop,
        iface: &InterfaceOptions,
    ) -> Option<Datagram> {
        let refresh = self.sent(now, Side { lsp: l, is_output: false }, n, iface);
        let lsp = self.lsps.get(l)?;
        let (session, input) = (lsp.session, &lsp.inputs[lsp.input_from(n)?]);
        let (handle, style) = (input.from?.hop.handle, lsp.reservation_from(n)?.style);
        let group = self.sharers(now, l, n, style);
        let flow = self.common_flow(&group, n)?;
        let space = iface.mtu.saturating_sub(IP_HEADER + RESV_LEN + flow.len());
        let members = self.members_which_fit(&group, n, iface.address, space);
        let confirm = self.take_confirm(&members, n);
        let common = self.common_objects(&members, n);
        let filters = members.iter().filter_map(|(member, record)| {
            let lsp = self.lsps.get(*member)?;
            let label = lsp.inputs[lsp.input_from(n)?].label;
            let passed = Objects::new(&lsp.reservation_from(n)?.passed);
            Some(Filter { flow: &flow, sender: lsp.sender, label, record: record.as_deref(), passed })
        });
        let (hop, passed) = (RsvpHop { address: iface.address, handle }, Objects::new(&common));
        let filters = filters.collect();
        let message = Resv { ttl: TTL, session, hop, refresh, confirm, passed, style, filters }.encode();
        for (member, _) in &members {
            if *member != l {
                self.sent(now, Side { lsp: *member, is_output: false }, n, iface);
            }
            self.check_record(now, *member, n, &members, refresh);
        }
        self.direct(to, None, TTL, &message)
    }

    /// LSPs for one Resv, beginning with this one: those with a label whose Path came with the same handle, as
    /// there is one in the message. While some of them are refused for their size, the others go without
    /// them (RFC 2205 3.5).
    fn sharers(&self, now: Btime, l: u32, n: u32, style: Style) -> Vec<u32> {
        let Some(this) = self.lsps.get(l) else { return vec![] };
        if style == Style::Fixed {
            return vec![l];
        }
        let origin = |lsp: &Lsp| {
            let input = &lsp.inputs[lsp.input_from(n)?];
            input.from.filter(|_| input.label.is_some())
        };
        let is_with_it = |lsp: &Lsp| origin(lsp).is_some_and(|o| Some(o) == origin(this));
        let others =
            self.members(&this.session).filter(|(x, lsp)| *x != l && is_with_it(lsp)).map(|(x, _)| x);
        let all: Vec<u32> = [l].into_iter().chain(others).collect();
        let is_free = |l: &u32| self.lsps.get(*l).is_some_and(|lsp| !lsp.is_blockaded(now));
        let free: Vec<u32> = all.iter().copied().filter(is_free).collect();
        if free.is_empty() {
            all
        } else {
            free
        }
    }
    /// One flowspec for all of them. That of a single one is not touched.
    fn common_flow(&self, group: &[u32], n: u32) -> Option<Box<[u8]>> {
        let flow = |l: &u32| Some(&*self.lsps.get(*l)?.reservation_from(n)?.flow);
        let first = flow(group.first()?)?;
        if group.iter().filter_map(flow).all(|f| f == first) {
            return Some(first.into());
        }
        let flows = group.iter().filter_map(|l| Flow::parse(flow(l)?));
        let merged = flows.reduce(|a, b| a.merge(&b).unwrap_or(a))?;
        Some(merged.encode().into())
    }
    /// As many members as fit into this space, with their recorded routes. The first one is there in any
    /// case, but without the route when that is too large. The others follow in messages of their own.
    fn members_which_fit(
        &self,
        group: &[u32],
        n: u32,
        address: Ip4,
        mut space: usize,
    ) -> Vec<(u32, Option<Vec<u8>>)> {
        let mut members = vec![];
        for l in group {
            let Some(lsp) = self.lsps.get(*l) else { continue };
            let (Some(i), Some(r)) = (lsp.input_from(n), lsp.reservation_from(n)) else { continue };
            let input = &lsp.inputs[i];
            // The ingress has to want it (RFC 3209 4.4.3).
            let record = r.record.as_deref().filter(|_| input.content.record.is_some());
            let record = record.map(|r| record_us(address, input, r));
            let len =
                FILTER_LEN + r.passed.len() + r.common.len() + record.as_ref().map_or(0, |r| 4 + r.len());
            if len <= space {
                space -= len;
                members.push((*l, record));
            } else if members.is_empty() {
                return vec![(*l, None)];
            }
        }
        members
    }
    /// The recorded route of an LSP was left out: tell it to the routers behind us.
    fn check_record(&mut self, now: Btime, l: u32, n: u32, members: &[(u32, Option<Vec<u8>>)], refresh: u32) {
        let was_sent = members.iter().any(|(x, record)| *x == l && record.is_some());
        let Some(lsp) = self.lsps.get(l).filter(|_| !was_sent) else { return };
        let Some(i) = lsp.input_from(n) else { return };
        let was_wanted = lsp.inputs[i].content.record.is_some()
            && lsp.reservation_from(n).is_some_and(|r| r.record.is_some());
        if was_wanted && self.may_complain(now, l, i, refresh) {
            self.record_refused(l, i);
        }
    }
    /// Who wants to hear that the reservation was successful. The wish goes to the next router just once.
    /// When there are several ones, the others are told that they were successful as far as here (RFC
    /// 2205 3.1.4).
    fn take_confirm(&mut self, members: &[(u32, Option<Vec<u8>>)], n: u32) -> Option<Ip4> {
        let mut first = None;
        for (l, _) in members {
            let Some(lsp) = self.lsps.get_mut(*l) else { continue };
            let Some(next) = lsp.input_from(n).map(|i| lsp.inputs[i].next) else { continue };
            let Some(o) = lsp.output(next) else { continue };
            let receiver = lsp.outputs[o].reservation.as_mut().and_then(|r| r.confirm.take());
            match (receiver, next) {
                (Some(a), _) if first.is_none_or(|x| x == a) => first = Some(a),
                (Some(a), Next::Hop(to)) => self.send_confirmation(*l, to, a),
                _ => {}
            }
        }
        first
    }
    /// Unknown objects of all members, each of them once (RFC 2205 3.10).
    fn common_objects(&self, members: &[(u32, Option<Vec<u8>>)], n: u32) -> Vec<u8> {
        let mut found: Vec<&[u8]> = vec![];
        for (l, _) in members {
            let r = self.lsps.get(*l).and_then(|lsp| lsp.reservation_from(n));
            for o in r.into_iter().flat_map(|r| split_objects(&r.common)) {
                if !found.contains(&o) {
                    found.push(o);
                }
            }
        }
        found.concat()
    }
}

/// A recorded route with this router on top. Its label is behind its address when the ingress wants labels
/// (RFC 3209 4.4.3). We have one space of labels for all interfaces.
fn record_us(address: Ip4, input: &Input, rest: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + rest.len());
    Record::Address { address, flags: 0 }.push(&mut out);
    let wants_labels = input.content.attribute().flags & Attribute::LABEL_RECORDING != 0;
    if let Some(label) = input.label.filter(|_| wants_labels) {
        Record::Label { label, flags: Record::GLOBAL_LABEL }.push(&mut out);
    }
    out.extend_from_slice(rest);
    out
}
