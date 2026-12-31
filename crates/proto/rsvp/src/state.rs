//! States of one LSP in this router: what came with Path from the router before us, what came with Resv
//! from the next one, and which labels we have for it.
//!
//! An LSP usually has one input and one output. It has more of them while its way changes, and at a merge
//! point of fast reroute:
//!
//! - an input for each previous hop, as RFC 2205 3.1.3 allows and RFC 4090 7 needs. The last one which is new
//!   or has changed says what the next router gets.
//! - an output for each next hop of an input, and that of the way before until the new one has a label.
//!
//! An LSP which begins here has an input without a previous hop, and one which ends here an output without a
//! next hop, whose reservation we have made ourselves. So all rules are the same at the ends.

use crate::follow::{Decision, Next, NextHop};
use crate::neighbor::Timing;
use crate::options::{Entry, Hop};
use crate::packet::*;
use bird_lib::{Btime, Ip4};
use smallvec::SmallVec;

/// So many octets of routes, attributes and unknown objects are kept for one state.
pub const MAX_KEPT: usize = 8192;

/// What we know from Path.
#[derive(Clone, PartialEq, Debug)]
pub struct Content {
    /// For our own Path. Zero means that it goes no further.
    pub ttl: u8,
    pub l3pid: u16,
    pub attribute: Option<Box<[u8]>>,
    pub passed: Box<[u8]>,
    pub traffic: Box<[u8]>,
    pub adspec: Option<Box<[u8]>>,
    pub route: Option<Box<[u8]>>,
    pub record: Option<Box<[u8]>>,
}
fn boxed(octets: Option<&[u8]>) -> Option<Box<[u8]>> {
    octets.map(Into::into)
}
impl Content {
    pub fn of(p: &Path<'_>, ttl: u8) -> Content {
        Content {
            ttl,
            l3pid: p.l3pid,
            attribute: boxed(p.attribute),
            passed: p.passed.to_box(),
            traffic: p.traffic.into(),
            adspec: boxed(p.adspec),
            route: boxed(p.route),
            record: boxed(p.record),
        }
    }
    /// Does the message say nothing new?
    pub fn is(&self, p: &Path<'_>, ttl: u8) -> bool {
        self.ttl == ttl
            && self.l3pid == p.l3pid
            && self.attribute.as_deref() == p.attribute
            && p.passed.is(&self.passed)
            && *self.traffic == *p.traffic
            && self.adspec.as_deref() == p.adspec
            && self.route.as_deref() == p.route
            && self.record.as_deref() == p.record
    }
    pub fn attribute(&self) -> Attribute<'_> {
        self.attribute.as_deref().and_then(Attribute::parse).unwrap_or(Attribute::NONE)
    }
}
/// Octets which have to be kept.
pub fn size_of_path(p: &Path<'_>) -> usize {
    let parts = [p.attribute, Some(p.traffic), p.adspec, p.route, p.record];
    p.passed.len() + parts.iter().flatten().map(|o| o.len()).sum::<usize>()
}
pub fn size_of_filter(f: &Filter<'_>, common: &Objects<'_>) -> usize {
    f.flow.len() + f.record.map_or(0, <[u8]>::len) + f.passed.len() + common.len()
}

/// The previous hop of an input.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Origin {
    pub neighbor: u32,
    pub hop: RsvpHop,
}

/// A way which has a reservation while the new one has none yet.
#[derive(Debug)]
pub struct Before {
    pub next: Next,
    pub next_route: Option<Box<[u8]>>,
    /// The change was our own idea, so the LSP may come back when the new way fails. Otherwise the
    /// ingress has changed its route.
    pub may_return: bool,
}

#[derive(Debug)]
pub struct Input {
    /// `None` for a tunnel of ours.
    pub from: Option<Origin>,
    pub content: Content,
    pub timing: Timing,
    /// Where it goes, with the explicit route from there on.
    pub next: Next,
    pub next_route: Option<Box<[u8]>>,
    /// See [`crate::follow::Decision`].
    pub asked: Option<Prefix>,
    /// The way before the last change, whose output is leaving, until the new one is ready.
    pub before: Option<Box<Before>>,
    /// Our label in Resv for the previous hop. There is one while there is a reservation.
    pub label: Option<u32>,
    /// Style of that Resv.
    pub style: Style,
    /// PathErr about a route which was too large may be sent again after this time.
    pub quiet_until: Btime,
}

/// What we know from Resv.
#[derive(Clone, PartialEq, Debug)]
pub struct Reservation {
    pub from: RsvpHop,
    /// Of the next router. Without a meaning when the LSP ends here.
    pub label: u32,
    pub style: Style,
    /// FLOWSPEC
    pub flow: Box<[u8]>,
    pub record: Option<Box<[u8]>>,
    /// Unknown objects of the message and of the sender.
    pub common: Box<[u8]>,
    pub passed: Box<[u8]>,
    /// This router wants to know that the reservation is there. The wish is passed on once.
    pub confirm: Option<Ip4>,
}
impl Reservation {
    pub fn of(m: &Resv<'_>, f: &Filter<'_>) -> Reservation {
        Reservation {
            from: m.hop,
            label: f.label.unwrap_or(IMPLICIT_NULL),
            style: m.style,
            flow: f.flow.into(),
            record: boxed(f.record),
            common: m.passed.to_box(),
            passed: f.passed.to_box(),
            confirm: m.confirm,
        }
    }
    pub fn is(&self, m: &Resv<'_>, f: &Filter<'_>) -> bool {
        // A wish for a confirmation is always something new.
        m.confirm.is_none()
            && self.from == m.hop
            && Some(self.label) == f.label
            && self.style == m.style
            && *self.flow == *f.flow
            && self.record.as_deref() == f.record
            && m.passed.is(&self.common)
            && f.passed.is(&self.passed)
    }
    /// Our own one for an LSP which ends here (RFC 3209 2.4 and 4.4.3).
    pub fn at_egress(router: Ip4, c: &Content, style: Style) -> Option<Reservation> {
        Some(Reservation {
            from: RsvpHop { address: router, handle: 0 },
            label: IMPLICIT_NULL,
            style,
            flow: Flow::answer(&c.traffic, c.adspec.as_deref())?.encode().into(),
            // The route begins here when the ingress wants to have it.
            record: c.record.as_ref().map(|_| Box::default()),
            common: Box::default(),
            passed: Box::default(),
            confirm: None,
        })
    }
}

/// The next router.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Target {
    pub neighbor: u32,
    pub hop: NextHop,
}

#[derive(Debug)]
pub struct Output {
    /// `None` when the LSP ends here.
    pub to: Option<Target>,
    pub reservation: Option<Box<Reservation>>,
    pub timing: Timing,
    /// The LSP takes another way now. This one carries packets until that has a label. When
    /// `timing.refresh` comes before, the new way has failed.
    pub is_leaving: bool,
}
impl Output {
    pub fn next(&self) -> Next {
        self.to.map_or(Next::Egress, |t| Next::Hop(t.hop))
    }
}

/// A flowspec which was refused by a router before us, and until when we remember it (RFC 2205 3.5).
#[derive(Debug)]
pub struct Blockade {
    pub flow: Flow,
    pub until: Btime,
}

#[derive(Debug)]
pub struct Lsp {
    pub session: Session,
    pub sender: Sender,
    pub inputs: SmallVec<[Input; 1]>,
    pub outputs: SmallVec<[Output; 1]>,
    /// Labels of ours with their entries, as the outside knows them. Inputs with the same way share one.
    pub labels: SmallVec<[(u32, Entry); 1]>,
    pub blockade: Option<Box<Blockade>>,
    /// Its way will be looked for again.
    pub is_in_repair: bool,
    /// How many errors and confirmations of others were sent on in this second.
    pub forwarded: (u32, u8),
}
impl Lsp {
    pub fn new(session: Session, sender: Sender) -> Lsp {
        Lsp {
            session,
            sender,
            inputs: SmallVec::new(),
            outputs: SmallVec::new(),
            labels: SmallVec::new(),
            blockade: None,
            is_in_repair: false,
            forwarded: (0, 0),
        }
    }
    pub fn input_from(&self, neighbor: u32) -> Option<usize> {
        self.inputs.iter().position(|i| i.from.is_some_and(|f| f.neighbor == neighbor))
    }
    pub fn output_to(&self, neighbor: u32) -> Option<usize> {
        self.outputs.iter().position(|o| o.to.is_some_and(|t| t.neighbor == neighbor))
    }
    pub fn timing(&mut self, is_output: bool, neighbor: u32) -> Option<&mut Timing> {
        if is_output {
            self.output_to(neighbor).map(|o| &mut self.outputs[o].timing)
        } else {
            self.input_from(neighbor).map(|i| &mut self.inputs[i].timing)
        }
    }
    /// The output which inputs with this next router want to have.
    pub fn output(&self, next: Next) -> Option<usize> {
        self.outputs.iter().position(|o| !o.is_leaving && o.next() == next)
    }
    /// The input whose Path is sent there: the last one which is new or has changed.
    pub fn chosen(&self, next: Next) -> Option<usize> {
        (0..self.inputs.len()).rfind(|i| self.inputs[*i].next == next && !self.may_be_echo(*i))
    }
    /// An input cannot go this way because of another one, as packets would go round: the LSP visits us twice.
    /// `own` is the number of the input when it is there already.
    ///
    /// - The other one goes to the same router, or still sends its packets there, but not to the same ones
    ///   behind it. The next router could not tell the two apart (RFC 4090 7.1.1).
    /// - This one has a label and would follow the other one, which is ahead of it.
    pub fn clashes(&self, d: &Decision, own: Option<usize>) -> bool {
        let differs =
            |next: Next, route: &Option<Box<[u8]>>| next == d.next && route.as_deref() != d.route.as_deref();
        let is_in_the_way = |i: &Input| {
            differs(i.next, &i.next_route)
                || i.before.as_ref().is_some_and(|b| differs(b.next, &b.next_route))
        };
        let follows = |i: usize| {
            let input = &self.inputs[i];
            input.label.is_some() && input.next != d.next && self.is_behind(i, d.next)
        };
        let mut others = self.inputs.iter().enumerate().filter(|(i, _)| Some(*i) != own);
        d.next != Next::Egress && (others.any(|(_, i)| is_in_the_way(i)) || own.is_some_and(follows))
    }
    /// Another input goes to this router and has a higher TTL, so it may be the same Path on an earlier visit.
    /// With a recorded route, we would know that.
    fn is_behind(&self, i: usize, next: Next) -> bool {
        let input = &self.inputs[i];
        let is_ahead = |o: &Input| o.next == next && o.content.ttl > input.content.ttl;
        next != Next::Egress && input.content.record.is_none() && self.inputs.iter().any(is_ahead)
    }
    /// Our own Path may have come back over a loop. If it got a label, packets would go round, and the
    /// reservation would keep itself alive. So it waits until the other one has ended. One which has a
    /// label already was there before.
    pub fn may_be_echo(&self, i: usize) -> bool {
        self.is_behind(i, self.inputs[i].next)
    }
    /// The output of an input with its reservation: that of its way, or of the way before.
    pub fn reservation_of(&self, i: usize) -> Option<(&Output, &Reservation)> {
        let input = &self.inputs[i];
        if input.label.is_none() && self.may_be_echo(i) {
            return None;
        }
        let before = input.before.as_ref();
        let before =
            || self.outputs.iter().find(|o| before.is_some_and(|b| o.is_leaving && o.next() == b.next));
        let present = self.output(input.next).map(|o| &self.outputs[o]);
        let with_reservation = |o: &'_ Output| o.reservation.is_some();
        let output = present.filter(|o| with_reservation(o)).or_else(before)?;
        Some((output, output.reservation.as_deref()?))
    }
    /// The way of an input is ready, or is the only one it has.
    pub fn is_ready(&self, next: Next) -> bool {
        self.output(next).is_some_and(|o| self.outputs[o].reservation.is_some())
    }
    /// Some input wants this output, or uses it until its new way is ready.
    pub fn needs(&self, o: usize) -> bool {
        let output = &self.outputs[o];
        let next = output.next();
        let is_used = |i: &Input| i.before.as_ref().is_some_and(|b| b.next == next) && !self.is_ready(i.next);
        !output.is_leaving && self.inputs.iter().any(|i| i.next == next)
            || output.to.is_some() && output.reservation.is_some() && self.inputs.iter().any(is_used)
    }
    /// The reservation for a previous hop.
    pub fn reservation_from(&self, neighbor: u32) -> Option<&Reservation> {
        Some(self.reservation_of(self.input_from(neighbor)?)?.1)
    }
    pub fn is_blockaded(&self, now: Btime) -> bool {
        self.blockade.as_ref().is_some_and(|b| {
            let mut flows =
                (0..self.inputs.len()).filter_map(|i| Flow::parse(&self.reservation_of(i)?.1.flow));
            now < b.until && flows.any(|f| !b.flow.is_greater(&f))
        })
    }
}

/// Where packets go by a reservation.
pub fn hop_of(o: &Output, r: &Reservation) -> Option<Hop> {
    Some(Hop { to: o.to?.hop, label: (r.label != IMPLICIT_NULL).then_some(r.label) })
}
