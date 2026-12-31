//! States for output.

use super::*;

/// A neighbor for output.
#[derive(Clone, PartialEq, Debug)]
pub struct NeighborView {
    pub address: NextHop,
    /// It has failed: BFD says so, or it was not heard since then.
    pub is_down: bool,
    /// Nothing has come from it yet. It may not speak RSVP, or a firewall is between.
    pub is_unknown: bool,
    /// Number of common states: LSPs from it and to it.
    pub states: usize,
    /// It has answered a Hello since the last failure.
    pub answers_hellos: bool,
}

/// An LSP for output.
#[derive(Clone, PartialEq, Debug)]
pub struct LspView {
    pub session: Session,
    pub sender: Sender,
    /// From SESSION_ATTRIBUTE: name and priorities.
    pub name: String,
    pub setup: u8,
    pub hold: u8,
    /// Previous hops with our labels for them. None when it begins here.
    pub from: Vec<(NextHop, Option<u32>)>,
    /// Next hop, `None` when it ends here.
    pub to: Option<NextHop>,
    /// Label of the next router, style, and octets per second, when there is a reservation.
    pub label: Option<u32>,
    pub style: Option<Style>,
    pub bandwidth: f32,
    /// Recorded routes: from the ingress to here, and from here to the egress.
    pub before: Vec<Record>,
    pub behind: Vec<Record>,
    /// The way before the last change is still in use.
    pub is_moving: bool,
}

/// A tunnel for output.
#[derive(Clone, PartialEq, Debug)]
pub struct TunnelView {
    pub id: u16,
    pub options: TunnelOptions,
    /// Path which is used, since when, and its LSP.
    pub active: Option<(usize, Btime, LspView)>,
    /// The options or the way have changed since then, and no LSP which fits to them was possible.
    pub is_outdated: bool,
    /// Path and LSP which are being set up.
    pub next: Option<(usize, LspView)>,
    pub attempt_at: Option<Btime>,
    pub last_failure: Option<Failure>,
    /// Without an active path: since when.
    pub down_since: Btime,
}

/// Why a path of a tunnel has ended, or was not possible.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Failure {
    pub at: Btime,
    pub path: usize,
    pub cause: Cause,
}

/// A name which somebody else has chosen. It must not end a line or change a terminal.
fn printable(name: &[u8]) -> String {
    String::from_utf8_lossy(name).replace(|c: char| c.is_control(), "?")
}
fn records(octets: Option<&[u8]>) -> Vec<Record> {
    octets.and_then(Records::new).into_iter().flatten().collect()
}

impl Speaker {
    /// All neighbors in the order of interfaces and addresses.
    pub fn neighbors(&self) -> Vec<NeighborView> {
        let view = |n: &crate::neighbor::Neighbor| NeighborView {
            address: n.address,
            is_down: n.is_down(),
            is_unknown: !n.speaks(),
            states: n.number_of_states(),
            answers_hellos: n.hello.is_answered(),
        };
        let mut all: Vec<_> = self.neighbors.iter().map(view).collect();
        all.sort_by_key(|n| n.address);
        all
    }
    pub fn number_of_lsps(&self) -> usize {
        self.sessions.values().map(|all| all.len()).sum()
    }
    /// All LSPs in the order of sessions and senders.
    pub fn names_of_lsps(&self) -> Vec<(Session, Sender)> {
        let mut all: Vec<_> = self.lsps.iter().map(|(_, l)| (l.session, l.sender)).collect();
        all.sort_unstable();
        all
    }
    /// How many tunnels are up, and how many there are.
    pub fn tunnels_up(&self) -> (usize, usize) {
        (self.tunnels.values().filter(|t| t.active().is_some()).count(), self.tunnels.len())
    }
    /// All LSPs in the order of sessions and senders.
    pub fn lsps(&self) -> Vec<LspView> {
        let mut all: Vec<_> = self.lsps.iter().map(|(_, l)| self.view(l)).collect();
        all.sort_by_key(|l| (l.session, l.sender));
        all
    }
    pub fn lsp(&self, session: &Session, sender: &Sender) -> Option<LspView> {
        self.lsps.get(self.find(session, sender)?).map(|l| self.view(l))
    }
    fn view(&self, l: &Lsp) -> LspView {
        let content = l.inputs.last().map(|i| &i.content);
        let attribute = content.map_or(Attribute::NONE, Content::attribute);
        let from = |i: &Input| Some((self.neighbors.get(i.from?.neighbor)?.address, i.label));
        let next = l.inputs.last().map(|i| i.next);
        let last = l.inputs.len().checked_sub(1);
        let reservation = last.and_then(|i| l.reservation_of(i)).map(|(_, r)| r);
        LspView {
            session: l.session,
            sender: l.sender,
            name: printable(attribute.name),
            setup: attribute.setup,
            hold: attribute.hold,
            from: l.inputs.iter().filter_map(from).collect(),
            to: next.and_then(|n| match n {
                Next::Hop(hop) => Some(hop),
                Next::Egress => None,
            }),
            label: reservation.filter(|_| next != Some(Next::Egress)).map(|r| r.label),
            style: reservation.map(|r| r.style),
            bandwidth: reservation.and_then(|r| Flow::parse(&r.flow)).map_or(0.0, |f| f.bandwidth()),
            before: records(content.and_then(|c| c.record.as_deref())),
            behind: records(reservation.and_then(|r| r.record.as_deref())),
            is_moving: l.outputs.iter().any(|o| o.is_leaving),
        }
    }
    /// All tunnels which begin here, in the order of their numbers.
    pub fn tunnels(&self) -> Vec<TunnelView> {
        let view = |(id, t): (&u16, &Tunnel)| {
            let session =
                Session { endpoint: t.options().endpoint, tunnel: *id, extended: self.options.router.0 };
            let lsp = |lsp: u16| self.lsp(&session, &Sender { address: self.options.router, lsp });
            TunnelView {
                id: *id,
                options: t.options().clone(),
                active: t.active().and_then(|(x, path, since)| Some((path, since, lsp(x)?))),
                is_outdated: t.is_outdated(),
                next: t.next().and_then(|(x, path)| Some((path, lsp(x)?))),
                attempt_at: t.attempt_at(),
                last_failure: t.last_failure(),
                down_since: t.down_since(),
            }
        };
        self.tunnels.iter().map(view).collect()
    }
}
