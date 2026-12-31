//! For tests: do all parts of a speaker say the same? Mistakes here show themselves much later, as a state
//! which is never repeated, or as memory which nobody returns.

use super::transmit::Out;
use super::*;

impl Speaker {
    pub(crate) fn check(&self) {
        let lsps = || self.lsps.iter();
        let inputs = || lsps().flat_map(|(l, lsp)| lsp.inputs.iter().map(move |i| (l, i)));

        // Indices and counters
        let by_session = self.sessions.values().flatten().count();
        assert_eq!(by_session, lsps().count(), "sessions");
        lsps().for_each(|(l, lsp)| assert_eq!(self.find(&lsp.session, &lsp.sender), Some(l)));
        assert!(self.sessions.values().all(|all| !all.is_empty()));
        assert_eq!(self.foreign, inputs().filter(|(_, i)| i.from.is_some()).count(), "foreign inputs");
        let asked: BTreeSet<_> = inputs().filter_map(|(l, i)| Some((i.asked?, l))).collect();
        assert_eq!(self.asked, asked, "networks");
        for (l, lsp) in lsps() {
            assert!(!lsp.inputs.is_empty(), "an LSP which nobody wants");
            assert!((0..lsp.outputs.len()).all(|o| lsp.needs(o)), "an output which nobody needs");
            assert!(!lsp.is_in_repair || self.repairs.iter().any(|(_, x)| *x == l), "no repair");
        }
        assert!(self.repairs.iter().zip(self.repairs.iter().skip(1)).all(|(a, b)| a.0 <= b.0));

        // Every state is in the queue of its neighbor, and has a message which waits or will be made.
        let mut sides: HashMap<u32, BTreeSet<Side>> = HashMap::new();
        for (l, lsp) in lsps() {
            for i in &lsp.inputs {
                let Some(from) = i.from else { continue };
                let side = Side { lsp: l, is_output: false };
                sides.entry(from.neighbor).or_default().insert(side);
                self.neighbors.get(from.neighbor).unwrap().check(side, &i.timing);
                assert!(i.timing.expires < Btime::INFINITY, "a Path without an end");
                assert!(i.label.is_none() || self.comes_again(&i.timing), "no Resv any more");
                assert!(i.label.is_some() || !self.comes_again(&i.timing), "a Resv without a label");
            }
            for o in &lsp.outputs {
                let Some(to) = o.to else { continue };
                let side = Side { lsp: l, is_output: true };
                sides.entry(to.neighbor).or_default().insert(side);
                self.neighbors.get(to.neighbor).unwrap().check(side, &o.timing);
                assert_eq!(o.reservation.is_some(), o.timing.expires < Btime::INFINITY);
                let ttl = lsp.chosen(o.next()).map_or(0, |i| lsp.inputs[i].content.ttl);
                assert!(ttl == 0 || self.comes_again(&o.timing), "no Path any more");
            }
        }
        for n in self.neighbors.numbers() {
            let known: BTreeSet<Side> = self.neighbors.get(n).unwrap().sides().into_iter().collect();
            assert_eq!(known, sides.remove(&n).unwrap_or_default(), "queue of neighbor {n}");
        }
        assert!(sides.is_empty(), "a neighbor which does not exist");

        // Tunnels
        let ids: BTreeSet<u16> = self.tunnels.keys().copied().collect();
        assert_eq!(self.by_endpoint.iter().map(|(_, id)| *id).collect::<BTreeSet<_>>(), ids);
        assert!(self.stuck.is_subset(&ids) && self.tunnel_times.len() <= ids.len());
        let has_two = |t: &Tunnel| t.next().is_some() && t.attempt_at().is_some();
        assert!(!self.tunnels.values().any(has_two), "an attempt during another one");
        assert!(self.news.is_empty());
    }
    /// Nothing is kept about interfaces which are gone. To be called when all messages were taken.
    pub(crate) fn check_ifaces(&self) {
        assert!(self.instances.keys().eq(self.ifaces.keys()));
        assert!(self.outboxes.keys().all(|i| self.ifaces.contains_key(i)), "a queue without an interface");
    }
    /// Length of the queues for sockets.
    pub(crate) fn waiting(&self) -> usize {
        self.outboxes.values().map(|o| o.messages.len()).sum()
    }
    /// A message waits, or its time will come.
    fn comes_again(&self, t: &Timing) -> bool {
        let waits = |o: &Out| matches!(o, Out::State { ticket, .. } if *ticket == t.ticket);
        t.refresh < Btime::INFINITY
            || t.ticket != 0 && self.outboxes.values().flat_map(|o| &o.messages).any(waits)
    }
}
