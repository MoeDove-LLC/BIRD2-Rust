//! Neighbors, each with one ordered queue of everything which is to be done at some time for the states which
//! we share with it.

use crate::follow::NextHop;
use crate::hello::Hello;
use bird_core::paths::Slab;
use bird_lib::Btime;
use std::collections::{BTreeSet, HashMap};

/// One side of an LSP: the router from which it comes, or the one to which it goes.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub struct Side {
    pub lsp: u32,
    pub is_output: bool,
}

/// Times of a state which we share with a neighbor. What we have from it expires, and what it has from us is
/// sent again and again.
#[derive(Clone, Debug)]
pub struct Timing {
    /// `INFINITY` while there is nothing from the neighbor.
    pub expires: Btime,
    /// `INFINITY` while there is nothing to send, or a message is waiting already.
    pub refresh: Btime,
    /// Place in the queue. It may be too early, but never too late.
    queued: Btime,
    /// The time between messages which was announced last, in milliseconds. It may not grow quickly
    /// (RFC 2205 3.7).
    pub period: u32,
    /// Messages which were sent early after a change.
    pub early: u8,
    /// Number of the message which waits, or zero.
    pub ticket: u32,
    /// The neighbor has heard of the state, so it has to hear its end.
    pub is_known: bool,
}
impl Default for Timing {
    fn default() -> Timing {
        Timing {
            expires: Btime::INFINITY,
            refresh: Btime::INFINITY,
            queued: Btime::INFINITY,
            period: 0,
            early: 0,
            ticket: 0,
            is_known: false,
        }
    }
}
impl Timing {
    /// Something has come which is valid until then.
    pub fn until(expires: Btime) -> Timing {
        Timing { expires, ..Timing::default() }
    }
    fn due(&self) -> Btime {
        self.expires.min(self.refresh)
    }
}

pub struct Neighbor {
    pub address: NextHop,
    queue: BTreeSet<(Btime, Side)>,
    pub hello: Hello,
    /// It has sent something since the first common state. Path is not from the address of a neighbor, and does not
    /// count here.
    pub is_heard: bool,
    /// It does not answer Hellos any more.
    pub is_silent: bool,
    /// The outside says that it cannot be used, until it says something else. A Hello changes nothing then: it
    /// may come through a link which works in one direction only.
    pub is_unusable: bool,
    /// Without common states, it is remembered until then.
    pub idle_until: Btime,
    /// The outside knows it.
    pub is_told: bool,
}

/// A neighbor without common states is remembered for this time, as its Hellos refer to earlier ones. With
/// more neighbors than this, it is forgotten at once.
const IDLE_TIME: Btime = Btime::secs(600);
const MANY: usize = 1000;

impl Neighbor {
    /// It gets no new LSPs.
    pub fn is_down(&self) -> bool {
        self.is_silent || self.is_unusable
    }
    pub fn has_states(&self) -> bool {
        !self.queue.is_empty()
    }
    /// All common states.
    pub fn sides(&self) -> Vec<Side> {
        self.queue.iter().map(|(_, s)| *s).collect()
    }
    #[cfg(test)]
    pub fn check(&self, s: Side, t: &Timing) {
        assert!(self.queue.contains(&(t.queued, s)), "not in the queue");
        assert!(t.queued <= t.due(), "its time comes too late");
    }
    pub fn number_of_states(&self) -> usize {
        self.queue.len()
    }
    /// Does it speak RSVP at all? There is a sign of it.
    pub fn speaks(&self) -> bool {
        self.is_heard || self.queue.iter().any(|(_, s)| !s.is_output)
    }
    pub fn enter(&mut self, s: Side, t: &mut Timing) {
        t.queued = t.due();
        self.queue.insert((t.queued, s));
    }
    pub fn leave(&mut self, s: Side, t: &Timing) {
        self.queue.remove(&(t.queued, s));
    }
    /// Its times have changed. A later time is found out when the old one comes, so messages which only
    /// prolong a state cost nothing here.
    pub fn hurry(&mut self, s: Side, t: &mut Timing) {
        if t.due() < t.queued {
            self.leave(s, t);
            self.enter(s, t);
        }
    }
    /// The next state whose time has come. It has to enter the queue again.
    pub fn pop_due(&mut self, now: Btime) -> Option<Side> {
        let (t, _) = self.queue.first()?;
        if *t > now {
            return None;
        }
        self.queue.pop_first().map(|(_, s)| s)
    }
    fn next_time(&self) -> Btime {
        let first = self.queue.first().map_or(self.idle_until, |(t, _)| *t);
        first.min(self.hello.next_time())
    }
    /// It has no state any more, but a Hello was heard, or this was the last state.
    pub fn rest(&mut self, now: Btime) {
        self.idle_until = now + IDLE_TIME;
    }
}

#[derive(Default)]
pub struct Neighbors {
    list: Slab<Neighbor>,
    by_address: HashMap<NextHop, u32>,
}
impl Neighbors {
    pub fn get(&self, n: u32) -> Option<&Neighbor> {
        self.list.get(n)
    }
    pub fn get_mut(&mut self, n: u32) -> Option<&mut Neighbor> {
        self.list.get_mut(n)
    }
    pub fn find(&self, a: &NextHop) -> Option<u32> {
        self.by_address.get(a).copied()
    }
    pub fn iter(&self) -> impl Iterator<Item = &Neighbor> {
        self.list.iter().map(|(_, n)| n)
    }
    pub fn numbers(&self) -> Vec<u32> {
        self.list.numbers()
    }
    /// The neighbor with this address, which is made when it does not exist. `instance` is our number for it.
    pub fn need(&mut self, a: NextHop, instance: u32) -> u32 {
        if let Some(n) = self.find(&a) {
            return n;
        }
        let neighbor = Neighbor {
            address: a,
            queue: BTreeSet::new(),
            hello: Hello::new(instance),
            is_heard: false,
            is_silent: false,
            is_unusable: false,
            idle_until: Btime::ZERO,
            is_told: false,
        };
        let n = self.list.add(neighbor);
        self.by_address.insert(a, n);
        n
    }
    pub fn remove(&mut self, n: u32) -> Option<Neighbor> {
        let neighbor = self.list.remove(n)?;
        self.by_address.remove(&neighbor.address);
        Some(neighbor)
    }
    /// So many that none without states should be remembered?
    pub fn is_crowded(&self) -> bool {
        self.by_address.len() > MANY
    }
    pub fn next_time(&self) -> Btime {
        self.iter().map(Neighbor::next_time).fold(Btime::INFINITY, Btime::min)
    }
}
