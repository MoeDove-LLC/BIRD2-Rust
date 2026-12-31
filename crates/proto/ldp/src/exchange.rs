//! What one neighbor and we have told each other about labels.
//!
//! Labels of the neighbor are an array by the number of the class, four octets each. What it knows
//! from us and what it has to be told are bitmaps. So nothing waits in a queue for a slow
//! neighbor: a message is made from the present state when it can be sent.

use crate::database::Database;
use bird_lib::bits::Bmap;
use hashbrown::HashMap;
use std::collections::btree_map::{BTreeMap, Entry};
use std::rc::Rc;

/// A label of a neighbor with its hop count.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Learned(u32);

const LABEL: u32 = (1 << 20) - 1;
const HOPS_SHIFT: u32 = 20;
const HAS_HOPS: u32 = 1 << 28;
const HAS_EXTRA: u32 = 1 << 29;
/// From before a restart of the neighbor.
const STALE: u32 = 1 << 30;

impl Learned {
    pub fn new(label: u32, hops: Option<u8>, has_extra: bool) -> Learned {
        let hops = hops.map_or(0, |h| HAS_HOPS | u32::from(h) << HOPS_SHIFT);
        Learned(label & LABEL | hops | if has_extra { HAS_EXTRA } else { 0 })
    }
    pub fn label(self) -> u32 {
        self.0 & LABEL
    }
    pub fn hops(self) -> Option<u8> {
        (self.0 & HAS_HOPS != 0).then_some((self.0 >> HOPS_SHIFT) as u8)
    }
    pub fn is_stale(self) -> bool {
        self.0 & STALE != 0
    }
}

/// Parts of a mapping which few have. All classes of one message share them.
#[derive(PartialEq, Eq, Default, Debug)]
pub(crate) struct Extra {
    pub path: Vec<u32>,
    /// Unknown TLVs to be passed on.
    pub unknown: Vec<u8>,
}

#[derive(Default)]
pub(crate) struct Exchange {
    /// Classes for which the neighbor has announced a label, and these labels.
    is_known: Bmap,
    learned: Vec<Learned>,
    extra: HashMap<u32, Rc<Extra>>,

    /// The neighbor has a label of ours, unless it has released it.
    pub holds: Bmap,
    /// It was withdrawn, but the neighbor has not released it yet.
    pub waits: Bmap,
    /// The label in one of these states is a null label.
    pub is_null: Bmap,
    /// The neighbor has released the label by itself. It hears nothing about the class before it
    /// asks (RFC 5036 A.1.4 note 1). The label is not free nevertheless: when we have announced
    /// it again meanwhile, nobody knows which announcement was meant. So it is withdrawn at the end.
    pub released: Bmap,
    /// The last mapping of classes which were announced more than once. A refusal says which
    /// one it is about.
    renewed: HashMap<u32, u32>,
    /// Something has to be sent.
    pub pending: Bmap,
    /// Classes of the neighbor's requests without an answer by the identifier of the message, so
    /// in their order.
    requests: BTreeMap<u32, u32>,

    /// We have given a label back because of a loop, so we have to ask when we need one.
    pub refused: Bmap,
    /// To be asked for, and to be asked for later.
    pub asking: Bmap,
    pub deferred: Bmap,
    /// Our requests without an answer: identifiers of the messages by the class, and the reverse.
    asked: HashMap<u32, u32>,
    questions: HashMap<u32, u32>,
}

impl Exchange {
    pub fn learned(&self, c: u32) -> Option<Learned> {
        self.learned.get(c as usize).copied().filter(|_| self.is_known.test(c))
    }
    /// Classes with a label of the neighbor.
    pub fn known(&self) -> impl Iterator<Item = u32> + '_ {
        self.is_known.iter()
    }
    pub fn stale(&self) -> impl Iterator<Item = u32> + '_ {
        self.known().filter(|c| self.learned(*c).is_some_and(|l| l.is_stale()))
    }
    /// The label which has to be given back when the neighbor announces this one. One from before a restart is
    /// just forgotten (RFC 3478 3.3).
    pub fn replaced(&self, c: u32, label: u32) -> Option<u32> {
        let old = self.learned(c).filter(|old| !old.is_stale())?.label();
        (old != label).then_some(old)
    }
    pub fn extra(&self, c: u32) -> Option<&Rc<Extra>> {
        let l = self.learned(c)?;
        (l.0 & HAS_EXTRA != 0).then(|| self.extra.get(&c))?
    }
    /// Keep a label of the neighbor. `true` when anything is new.
    pub fn learn(&mut self, db: &mut Database, c: u32, l: Learned, extra: Option<&Rc<Extra>>) -> bool {
        let old = self.learned(c);
        if old.is_some_and(|old| old.0 & !STALE == l.0) && self.extra(c) == extra {
            self.learned[c as usize] = l;
            return false;
        }
        if old.is_none() {
            self.is_known.set(c);
            db.hold(c);
            if self.learned.len() <= c as usize {
                self.learned.resize(db.end() as usize, Learned::default());
            }
        }
        self.learned[c as usize] = l;
        match extra {
            Some(e) => drop(self.extra.insert(c, e.clone())),
            None => self.forget_extra(c, old),
        }
        true
    }
    /// Forget the label of the neighbor, if there is one.
    pub fn forget(&mut self, db: &mut Database, c: u32) {
        let old = self.learned(c);
        if old.is_some() {
            self.is_known.clear(c);
            self.forget_extra(c, old);
            db.unhold(c);
        }
    }
    fn forget_extra(&mut self, c: u32, old: Option<Learned>) {
        if old.is_some_and(|old| old.0 & HAS_EXTRA != 0) {
            self.extra.remove(&c);
        }
    }
    pub fn make_stale(&mut self) {
        for c in self.is_known.iter() {
            if let Some(l) = self.learned.get_mut(c as usize) {
                l.0 |= STALE;
            }
        }
    }

    /// Is one of our labels with the neighbor, and can nobody else get it therefore?
    pub fn is_held(&self, c: u32) -> bool {
        self.holds.test(c) || self.waits.test(c)
    }
    /// Classes with a label of ours which the neighbor may release. When it has released everything,
    /// there is no search however often it says so.
    pub fn unreleased(&self) -> Vec<u32> {
        let mut all: Vec<u32> = self.waits.iter().collect();
        if !self.holds.is_subset(&self.released) {
            all.extend(self.holds.iter().filter(|c| !self.released.test(*c)));
        }
        all
    }
    /// The neighbor has got a label of ours by the message with this identifier. When it has released
    /// one before, it could not mean this one.
    pub fn sent(&mut self, db: &mut Database, c: u32, is_null: bool, id: u32) {
        if !self.is_held(c) {
            db.lend(c);
        }
        if self.holds.test(c) {
            self.renewed.insert(c, id);
        }
        self.holds.set(c);
        self.released.clear(c);
        match is_null {
            true => self.is_null.set(c),
            false => self.is_null.clear(c),
        }
    }
    /// Is this a refusal of a mapping after which we have sent another one?
    pub fn is_outdated(&self, c: u32, id: u32) -> bool {
        id != 0 && self.renewed.get(&c).is_some_and(|last| *last != id)
    }
    pub fn withdrawn(&mut self, c: u32) {
        self.holds.clear(c);
        self.renewed.remove(&c);
        self.waits.set(c);
    }
    /// The withdrawal was answered.
    pub fn returned(&mut self, db: &mut Database, c: u32) {
        self.waits.clear(c);
        db.get_back(c);
    }

    /// We have given a label of the neighbor back.
    pub fn refuse(&mut self, db: &mut Database, c: u32) {
        if !self.refused.test(c) {
            self.refused.set(c);
            db.hold(c);
        }
    }
    /// There is no reason to ask for the label any more, as it is here or was withdrawn.
    pub fn settle(&mut self, db: &mut Database, c: u32) {
        self.asking.clear(c);
        self.deferred.clear(c);
        self.forget_question(c);
        if self.refused.test(c) {
            self.refused.clear(c);
            db.unhold(c);
        }
    }
    pub fn is_asked(&self, c: u32) -> bool {
        self.asking.test(c) || self.asked.contains_key(&c) || self.deferred.test(c)
    }
    pub fn ask(&mut self, c: u32, id: u32) {
        self.asked.insert(c, id);
        self.questions.insert(id, c);
    }
    /// The class of our request which has got an answer.
    pub fn answered(&mut self, id: u32) -> Option<u32> {
        let c = self.questions.remove(&id)?;
        self.asked.remove(&c);
        Some(c)
    }
    fn forget_question(&mut self, c: u32) {
        if let Some(id) = self.asked.remove(&c) {
            self.questions.remove(&id);
        }
    }

    /// A request of the neighbor. A second message with the same identifier is a duplicate (RFC
    /// 5036 A.1.1, LRq.7).
    pub fn request(&mut self, db: &mut Database, c: u32, id: u32) {
        if let Entry::Vacant(place) = self.requests.entry(id) {
            place.insert(c);
            db.hold(c);
        }
    }
    /// All requests. Those which are not answered now have to be put back by `keep_request`,
    /// and for others the class loses a user.
    pub fn take_requests(&mut self) -> BTreeMap<u32, u32> {
        std::mem::take(&mut self.requests)
    }
    pub fn keep_request(&mut self, c: u32, id: u32) {
        self.requests.insert(id, c);
    }
    pub fn requests(&self) -> usize {
        self.requests.len()
    }
    /// `true` when there was no answer to this request yet.
    pub fn abort(&mut self, db: &mut Database, id: u32) -> bool {
        let class = self.requests.remove(&id);
        class.inspect(|c| db.unhold(*c)).is_some()
    }

    /// The session has ended: the neighbor forgets our labels and all questions. Its own ones
    /// stay here.
    pub fn end_session(&mut self, db: &mut Database) {
        self.holds.iter().chain(self.waits.iter()).for_each(|c| db.get_back(c));
        self.refused.iter().for_each(|c| db.unhold(c));
        self.requests.values().for_each(|c| db.unhold(*c));
        let Exchange { is_known, learned, extra, .. } = std::mem::take(self);
        *self = Exchange { is_known, learned, extra, ..Exchange::default() };
    }
    /// Nothing may remain about a class whose number gets another meaning. As it has no users,
    /// there are no labels and no requests of the neighbor.
    pub fn drop_class(&mut self, c: u32) {
        debug_assert!(!self.is_known.test(c) && !self.extra.contains_key(&c));
        debug_assert!(!self.is_held(c) && !self.renewed.contains_key(&c) && !self.refused.test(c));
        for map in
            [&mut self.is_null, &mut self.released, &mut self.pending, &mut self.asking, &mut self.deferred]
        {
            map.clear(c);
        }
        self.forget_question(c);
    }
}
