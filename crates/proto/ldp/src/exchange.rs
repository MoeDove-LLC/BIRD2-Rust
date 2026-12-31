//! What one neighbor and we have told each other about labels.
//!
//! Labels of the neighbor are an array by the number of the class, four octets each. What it knows
//! from us and what it has to be told are bitmaps. So nothing waits in a queue for a slow
//! neighbor: a message is made from the present state when it can be sent.

use crate::database::Database;
use bird_lib::bits::Bmap;
use hashbrown::HashMap;
use std::collections::btree_map::{BTreeMap, Entry};

/// A label of a neighbor with its hop count.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub(crate) struct Learned(u32);

const LABEL: u32 = (1 << 20) - 1;
const HOPS_SHIFT: u32 = 20;
const HAS_HOPS: u32 = 1 << 28;
const HAS_EXTRA: u32 = 1 << 29;
/// From before a restart of the neighbor.
const STALE: u32 = 1 << 30;
const PRESENT: u32 = 1 << 31;

impl Learned {
    pub fn new(label: u32, hops: Option<u8>, has_extra: bool) -> Learned {
        let hops = hops.map_or(0, |h| HAS_HOPS | u32::from(h) << HOPS_SHIFT);
        Learned(PRESENT | label & LABEL | hops | if has_extra { HAS_EXTRA } else { 0 })
    }
    fn is_present(self) -> bool {
        self.0 & PRESENT != 0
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

/// Parts of a mapping which few have.
#[derive(Clone, PartialEq, Eq, Default, Debug)]
pub(crate) struct Extra {
    pub path: Vec<u32>,
    /// Unknown TLVs to be passed on.
    pub unknown: Vec<u8>,
}

#[derive(Default)]
pub(crate) struct Exchange {
    learned: Vec<Learned>,
    extra: HashMap<u32, Extra>,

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
    /// To be asked for, asked for, and to be asked for later.
    pub asking: Bmap,
    asked: Bmap,
    pub deferred: Bmap,
    /// Classes of our requests without an answer by the identifier of the message.
    questions: HashMap<u32, u32>,
}

impl Exchange {
    pub fn learned(&self, c: u32) -> Option<Learned> {
        self.learned.get(c as usize).copied().filter(|l| l.is_present())
    }
    pub fn all_learned(&self) -> impl Iterator<Item = (u32, Learned)> + '_ {
        self.learned.iter().enumerate().filter(|(_, l)| l.is_present()).map(|(c, l)| (c as u32, *l))
    }
    pub fn extra(&self, c: u32) -> Option<&Extra> {
        let l = self.learned(c)?;
        (l.0 & HAS_EXTRA != 0).then(|| self.extra.get(&c))?
    }
    /// Keep a label of the neighbor. `true` when anything is new.
    pub fn learn(&mut self, db: &mut Database, c: u32, l: Learned, extra: Extra) -> bool {
        if self.learned.len() <= c as usize {
            self.learned.resize(db.end() as usize, Learned::default());
        }
        let Some(place) = self.learned.get_mut(c as usize) else { return false };
        let old = std::mem::replace(place, l);
        if !old.is_present() {
            db.hold(c);
        }
        let has_changed = old.0 & !STALE != l.0;
        let old_extra = match l.0 & HAS_EXTRA != 0 {
            true => self.extra.insert(c, extra.clone()),
            false if old.0 & HAS_EXTRA != 0 => self.extra.remove(&c),
            false => None,
        };
        has_changed || old_extra.unwrap_or_default() != extra
    }
    /// Forget the label of the neighbor, if there is one.
    pub fn forget(&mut self, db: &mut Database, c: u32) {
        if self.learned(c).is_some() {
            self.learned[c as usize] = Learned::default();
            self.extra.remove(&c);
            db.unhold(c);
        }
    }
    pub fn make_stale(&mut self) {
        self.learned.iter_mut().filter(|l| l.is_present()).for_each(|l| l.0 |= STALE);
    }

    /// Is one of our labels with the neighbor, and can nobody else get it therefore?
    pub fn is_held(&self, c: u32) -> bool {
        self.holds.test(c) || self.waits.test(c)
    }
    /// The neighbor has got a label of ours by the message with this identifier.
    pub fn sent(&mut self, db: &mut Database, c: u32, is_null: bool, id: u32) {
        if !self.is_held(c) {
            db.lend(c);
        }
        if self.holds.test(c) {
            self.renewed.insert(c, id);
        }
        self.holds.set(c);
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
        self.asking.test(c) || self.asked.test(c) || self.deferred.test(c)
    }
    pub fn ask(&mut self, c: u32, id: u32) {
        self.asked.set(c);
        self.questions.insert(id, c);
    }
    /// The class of our request which has got an answer.
    pub fn answered(&mut self, id: u32) -> Option<u32> {
        let c = self.questions.remove(&id)?;
        self.asked.clear(c);
        Some(c)
    }
    fn forget_question(&mut self, c: u32) {
        if self.asked.test(c) {
            self.asked.clear(c);
            self.questions.retain(|_, asked| *asked != c);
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
        let Exchange { learned, extra, .. } = std::mem::take(self);
        *self = Exchange { learned, extra, ..Exchange::default() };
    }
    /// Nothing may remain about a class whose number gets another meaning. As it has no users,
    /// there are no labels and no requests of the neighbor.
    pub fn drop_class(&mut self, c: u32) {
        for map in
            [&mut self.is_null, &mut self.released, &mut self.pending, &mut self.asking, &mut self.deferred]
        {
            map.clear(c);
        }
        self.forget_question(c);
    }
}
