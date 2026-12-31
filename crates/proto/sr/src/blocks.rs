//! Blocks of labels: indexes to labels and back (RFC 8660 2.3 and 2.4), and changes of our own blocks.

use bird_core::lib::Btime;
use bird_core::linkstate::{LabelBlock, LabelBlocks};

/// Labels of another router by their indexes, the same as [`LabelBlocks::label`] gives. That one goes from
/// block to block, and somebody evil may announce thousands of them, for thousands of prefixes.
#[derive(Default, PartialEq, Debug)]
pub struct LabelMap(Vec<(u32, LabelBlock)>);
impl LabelMap {
    pub fn new(blocks: &LabelBlocks) -> LabelMap {
        LabelMap(with_indexes(blocks).collect())
    }
    pub fn label(&self, index: u32) -> Option<u32> {
        let behind = self.0.partition_point(|(first, _)| *first <= index);
        let (first, block) = self.0.get(behind.checked_sub(1)?)?;
        (index - first < block.length).then(|| block.start + (index - first))
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Blocks with the index of their first labels. All blocks together have less than 2^20 labels.
fn with_indexes(blocks: &LabelBlocks) -> impl Iterator<Item = (u32, LabelBlock)> + '_ {
    blocks.iter().scan(0, |next, b| {
        let first = *next;
        *next += b.length;
        Some((first, b))
    })
}

/// The index for which a router has this label.
pub fn index_of(blocks: &LabelBlocks, label: u32) -> Option<u32> {
    let has_it = |(_, b): &(u32, LabelBlock)| label >= b.start && label - b.start < b.length;
    with_indexes(blocks).find(has_it).map(|(first, b)| first + (label - b.start))
}
pub fn size(blocks: &LabelBlocks) -> u32 {
    blocks.iter().map(|b| b.length).sum()
}
pub fn overlap(a: &LabelBlocks, b: &LabelBlocks) -> bool {
    a.iter().any(|x| b.iter().any(|y| common(x, y)))
}
fn common(a: LabelBlock, b: LabelBlock) -> bool {
    a.start < b.start + b.length && b.start < a.start + a.length
}

/// Our own blocks as neighbors know them. They may use labels of the old blocks for a while after a change, so
/// these keep their entries until [`crate::Options::label_rest`] has passed.
///
/// When a label would mean something else in the new blocks, no label is right for all neighbors. Then the
/// change has two steps: first there is no global block, so neighbors stop to send its labels to us, and after the
/// rest comes the new one. A local block which has nothing to do with that stays, as SIDs in it are persistent.
#[derive(Default)]
pub struct OwnBlocks {
    pub global: LabelBlocks,
    pub local: LabelBlocks,
    former: Option<Former>,
}
/// Blocks whose labels are still used.
struct Former {
    global: LabelBlocks,
    local: LabelBlocks,
    until: Btime,
}

impl OwnBlocks {
    /// Our label for an index, and the one of the block before if it is another one.
    pub fn labels(&self, index: u32) -> [Option<u32>; 2] {
        let label = self.global.label(index);
        let former = self.former.as_ref().and_then(|f| f.global.label(index));
        [label, former.filter(|_| former != label)]
    }
    /// When [`Self::follow`] has something to do.
    pub fn next_time(&self) -> Btime {
        self.former.as_ref().map_or(Btime::INFINITY, |f| f.until)
    }
    /// Is there no global block now because the new one has to wait?
    fn is_waiting(&self) -> bool {
        self.former.is_some() && size(&self.global) == 0
    }
    /// Take over the blocks of the configuration, as far as it is possible now. Returns whether anything has
    /// changed.
    pub fn follow(&mut self, now: Btime, rest: Btime, global: &LabelBlocks, local: &LabelBlocks) -> bool {
        let is_over = self.next_time() <= now;
        if is_over {
            self.former = None;
        }
        let is_there = (&self.global, &self.local) == (global, local);
        // Labels of three blocks at once would be too much: the next change waits for the end of this one.
        // Only the way from the first step to blocks which fit is open, for example back to the old ones.
        let is_open = match &self.former {
            Some(f) => self.is_waiting() && !have_other_meaning(&f.global, &f.local, global, local),
            None => true,
        };
        if is_there || !is_open {
            return is_over;
        }
        let is_possible = !have_other_meaning(&self.global, &self.local, global, local);
        let has_local = is_possible || self.local == *local && !overlap(local, global);
        let if_any = |new: &LabelBlocks, is_there: bool| if is_there { new.clone() } else { <_>::default() };
        let old_global = std::mem::replace(&mut self.global, if_any(global, is_possible));
        let old_local = std::mem::replace(&mut self.local, if_any(local, has_local));

        let is_given_up = |old: &LabelBlocks, new: &LabelBlocks| size(old) > 0 && old != new;
        let must_rest = is_given_up(&old_global, &self.global) || is_given_up(&old_local, &self.local);
        if self.former.is_none() && must_rest {
            self.former = Some(Former { global: old_global, local: old_local, until: now + rest });
        }
        true
    }
}

/// Would a label of the old blocks mean something else in the new ones? Either it gets another index, or it is
/// global in one of them and local in the other.
fn have_other_meaning(
    old_global: &LabelBlocks,
    old_local: &LabelBlocks,
    global: &LabelBlocks,
    local: &LabelBlocks,
) -> bool {
    // It is the same for all labels of one block.
    let distance = |(first, b): (u32, LabelBlock)| i64::from(b.start) - i64::from(first);
    let is_moved =
        |a: (u32, LabelBlock)| with_indexes(global).any(|b| common(a.1, b.1) && distance(a) != distance(b));
    with_indexes(old_global).any(is_moved) || overlap(old_global, local) || overlap(old_local, global)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blocks(list: &[(u32, u32)]) -> LabelBlocks {
        LabelBlocks::new(list.iter().map(|&(start, length)| LabelBlock { start, length }))
    }
    const REST: Btime = Btime::secs(30);

    /// The example of RFC 8665 3.2, and the calculation of RFC 8660 2.4 word by word, for all indexes of
    /// several lists of blocks.
    #[test]
    fn labels_and_indexes() {
        let example = blocks(&[(100, 100), (1000, 100), (500, 100)]);
        let map = LabelMap::new(&example);
        let pairs = [(0, 100), (99, 199), (100, 1000), (199, 1099), (200, 500), (299, 599)];
        for (index, label) in pairs {
            assert_eq!((map.label(index), index_of(&example, label)), (Some(label), Some(index)));
        }
        assert_eq!([300, u32::MAX].map(|i| map.label(i)), [None; 2]);
        assert_eq!([99, 200, 999, 1100, 600, 0, u32::MAX].map(|l| index_of(&example, l)), [None; 7]);

        for list in [&[(16, 1)][..], &[(16, 1), (17, 1), (30, 2)], &[(5000, 7), (16, 3), (1 << 19, 1 << 19)]]
        {
            let (blocks, map) = (blocks(list), LabelMap::new(&blocks(list)));
            let size = super::size(&blocks);
            for i in (0..20).chain(size - 1..size + 2) {
                let mut j = 0;
                let mut temp = 0;
                let bounds = |j: usize| (list[j].0, list[j].0 + list[j].1 - 1);
                let label = (i < size).then(|| {
                    while temp + bounds(j).1 - bounds(j).0 < i {
                        temp += bounds(j).1 - bounds(j).0 + 1;
                        j += 1;
                    }
                    i - temp + bounds(j).0
                });
                assert_eq!((map.label(i), blocks.label(i)), (label, label), "{list:?} {i}");
                assert_eq!(label.and_then(|l| index_of(&blocks, l)), label.map(|_| i));
            }
        }
        assert_eq!(LabelMap::new(&LabelBlocks::default()).label(0), None);
    }

    /// Larger or moved blocks: old labels stay beside the new ones for a while.
    #[test]
    fn change_without_a_gap() {
        let (none, old) = (LabelBlocks::default(), blocks(&[(16000, 100)]));
        let mut own = OwnBlocks::default();
        assert!(own.follow(Btime(1), REST, &old, &none));
        assert_eq!((own.labels(5), own.next_time()), ([Some(16005), None], Btime::INFINITY));
        assert!(!own.follow(Btime(2), REST, &old, &none));

        for new in [blocks(&[(16000, 200)]), blocks(&[(16000, 50), (20000, 100)]), blocks(&[(17000, 100)])] {
            let mut own = OwnBlocks { global: old.clone(), ..OwnBlocks::default() };
            assert!(own.follow(Btime::ZERO, REST, &new, &none));
            let (label, before) = (new.label(60), Some(16060).filter(|l| new.label(60) != Some(*l)));
            assert_eq!((own.labels(60), own.next_time()), ([label, before], REST));
            assert!(!own.is_waiting());
            // The next change has to wait.
            assert!(!own.follow(Btime(1), REST, &old, &none));
            assert_eq!(own.global, new);
            assert!(own.follow(REST, REST, &new, &none));
            assert_eq!((own.labels(60), own.next_time()), ([label, None], Btime::INFINITY));
        }
    }

    /// Labels which would mean something else: there is no global block until all neighbors know it, and a local
    /// one only when it stays the same.
    #[test]
    fn change_with_a_gap() {
        let (none, old) = (LabelBlocks::default(), blocks(&[(16000, 100)]));
        let local = blocks(&[(15000, 100)]);
        for (global, new_local, meanwhile) in [
            (blocks(&[(16001, 100)]), none.clone(), &none),
            (blocks(&[(20000, 10), (16000, 100)]), local.clone(), &local),
            (blocks(&[(17000, 100)]), blocks(&[(16050, 10)]), &none),
            (blocks(&[(15050, 10)]), none.clone(), &none),
            // Nobody should configure this, but it ends, too.
            (blocks(&[(15050, 10)]), local.clone(), &none),
        ] {
            let start = || OwnBlocks { global: old.clone(), local: local.clone(), former: None };
            let mut own = start();
            assert!(own.follow(Btime::ZERO, REST, &global, &new_local));
            assert!(own.is_waiting());
            assert_eq!((own.labels(5), &own.local), ([None, Some(16005)], meanwhile));
            assert!(!own.follow(Btime(1), REST, &global, &new_local));
            assert!(own.follow(REST, REST, &global, &new_local));
            assert_eq!((own.labels(5), &own.local), ([global.label(5), None], &new_local));
            assert_eq!(own.next_time(), Btime::INFINITY);

            // Back to the old ones before that
            let mut own = start();
            own.follow(Btime::ZERO, REST, &global, &new_local);
            assert!(own.follow(Btime(1), REST, &old, &local));
            assert_eq!((own.labels(5), &own.local), ([Some(16005), None], &local));
        }

        // Labels of a local block rest also when there was no global one.
        let mut own = OwnBlocks { local: local.clone(), ..OwnBlocks::default() };
        assert!(own.follow(Btime::ZERO, REST, &local, &none));
        assert_eq!((&own.global, &own.local, own.next_time()), (&none, &none, REST));
        assert!(own.follow(REST, REST, &local, &none));
        assert_eq!((&own.global, own.next_time()), (&local, Btime::INFINITY));
    }
}
