//! Sorted set of numbers for tables of networks.

use bird_lib::prefetch::prefetch;

/// Greater than all keys, marks an unused place.
const EMPTY: u64 = u64::MAX;
/// Keys in a line.
const WAYS: usize = 7;
const NONE: u32 = u32::MAX;

/// Several keys in one line of the processor cache, sorted. Unused places are
/// after them.
#[derive(Clone)]
#[repr(align(64))]
struct Line {
    keys: [u64; WAYS],
    /// The next line of the bucket, an index into `Buckets::more`. All lines
    /// before the last one are full.
    next: u32,
}
const UNUSED: Line = Line { keys: [EMPTY; WAYS], next: NONE };

/// Keys divided to buckets by their upper halves. This is a hash in the table of
/// networks, so buckets have a similar number of keys and it is enough to read one line
/// in most cases.
///
/// Networks from another table usually come nearly in the order of their hashes.
/// Then, there are only the first buckets for a while, with the keys of a whole
/// range of later ones. The n-th key of N finds about N/n of them, which is
/// harmless for the sum.
pub(super) struct Buckets {
    lines: Vec<Line>,
    /// Further lines of buckets with many keys.
    more: Vec<Line>,
    /// Unused items of `more`.
    free: Vec<u32>,
    len: usize,
}

const MIN_BUCKETS: usize = 4;
/// About sqrt(5 N) keys may be in one bucket for a while when N networks come in the
/// order of their hashes. This is far more, so the hashes have been chosen by somebody.
const MAX_LINES: usize = 4096;
/// The number of buckets grows by a half when there are more keys in one on average.
const MAX_LOAD: usize = 5;

impl Default for Buckets {
    fn default() -> Buckets {
        Buckets::with_size(MIN_BUCKETS)
    }
}
impl Buckets {
    fn with_size(size: usize) -> Buckets {
        Buckets { lines: vec![UNUSED; size], more: vec![], free: vec![], len: 0 }
    }
    #[inline]
    fn bucket(&self, key: u64) -> usize {
        // The hash as a fraction of the size, so buckets keep the order of keys.
        (((key >> 32) * self.lines.len() as u64) >> 32) as usize
    }
    /// Lines of the bucket for a key.
    #[inline]
    fn chain(&self, key: u64) -> impl Iterator<Item = &Line> + '_ {
        let next = |l: &&Line| self.more.get(l.next as usize);
        std::iter::successors(self.lines.get(self.bucket(key)), next)
    }
    /// Keys from the given one to the end of its bucket.
    #[inline]
    pub(super) fn from(&self, key: u64) -> impl Iterator<Item = u64> + '_ {
        let keys = self.chain(key).flat_map(|l| l.keys.iter().copied());
        keys.skip_while(move |k| *k < key).take_while(|k| *k != EMPTY)
    }
    /// The same with a function which returns `false` to stop. This is the quickest
    /// way for a search.
    #[inline]
    pub(super) fn visit(&self, key: u64, mut f: impl FnMut(u64) -> bool) {
        let mut line = &self.lines[self.bucket(key)];
        loop {
            for k in &line.keys {
                if *k >= key && (*k == EMPTY || !f(*k)) {
                    return;
                }
            }
            let Some(next) = self.more.get(line.next as usize) else { return };
            line = next;
        }
    }
    /// Load the bucket of a key to the cache of the processor.
    #[inline]
    pub(super) fn prefetch(&self, key: u64) {
        prefetch(&self.lines[self.bucket(key)]);
    }
    /// The first keys which are not lower than the given one. Returns the number of
    /// them; it is less than wanted at the end of the set only.
    pub(super) fn next(&self, key: u64, found: &mut [u64]) -> usize {
        let mut count = 0;
        for first in &self.lines[self.bucket(key)..] {
            let mut line = first;
            loop {
                for k in line.keys.iter().take_while(|k| **k != EMPTY).filter(|k| **k >= key) {
                    let Some(place) = found.get_mut(count) else { return count };
                    *place = *k;
                    count += 1;
                }
                let Some(next) = self.more.get(line.next as usize) else { break };
                line = next;
            }
            if count == found.len() {
                break;
            }
        }
        count
    }

    /// Returns whether there are extremely many keys in the bucket.
    #[must_use]
    pub(super) fn insert(&mut self, key: u64) -> bool {
        let size = self.lines.len();
        if self.len >= MAX_LOAD * size && size < 1 << 31 {
            self.resize(size + size / 2);
        }
        self.len += 1;
        let bucket = self.bucket(key);
        let (mut key, mut at) = (key, None);
        for lines in 1.. {
            let line = self.line_mut(bucket, at);
            let last = line.keys[WAYS - 1];
            if key < last {
                let i = line.keys.iter().take_while(|k| **k < key).count();
                line.keys.copy_within(i..WAYS - 1, i + 1);
                line.keys[i] = key;
                if last == EMPTY {
                    return lines > MAX_LINES;
                }
                // The line was full, its last key moves on.
                key = last;
            }
            if line.next == NONE {
                let next = self.add_line();
                self.line_mut(bucket, at).next = next;
            }
            at = Some(self.line(bucket, at).next);
        }
        false
    }
    fn add_line(&mut self) -> u32 {
        self.free.pop().unwrap_or_else(|| {
            self.more.push(UNUSED);
            self.more.len() as u32 - 1
        })
    }
    pub(super) fn remove(&mut self, key: u64) {
        let bucket = self.bucket(key);
        // Line with the key and the one before it
        let (mut at, mut before) = (None, None);
        let mut place = loop {
            let line = self.line(bucket, at);
            match line.keys.iter().position(|k| *k >= key) {
                Some(i) if line.keys[i] == key => break i,
                None if line.next != NONE => (before, at) = (at, Some(line.next)),
                _ => return,
            }
        };
        self.len -= 1;
        // The first keys of following lines fill places at the end of full ones.
        loop {
            let next = self.line(bucket, at).next;
            let moved = self.more.get(next as usize).map_or(EMPTY, |l| l.keys[0]);
            let line = self.line_mut(bucket, at);
            line.keys.copy_within(place + 1.., place);
            line.keys[WAYS - 1] = moved;
            if moved == EMPTY {
                break;
            }
            (before, at, place) = (at, Some(next), 0);
        }
        if let Some(last) = at.filter(|i| self.more[*i as usize].keys[0] == EMPTY) {
            self.line_mut(bucket, before).next = NONE;
            self.free.push(last);
        }
    }
    /// The first line of a bucket or the given further one.
    fn line(&self, bucket: usize, at: Option<u32>) -> &Line {
        at.map_or(&self.lines[bucket], |i| &self.more[i as usize])
    }
    fn line_mut(&mut self, bucket: usize, at: Option<u32>) -> &mut Line {
        match at {
            None => &mut self.lines[bucket],
            Some(i) => &mut self.more[i as usize],
        }
    }

    /// Divide keys to another number of buckets.
    fn resize(&mut self, size: usize) {
        let old = std::mem::replace(self, Buckets::with_size(size));
        self.len = old.len;
        // The end of the bucket which is being filled. Keys come sorted.
        let (mut bucket, mut at, mut used) = (0, None, 0);
        for first in &old.lines {
            let mut line = first;
            loop {
                for key in line.keys.iter().take_while(|k| **k != EMPTY) {
                    let b = self.bucket(*key);
                    if b != bucket {
                        (bucket, at, used) = (b, None, 0);
                    }
                    if used == WAYS {
                        let next = self.add_line();
                        self.line_mut(bucket, at).next = next;
                        (at, used) = (Some(next), 0);
                    }
                    self.line_mut(bucket, at).keys[used] = *key;
                    used += 1;
                }
                let Some(next) = old.more.get(line.next as usize) else { break };
                line = next;
            }
        }
    }
    /// Release memory after removal of many keys.
    pub(super) fn compact(&mut self) {
        let size = (self.len / MAX_LOAD * 3 / 2).max(MIN_BUCKETS);
        if self.lines.len() > 2 * size {
            self.resize(size);
        }
    }
    pub(super) fn mem_size(&self) -> usize {
        (self.lines.capacity() + self.more.capacity()) * size_of::<Line>() + self.free.capacity() * 4
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn numbers(seed: u64) -> impl FnMut() -> u64 {
        let mut x = seed;
        move || {
            x = x.wrapping_mul(0x5851_f42d_4c95_7f2d).wrapping_add(0x1405_7b7e_f767_814f);
            x ^ x >> 32
        }
    }
    fn all(b: &Buckets) -> Vec<u64> {
        let (mut all, mut first, mut keys) = (vec![], 0, [0; 5]);
        loop {
            let count = b.next(first, &mut keys);
            all.extend(&keys[..count]);
            if count < keys.len() {
                return all;
            }
            first = keys[count - 1] + 1;
        }
    }
    fn check(b: &Buckets, known: &BTreeSet<u64>) {
        assert_eq!(b.len, known.len());
        assert!(all(b).iter().eq(known), "{} keys", known.len());
        let mut used = 0;
        for first in &b.lines {
            let mut l = first;
            while let Some(next) = b.more.get(l.next as usize) {
                assert!(l.keys[WAYS - 1] != EMPTY && next.keys[0] != EMPTY);
                (l, used) = (next, used + 1);
            }
        }
        assert_eq!(used + b.free.len(), b.more.len());
    }

    /// The same content as of a set from the library, with keys spread well or not.
    #[test]
    fn random_changes() {
        for bits in [4, 12, 34, 45, 64] {
            let mut rnd = numbers(bits);
            let (mut b, mut known) = (Buckets::default(), BTreeSet::new());
            for step in 0..30_000 {
                let mut key = || (!0 << 40 | rnd() >> 40).rotate_right(64 - bits as u32).wrapping_mul(1 | (rnd() % 2)) & !1;
                let k = key();
                // Growing and shrinking take turns.
                if step / 5000 % 2 == 0 {
                    if known.insert(k) {
                        assert!(!b.insert(k));
                    }
                } else if let Some(k) = known.range(k..).next().or(known.first()).copied() {
                    known.remove(&k);
                    b.remove(k);
                }
                let absent = key() | 1;
                b.remove(absent);
                let mut next = [0];
                let count = b.next(absent, &mut next);
                assert_eq!(next[..count].first(), known.range(absent..).next());
                assert!(b.from(k).eq(known.range(k..).copied().take_while(|x| b.bucket(*x) == b.bucket(k))));
                if step % 500 == 0 {
                    check(&b, &known);
                }
                if step % 1500 == 0 {
                    b.compact();
                    check(&b, &known);
                }
            }
        }
    }

    /// Somebody may choose networks whose hashes differ just in the lower bits.
    #[test]
    fn chosen_hashes() {
        let mut b = Buckets::default();
        let first = (1..100_000).find(|i| b.insert(100_000 - i));
        assert!(first.is_some_and(|i| i / WAYS as u64 >= MAX_LINES as u64), "{first:?}");
    }

    /// Few lines are read for usual orders of insertion and removal.
    #[test]
    fn length_of_chains() {
        const COUNT: usize = 100_000;
        let mut rnd = numbers(5);
        let random: Vec<u64> = (0..COUNT).map(|_| rnd()).collect();
        let mut sorted = random.clone();
        sorted.sort_unstable();
        // Order of updates from another BIRD: by hash, but the first network with some
        // attributes takes others along.
        let mut grouped = vec![];
        let (mut taken, mut later) = (vec![false; COUNT], rnd);
        for i in 0..COUNT {
            for j in std::iter::once(i).chain((0..6).map(|_| i + later() as usize % (COUNT - i))) {
                if !std::mem::replace(&mut taken[j], true) {
                    grouped.push(sorted[j]);
                }
            }
        }
        let backwards = |v: &[u64]| v.iter().rev().copied().collect::<Vec<_>>();
        for (name, order) in [
            ("random", &random),
            ("sorted", &sorted),
            ("descending", &backwards(&sorted)),
            ("grouped", &grouped),
            ("grouped, backwards", &backwards(&grouped)),
        ] {
            for removal in [&random, &sorted, order] {
                let (mut b, mut read) = (Buckets::default(), 0);
                for k in order {
                    assert!(!b.insert(*k));
                    read += b.chain(*k).count();
                }
                assert!(read < 3 * COUNT, "{name}: {read} lines read by insertion");
                read = 0;
                for k in removal {
                    read += b.chain(*k).count();
                    b.remove(*k);
                }
                assert!(read < 2 * COUNT, "{name}: {read} lines read by removal");
                assert_eq!(b.len, 0);
                b.compact();
                assert_eq!(b.lines.len(), MIN_BUCKETS);
            }
        }
    }
}
