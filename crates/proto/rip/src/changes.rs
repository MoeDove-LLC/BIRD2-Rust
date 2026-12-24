//! Order in which advertised routes were changed, so that triggered updates do not have
//! to look for the changed ones in the whole table.

use crate::table::Entry;
use crate::Rip;
use bird_core::fib::{Fib, FibBatch, FibCursor};
use std::collections::VecDeque;

/// Changes with numbers. An entry has the number of its last change, others with it are
/// out of date.
pub struct Changes {
    /// Number of the first change.
    first: u64,
    slots: VecDeque<u32>,
}
impl Default for Changes {
    fn default() -> Self {
        // Entries which were not changed have zero.
        Changes { first: 1, slots: VecDeque::new() }
    }
}

/// Where a session is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Position {
    Table(FibCursor),
    /// Number of the next change to be sent.
    Change(u64),
    End,
}

impl Changes {
    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.slots.len()
    }
    fn end(&self) -> u64 {
        self.first + self.slots.len() as u64
    }
    fn slot(&self, number: u64) -> Option<u32> {
        self.slots.get(number.checked_sub(self.first)? as usize).copied()
    }
    /// The entry whose last change has the given number.
    fn entry<'a>(&self, table: &'a Fib<Entry>, number: u64) -> Option<&'a Entry> {
        table.slot(self.slot(number)?).filter(|en| en.last_change == number)
    }
    /// Entries with changes since the given number.
    pub fn since<'a>(&'a self, table: &'a Fib<Entry>, number: u64) -> ChangeWalk<'a> {
        ChangeWalk { changes: self, table, next: number.max(self.first) }
    }
}

/// Walk over entries to be sent.
pub trait Walk<'a>: Iterator<Item = &'a Entry> {
    /// Position of the entry returned last.
    fn last_position(&self) -> Position;
}

/// Walk over the whole table, which does not change meanwhile.
pub struct TableWalk<'a> {
    table: &'a Fib<Entry>,
    /// Several following entries, how many of them were returned, and the positions
    /// before and after them.
    batch: FibBatch,
    done: usize,
    start: FibCursor,
    end: FibCursor,
}
impl<'a> TableWalk<'a> {
    pub fn new(table: &'a Fib<Entry>, start: FibCursor) -> TableWalk<'a> {
        TableWalk { table, batch: FibBatch::default(), done: 0, start, end: start }
    }
}
impl<'a> Iterator for TableWalk<'a> {
    type Item = &'a Entry;
    #[inline]
    fn next(&mut self) -> Option<&'a Entry> {
        if self.done == self.batch.len() {
            self.start = self.end;
            self.batch = self.table.next_batch(&mut self.end);
            self.done = 0;
        }
        let slot = *self.batch.get(self.done)?;
        self.done += 1;
        self.table.slot(slot)
    }
}
impl<'a> Walk<'a> for TableWalk<'a> {
    fn last_position(&self) -> Position {
        let mut c = self.start;
        (1..self.done).for_each(|_| _ = self.table.next(&mut c));
        Position::Table(c)
    }
}

pub struct ChangeWalk<'a> {
    changes: &'a Changes,
    table: &'a Fib<Entry>,
    next: u64,
}
impl<'a> Iterator for ChangeWalk<'a> {
    type Item = &'a Entry;
    #[inline]
    fn next(&mut self) -> Option<&'a Entry> {
        while self.next < self.changes.end() {
            self.next += 1;
            if let Some(en) = self.changes.entry(self.table, self.next - 1) {
                return Some(en);
            }
        }
        None
    }
}
impl<'a> Walk<'a> for ChangeWalk<'a> {
    fn last_position(&self) -> Position {
        Position::Change(self.next - 1)
    }
}

impl Rip {
    /// Note a change made now. Returns its number.
    pub(crate) fn add_change(&mut self, slot: u32) -> u64 {
        if self.changes.slots.len() > 2 * self.table.len() + 1024 {
            self.compact_changes();
        }
        let number = self.changes.end();
        self.changes.slots.push_back(slot);
        if let Some(en) = self.table.slot_mut(slot) {
            en.last_change = number;
        }
        number
    }
    /// Positions of interfaces in the list.
    fn change_marks(&mut self) -> impl Iterator<Item = &mut u64> {
        self.ifaces.iter_mut().flat_map(|(_, i)| {
            let sessions = i.session.iter_mut().flat_map(|s| s.positions());
            let positions = sessions.filter_map(|p| match p {
                Position::Change(number) => Some(number),
                Position::Table(_) | Position::End => None,
            });
            i.want_triggered.iter_mut().chain(positions)
        })
    }
    /// Forget changes which nobody needs, usually all of them.
    pub(crate) fn drop_sent_changes(&mut self) {
        let end = self.changes.end();
        let needed = self.change_marks().map(|n| *n).min().unwrap_or(end);
        let count = needed.saturating_sub(self.changes.first).min(self.changes.slots.len() as u64);
        self.changes.slots.drain(..count as usize);
        self.changes.first += count;
        if self.changes.slots.is_empty() && self.changes.slots.capacity() > 1024 {
            self.changes.slots = VecDeque::new();
        }
    }
    /// Some interface does not send anything for a long time: leave out changes which
    /// were followed by another one of the same route.
    fn compact_changes(&mut self) {
        self.drop_sent_changes();
        let Rip { table, changes, .. } = self;
        let first = changes.first;
        let is_last: Vec<bool> = (first..changes.end()).map(|n| changes.entry(table, n).is_some()).collect();
        for n in self.change_marks() {
            let before = n.saturating_sub(first) as usize;
            *n = first + is_last.iter().take(before).filter(|x| **x).count() as u64;
        }
        let mut is_last = is_last.into_iter();
        self.changes.slots.retain(|_| is_last.next() == Some(true));
        for (i, slot) in self.changes.slots.iter().enumerate() {
            if let Some(en) = self.table.slot_mut(*slot) {
                en.last_change = first + i as u64;
            }
        }
    }
}
