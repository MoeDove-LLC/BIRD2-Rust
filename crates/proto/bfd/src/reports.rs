//! Changes of sessions on their way to the main thread.

use crate::engine::{Event, Report};
use hashbrown::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

/// So many changes of one session may wait. Clients get every one of them when the main thread
/// keeps up. A neighbor whose session flaps for each of its packets, thousands of times in a
/// second, would otherwise make a queue which never ends, as clients may have to recalculate
/// many routes for each change.
const MAX_CHANGES: usize = 8;

#[derive(Default)]
struct Waiting {
    /// In the order of the first change.
    sessions: Vec<(u32, Vec<Report>)>,
    /// Positions of sessions.
    index: HashMap<u32, usize>,
    has_stopped: bool,
}

/// Events which the main thread has not seen yet.
#[derive(Clone, Default)]
pub struct Reports(Arc<Mutex<Waiting>>);

impl Reports {
    /// Tells whether the main thread has to be called.
    pub fn push(&self, ev: Event) -> bool {
        let mut w = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let was_empty = w.sessions.is_empty() && !w.has_stopped;
        match ev {
            Event::Stopped => w.has_stopped = true,
            Event::State(id, r) => {
                let next = w.sessions.len();
                let i = *w.index.entry(id).or_insert(next);
                if i == next {
                    w.sessions.push((id, vec![]));
                }
                let list = &mut w.sessions[i].1;
                // Earlier ones tell that there was a failure, and the last one the present state.
                if list.len() == MAX_CHANGES {
                    list.pop();
                }
                list.push(r);
            }
        }
        was_empty
    }
    /// Everything reported until now.
    pub fn take(&self) -> Vec<Event> {
        let w = std::mem::take(&mut *self.0.lock().unwrap_or_else(PoisonError::into_inner));
        let changes = w.sessions.into_iter().flat_map(|(id, l)| l.into_iter().map(move |r| Event::State(id, r)));
        changes.chain(w.has_stopped.then_some(Event::Stopped)).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bird_core::bfd::BfdState::{self, *};

    fn change(id: u32, state: BfdState) -> Event {
        Event::State(id, Report { state, diag: 0, by_neighbor: false })
    }

    #[test]
    fn every_change_is_kept() {
        let r = Reports::default();
        assert!(r.push(change(1, Down)));
        assert!(!r.push(change(2, Up)) && !r.push(change(1, Init)) && !r.push(Event::Stopped));
        assert_eq!(r.take(), [change(1, Down), change(1, Init), change(2, Up), Event::Stopped]);
        assert_eq!(r.take(), []);
        assert!(r.push(change(2, Down)));
    }

    /// The main thread is slower than a neighbor whose session flaps all the time.
    #[test]
    fn flapping_session() {
        let r = Reports::default();
        for _ in 0..100_000 {
            [Up, Down, Init].into_iter().for_each(|s| _ = r.push(change(1, s)));
        }
        r.push(change(2, Up));
        r.push(change(1, Up));
        let list = r.take();
        assert_eq!(list.len(), MAX_CHANGES + 1);
        assert_eq!(list[..2], [change(1, Up), change(1, Down)]);
        assert_eq!(list[MAX_CHANGES - 1..], [change(1, Up), change(2, Up)]);
    }
}
