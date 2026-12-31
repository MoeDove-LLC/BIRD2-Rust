//! SIDs of our adjacencies. Each neighbor on each link has one, also on links with several of them.
//!
//! A label is dynamic or configured for the interface. It stays while the adjacency is the same, that is while
//! the same router has the same address on the same interface. Several links to one router may have one
//! configured label. When it is wanted for several routers, [`AdjacencyFec`] decides, and the others get dynamic
//! labels.

use crate::blocks::index_of;
use crate::conflicts::AdjacencyFec;
use crate::options::{Entry, Hop, InterfaceOptions, NextHop, Outside, RouteHop};
use bird_core::lib::Btime;
use bird_core::linkstate::{AdjSid, LabelBlocks, SidFlags};
use std::collections::{BTreeMap, BTreeSet, HashMap};

const SHORTAGE_RETRY: Btime = Btime::secs(5);

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
struct Given {
    router: u32,
    label: u32,
    is_dynamic: bool,
}

#[derive(Default)]
pub struct Adjacencies {
    /// Router IDs of neighbors
    neighbors: BTreeMap<NextHop, u32>,
    /// Configured labels by interfaces
    configured: HashMap<u32, u32>,
    given: BTreeMap<NextHop, Given>,
    /// Links by their labels, as entries have them
    links: BTreeMap<u32, Vec<NextHop>>,
    /// Configured labels mean the way to a router. For another one they are not used before this time.
    meaning: BTreeMap<u32, (u32, Btime)>,
    /// There were no labels, so this is tried again then.
    retry: Option<Btime>,
    is_due: bool,
    /// The outside has to hear everything again.
    is_repeated: bool,
    /// Dynamic labels which get replaced by new ones.
    refused: BTreeSet<u32>,
}

/// What [`Adjacencies::update`] has changed.
#[derive(Default)]
pub struct Changes {
    pub entries: Vec<(u32, Entry)>,
    pub gone: Vec<u32>,
    pub free: Vec<u32>,
    pub lacks_labels: bool,
}

impl Adjacencies {
    /// Returns whether anything has changed.
    pub fn set_neighbor(&mut self, at: NextHop, router: Option<u32>) -> bool {
        let old = match router {
            Some(id) => self.neighbors.insert(at, id),
            None => self.neighbors.remove(&at),
        };
        self.is_due |= old != router;
        old != router
    }
    pub fn router(&self, at: NextHop) -> Option<u32> {
        self.neighbors.get(&at).copied()
    }
    pub fn set_interface(&mut self, iface: u32, options: InterfaceOptions) {
        let old = match options.adjacency_label {
            Some(label) => self.configured.insert(iface, label),
            None => self.configured.remove(&iface),
        };
        self.is_due |= old != options.adjacency_label;
    }
    /// The local block has changed, or it is time to try something again.
    pub fn set_due(&mut self) {
        self.is_due = true;
    }
    /// Tell the outside once more about all entries.
    pub fn repeat(&mut self) {
        (self.is_repeated, self.is_due) = (true, true);
    }
    /// Take new labels in place of the dynamic ones which are not wanted any more.
    pub fn replace_labels(&mut self, is_kept: impl Fn(u32) -> bool) {
        let dynamic = self.given.values().filter(|g| g.is_dynamic).map(|g| g.label);
        self.refused = dynamic.filter(|l| !is_kept(*l)).collect();
        self.is_due |= !self.refused.is_empty();
    }
    pub fn next_time(&self) -> Btime {
        let rests = self.meaning.values().map(|(_, until)| *until);
        rests.chain(self.retry).min().unwrap_or(Btime::INFINITY)
    }

    /// Give labels to all adjacencies. `local` is the block for configured ones as neighbors know it.
    pub fn update(
        &mut self,
        now: Btime,
        rest: Btime,
        local: &LabelBlocks,
        outside: &mut dyn Outside,
    ) -> Option<Changes> {
        if !std::mem::take(&mut self.is_due) {
            return None;
        }
        self.meaning.retain(|_, (_, until)| *until > now);
        let mut changes = Changes::default();
        let mut given = self.configured_labels(local);
        for (at, router) in &self.neighbors {
            if given.contains_key(at) {
                continue;
            }
            let is_kept =
                |g: &&Given| g.is_dynamic && g.router == *router && !self.refused.contains(&g.label);
            let old = self.given.get(at).filter(is_kept);
            match old.map(|g| g.label).or_else(|| outside.new_label()) {
                Some(label) => _ = given.insert(*at, Given { router: *router, label, is_dynamic: true }),
                None => changes.lacks_labels = true,
            }
        }
        let was_short = self.retry.is_some();
        self.retry = changes.lacks_labels.then_some(now + SHORTAGE_RETRY);
        changes.lacks_labels &= !was_short;

        let old = std::mem::replace(&mut self.given, given);
        self.note_meanings(&old, now + rest);
        self.compare(&old, &mut changes);
        self.refused.clear();
        Some(changes)
    }
    /// Labels of the configuration for those links which get them.
    fn configured_labels(&self, local: &LabelBlocks) -> BTreeMap<NextHop, Given> {
        let mut wanted = BTreeMap::<u32, BTreeMap<u32, Vec<NextHop>>>::new();
        for (at, router) in &self.neighbors {
            let label = self.configured.get(&at.iface).filter(|l| index_of(local, **l).is_some());
            if let Some(label) = label {
                wanted.entry(*label).or_default().entry(*router).or_default().push(*at);
            }
        }
        let mut given = BTreeMap::new();
        for (label, routers) in wanted {
            let winner = routers.into_iter().min_by_key(|(_, links)| AdjacencyFec::new(links));
            let is_free = |router: u32| self.meaning.get(&label).is_none_or(|(r, _)| *r == router);
            if let Some((router, links)) = winner.filter(|(router, _)| is_free(*router)) {
                given.extend(links.into_iter().map(|at| (at, Given { router, label, is_dynamic: false })));
            }
        }
        given
    }
    /// Remember what configured labels mean, and those which are not used any more until this time.
    fn note_meanings(&mut self, old: &BTreeMap<NextHop, Given>, until: Btime) {
        for g in old.values().filter(|g| !g.is_dynamic) {
            self.meaning.insert(g.label, (g.router, until));
        }
        for g in self.given.values().filter(|g| !g.is_dynamic) {
            self.meaning.insert(g.label, (g.router, Btime::INFINITY));
        }
    }
    fn compare(&mut self, old: &BTreeMap<NextHop, Given>, changes: &mut Changes) {
        let mut links = BTreeMap::<u32, Vec<NextHop>>::new();
        self.given.iter().for_each(|(at, g)| links.entry(g.label).or_default().push(*at));
        let is_repeated = std::mem::take(&mut self.is_repeated);
        let is_new =
            |(label, list): &(&u32, &Vec<NextHop>)| is_repeated || self.links.get(label) != Some(list);
        for (label, list) in links.iter().filter(is_new) {
            let to = |at: &NextHop| Hop {
                to: RouteHop { gateway: at.address, iface: at.iface, weight: 0, onlink: false },
                label: None,
            };
            changes.entries.push((*label, Entry::Forward(list.iter().map(to).collect())));
        }
        changes.gone.extend(self.links.keys().filter(|label| !links.contains_key(label)));
        let is_free = |g: &&Given| g.is_dynamic && !links.contains_key(&g.label);
        changes.free.extend(old.values().filter(is_free).map(|g| g.label));
        self.links = links;
    }

    /// Neighbors with their router IDs and SIDs, if they have one.
    pub fn iter(&self) -> impl Iterator<Item = (NextHop, u32, Option<AdjSid>)> + '_ {
        self.neighbors.iter().map(|(at, router)| {
            // Between an event and the update, labels may be those of another router.
            let given = self.given.get(at).filter(|g| g.router == *router);
            let sid = given.map(|g| {
                let mut flags = SidFlags::empty();
                flags.set(SidFlags::PERSISTENT, !g.is_dynamic);
                flags.set(SidFlags::GROUP, self.links.get(&g.label).is_some_and(|l| l.len() > 1));
                AdjSid { neighbor: g.router, flags, weight: 0, label: g.label }
            });
            (*at, *router, sid)
        })
    }
    /// The router to which a label leads.
    pub fn meaning(&self, label: u32) -> Option<u32> {
        self.links.get(&label)?.first().and_then(|at| self.given.get(at)).map(|g| g.router)
    }
    /// Labels which are configured for links to several routers, those routers, and the one which has it.
    pub fn contested(&self) -> Vec<(u32, Vec<u32>, Option<u32>)> {
        let mut wanted = BTreeMap::<u32, Vec<u32>>::new();
        for (at, router) in &self.neighbors {
            let routers = self.configured.get(&at.iface).map(|label| wanted.entry(*label).or_default());
            if let Some(routers) = routers.filter(|r| !r.contains(router)) {
                routers.push(*router);
            }
        }
        let contested = wanted.into_iter().filter(|(_, routers)| routers.len() > 1);
        contested.map(|(label, routers)| (label, routers, self.meaning(label))).collect()
    }
    /// All labels with entries, and which of them are dynamic. There are none after this.
    pub fn take(&mut self) -> Vec<(u32, bool)> {
        let labels: BTreeMap<_, _> = self.given.values().map(|g| (g.label, g.is_dynamic)).collect();
        *self = Adjacencies::default();
        labels.into_iter().collect()
    }
}
