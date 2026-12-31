//! The whole of segment routing on one router. `forwarding` makes entries and paths from SIDs and routes, and
//! `view` answers questions of commands.

mod forwarding;
mod view;

use crate::adjacencies::Adjacencies;
use crate::blocks::OwnBlocks;
use crate::conflicts::PrefixFec;
use crate::database::{ClassRoute, Database, Neighbor};
use crate::options::*;
use crate::sids::{candidates, may_differ};
use bird_core::lib::{Btime, IpAddr, NetAddr};
use bird_core::linkstate::{LsKey, LsNode, LsPrefix};
use hashbrown::HashMap;
use std::collections::{BTreeMap, VecDeque};
use std::rc::Rc;

pub use view::*;

pub struct Speaker {
    options: Options,
    blocks: OwnBlocks,
    /// By router IDs. Our own one is made of the options.
    records: BTreeMap<u32, Rc<LsNode>>,
    db: Database,
    adjacencies: Adjacencies,
    /// Classes by our labels which have an entry.
    owners: HashMap<u32, u32>,
    /// Routers behind gateways may be others, or have other blocks.
    routers_changed: bool,
    /// Which of our networks exist may have changed.
    is_record_due: bool,
    is_announcement_due: bool,
    announced: Option<Announcement>,
    /// Labels whose entries are removed when everything else is done, and those which are given back then.
    gone: Vec<u32>,
    free: Vec<u32>,
    /// For the log
    unused: Option<Report>,
    lacks_labels: bool,
    actions: VecDeque<Action>,
    is_down: bool,
}

/// Is everything the same in two records of a router which [`Neighbor`] takes from them?
fn is_same_neighbor(old: Option<&LsNode>, new: Option<&LsNode>) -> bool {
    match (old, new) {
        (Some(old), Some(new)) => old.reachable == new.reachable && old.sr == new.sr,
        _ => false,
    }
}

impl Speaker {
    pub fn new(now: Btime, options: Options) -> Speaker {
        let mut blocks = OwnBlocks::default();
        blocks.follow(now, options.label_rest, &options.global, &options.local);
        Speaker {
            options,
            blocks,
            records: BTreeMap::new(),
            db: Database::default(),
            adjacencies: Adjacencies::default(),
            owners: HashMap::new(),
            routers_changed: false,
            is_record_due: true,
            is_announcement_due: false,
            announced: None,
            gone: vec![],
            free: vec![],
            unused: None,
            lacks_labels: false,
            actions: VecDeque::new(),
            is_down: false,
        }
    }

    /// Apply other options. `false` when that is not possible in a running instance, and nothing has changed
    /// then.
    pub fn reconfigure(&mut self, now: Btime, options: Options) -> bool {
        if options.router_id != self.options.router_id {
            return false;
        }
        if options.global != self.options.global {
            self.db.mark_all();
        }
        self.options = options;
        self.is_record_due = true;
        self.follow_blocks(now);
        true
    }
    fn follow_blocks(&mut self, now: Btime) {
        let Options { label_rest, global, local, .. } = &self.options;
        if !self.blocks.follow(now, *label_rest, global, local) {
            return;
        }
        if self.blocks.global != *global {
            self.actions.push_back(Action::Report(Report::NewBlock { rest: *label_rest }));
        }
        self.db.mark_all();
        self.is_announcement_due = true;
        self.adjacencies.set_due();
    }

    /// The record of a router in the database of link states, `None` when it is gone. Those of networks are
    /// ignored. So is our own one: what we say ourselves is known before the IGP has announced it.
    pub fn set_record(&mut self, key: LsKey, record: Option<&Rc<LsNode>>) {
        match key {
            LsKey::Router(id) if id != self.options.router_id => self.replace_record(id, record.cloned()),
            _ => {}
        }
    }
    fn replace_record(&mut self, id: u32, new: Option<Rc<LsNode>>) {
        let old = match &new {
            Some(record) => self.records.insert(id, record.clone()),
            None => self.records.remove(&id),
        };
        let (old, new) = (old.as_deref(), new.as_deref());
        if may_differ(old, new) {
            self.db.replace_candidates(&candidates(old), &candidates(new));
        }
        self.routers_changed |= !is_same_neighbor(old, new) && self.db.has_router(id);
    }
    /// Router ID of the neighbor of the IGP with this address on an interface, `None` when it is lost.
    pub fn set_neighbor(&mut self, iface: u32, address: IpAddr, router: Option<u32>) {
        let is_changed = self.adjacencies.set_neighbor(NextHop { iface, address }, router);
        self.routers_changed |= is_changed;
    }
    /// Default options are those of an interface which is not configured.
    pub fn set_interface(&mut self, iface: u32, options: InterfaceOptions) {
        self.adjacencies.set_interface(iface, options);
    }
    /// The route of the IGP for a network, `None` when there is none.
    pub fn set_route(&mut self, net: &NetAddr, route: Option<&Route>) {
        self.is_record_due |= self.db.set_route(PrefixFec::new(net, 0), route);
    }
    /// Answers of [`Outside::ldp_label`] for this network have changed.
    pub fn label_changed(&mut self, net: &NetAddr) {
        if let Some(c) = self.db.find(&PrefixFec::new(net, 0)) {
            self.db.mark(c);
        }
    }

    /// Tell the outside once more about all entries and paths, as after a change of its filters.
    pub fn repeat(&mut self) {
        self.db.repeat();
        self.adjacencies.repeat();
    }
    /// Others than those of [`Outside::new_label`] are wanted for adjacencies now, except for the given ones.
    pub fn replace_labels(&mut self, is_kept: impl Fn(u32) -> bool) {
        self.adjacencies.replace_labels(is_kept);
    }

    /// When to call [`Self::timeout`] at the latest.
    pub fn next_time(&self) -> Btime {
        self.blocks.next_time().min(self.adjacencies.next_time())
    }
    /// Do what is due.
    pub fn timeout(&mut self, now: Btime) {
        if self.blocks.next_time() <= now {
            self.follow_blocks(now);
        }
        if self.adjacencies.next_time() <= now {
            self.adjacencies.set_due();
        }
    }

    /// The next thing to be done outside. This is called after every event until there is nothing left.
    pub fn next_action(&mut self, now: Btime, outside: &mut dyn Outside) -> Option<Action> {
        loop {
            if let Some(a) = self.actions.pop_front() {
                return Some(a);
            }
            if self.is_down {
                return self.last_action();
            }
            if std::mem::take(&mut self.is_record_due) {
                let key = LsKey::Router(self.options.router_id);
                let record = LsNode { prefixes: self.own_prefixes(), ..LsNode::new(key) };
                self.replace_record(self.options.router_id, Some(Rc::new(record)));
                self.is_announcement_due = true;
            }
            self.resolve_gateways();
            if let Some(c) = self.db.next_changed() {
                self.update_class(c, outside);
                continue;
            }
            self.db.drop_unused_gateways();
            self.update_adjacencies(now, outside);
            self.announce();
            if self.actions.is_empty() {
                return self.last_action();
            }
        }
    }
    /// What others hear of us: only networks which are on this router.
    fn own_prefixes(&self) -> Vec<LsPrefix> {
        let prefixes = self.options.prefixes.iter().filter(|p| self.is_ours(&p.net));
        prefixes.map(OwnPrefix::announced).collect()
    }
    fn is_ours(&self, net: &NetAddr) -> bool {
        let class = self.db.find_class(&PrefixFec::new(net, 0));
        class.is_some_and(|class| class.route == ClassRoute::Local)
    }
    fn resolve_gateways(&mut self) {
        let new = std::mem::take(&mut self.db.new_gateways);
        let Speaker { records, adjacencies, db, .. } = self;
        // Several gateways may be the same router.
        let mut known = HashMap::<u32, Rc<Neighbor>>::new();
        let router = |at| {
            let id = adjacencies.router(at)?;
            let new = || Rc::new(Neighbor::new(id, records.get(&id).map(|r| &**r)));
            Some(known.entry(id).or_insert_with(new).clone())
        };
        if std::mem::take(&mut self.routers_changed) {
            db.resolve(db.all_gateways(), router);
        } else if !new.is_empty() {
            db.resolve(new.into_iter(), router);
        }
    }

    fn update_adjacencies(&mut self, now: Btime, outside: &mut dyn Outside) {
        let changes = self.adjacencies.update(now, self.options.label_rest, &self.blocks.local, outside);
        let Some(changes) = changes else { return };
        let entries = changes.entries.into_iter();
        self.actions.extend(entries.map(|(label, entry)| Action::Entry { label, entry: Some(entry) }));
        self.gone.extend(changes.gone);
        self.free.extend(changes.free);
        self.lacks_labels |= changes.lacks_labels;
        self.is_announcement_due = true;
    }
    fn announce(&mut self) {
        if !std::mem::take(&mut self.is_announcement_due) {
            return;
        }
        let new = Some(self.announcement());
        if new != self.announced {
            self.announced = new.clone();
            self.actions.push_back(Action::Announce(new));
        }
    }
    /// What comes when everything new is there: old entries are removed, then their labels are free.
    fn last_action(&mut self) -> Option<Action> {
        while let Some(label) = self.gone.pop() {
            // It may have got another meaning in the meantime.
            if self.label(label).is_none() {
                return Some(Action::Entry { label, entry: None });
            }
        }
        if let Some(label) = self.free.pop() {
            return Some(Action::FreeLabel { label, rest: self.options.label_rest });
        }
        if let Some(report) = self.unused.take() {
            return Some(Action::Report(report));
        }
        std::mem::take(&mut self.lacks_labels).then_some(Action::Report(Report::NoLabels))
    }
    /// What others should hear of us now.
    pub(crate) fn announcement(&self) -> Announcement {
        Announcement {
            caps: self.options.caps(self.blocks.global.clone(), self.blocks.local.clone()),
            prefixes: self.own_prefixes(),
            adjacencies: self.adjacencies.iter().filter_map(|(at, _, sid)| Some((at, sid?))).collect(),
        }
    }

    /// Is nothing left of networks and neighbors which are gone?
    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.db.is_empty() && self.owners.is_empty() && self.adjacencies.iter().next().is_none()
    }

    /// Withdraw everything. The remaining actions follow, and there is no other event after this.
    pub fn shutdown(&mut self) {
        let mut put = |a| self.actions.push_back(a);
        if self.announced.is_some() {
            put(Action::Announce(None));
        }
        for (_, class) in self.db.iter().filter(|(_, class)| class.path.is_some()) {
            put(Action::Path { net: class.fec.net(), metric: 0, label: None, hops: vec![] });
        }
        self.gone.extend(self.owners.drain().map(|(label, _)| label));
        for (label, is_dynamic) in self.adjacencies.take() {
            self.gone.push(label);
            self.free.extend(is_dynamic.then_some(label));
        }
        self.is_down = true;
    }
}
