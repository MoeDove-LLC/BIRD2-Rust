//! Next hop objects of the kernel for routes with `gateway indirect` ([`crate::egress`]). Each of them
//! sends packets with one stack of labels to `lo`, where they find the label route of their egress
//! router. Routes with several next hops refer to a group of such objects.
//!
//! IPv6 cannot do without, as Linux makes a reject route of `dev lo`. For IPv4 they are quicker: the
//! kernel finds other next hops through the same interface in one chain, whatever their labels are.
//! Objects on other interfaces are never made. The kernel removes them with all of their routes when
//! the link is lost, and it walks through all routes when one of them is replaced.
//!
//! The kernel removes the routes of an object with it, so nobody may remove one too early. To count the
//! routes would cost memory for each of them. Instead, scans of the kernel tables tell which objects
//! have some: when no scan has seen an object and no request has used it since the scan before, it has
//! none.

use super::{Accepted, KernelTable};
use crate::iface::IfFlags;
use crate::Core;
use bird_lib::bits::Bmap;
use bird_sys::netlink::route::{delete_nexthop, dump_nexthops, RTPROT_BIRD};
use bird_sys::netlink::{DumpError, Event, Family, Nexthop, NexthopObject, NlError, RouteNexthop};
use hashbrown::{DefaultHashBuilder, HashSet, HashTable};
use smallvec::SmallVec;
use std::hash::BuildHasher;

/// Objects of this daemon have numbers from here. Others begin with 1, and so does the kernel when it
/// chooses the number.
const FIRST_ID: u32 = 0x4200_0000;
const MAX_OBJECTS: usize = 1 << 22;
/// Attempts to get a consistent list
const DUMP_ATTEMPTS: usize = 5;
/// The lowest label which is not reserved, to try what the kernel can do
const ANY_LABEL: u32 = 16;

/// What an object does. The interface is always `lo`.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
enum Content {
    /// Labels for routes of a family
    Stack(Family, SmallVec<[u32; 4]>),
    /// Numbers of others with their weights minus one
    Group(Box<[(u32, u8)]>),
}

struct Object {
    content: Content,
    /// Number of the scan which has seen a route with the object, or after which one was requested
    used: u32,
}
const _: () = assert!(size_of::<Option<Object>>() <= 40);

/// A kernel table whose routes may have objects
struct User {
    table: KernelTable,
    /// Numbers of the last scan and of the last one which has seen all routes, zero for none
    started: u32,
    complete: u32,
}

/// How much is known about objects in the kernel?
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
enum Knowledge {
    /// The list has to be read before the next use.
    #[default]
    None,
    /// Some request has failed. The next scan reads the list again.
    Doubtful,
    Full,
}

#[derive(Default)]
pub(super) struct Objects {
    knowledge: Knowledge,
    /// By the number above [`FIRST_ID`]
    list: Vec<Option<Object>>,
    index: HashTable<u32>,
    hasher: DefaultHashBuilder,
    /// Places in the list which can be used again
    free: Vec<u32>,
    /// Numbers above [`FIRST_ID`] which somebody else uses
    foreign: HashSet<u32>,
    /// Unknown objects in routes of ours found by complete scans
    left: HashSet<u32>,
    /// Number of the last scan of any table
    scan: u32,
    users: Vec<User>,
    /// All objects used before this scan were looked at.
    swept: u32,
}

impl Content {
    fn family(&self) -> Option<Family> {
        match self {
            Content::Stack(family, _) => Some(*family),
            Content::Group(_) => None,
        }
    }
    fn object(&self, lo: u32) -> NexthopObject {
        match self {
            Content::Stack(_, labels) => NexthopObject::Single(RouteNexthop {
                ifindex: lo,
                labels: labels.to_vec(),
                ..RouteNexthop::default()
            }),
            Content::Group(members) => NexthopObject::Group(members.to_vec()),
        }
    }
    fn members(&self) -> &[(u32, u8)] {
        match self {
            Content::Stack(..) => &[],
            Content::Group(members) => members,
        }
    }
}

impl Objects {
    fn hash(&self, c: &Content) -> u64 {
        self.hasher.hash_one(c)
    }
    fn find(&self, c: &Content) -> Option<u32> {
        let is_same = |i: &u32| self.list[*i as usize].as_ref().is_some_and(|o| o.content == *c);
        self.index.find(self.hash(c), is_same).copied()
    }
    fn get_mut(&mut self, id: u32) -> Option<&mut Object> {
        self.list.get_mut(id.wrapping_sub(FIRST_ID) as usize)?.as_mut()
    }
    /// Free place in the list
    fn new_place(&mut self) -> Option<u32> {
        if let Some(i) = self.free.pop() {
            return Some(i);
        }
        while self.list.len() < MAX_OBJECTS {
            let i = self.list.len() as u32;
            self.list.push(None);
            if !self.foreign.contains(&i) {
                return Some(i);
            }
        }
        None
    }
    fn put(&mut self, i: u32, content: Content, used: u32) {
        let hash = self.hash(&content);
        self.list[i as usize] = Some(Object { content, used });
        let (list, hasher) = (&self.list, &self.hasher);
        self.index.insert_unique(hash, i, |j| {
            list[*j as usize].as_ref().map_or(0, |o| hasher.hash_one(&o.content))
        });
    }
    /// The place cannot be used again before the caller says so.
    fn remove(&mut self, i: u32) -> Option<Object> {
        let o = self.list.get_mut(i as usize)?.take()?;
        if let Ok(entry) = self.index.find_entry(self.hasher.hash_one(&o.content), |j| *j == i) {
            entry.remove();
        }
        Some(o)
    }

    /// Take over what the kernel has. `is_ours` decides about objects which nobody knows.
    fn learn(&mut self, listed: Vec<Nexthop>, is_ours: impl Fn(&Nexthop) -> bool) {
        let old = std::mem::take(&mut self.list);
        self.index.clear();
        self.foreign.clear();
        let mut groups = vec![];
        for n in listed {
            let i = n.id.wrapping_sub(FIRST_ID);
            if i as usize >= MAX_OBJECTS {
                continue;
            }
            let content = match (&n.object, n.family) {
                (NexthopObject::Single(hop), Some(family)) => Content::Stack(family, hop.labels[..].into()),
                (NexthopObject::Group(members), _) => Content::Group(members[..].into()),
                _ => {
                    self.foreign.insert(i);
                    continue;
                }
            };
            let known = old.get(i as usize).and_then(|o| o.as_ref()).filter(|o| o.content == content);
            // A new one must not be removed before all tables have been searched for its routes.
            let used = known.map_or(self.scan, |o| o.used);
            if !content.members().is_empty() {
                groups.push((i, content, used, known.is_some() || n.protocol == RTPROT_BIRD));
            } else if known.is_some() || is_ours(&n) || self.left.contains(&i) {
                self.place_listed(i, content, used);
            } else {
                self.foreign.insert(i);
            }
        }
        for (i, content, used, is_ours) in groups {
            if is_ours && content.members().iter().all(|m| self.get_mut(m.0).is_some()) {
                self.place_listed(i, content, used);
            } else {
                self.foreign.insert(i);
            }
        }
        self.left.clear();
        self.find_free();
        self.knowledge = Knowledge::Full;
    }
    fn place_listed(&mut self, i: u32, content: Content, used: u32) {
        let end = self.list.len().max(i as usize + 1);
        self.list.resize_with(end, || None);
        // The second one of two equal ones is just waiting for its end.
        self.put(i, content, used);
    }
    fn find_free(&mut self) {
        let is_free = |i: &u32| self.list[*i as usize].is_none() && !self.foreign.contains(i);
        self.free = (0..self.list.len() as u32).rev().filter(is_free).collect();
    }

    /// Objects without routes, groups before their members
    fn unused(&mut self) -> Vec<u32> {
        // A table which was never searched may have routes with any of them.
        let oldest = self.users.iter().map(|u| u.complete).min().unwrap_or(0);
        if oldest <= self.swept || self.list.is_empty() {
            return vec![];
        }
        self.swept = oldest;
        let of = |i: usize, o: &Option<Object>| {
            o.as_ref().filter(|o| o.used < oldest).map(|o| (i as u32, o.content.members().is_empty()))
        };
        let unused = self.list.iter().enumerate().filter_map(|(i, o)| of(i, o));
        let (stacks, mut unused): (Vec<_>, Vec<_>) = unused.partition(|(_, is_stack)| *is_stack);
        let is_used = |o: &&Object| o.used >= oldest;
        let members = self.list.iter().flatten().filter(is_used).flat_map(|o| o.content.members());
        let needed: HashSet<u32> = members.map(|m| m.0 - FIRST_ID).collect();
        unused.extend(stacks.into_iter().filter(|(i, _)| !needed.contains(i)));
        unused.into_iter().map(|(i, _)| i).collect()
    }
    fn all(&self) -> Vec<u32> {
        (0..self.list.len() as u32).filter(|i| self.list[*i as usize].is_some()).collect()
    }
    /// After many removals, return the memory.
    fn shrink(&mut self) {
        let is_unused = |o: &Option<Object>| o.is_none();
        let end = self.list.iter().rposition(|o| !is_unused(o)).map_or(0, |i| i + 1);
        if crate::is_sparse(end, self.list.capacity()) {
            self.list.truncate(end);
            self.list.shrink_to_fit();
            self.find_free();
        }
        if crate::is_sparse(self.index.len(), self.index.capacity()) {
            let (list, hasher) = (&self.list, &self.hasher);
            let hash = |j: &u32| list[*j as usize].as_ref().map_or(0, |o| hasher.hash_one(&o.content));
            self.index.shrink_to_fit(hash);
        }
    }

    /// Something was changed in the kernel which was not done by a request of ours.
    pub(super) fn note(&mut self, e: &Event) {
        let is_concerned = match e {
            Event::Nexthop { id, .. } => (id.wrapping_sub(FIRST_ID) as usize) < MAX_OBJECTS,
            // The kernel removes all objects of the interface, and does not tell it.
            Event::Link { link, .. } => {
                link.flags & libc::IFF_LOOPBACK as u32 != 0 && link.flags & libc::IFF_UP as u32 == 0
            }
            _ => false,
        };
        if is_concerned {
            self.forget();
        }
    }
    pub(super) fn forget(&mut self) {
        self.knowledge = Knowledge::None;
    }
    /// The kernel has not created an object, perhaps as somebody else has just taken its number.
    pub(super) fn refused(&mut self, id: u32) {
        self.remove(id.wrapping_sub(FIRST_ID));
        if self.knowledge == Knowledge::Full {
            self.knowledge = Knowledge::Doubtful;
        }
    }
}

impl Core {
    /// Can the kernel do what is needed? It needs a module for labels in IP routes.
    pub fn krt_try_objects(&mut self) -> Result<(), NlError> {
        let lo = self.krt_loopback().ok_or(NlError::new(libc::ENODEV))?;
        self.krt_read_objects()?;
        let place = self.krt.objects.new_place().ok_or(NlError::new(libc::ENOSPC))?;
        let content = Content::Stack(Family::Ip4, [ANY_LABEL].into_iter().collect());
        let id = FIRST_ID + place;
        self.krt_try_request(nexthop(id, &content, lo).create_request())?;
        self.krt_request_later(delete_nexthop(id), None, true);
        self.krt.objects.free.push(place);
        // Labels which are ours are not known before the first use.
        self.krt.objects.knowledge = Knowledge::None;
        Ok(())
    }
    fn krt_loopback(&self) -> Option<u32> {
        Some(self.if_find_by_name("lo").filter(|i| i.has(IfFlags::LOOPBACK))?.index.get())
    }

    /// The object for next hops of a route which all lead to `lo` with labels. It is requested when
    /// there is none.
    pub fn krt_object(&mut self, family: Family, hops: &[RouteNexthop]) -> Option<u32> {
        let lo = hops.first()?.ifindex;
        if self.krt.objects.knowledge == Knowledge::None {
            self.krt_read_objects().ok()?;
        }
        let mut stack =
            |h: &RouteNexthop| self.krt_make_object(Content::Stack(family, h.labels[..].into()), lo);
        if let [h] = hops {
            return stack(h);
        }
        let members = hops.iter().map(|h| Some((stack(h)?, h.weight)));
        let members = members.collect::<Option<Box<[_]>>>()?;
        self.krt_make_object(Content::Group(members), lo)
    }
    /// The same when it is there already
    pub fn krt_find_object(&self, family: Family, hops: &[RouteNexthop]) -> Option<u32> {
        let o = &self.krt.objects;
        let find = |c: Content| o.find(&c).map(|i| FIRST_ID + i);
        let stack = |h: &RouteNexthop| find(Content::Stack(family, h.labels[..].into()));
        if let [h] = hops {
            return stack(h);
        }
        let members = hops.iter().map(|h| Some((stack(h)?, h.weight)));
        find(Content::Group(members.collect::<Option<Box<[_]>>>()?))
    }
    fn krt_make_object(&mut self, content: Content, lo: u32) -> Option<u32> {
        let o = &mut self.krt.objects;
        let now = o.scan;
        if let Some(i) = o.find(&content) {
            let id = FIRST_ID + i;
            o.get_mut(id)?.used = now;
            return Some(id);
        }
        let place = o.new_place()?;
        let id = FIRST_ID + place;
        let request = nexthop(id, &content, lo).create_request();
        o.put(place, content, now);
        self.krt_request_later(request, Some(Accepted::Object(id)), false);
        Some(id)
    }

    /// Read the list of the kernel.
    fn krt_read_objects(&mut self) -> Result<(), NlError> {
        let mut listed = vec![];
        for attempt in 1..=DUMP_ATTEMPTS {
            listed.clear();
            let result = self.krt_try_dump(dump_nexthops(), |_, m| {
                listed.extend(Nexthop::parse(m.data)?);
                Ok(())
            });
            match result {
                Ok(()) => break,
                Err(DumpError::Interrupted) if attempt < DUMP_ATTEMPTS => {}
                Err(DumpError::Interrupted) => return Err(NlError::new(libc::EINTR)),
                Err(DumpError::Failed(e)) => return Err(e),
            }
        }
        let lo = self.krt_loopback();
        let mut objects = std::mem::take(&mut self.krt.objects);
        objects.learn(listed, |n| {
            // Another daemon in the same network namespace has other labels.
            let is_ours = |h: &RouteNexthop| {
                Some(h.ifindex) == lo
                    && h.gw.is_zero()
                    && h.labels.first().is_some_and(|l| self.egress_may_have(*l))
            };
            n.protocol == RTPROT_BIRD && matches!(&n.object, NexthopObject::Single(h) if is_ours(h))
        });
        self.krt.objects = objects;
        Ok(())
    }

    /// Somebody else has removed objects, or `lo` was down. All scans have to look at the routes.
    pub fn krt_objects_are_lost(&self) -> bool {
        let o = &self.krt.objects;
        o.knowledge == Knowledge::None && !o.list.is_empty()
    }
    /// Protocol `kernel` begins to look after a table.
    pub fn krt_objects_join(&mut self, table: KernelTable) {
        let users = &mut self.krt.objects.users;
        users.retain(|u| u.table != table);
        users.push(User { table, started: 0, complete: 0 });
    }
    /// It does not do so any more. When its routes stay in the kernel, those objects stay which the last scan of
    /// the table has seen, until another one looks after it. Otherwise the last one removes all objects.
    pub fn krt_objects_leave(&mut self, table: KernelTable, has_removed_routes: bool) {
        if !has_removed_routes {
            return;
        }
        let o = &mut self.krt.objects;
        o.users.retain(|u| u.table != table);
        if o.users.is_empty() {
            let all = o.all();
            self.krt_remove_objects(all);
        }
    }
    /// All routes of the table will be looked at.
    pub fn krt_objects_scan(&mut self, table: KernelTable) {
        let o = &self.krt.objects;
        let is_wanted = !o.list.is_empty() || !o.left.is_empty() || self.egress_is_used();
        if o.knowledge != Knowledge::Full && is_wanted {
            // Without the list, routes with objects are refused and tried again.
            let _ = self.krt_read_objects();
        }
        let o = &mut self.krt.objects;
        o.scan += 1;
        o.users.iter_mut().filter(|u| u.table == table).for_each(|u| u.started = o.scan);
    }
    /// Even a partial scan can protect a known object. Keep possible claims
    /// on unknown objects with the other changes of this scan.
    pub fn krt_object_seen(&mut self, id: u32, is_ours: bool, unknown: &mut Bmap) {
        let o = &mut self.krt.objects;
        let (i, now) = (id.wrapping_sub(FIRST_ID), o.scan);
        if let Some(o) = o.get_mut(id) {
            o.used = now;
        } else if is_ours && (i as usize) < MAX_OBJECTS {
            unknown.set(i);
        }
    }
    /// Only a complete route dump identifies objects left by a previous daemon.
    pub fn krt_finish_route_scan(
        &mut self,
        unknown: Bmap,
        result: Result<(), DumpError>,
    ) -> Result<(), DumpError> {
        result?;
        let o = &mut self.krt.objects;
        for i in unknown.iter() {
            o.left.insert(i);
            o.foreign.remove(&i);
            o.knowledge = Knowledge::Doubtful;
        }
        Ok(())
    }
    /// The scan has seen all routes. Remove objects which have none.
    pub fn krt_objects_scanned(&mut self, table: KernelTable) {
        let o = &mut self.krt.objects;
        o.users.iter_mut().filter(|u| u.table == table).for_each(|u| u.complete = u.started);
        let unused = o.unused();
        self.krt_remove_objects(unused);
    }
    fn krt_remove_objects(&mut self, list: Vec<u32>) {
        if list.is_empty() {
            return;
        }
        for i in list {
            self.krt.objects.remove(i);
            // Requests are done in this order, so the number can be used again.
            self.krt.objects.free.push(i);
            self.krt_request_later(delete_nexthop(FIRST_ID + i), None, true);
        }
        self.krt.objects.shrink();
    }
}

fn nexthop(id: u32, content: &Content, lo: u32) -> Nexthop {
    Nexthop { id, family: content.family(), protocol: RTPROT_BIRD, object: content.object(lo) }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TABLES: [KernelTable; 2] = [(Family::Ip4, 254), (Family::Ip6, 254)];

    fn hop(labels: &[u32]) -> RouteNexthop {
        RouteNexthop { ifindex: 1, labels: labels.to_vec(), ..RouteNexthop::default() }
    }
    /// Without sockets, the requests themselves go nowhere.
    fn core() -> Core {
        let mut core = Core::new(vec![]);
        core.krt.objects.knowledge = Knowledge::Full;
        TABLES.iter().for_each(|t| core.krt_objects_join(*t));
        core
    }
    /// Requests which wait, without their results
    fn requests(core: &mut Core) -> usize {
        let count = core.krt.queued.len();
        core.krt.queued.clear();
        core.krt.batch = Default::default();
        count
    }
    fn dump(core: &mut Core, seen: impl IntoIterator<Item = (u32, bool)>, result: Result<(), DumpError>) {
        let mut unknown = Bmap::new();
        for (id, ours) in seen {
            core.krt_object_seen(id, ours, &mut unknown);
        }
        assert_eq!(core.krt_finish_route_scan(unknown, result.clone()), result);
    }
    fn scan(core: &mut Core, table: KernelTable, seen: &[u32]) {
        core.krt_objects_scan(table);
        dump(core, seen.iter().map(|&id| (id, true)), Ok(()));
        core.krt_objects_scanned(table);
    }

    fn listed(id: u32) -> Nexthop {
        Nexthop {
            id,
            family: Some(Family::Ip4),
            protocol: libc::RTPROT_STATIC,
            object: NexthopObject::Single(hop(&[])),
        }
    }

    #[test]
    fn incomplete_scan_cannot_claim_objects() {
        let table = TABLES[0];
        let failed = DumpError::Failed(NlError::new(libc::EIO));
        for (error, retry) in [(DumpError::Interrupted, Ok(())), (failed, Err(DumpError::Interrupted))] {
            let mut core = Core::new(vec![]);
            core.krt_objects_join(table);
            core.krt_objects_scan(table);
            dump(&mut core, [(FIRST_ID, true)], Err(error));
            // The route dump failed. The next object dump succeeded.
            core.krt.objects.learn(vec![listed(FIRST_ID)], |_| false);
            core.krt_objects_scan(table);
            dump(&mut core, [], retry.clone());
            if retry.is_ok() {
                core.krt_objects_scanned(table);
            } else {
                // The last user leaves after a second failed dump.
                core.krt_objects_leave(table, true);
            }
            assert_eq!(requests(&mut core), 0);
            assert!(core.krt.objects.foreign.contains(&0));
        }
    }

    #[test]
    fn object_claims_are_per_scan() {
        let (a, b) = (TABLES[0], (Family::Ip4, 253));
        let mut core = Core::new(vec![]);
        let list = || vec![listed(FIRST_ID), listed(FIRST_ID + 1), listed(FIRST_ID + 2)];
        core.krt.objects.learn(list(), |_| false);
        for table in [a, b] {
            core.krt_objects_join(table);
            core.krt_objects_scan(table);
        }
        dump(&mut core, [(FIRST_ID, true), (FIRST_ID + 1, true), (FIRST_ID + 2, false)], Ok(()));
        core.krt_objects_scanned(a);
        core.krt_objects_scanned(b);
        // Neither a failed object dump (no socket) nor a partial route
        // dump may replace either table's earlier claims.
        core.krt_objects_scan(a);
        dump(&mut core, [(FIRST_ID + 2, true)], Err(DumpError::Interrupted));
        core.krt.objects.learn(list(), |_| false);
        assert_eq!(core.krt.objects.all(), [0, 1]);
        scan(&mut core, a, &[]);
        // Even a partial scan of B protects a known object in somebody else's route.
        core.krt_objects_scan(b);
        dump(&mut core, [(FIRST_ID, false)], Err(DumpError::Interrupted));
        scan(&mut core, b, &[]);
        assert_eq!(core.krt.objects.all(), [0]);
        assert_eq!(requests(&mut core), 1);
        scan(&mut core, a, &[]);
        assert_eq!(requests(&mut core), 1);
    }

    #[test]
    fn one_object_for_each_stack() {
        let mut core = core();
        let a = core.krt_object(Family::Ip4, &[hop(&[100])]).unwrap();
        assert_eq!((a, requests(&mut core)), (FIRST_ID, 1));
        assert_eq!(core.krt_object(Family::Ip4, &[hop(&[100])]), Some(a));
        assert_eq!(requests(&mut core), 0);
        // Routes of the other family cannot use it.
        let b = core.krt_object(Family::Ip6, &[hop(&[100])]).unwrap();
        assert!(b != a && core.krt_find_object(Family::Ip6, &[hop(&[100])]) == Some(b));
        assert_eq!(requests(&mut core), 1);
        // A group is made after its members.
        let hops = [hop(&[100]), RouteNexthop { weight: 3, ..hop(&[100, 7]) }];
        assert_eq!(core.krt_find_object(Family::Ip4, &hops), None);
        let g = core.krt_object(Family::Ip4, &hops).unwrap();
        assert_eq!((g, requests(&mut core)), (FIRST_ID + 3, 2));
        assert_eq!(core.krt_find_object(Family::Ip4, &hops), Some(g));
        let other = [hops[0].clone(), RouteNexthop { weight: 2, ..hops[1].clone() }];
        assert_eq!(core.krt_find_object(Family::Ip4, &other), None);
        assert_eq!(core.krt_find_object(Family::Ip4, &hops[1..]), Some(FIRST_ID + 2));
    }

    #[test]
    fn objects_without_routes_are_removed() {
        let mut core = core();
        let find = |core: &Core, labels: &[u32]| core.krt_find_object(Family::Ip4, &[hop(labels)]).is_some();
        let a = core.krt_object(Family::Ip4, &[hop(&[100])]).unwrap();
        let g = core.krt_object(Family::Ip4, &[hop(&[101]), hop(&[102])]).unwrap();
        requests(&mut core);
        // The other table may have routes with it.
        for _ in 0..3 {
            scan(&mut core, TABLES[0], &[]);
        }
        assert_eq!((requests(&mut core), find(&core, &[100])), (0, true));
        scan(&mut core, TABLES[1], &[g]);
        assert_eq!((requests(&mut core), find(&core, &[100])), (1, false));
        // A group needs its members, which no route has.
        scan(&mut core, TABLES[0], &[]);
        assert_eq!(requests(&mut core), 0);
        assert!(find(&core, &[101]) && find(&core, &[102]));
        // Requested after the scan, with a number which was used before
        assert_eq!(core.krt_object(Family::Ip4, &[hop(&[103])]), Some(a));
        requests(&mut core);
        scan(&mut core, TABLES[1], &[]);
        assert_eq!(requests(&mut core), 3, "the group and its members");
        assert!(find(&core, &[103]) && !find(&core, &[101]));
        scan(&mut core, TABLES[0], &[a]);
        // A request after the last scans says that there is a route again, although no scan has seen it.
        scan(&mut core, TABLES[1], &[]);
        assert_eq!(core.krt_object(Family::Ip4, &[hop(&[103])]), Some(a));
        scan(&mut core, TABLES[0], &[]);
        assert_eq!((requests(&mut core), find(&core, &[103])), (0, true));
        scan(&mut core, TABLES[0], &[a]);

        // An interrupted scan says nothing.
        for _ in 0..3 {
            core.krt_objects_scan(TABLES[1]);
            scan(&mut core, TABLES[0], &[]);
        }
        assert_eq!((requests(&mut core), find(&core, &[103])), (0, true));

        // The end of a protocol which leaves its routes, and of one which removes them
        scan(&mut core, TABLES[1], &[a]);
        core.krt_objects_leave(TABLES[1], false);
        for _ in 0..3 {
            scan(&mut core, TABLES[0], &[]);
        }
        core.krt_objects_leave(TABLES[0], true);
        assert_eq!((requests(&mut core), find(&core, &[103])), (0, true));
        core.krt_objects_join(TABLES[1]);
        core.krt_objects_leave(TABLES[1], true);
        assert_eq!((requests(&mut core), find(&core, &[103])), (1, false));
    }

    /// The list of the kernel has objects of others and of a previous daemon.
    #[test]
    fn list_of_the_kernel() {
        let mut core = core();
        let single = |id, protocol, labels: &[u32]| Nexthop {
            id,
            family: Some(Family::Ip4),
            protocol,
            object: NexthopObject::Single(hop(labels)),
        };
        let group = |id, members: &[u32]| {
            let members = members.iter().map(|m| (*m, 0)).collect();
            Nexthop { id, family: None, protocol: RTPROT_BIRD, object: NexthopObject::Group(members) }
        };
        let first = FIRST_ID;
        let listed = vec![
            single(1, 4, &[100]),
            single(first, 4, &[100]),
            single(first + 2, RTPROT_BIRD, &[100, 1]),
            single(first + 4, RTPROT_BIRD, &[5000]),
            group(first + 5, &[first + 2, first + 2]),
            group(first + 6, &[first, first + 2]),
            Nexthop { object: NexthopObject::Blackhole, ..single(first + 1, RTPROT_BIRD, &[]) },
        ];
        core.krt.objects.learn(listed.clone(), |n| n.protocol == RTPROT_BIRD && n.id != first + 4);
        let find = |core: &Core, labels: &[u32]| core.krt_find_object(Family::Ip4, &[hop(labels)]);
        assert_eq!((find(&core, &[100]), find(&core, &[100, 1])), (None, Some(first + 2)));
        assert_eq!(core.krt_find_object(Family::Ip4, &[hop(&[100, 1]), hop(&[100, 1])]), Some(first + 5));
        // Numbers of others are left out.
        assert_eq!(core.krt_object(Family::Ip4, &[hop(&[100])]), Some(first + 3));
        assert_eq!(core.krt_object(Family::Ip4, &[hop(&[101])]), Some(first + 7));
        requests(&mut core);

        // A route of ours has the unknown one, so it is from a previous daemon, and is removed when the
        // route has got another one.
        scan(&mut core, TABLES[1], &[first + 4]);
        assert_eq!(core.krt.objects.knowledge, Knowledge::Doubtful);
        core.krt.objects.learn(listed, |_| false);
        assert_eq!(find(&core, &[5000]), Some(first + 4));
        assert_eq!(find(&core, &[101]), None, "somebody has removed it");
        scan(&mut core, TABLES[0], &[]);
        // Both tables were searched for the objects which are known since the beginning.
        assert_eq!((requests(&mut core), find(&core, &[5000])), (2, Some(first + 4)));
        scan(&mut core, TABLES[1], &[]);
        assert_eq!((requests(&mut core), find(&core, &[5000])), (1, None));
    }

    #[test]
    fn refused_objects() {
        let mut core = core();
        let id = core.krt_object(Family::Ip6, &[hop(&[100])]).unwrap();
        core.krt.objects.refused(id);
        assert_eq!(core.krt.objects.knowledge, Knowledge::Doubtful);
        assert_ne!(core.krt_object(Family::Ip6, &[hop(&[100])]), Some(id), "somebody may have this number");
        for (id, is_ours) in [(FIRST_ID - 1, false), (FIRST_ID + 9, true)] {
            core.krt.objects.knowledge = Knowledge::Full;
            core.krt.objects.note(&Event::Nexthop { id, obj: None });
            assert_eq!(core.krt.objects.knowledge == Knowledge::None, is_ours);
        }
    }

    /// Many stacks take little memory, which is returned.
    #[test]
    fn many_objects() {
        let mut core = core();
        const COUNT: u32 = 50_000;
        for i in 0..COUNT {
            assert_eq!(core.krt_object(Family::Ip4, &[hop(&[100, i])]), Some(FIRST_ID + i));
            assert_eq!(requests(&mut core), 1);
        }
        core.krt.objects.refused(FIRST_ID);
        scan(&mut core, TABLES[1], &[]);
        scan(&mut core, TABLES[0], &[FIRST_ID + 5]);
        scan(&mut core, TABLES[1], &[]);
        let o = &core.krt.objects;
        assert_eq!((o.list.iter().flatten().count(), o.index.len()), (1, 1));
        assert!(o.list.capacity() < 5000 && o.index.capacity() < 5000);
        assert_eq!(core.krt_find_object(Family::Ip4, &[hop(&[100, 5])]), Some(FIRST_ID + 5));
    }
}
