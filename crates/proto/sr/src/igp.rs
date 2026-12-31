//! What the IGP knows about others, and what it shall say about us.

use crate::options::{Announcement, InterfaceOptions};
use crate::proto::{Sr, OWN_SIDS_CHECK};
use crate::sids::Unused;
use bird_core::linkstate::{LsArea, LsChanges, LsKey, LsTopology};
use bird_core::prelude::*;
use std::collections::BTreeMap;

/// An interface from which packets with labels are accepted.
pub(crate) struct Link {
    pub iface: Rc<Iface>,
    /// When this ends, as there is no neighbor any more.
    pub until: Option<Btime>,
}

impl Sr {
    pub(crate) fn igp_name(&self) -> &Rc<str> {
        &self.conf().igp.get().name
    }
    /// The area of the IGP, while it runs.
    pub(crate) fn area<'a>(&'a self, core: &'a Core) -> Option<(LsArea, &'a LsTopology)> {
        core.ls_areas_of(self.igp_name()).next()
    }

    pub(crate) fn subscribe(&mut self, core: &mut Core) {
        let (id, igp) = (self.id, self.igp_name().clone());
        let hook = move |core: &mut Core, c: &LsChanges| {
            core.with_proto(id, |p: &mut Sr, core| p.link_states_changed(core, c));
        };
        core.ls_subscribe(id, &igp, Rc::new(hook));
    }
    fn link_states_changed(&mut self, core: &mut Core, c: &LsChanges) {
        let igp = self.igp_name().clone();
        for key in &c.nodes {
            // While the configuration of the IGP changes, there may be two areas or none.
            let record = core.ls_areas_of(&igp).find_map(|(_, a)| a.node(*key));
            self.speaker.set_record(*key, record);
        }
        if c.neighbors {
            self.update_neighbors(core);
        }
        if !c.nodes.is_empty() {
            self.records_due = None;
        }
        self.wake(core);
    }
    fn update_neighbors(&mut self, core: &mut Core) {
        let mut present = BTreeMap::new();
        let mut ifaces = BTreeMap::new();
        for (iface, address, router) in core.ls_areas_of(self.igp_name()).flat_map(|(_, a)| a.neighbors()) {
            let index = iface.index.get();
            present.insert((index, address), router);
            ifaces.insert(index, iface.clone());
        }
        let old = std::mem::replace(&mut self.neighbors, present);
        for (at, router) in &self.neighbors {
            if old.get(at) != Some(router) {
                self.speaker.set_neighbor(at.0, at.1, Some(*router));
            }
        }
        for at in old.keys().filter(|at| !self.neighbors.contains_key(at)) {
            self.speaker.set_neighbor(at.0, at.1, None);
        }
        self.update_links(core, ifaces);
    }
    /// Labels are accepted from routers of the IGP only (RFC 8402 8.1). When one is lost, it may still send some
    /// until it has heard of the failure, too.
    fn update_links(&mut self, core: &mut Core, mut present: BTreeMap<u32, Rc<Iface>>) {
        let until = core.now() + self.speaker.options().label_rest;
        for (index, link) in &mut self.links {
            match present.remove(index) {
                Some(iface) if Rc::ptr_eq(&iface, &link.iface) => link.until = None,
                // Another interface has the number of an old one.
                Some(iface) => {
                    core.mpls_use_iface(self.id, &link.iface, false);
                    core.mpls_use_iface(self.id, &iface, true);
                    *link = Link { iface, until: None };
                }
                None => _ = link.until.get_or_insert(until),
            }
        }
        for (index, iface) in present {
            core.mpls_use_iface(self.id, &iface, true);
            self.links.insert(index, Link { iface, until: None });
        }
    }
    pub(crate) fn drop_old_links(&mut self, core: &mut Core) {
        let (id, now) = (self.id, core.now());
        self.links.retain(|_, l| {
            let is_old = l.until.is_some_and(|t| t <= now);
            if is_old {
                core.mpls_use_iface(id, &l.iface, false);
            }
            !is_old
        });
    }

    /// Options of interfaces as they are now.
    pub(crate) fn update_iface_options(&mut self, core: &Core) {
        let old = std::mem::take(&mut self.labelled_ifaces);
        for i in &core.ifaces.list {
            let options = iface_patt_find(&self.cf.spec::<crate::config::SrConfig>().ifaces, i, None);
            let adjacency_label = options.and_then(|o| o.adjacency_label);
            let index = i.index.get();
            if adjacency_label.is_some() && !i.has(IfFlags::SHUTDOWN) {
                self.speaker.set_interface(index, InterfaceOptions { adjacency_label });
                self.labelled_ifaces.insert(index);
            }
        }
        for index in old.difference(&self.labelled_ifaces) {
            self.speaker.set_interface(*index, InterfaceOptions::default());
        }
    }

    /// Neighbors may use our labels from now on, so all entries have to be in the kernel.
    pub(crate) fn announce(&mut self, core: &mut Core, mut a: Option<Announcement>) {
        self.tables.finish(core);
        if let Some(a) = a.as_mut().filter(|_| self.recovery.is_some()) {
            // The IGP has no routes to our networks yet, but the kernel still has the entries of all.
            a.prefixes = self.speaker.options().announcement().prefixes;
        }
        match &a {
            Some(a) => trace!(
                core,
                self.id,
                D_EVENTS,
                "Announcing global labels {}, {} prefixes and {} adjacencies",
                a.caps.global,
                a.prefixes.len(),
                a.adjacencies.len()
            ),
            None => trace!(core, self.id, D_EVENTS, "Announcing nothing"),
        }
        // This is the end. The core withdraws everything then, unless we start again at once.
        let Some(a) = a else { return };
        let wish = Rc::new(a.into_wish(|i| core.if_find_by_index(i)));
        core.ls_set_wish(self.id, self.igp_name(), Some(wish));
    }

    /// Tell the administrator about SIDs of the configuration which others never hear of, just once for all.
    pub(crate) fn check_own_sids(&mut self, core: &Core) {
        if self.recovery.is_some() || self.area(core).is_none() {
            // The IGP does not announce anything yet.
            self.check_due = Some(core.now() + OWN_SIDS_CHECK);
            return;
        }
        self.check_due = None;
        let own = self.speaker.options().router_id;
        let reasons = self.speaker.sids().filter(|s| s.router == own).filter_map(|s| match &s.label {
            Err(why @ Unused::NotOurs) => Some((s.net, why.to_string())),
            Ok(_) if !self.is_announced(core, &s.net) => Some((s.net, self.not_announced())),
            // Other ones are in the log already.
            _ => None,
        });
        let list: Vec<_> = reasons.collect();
        if let Some(((net, why), others)) = list.split_first() {
            let more =
                if others.is_empty() { String::new() } else { format!(" (and {} more)", others.len()) };
            log_warn!("{}: SID of {net} is not announced: {why}{more}, see show sr sids", self.name(core));
        }
    }
    /// Does the IGP announce our SID of the network? It does so just for its own networks.
    pub(crate) fn is_announced(&self, core: &Core, n: &NetAddr) -> bool {
        let own = LsKey::Router(self.speaker.options().router_id);
        let record = self.area(core).and_then(|(_, a)| a.node(own));
        // Without a record, the IGP is just starting.
        record.is_none_or(|r| r.prefixes.iter().any(|p| p.net == *n))
    }
    pub(crate) fn not_announced(&self) -> String {
        format!("the network is not in the area of {}", self.igp_name())
    }

    /// Does the IGP still recover from a restart of the daemon?
    pub(crate) fn igp_recovers(&self, core: &Core) -> bool {
        let igp = core.protos.get(self.conf().igp.get().proto.get());
        igp.is_some_and(|p| p.channels.iter().any(|ch| core.channels[*ch].gr_lock))
    }
}
