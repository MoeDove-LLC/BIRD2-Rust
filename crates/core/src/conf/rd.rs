//! VPN route distinguishers belong to named protocols, including disabled ones.
//! A configuration kept solely for undo no longer owns any numbers.

use super::{Config, ProtoConfig};
use crate::proto::ProtoClassId;
use crate::Core;
use bird_lib::Rd;
use std::cell::Cell;
use std::collections::HashMap;
use std::rc::Rc;

#[derive(Debug)]
pub(super) struct Reservation {
    class: ProtoClassId,
    fixed: bool,
    value: Cell<Rd>,
}

impl Config {
    /// Register the request from the final options, after template expansion.
    pub fn reserve_rd(&mut self, cf: &ProtoConfig, fixed: Option<Rd>) {
        if !cf.is_template {
            self.rds.insert(
                cf.name.clone(),
                Reservation {
                    class: cf.class.id,
                    fixed: fixed.is_some(),
                    value: Cell::new(fixed.unwrap_or(Rd::NONE)),
                },
            );
        }
    }

    fn reservation(&self, cf: &ProtoConfig) -> Option<&Reservation> {
        self.rds.get(&cf.name).filter(|r| r.class == cf.class.id)
    }
}

#[derive(Default)]
struct Pool<'a> {
    owners: HashMap<(ProtoClassId, Rd), (&'a str, bool)>,
    last: HashMap<(ProtoClassId, u32), u16>,
}

impl<'a> Pool<'a> {
    fn reserve(&mut self, class: ProtoClassId, name: &'a str, rd: Rd, fixed: bool) -> Result<(), String> {
        let (other, was_fixed) = self.owners.entry((class, rd)).or_insert((name, fixed));
        if *other != name && !(class == ProtoClassId::L3vpn && *was_fixed && fixed) {
            return Err(format!("Route distinguisher {rd} conflicts between {other} and {name}"));
        }
        // An auto owner converting to fixed still has to withdraw its old routes.
        *was_fixed &= fixed;
        Ok(())
    }

    fn allocate(&mut self, class: ProtoClassId, name: &'a str, id: u32) -> Option<Rd> {
        let n = self.last.entry((class, id)).or_default();
        loop {
            *n = n.checked_add(1)?;
            let rd = Rd(1 << 48 | u64::from(id) << 16 | u64::from(*n));
            if let std::collections::hash_map::Entry::Vacant(slot) = self.owners.entry((class, rd)) {
                slot.insert((name, false));
                return Some(rd);
            }
        }
    }
}

impl Core {
    /// The running assignment belongs to the configuration even while the
    /// instance is down. A missing assignment must prevent protocol startup.
    pub fn proto_rd(&self, cf: &ProtoConfig) -> Rd {
        self.config.as_ref().and_then(|c| c.reservation(cf)).map_or(Rd::NONE, |r| r.value.get())
    }

    /// Check all old and new owners before giving out any new automatic numbers.
    /// Saved configurations already have numbers, which must be checked on undo.
    pub(crate) fn prepare_rds(&self, new: &Config) -> Result<(), String> {
        // Publication logs the final choice in global_commit.
        self.prepare_rds_with(new, &|_, _| {})
    }

    pub(super) fn prepare_rds_with(&self, new: &Config, report: super::Report<'_>) -> Result<(), String> {
        if new.rds.is_empty() {
            return Ok(());
        }
        let mut pool = Pool::default();
        if let Some(old) = self.conf.old.as_ref().filter(|_| self.conf.configuring) {
            // Once a slot is replaced all its channels have finished flushing.
            for cf in &old.protos {
                if let Some(r) = old.reservation(cf) {
                    let slot = self.protos.get(cf.proto.get());
                    if slot.is_some_and(|p| p.reconfiguring && Rc::ptr_eq(&p.cf, cf)) {
                        pool.reserve(r.class, &cf.name, r.value.get(), r.fixed)?;
                    }
                }
            }
        }
        // On cold startup the device scan finishes the first configuration
        // after publication. Its provisional numbers are not previous owners.
        let current = self.config.as_deref().filter(|active| !std::ptr::eq(*active, new));
        if let Some(current) = current {
            for (name, r) in &current.rds {
                if !r.value.get().is_zero() {
                    pool.reserve(r.class, name, r.value.get(), r.fixed)?;
                }
            }
        }
        let undo = self.conf.old.as_deref().is_some_and(|old| std::ptr::eq(old, new));
        for cf in &new.protos {
            let Some(r) = new.reservation(cf) else { continue };
            if !r.fixed && !undo {
                // Parse and commit can be separated by another configuration.
                let current = current.and_then(|c| c.reservation(cf));
                let kept = current.filter(|r| !r.fixed).map_or(Rd::NONE, |r| r.value.get());
                r.value.set(kept);
            }
            let rd = r.value.get();
            if !rd.is_zero() {
                pool.reserve(r.class, &cf.name, rd, r.fixed)?;
            }
        }
        // Preview the ID without pinning a default in the candidate. A later
        // commit may inherit a different ID or see a different set of links.
        let id = std::cell::LazyCell::new(|| self.config_router_id(new, current, report));
        for cf in &new.protos {
            let Some(r) = new.reservation(cf).filter(|r| r.value.get().is_zero()) else { continue };
            let router_id = if cf.router_id == 0 { *id } else { cf.router_id };
            // The first startup may need to wait for the device scan.
            if router_id != 0 {
                let rd = pool
                    .allocate(r.class, &cf.name, router_id)
                    .ok_or_else(|| format!("{}: No free route distinguisher", cf.name))?;
                r.value.set(rd);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ProtoClassId::{Evpn, L3vpn};

    #[test]
    fn exhaustion_is_local_to_a_protocol_and_router_id() {
        let mut p = Pool::default();
        let id = 0x0a000001;
        for n in 1..=u16::MAX {
            assert_eq!(p.allocate(L3vpn, "a", id).unwrap().0, 0x0001_0a00_0001_0000 + u64::from(n));
        }
        assert_eq!(p.allocate(L3vpn, "b", id), None);
        assert_eq!(p.allocate(Evpn, "c", id).unwrap().to_string(), "10.0.0.1:1");
        assert_eq!(p.allocate(L3vpn, "d", id + 1).unwrap().to_string(), "10.0.0.2:1");
    }
}
