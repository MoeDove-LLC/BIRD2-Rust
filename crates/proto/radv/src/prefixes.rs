//! Prefixes advertised on an interface.

use crate::config::{PrefixConfig, RadvConfig};
use crate::iface::RadvIface;
use bird_core::prelude::*;

/// `struct radv_prefix`
pub struct Prefix {
    pub net: NetAddr,
    /// Options of the current or the last definition.
    pub cf: Rc<PrefixConfig>,
    /// Prefixes which disappeared are advertised with zero lifetimes for a while.
    pub valid: bool,
    pub changed: Btime,
}

/// Definition for a prefix of an interface (`radv_prefix_match`).
fn find_config(i: &RadvIface, cf: &RadvConfig, n: &NetAddr) -> Rc<PrefixConfig> {
    let mut all = i.cf.options.prefixes.iter().chain(&cf.options.prefixes);
    all.find(|c| n.is_in(&c.prefix)).cloned().unwrap_or_else(|| Rc::new(PrefixConfig::new(n.clone())))
}

impl RadvIface {
    /// Compare prefixes of the interface with advertised ones. `log` gets
    /// messages about changes (`radv_prepare_prefixes`).
    pub fn update_prefixes(&mut self, cf: &RadvConfig, now: Btime, mut log: impl FnMut(String)) {
        let addrs = self.iface.addrs.borrow().clone();
        let mut wanted: Vec<(&NetAddr, Rc<PrefixConfig>)> = vec![];
        for a in addrs.iter().filter(|a| !a.ip.is_ip4() && a.scope > Scope::Link) {
            let c = find_config(self, cf, &a.prefix);
            if !c.skip && !wanted.iter().any(|w| *w.0 == a.prefix) {
                wanted.push((&a.prefix, c));
            }
        }
        for (net, cf) in &wanted {
            if let Some(p) = self.prefixes.iter_mut().find(|p| p.net == **net) {
                (p.cf, p.valid, p.changed) = (cf.clone(), true, now);
                continue;
            }
            log(format!("Adding new prefix {net} on {}", self.iface.name));
            self.prefixes.push(Prefix { net: (*net).clone(), cf: cf.clone(), valid: true, changed: now });
        }
        for p in self.prefixes.iter_mut().filter(|p| p.valid) {
            if !wanted.iter().any(|w| *w.0 == p.net) {
                log(format!("Invalidating prefix {} on {}", p.net, self.iface.name));
                (p.valid, p.changed) = (false, now);
            }
        }
    }
    /// Forget prefixes which were advertised as invalid long enough
    /// (`radv_prune_prefixes`).
    pub fn prune_prefixes(&mut self, now: Btime, mut log: impl FnMut(String)) {
        let linger = self.cf.prefix_linger;
        self.prefixes.retain(|p| {
            let keep = p.valid || p.changed + linger > now;
            if !keep {
                log(format!("Removing prefix {} on {}", p.net, self.iface.name));
            }
            keep
        });
    }
}
