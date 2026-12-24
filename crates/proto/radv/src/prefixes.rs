//! Prefixes advertised on an interface.

use crate::config::{PrefixConfig, RadvConfig};
use crate::iface::RadvIface;
use bird_core::prelude::*;
use std::collections::BTreeMap;

/// `struct radv_prefix`
pub struct Prefix {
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
        let nets = addrs.iter().filter(|a| !a.ip.is_ip4() && a.scope > Scope::Link).map(|a| &a.prefix);
        let wanted: BTreeMap<_, _> =
            nets.map(|n| (n, find_config(self, cf, n))).filter(|(_, c)| !c.skip).collect();
        for (net, p) in self.prefixes.iter_mut().filter(|(_, p)| p.valid) {
            if !wanted.contains_key(net) {
                log(format!("Invalidating prefix {net} on {}", self.iface.name));
                (p.valid, p.changed) = (false, now);
            }
        }
        for (net, cf) in wanted {
            let old = self.prefixes.insert(net.clone(), Prefix { cf, valid: true, changed: now });
            if old.is_none() {
                log(format!("Adding new prefix {net} on {}", self.iface.name));
            }
        }
    }
    /// Forget prefixes which were advertised as invalid long enough
    /// (`radv_prune_prefixes`).
    pub fn prune_prefixes(&mut self, now: Btime, mut log: impl FnMut(String)) {
        let linger = self.cf.prefix_linger;
        self.prefixes.retain(|net, p| {
            let keep = p.valid || p.changed + linger > now;
            if !keep {
                log(format!("Removing prefix {net} on {}", self.iface.name));
            }
            keep
        });
    }
}
