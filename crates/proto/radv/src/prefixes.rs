//! Prefixes advertised on an interface.

use crate::config::{PrefixConfig, RadvConfig};
use crate::iface::{RadvIface, Withdrawal};
use bird_core::prelude::*;
use std::collections::BTreeMap;

/// `struct radv_prefix`
pub struct Prefix {
    /// Options of the current or the last definition.
    pub cf: Rc<PrefixConfig>,
    /// Prefixes which disappeared are advertised with zero lifetimes for a while.
    pub(super) withdrawal: Option<Withdrawal>,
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
        for (net, p) in self.prefixes.iter_mut().filter(|(_, p)| p.withdrawal.is_none()) {
            if !wanted.contains_key(net) {
                log(format!("Invalidating prefix {net} on {}", self.iface.name));
                p.withdrawal = Some(Withdrawal::new(now, p.cf.valid.secs));
            }
        }
        for (net, cf) in wanted {
            let old = self.prefixes.insert(net.clone(), Prefix { cf, withdrawal: None });
            if old.is_none() {
                log(format!("Adding new prefix {net} on {}", self.iface.name));
            }
        }
    }
}
