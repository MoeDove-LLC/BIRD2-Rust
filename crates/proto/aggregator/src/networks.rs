//! Networks of merged routes.

use bird_core::prelude::*;
use std::collections::HashSet;

/// Choice of the network to which a route is aggregated (`aggregate to`). By
/// default, it is the network of the route.
#[derive(Clone, Default, PartialEq, Debug)]
pub struct Networks {
    prefixes: HashSet<NetAddr>,
    /// Lengths of these prefixes, the highest first.
    lengths: Vec<u8>,
    /// Length of networks for other routes.
    default: Option<u8>,
}

/// Network of the length which contains `n`.
fn shorten(n: &NetAddr, pxlen: u8) -> NetAddr {
    let mut n = match *n {
        NetAddr::Ip4 { prefix, .. } => NetAddr::Ip4 { prefix, pxlen },
        NetAddr::Ip6 { prefix, .. } => NetAddr::Ip6 { prefix, pxlen },
        ref n => n.clone(),
    };
    n.normalize();
    n
}

impl Networks {
    /// Are there more networks aggregated to one?
    pub fn is_used(&self) -> bool {
        !self.prefixes.is_empty() || self.default.is_some()
    }

    /// List of prefixes and at most one length, `10.0.0.0/8, length 16`.
    pub fn parse(p: &mut Parser<'_>) -> CfResult<Networks> {
        let mut new = Networks::default();
        loop {
            if p.eat_kw("length")? {
                if new.default.is_some() {
                    return p.err("Only one length allowed");
                }
                new.default = Some(p.expr_range(0, 128, "Length must be in range 0-128")? as u8);
            } else {
                let n = p.net_literal()?;
                if !new.lengths.contains(&n.pxlen()) {
                    new.lengths.push(n.pxlen());
                }
                new.prefixes.insert(n);
            }
            if !p.eat(",")? {
                break;
            }
        }
        new.lengths.sort_unstable_by(|a, b| b.cmp(a));
        Ok(new)
    }
    pub fn check(&self, p: &mut Parser<'_>, ty: NetType) -> CfResult {
        if !self.is_used() {
            return Ok(());
        }
        let max = match ty {
            NetType::Ip4 => 32,
            NetType::Ip6 => 128,
            _ => return p.err("Networks can be aggregated only in IPv4 and IPv6 tables"),
        };
        if self.prefixes.iter().any(|n| n.net_type() != ty) {
            return p.err("Aggregate to a network of another type");
        }
        if self.default.is_some_and(|l| l > max) {
            return p.err(format!("Length must be in range 0-{max}"));
        }
        Ok(())
    }

    /// The longest listed prefix which contains the network, or that of the default
    /// length, or the network itself.
    pub fn find(&self, n: &NetAddr) -> NetAddr {
        let shorter = |l: &u8| *l <= n.pxlen();
        let listed = self.lengths.iter().filter(|l| shorter(l)).map(|l| shorten(n, *l));
        listed
            .into_iter()
            .find(|n| self.prefixes.contains(n))
            .or_else(|| self.default.filter(shorter).map(|l| shorten(n, l)))
            .unwrap_or_else(|| n.clone())
    }
}
