//! Route distinguishers.

use bird_core::conf::{CfResult, Parser, Tok};
use bird_core::lib::Rd;

/// Option `rd` of a protocol.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub enum RdOption {
    #[default]
    Unset,
    Fixed(Rd),
    /// Router ID and the lowest number not used by another instance.
    Auto,
}

impl RdOption {
    /// The distinguisher to be used. An automatic one is kept from the last run, also of a previous
    /// instance with the same name, unless somebody took it. `None` when all are used.
    pub fn choose(self, kept: Rd, router_id: u32, used: &[Rd]) -> Option<Rd> {
        match self {
            RdOption::Unset => None,
            RdOption::Fixed(rd) => Some(rd),
            RdOption::Auto if !kept.is_zero() && !used.contains(&kept) => Some(kept),
            RdOption::Auto => auto_rd(router_id, used),
        }
    }
}

/// Value of the option: a route distinguisher or `auto`. Zero means that it is not
/// set.
pub fn parse_rd(p: &mut Parser<'_>) -> CfResult<RdOption> {
    if p.eat_kw("auto")? {
        return Ok(RdOption::Auto);
    }
    let Tok::Rd(rd) = *p.peek() else { return p.expected("VPN_RD") };
    p.advance()?;
    Ok(if rd.is_zero() { RdOption::Unset } else { RdOption::Fixed(rd) })
}

/// First free distinguisher of the form `router-id:number`.
pub fn auto_rd(router_id: u32, used: &[Rd]) -> Option<Rd> {
    let rd = |n: u16| Rd(1 << 48 | u64::from(router_id) << 16 | u64::from(n));
    (1..=u16::MAX).map(rd).find(|rd| !used.contains(rd))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic() {
        let id = 0x0a000001;
        let first = auto_rd(id, &[]).unwrap();
        assert_eq!(first.to_string(), "10.0.0.1:1");
        let third = Rd(first.0 + 2);
        assert_eq!(auto_rd(id, &[third, first]).unwrap().to_string(), "10.0.0.1:2");
        assert_eq!(auto_rd(id + 1, &[first]).unwrap().to_string(), "10.0.0.2:1");
        let all: Vec<_> = (0..=u16::MAX).map(|n| Rd(first.0 - 1 + u64::from(n))).collect();
        assert_eq!(auto_rd(id, &all[1..]), None);
    }
}
