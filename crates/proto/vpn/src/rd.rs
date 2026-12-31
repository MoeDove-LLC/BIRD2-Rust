//! Route distinguishers.

use bird_core::conf::{CfResult, Parser, ProtoConfig, Tok};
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
    /// Register the final option after any template and local overrides.
    pub fn register(self, p: &mut Parser<'_>, cf: &ProtoConfig) -> CfResult {
        let fixed = match self {
            Self::Unset => return p.err("Route distinguisher not specified"),
            Self::Fixed(rd) => Some(rd),
            Self::Auto => None,
        };
        p.cf.reserve_rd(cf, fixed);
        Ok(())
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
