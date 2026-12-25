//! Route targets: extended communities which tell where a route belongs
//! (RFC 4360).

use bird_core::attrs::Adata;
use bird_core::conf::{CfResult, Parser};
use bird_core::filter::parse::ec_items;
use bird_core::sets;
use bird_core::table::WantedTargets;
use std::rc::Rc;

/// Route targets of a protocol.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Targets {
    /// Import regardless of targets.
    All,
    /// Disjoint intervals in ascending order.
    Some(Rc<[(u64, u64)]>),
}

/// Use of configured targets.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Direction {
    Import,
    Export,
    Both,
}

/// Value of options `import target`, `export target` and `route target`: a
/// community, a list in brackets, `none`, or `all` for import only.
pub fn parse_targets(p: &mut Parser<'_>, dir: Direction) -> CfResult<Targets> {
    if dir == Direction::Import && p.eat_kw("all")? {
        return Ok(Targets::All);
    }
    if p.eat_kw("none")? {
        return Ok(Targets::Some([].into()));
    }
    if !p.at("(") && !p.at("[") {
        let all = if dir == Direction::Import { "ALL or " } else { "" };
        return p.expected(&format!("'(' or '[' or {all}NONE"));
    }
    let items = ec_items(p)?;
    if items.iter().any(|(from, _)| !is_target(*from)) {
        return p.err("Extended community is not route target");
    }
    if dir != Direction::Import && items.iter().any(|(from, to)| from != to) {
        p.warn("Only the lowest value of a range is used as export target");
    }
    Ok(Targets::Some(items.into()))
}

fn is_target(ec: u64) -> bool {
    sets::ec_type_is_rt((ec >> 48) as u16)
}

impl Targets {
    /// Should a route with these extended communities be imported?
    pub fn matches(&self, communities: &[u8]) -> bool {
        match self {
            Targets::All => true,
            Targets::Some(items) => {
                sets::iter::<u64>(communities).any(|ec| match items.partition_point(|i| i.0 <= ec) {
                    0 => false,
                    n => ec <= items[n - 1].1,
                })
            }
        }
    }
    /// Condition for `Core::channel_want_targets`. Without the option, nothing is imported.
    pub fn wanted(import: Option<&Targets>) -> Option<WantedTargets> {
        match import {
            Some(Targets::All) => None,
            Some(Targets::Some(items)) => Some(items.clone()),
            None => Some([].into()),
        }
    }
    /// Communities attached to exported routes.
    pub fn exported(&self) -> Vec<u64> {
        match self {
            Targets::All => vec![],
            Targets::Some(items) => items.iter().map(|i| i.0).collect(),
        }
    }
}

/// Extended communities of a route with other targets than before.
pub fn replace_targets(communities: &[u8], targets: &[u64]) -> Adata {
    let others = sets::iter::<u64>(communities).filter(|ec| !is_target(*ec));
    sets::from_iter(others.chain(targets.iter().copied()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bird_core::sets::{ec_as2, ec_as4, from_iter, EcKind};

    const RT: fn(u64) -> u64 = |v| ec_as2(EcKind::Rt, 1, v);

    #[test]
    fn matching() {
        let t = Targets::Some([(RT(5), RT(5)), (RT(10), RT(20))].into());
        for (list, expected) in [
            (vec![], false),
            (vec![RT(4), RT(6), RT(21)], false),
            (vec![RT(5)], true),
            (vec![RT(4), RT(20)], true),
            (vec![ec_as2(EcKind::Ro, 1, 5)], false),
        ] {
            assert_eq!(t.matches(&from_iter(list.clone())), expected, "{list:x?}");
        }
        assert!(Targets::All.matches(&[]));
        assert!(!Targets::Some([].into()).matches(&from_iter([RT(5)])));
    }

    #[test]
    fn replacing() {
        let origin = ec_as2(EcKind::Ro, 1, 5);
        let old = from_iter([RT(1), origin, ec_as4(EcKind::Rt, 70000, 2)]);
        let new = replace_targets(&old, &Targets::Some([(RT(7), RT(9))].into()).exported());
        assert_eq!(new, from_iter([origin, RT(7)]));
    }
}
