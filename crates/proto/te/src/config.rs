//! Options of paths which are common to configurations of protocols and to commands.

use crate::path::GroupRules;
use crate::tree::Metric;
use bird_core::linkstate::Groups;
use bird_core::prelude::{CfResult, Parser};

/// Options of a computed path, as in `{ metric te; exclude group 3; }`.
#[derive(Clone, PartialEq, Debug)]
pub struct PathOptions {
    pub metric: Metric,
    pub groups: GroupRules,
    /// Shared risk link groups to be avoided.
    pub srlg: Vec<u32>,
    pub max_hops: u8,
}

impl Default for PathOptions {
    fn default() -> PathOptions {
        PathOptions { metric: Metric::Igp, groups: GroupRules::default(), srlg: vec![], max_hops: u8::MAX }
    }
}

impl PathOptions {
    /// Parse one option; `false` when there is none.
    pub fn parse_item(&mut self, p: &mut Parser<'_>) -> CfResult<bool> {
        if p.eat_kw("metric")? {
            const METRICS: [Metric; 3] = [Metric::Igp, Metric::Te, Metric::Delay];
            match p.one_of(&["igp", "te", "delay"])? {
                Some(i) => self.metric = METRICS[i],
                None => return p.expected("IGP or TE or DELAY"),
            }
        } else if p.eat_kws(&["include", "any", "group"])? {
            parse_groups(p, &mut self.groups.include_any)?;
        } else if p.eat_kws(&["include", "all", "group"])? {
            parse_groups(p, &mut self.groups.include_all)?;
        } else if p.eat_kws(&["exclude", "group"])? {
            parse_groups(p, &mut self.groups.exclude)?;
        } else if p.eat_kws(&["exclude", "srlg"])? {
            self.srlg.extend(parse_numbers(p, |p| p.expr())?);
        } else if p.eat_kws(&["hop", "limit"])? {
            self.max_hops = p.expr_range(1, 255, "Hop limit must be in range 1-255")? as u8;
        } else {
            return Ok(false);
        }
        Ok(true)
    }
}

/// Add administrative groups to a set.
pub fn parse_groups(p: &mut Parser<'_>, groups: &mut Groups) -> CfResult {
    let error = format!("Group must be in range 0-{}", Groups::MAX);
    let list = parse_numbers(p, |p| p.expr_range(0, Groups::MAX, &error))?;
    list.into_iter().for_each(|g| groups.insert(g));
    Ok(())
}
/// Numbers separated by commas.
pub fn parse_numbers(
    p: &mut Parser<'_>,
    number: impl Fn(&mut Parser<'_>) -> CfResult<u32>,
) -> CfResult<Vec<u32>> {
    let mut list = vec![number(p)?];
    while p.eat(",")? {
        list.push(number(p)?);
    }
    Ok(list)
}

/// Names and values of units in bits per second
const UNITS: [(&str, f64); 3] = [("kbit", 1e3), ("mbit", 1e6), ("gbit", 1e9)];

/// Bandwidth such as `500 mbit`, in octets per second.
pub fn parse_rate(p: &mut Parser<'_>) -> CfResult<f64> {
    let number = p.expr()?;
    match p.one_of(&UNITS.map(|u| u.0))? {
        Some(i) => Ok(number as f64 * UNITS[i].1 / 8.0),
        None => p.expected("KBIT or MBIT or GBIT"),
    }
}
/// The same as a text, in the largest unit which it reaches.
pub fn format_rate(octets: f64) -> String {
    let bits = octets * 8.0;
    let (name, unit) = UNITS.into_iter().rfind(|u| bits >= u.1).unwrap_or(UNITS[0]);
    // Three decimals at most
    let number = (bits / unit * 1e3).round() / 1e3;
    format!("{number} {name}")
}
