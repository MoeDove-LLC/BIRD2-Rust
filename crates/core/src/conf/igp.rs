//! What protocols need from an IGP. Tables where next hops are looked for: the option `igp table`, and a
//! warning when labelled routes do not use the paths which some protocol makes for them. The protocol
//! whose link states are read: the option `igp`.

use super::{CfResult, Parser, ProtoConfig};
use crate::filter::FilterRef;
use crate::hostcache::{Via, Vias};
use crate::log_warn;
use crate::proto::ProtoClassId;
use crate::table::TableConfig;
use bird_lib::NetType;
use std::cell::OnceCell;
use std::rc::Rc;

/// Tables for next hops of both families, in the order in which they are asked.
#[derive(Clone, Default, Debug)]
pub struct IgpTables {
    pub ip4: Vec<Rc<TableConfig>>,
    pub ip6: Vec<Rc<TableConfig>>,
}

impl IgpTables {
    /// Tables after the words `igp table`. They replace those of the same family which were given
    /// before. `mismatch` is the message about a table of another type.
    pub fn parse(&mut self, p: &mut Parser<'_>, mismatch: &str) -> CfResult {
        let mut new = IgpTables::default();
        loop {
            let t = p.rtable()?;
            let list = match t.addr_type {
                NetType::Ip4 => &mut new.ip4,
                NetType::Ip6 => &mut new.ip6,
                _ => return p.err(mismatch),
            };
            if list.iter().any(|x| Rc::ptr_eq(x, &t)) {
                return p.err(format!("IGP table {} is given twice", t.name));
            }
            list.push(t);
            if !p.eat(",")? {
                break;
            }
        }
        for (list, new) in [(&mut self.ip4, new.ip4), (&mut self.ip6, new.ip6)] {
            if !new.is_empty() {
                *list = new;
            }
        }
        Ok(())
    }
    /// The same for the running daemon, whose tables have been made from the configuration. `indirect` is
    /// the option `gateway indirect`.
    pub fn vias(&self, indirect: bool) -> Vias {
        let via =
            |list: &[Rc<TableConfig>]| Via { tables: list.iter().map(|t| t.table.get()).collect(), indirect };
        Vias { ip4: via(&self.ip4), ip6: via(&self.ip6) }
    }
}

/// The option `igp`: a protocol whose link states are read ([`crate::linkstate`]). Without the option, it is
/// the only one in the same VRF.
#[derive(Clone, Default, Debug)]
pub struct IgpName {
    given: Option<Rc<str>>,
    found: OnceCell<Rc<ProtoConfig>>,
}

impl IgpName {
    /// The name after the word `igp`. The protocol may be defined later.
    pub fn parse(&mut self, p: &mut Parser<'_>) -> CfResult {
        *self = IgpName { given: Some(p.symbol()?.name.clone()), found: OnceCell::new() };
        Ok(())
    }
    /// Find the protocol for `user`, see [`Parser::check_at_end`].
    pub fn find(&self, p: &Parser<'_>, user: &ProtoConfig) -> CfResult<&Rc<ProtoConfig>> {
        let found = match &self.given {
            Some(igp) => IgpName::named(p, user, igp),
            None => IgpName::only_one(p, user),
        };
        match found {
            Ok(c) => Ok(self.found.get_or_init(|| c.clone())),
            Err(text) => p.err(text),
        }
    }
    fn named<'a>(
        p: &'a Parser<'_>,
        user: &ProtoConfig,
        igp: &Rc<str>,
    ) -> Result<&'a Rc<ProtoConfig>, String> {
        let name = &user.name;
        let Some(c) = p.cf.protos.iter().find(|c| c.name == *igp) else {
            return Err(format!(
                "Protocol {name} needs the link states of {igp}, but there is no such protocol"
            ));
        };
        if c.ls_areas.is_none() {
            return Err(format!("Protocol {igp} has no link states for {name}, only OSPFv2 has them yet"));
        }
        if !has_same_vrf(c, user) {
            return Err(format!("Protocols {igp} and {name} are not in the same VRF"));
        }
        Ok(c)
    }
    fn only_one<'a>(p: &'a Parser<'_>, user: &ProtoConfig) -> Result<&'a Rc<ProtoConfig>, String> {
        let name = &user.name;
        let mut igps = p.cf.protos.iter().filter(|c| c.ls_areas.is_some() && has_same_vrf(c, user));
        match (igps.next(), igps.next()) {
            (Some(c), None) => Ok(c),
            (Some(a), Some(b)) => Err(format!(
                "Protocol {name} can use the link states of {} or {}, choose one by the option 'igp <name>;'",
                a.name, b.name
            )),
            _ => Err(format!("Protocol {name} needs the link states of an IGP, define a protocol 'ospf v2'")),
        }
    }
    /// Configuration of the protocol which was found.
    pub fn get(&self) -> &Rc<ProtoConfig> {
        self.found.get().expect("the option igp was not checked at the end of the configuration")
    }
}

fn has_same_vrf(a: &ProtoConfig, b: &ProtoConfig) -> bool {
    a.vrf.as_ref().map(Rc::as_ptr) == b.vrf.as_ref().map(Rc::as_ptr)
}

/// A channel with labelled routes, and where it looks for their next hops.
pub(super) struct Labelled {
    channel: String,
    tables: IgpTables,
}

impl Parser<'_> {
    /// SAFI 129 advertises upstream multicast hops (RFC 6514 section 10).
    pub fn imports_vpn_multicast(&mut self, table: &Rc<TableConfig>) {
        self.cf.vpn_multicast.insert(table.name.clone());
    }

    /// Register a VPN table whose winners may be imported into a VRF.
    pub fn vpn_to_vrf(&mut self, proto: &ProtoConfig, table: &Rc<TableConfig>) {
        self.vpn_imports.push((proto.name.clone(), table.clone()));
    }

    /// A VPN table elects one winner per RD and prefix before L3VPN applies
    /// its import policy. A multicast winner could hide the unicast route.
    pub(super) fn check_vpn_tables(&mut self) -> CfResult {
        use std::collections::HashMap;

        if self.cf.vpn_multicast.is_empty() {
            return Ok(());
        }
        // A pipe preserves the source. A merge can discard it and keep the
        // multicast gateway. Follow only directions enabled by policy.
        let mut edges: HashMap<&str, Vec<&str>> = HashMap::new();
        for p in &self.cf.protos {
            if !matches!(p.class.id, ProtoClassId::Pipe | ProtoClassId::Aggregator) {
                continue;
            }
            let [a, b] = &p.channels[..] else { continue };
            for (from, to) in [(a, b), (b, a)] {
                if !from.net_type.is_vpn()
                    || matches!(from.out_filter, FilterRef::Reject)
                    || matches!(to.in_filter, FilterRef::Reject)
                {
                    continue;
                }
                if let (Some(src), Some(dst)) = (&from.table, &to.table) {
                    edges.entry(&src.name).or_default().push(&dst.name);
                }
            }
        }
        let mut todo: Vec<_> = self.cf.vpn_multicast.iter().cloned().collect();
        while let Some(table) = todo.pop() {
            for &dst in edges.get(table.as_str()).into_iter().flatten() {
                if self.cf.vpn_multicast.insert(dst.to_owned()) {
                    todo.push(dst.to_owned());
                }
            }
        }
        for (name, table) in &self.vpn_imports {
            if self.cf.vpn_multicast.contains(&table.name) {
                return self.err(format!(
                    "{name}: Use a separate table for VPN multicast (SAFI 129), {} feeds a unicast VRF",
                    table.name
                ));
            }
        }
        Ok(())
    }

    /// Routes of the channel are of use only with a path to their next hop, unless that is the next
    /// router: with just their own label they would get to a router which does not know it, RFC 4364 5.
    pub fn channel_needs_paths(&mut self, channel: String, tables: &IgpTables) {
        self.labelled.push(Labelled { channel, tables: tables.clone() });
    }
    /// At the end of the configuration, warn about channels which would never use the paths of a protocol.
    pub(super) fn check_labelled(&self) {
        let of_paths = |p: &&Rc<ProtoConfig>| p.class.id.makes_paths();
        // Path protocols have another channel, which only follows the IGP.
        let tables = |p: &Rc<ProtoConfig>| {
            let has_paths = |t: &Rc<TableConfig>| matches!(t.addr_type, NetType::Ip4 | NetType::Ip6);
            let importing = p.channels.iter().filter(|c| !matches!(c.in_filter, FilterRef::Reject));
            let found = importing.filter_map(|c| c.table.clone()).filter(has_paths);
            found.map(|t| (p.name.clone(), t)).collect::<Vec<_>>()
        };
        let paths: Vec<_> = self.cf.protos.iter().filter(of_paths).flat_map(tables).collect();
        let Some((proto, table)) = paths.first() else { return };
        for c in &self.labelled {
            let mut used = c.tables.ip4.iter().chain(&c.tables.ip6);
            if !used.any(|t| paths.iter().any(|p| Rc::ptr_eq(&p.1, t))) {
                log_warn!(
                    "{}: Next hops are not looked for in table {}, which has the paths of {proto}, see option igp table",
                    c.channel,
                    table.name
                );
            }
        }
    }
}
