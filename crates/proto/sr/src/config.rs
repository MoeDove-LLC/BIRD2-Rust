//! Configuration of protocol `sr`.

use crate::options::{EgressLabel, Options, OwnPrefix};
use bird_core::conf::IgpName;
use bird_core::linkstate::{LabelBlock, LabelBlocks};
use bird_core::mpls::{MplsChannelSpec, MplsRangeConfig};
use bird_core::paths::{path_channel, path_igp_table};
use bird_core::prelude::*;

/// Usual blocks: name, first label and length. FRR and others have the same ones.
const GLOBAL: (&str, u32, u32) = ("srgb", 16000, 8000);
const LOCAL: (&str, u32, u32) = ("srlb", 15000, 1000);

#[derive(Default, Debug)]
pub struct SrConfig {
    pub igp: IgpName,
    pub prefixes: Vec<OwnPrefix>,
    /// The first ones of `prefixes` are from the template, and the protocol may have others for them.
    inherited: usize,
    /// Ranges of the domain with our blocks of labels. They are there at the end of the protocol.
    pub global: Option<Rc<MplsRangeConfig>>,
    pub local: Option<Rc<MplsRangeConfig>>,
    pub ifaces: Vec<Rc<IfaceConfig>>,
}
/// Copies are made just of templates, and definitions of interfaces are not inherited, as with other
/// protocols.
impl Clone for SrConfig {
    fn clone(&self) -> SrConfig {
        SrConfig {
            igp: self.igp.clone(),
            prefixes: self.prefixes.clone(),
            inherited: self.prefixes.len(),
            global: self.global.clone(),
            local: self.local.clone(),
            ifaces: vec![],
        }
    }
}

/// Options of one block `interface`.
#[derive(Clone, PartialEq, Debug)]
pub struct IfaceConfig {
    pub patt: IfacePatt,
    pub adjacency_label: Option<u32>,
}
impl HasIfacePatt for IfaceConfig {
    fn patt(&self) -> &IfacePatt {
        &self.patt
    }
}

impl SrConfig {
    /// Names of the ranges with the global and the local block.
    pub fn block_names(&self) -> [&str; 2] {
        [&self.global, &self.local].map(|r| r.as_ref().map_or("", |r| &r.name))
    }
    /// Our labels which others know are below this one.
    pub fn end_of_blocks(&self) -> u32 {
        [&self.global, &self.local].into_iter().flatten().map(|r| r.bounds().1).max().unwrap_or(0)
    }
    /// Options for the speaker, with the blocks of the configuration.
    pub fn options(&self, router_id: u32) -> Options {
        let block = |r: &Option<Rc<MplsRangeConfig>>| {
            r.as_ref().map_or_else(LabelBlocks::default, |r| block_of(r.bounds()))
        };
        Options {
            prefixes: self.prefixes.clone(),
            max_depth: Some(MAX_LABEL_STACK as u8),
            ..Options::new(router_id, block(&self.global), block(&self.local))
        }
    }
}
/// A range as others hear about it.
pub fn block_of((start, end): (u32, u32)) -> LabelBlocks {
    LabelBlocks::new([LabelBlock { start, length: end.saturating_sub(start) }])
}

pub fn parse_start(_: &mut Parser<'_>, cf: &mut ProtoConfig, _: &str) -> CfResult {
    cf.spec = Box::new(SrConfig::default());
    Ok(())
}

pub fn parse_item(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult<bool> {
    if path_channel(p, cf, NetType::Ip4)? {
        return Ok(true);
    }
    let c = cf.spec_mut::<SrConfig>();
    if p.eat_kw("igp")? {
        c.igp.parse(p)?;
    } else if p.eat_kws(&["prefix", "sid"])? {
        let prefix = parse_prefix(p)?;
        match c.prefixes[..c.inherited].iter_mut().find(|x| x.net == prefix.net) {
            Some(old) => *old = prefix,
            None => c.prefixes.push(prefix),
        }
    } else if p.eat_kws(&["global", "block"])? {
        c.global = Some(parse_block(p)?);
    } else if p.eat_kws(&["local", "block"])? {
        c.local = Some(parse_block(p)?);
    } else if p.eat_kw("interface")? {
        c.ifaces.push(Rc::new(parse_iface(p)?));
    } else if p.eat_kws(&["router", "id"])? {
        return p.err("Protocol sr has the router ID of its IGP, remove the option 'router id'");
    } else {
        return parse_unsupported(p);
    }
    Ok(true)
}

/// Options of the design which are not written yet.
fn parse_unsupported(p: &mut Parser<'_>) -> CfResult<bool> {
    const LATER: [(&[&str], &str); 4] = [
        (&["ipv6"], "Segment routing for IPv6 is not supported yet, remove the channel 'ipv6'"),
        (&["mapping"], "SIDs for routers without segment routing ('mapping') are not supported yet"),
        (&["policy"], "Policies of segment routing ('policy') are not supported yet"),
        (&["micro", "loop", "delay"], "The option 'micro loop delay' is not supported yet"),
    ];
    for (words, text) in LATER {
        if p.eat_kws(words)? {
            return p.err(text);
        }
    }
    Ok(false)
}

/// `192.0.2.1/32 index 1 { php off; anycast; }`
fn parse_prefix(p: &mut Parser<'_>) -> CfResult<OwnPrefix> {
    let net = p.net_or_ipa()?;
    if !matches!(net, NetAddr::Ip4 { .. }) {
        return p.err("SIDs of IPv6 networks are not supported yet");
    }
    p.expect_kw("index")?;
    let index = p.expr()?;
    let (mut has_php, mut has_null, mut anycast) = (None, false, false);
    p.opt_block(|p| {
        if p.eat_kw("php")? {
            has_php = Some(p.bool()?);
        } else if p.eat_kws(&["explicit", "null"])? {
            has_null = p.bool()?;
        } else if p.eat_kw("anycast")? {
            anycast = p.bool()?;
        } else {
            return p.syntax_error();
        }
        Ok(())
    })?;
    let egress_label = match (has_null, has_php) {
        (true, Some(true)) => {
            return p
                .err("With 'explicit null', the router before does not remove the label, so 'php' is off");
        }
        (true, _) => EgressLabel::Explicit,
        (false, Some(false)) => EgressLabel::Own,
        (false, _) => EgressLabel::Implicit,
    };
    Ok(OwnPrefix { net, index, egress_label, anycast })
}
fn parse_block(p: &mut Parser<'_>) -> CfResult<Rc<MplsRangeConfig>> {
    if p.one_of(&["static", "dynamic"])?.is_some() {
        return p.err("A block needs a label range of its own, others get labels from this one");
    }
    match p.symbol_known()?.mpls_range() {
        Some(r) => Ok(r),
        None => p.err("MPLS range name required"),
    }
}
fn parse_iface(p: &mut Parser<'_>) -> CfResult<IfaceConfig> {
    let patt = p.iface_patt(false)?;
    let mut adjacency_label = None;
    p.opt_block(|p| {
        if p.eat_kws(&["adjacency", "sid"])? {
            adjacency_label = Some(p.expr()?);
            Ok(())
        } else if p.eat_kw("protect")? {
            p.err("Repair paths ('protect') are not supported yet")
        } else {
            p.syntax_error()
        }
    })?;
    Ok(IfaceConfig { patt, adjacency_label })
}

pub fn postconfig(p: &mut Parser<'_>, cf: &mut ProtoConfig) -> CfResult {
    if cf.vrf.is_some() {
        return p.err("Protocol sr works outside of VRFs only, remove the option 'vrf'");
    }
    if cf.is_template {
        return Ok(());
    }
    if cf.channel(NetType::Ip4).is_none() {
        return p.err("Protocol sr needs the channel 'ipv4 { table <name>; }' for its paths");
    }
    let Some(mpls) = cf.mpls_channel() else {
        return p.err("Protocol sr needs the channel 'mpls { table <name>; }' for its labels");
    };
    let domain = mpls.spec::<MplsChannelSpec>().domain.clone();
    // Paths of LDP are looked at there, whether they are the best ones or not.
    let name = NetType::Ip4.label();
    if let Some(c) = cf.channels.iter_mut().find(|c| c.name == name) {
        Rc::make_mut(c).ra_mode = RaMode::Any;
    }
    let c = cf.spec_mut::<SrConfig>();
    for (range, (name, start, length)) in [(&mut c.global, GLOBAL), (&mut c.local, LOCAL)] {
        let range = range.get_or_insert_with(|| p.usual_mpls_range(&domain, name, start, length));
        if range.domain != domain.name {
            return p.err("MPLS label range from different MPLS domain");
        }
        let first = LabelBlocks::FIRST;
        if range.bounds().0 < first {
            let name = &range.name;
            return p.err(format!("Labels below {first} are reserved, so range {name} cannot be a block"));
        }
    }
    // The router ID does not matter here.
    let options = c.options(0);
    let labels = c.ifaces.iter().filter_map(|i| i.adjacency_label);
    options
        .check()
        .and_then(|_| labels.into_iter().try_for_each(|l| options.check_label(l)))
        .or_else(|e| p.err(e))?;

    let name = cf.name.clone();
    p.check_at_end(move |p| match p.cf.protos.iter().find(|c| c.name == name).cloned() {
        Some(cf) => check_all(p, &cf),
        None => Ok(()),
    });
    Ok(())
}

/// Everything is known: the IGP, other ranges, and who else wants labels.
fn check_all(p: &mut Parser<'_>, cf: &ProtoConfig) -> CfResult {
    let c = cf.spec::<SrConfig>();
    let igp = c.igp.find(p, cf)?;
    let areas = igp.ls_areas.as_ref().map_or(0, Vec::len);
    if areas > 1 {
        return p.err(format!(
            "Protocol {} has {areas} areas, but protocol sr works in one area only yet",
            igp.name
        ));
    }
    [&c.global, &c.local].into_iter().flatten().try_for_each(|r| p.check_own_mpls_range(cf, r))?;
    for other in p.cf.protos.iter().filter(|o| std::ptr::eq(o.class, cf.class) && o.name != cf.name) {
        let o = other.spec::<SrConfig>();
        if cf.disabled || other.disabled {
            continue;
        }
        if Rc::ptr_eq(igp, o.igp.find(p, other)?) {
            return p.err(format!("Protocols {} and {} use the same IGP {}", cf.name, other.name, igp.name));
        }
        let has =
            |r: &Rc<MplsRangeConfig>| [&o.global, &o.local].into_iter().flatten().any(|x| Rc::ptr_eq(x, r));
        if let Some(r) = [&c.global, &c.local].into_iter().flatten().find(|r| has(r)) {
            return p.err(format!(
                "Protocols {} and {} use the same label range {}, choose others by 'global block' and 'local block'",
                cf.name, other.name, r.name
            ));
        }
    }
    warn_about_tables(p, cf, igp);
    Ok(())
}
fn warn_about_tables(p: &Parser<'_>, cf: &ProtoConfig, igp: &ProtoConfig) {
    let routes = igp.channel(NetType::Ip4).and_then(|c| c.table.as_ref());
    if let (Some(a), Some(b)) = (path_igp_table(cf, NetType::Ip4), routes) {
        if !Rc::ptr_eq(a, b) {
            p.warn(format!(
                "Protocol {} looks for routes in table {}, but those of {} are in {}, see option igp table",
                cf.name, a.name, igp.name, b.name
            ));
        }
    }
    warn_about_kernel(p, cf);
}
/// Somebody has to install our entries.
fn warn_about_kernel(p: &Parser<'_>, cf: &ProtoConfig) {
    let Some(table) = cf.mpls_channel().and_then(|c| c.table.as_ref()) else { return };
    let kernels = p.cf.protos.iter().filter(|c| c.class.id == ProtoClassId::Kernel);
    let kernels: Vec<_> = kernels.filter_map(|k| Some((k, k.channel(NetType::Mpls)?))).collect();
    let gets_entries = |c: &ChannelConfig| {
        c.table.as_ref().is_some_and(|t| Rc::ptr_eq(t, table)) && !matches!(c.out_filter, FilterRef::Reject)
    };
    match kernels.first() {
        None => p.warn(format!(
            "No protocol 'kernel' has a channel 'mpls', so packets with labels of protocol {} are lost here",
            cf.name
        )),
        Some((k, _)) if !kernels.iter().any(|(_, c)| gets_entries(c)) => p.warn(format!(
            "Protocol {} does not install labels of protocol {}, so packets with them are lost here. \
             It needs the channel 'mpls {{ table {}; export all; }}'",
            k.name, cf.name, table.name
        )),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bird_testkit::Lab;

    #[test]
    fn options_from_a_template() {
        let mut lab = Lab::new(&[&crate::SR, &bird_proto_ospf::OSPF]);
        lab.configure(
            "ipv4 table lsp4; mpls domain d { label range far { start 50000; length 500; }; } mpls table mtab;
             protocol ospf v2 o { ipv4; area 0 { }; }
             template sr t {
                 ipv4 { table lsp4; }; mpls { table mtab; }; global block far;
                 prefix sid 192.0.2.1/32 index 1 { anycast; };
                 prefix sid 192.0.2.2/32 index 2;
                 interface \"a\" { adjacency sid 15001; };
             }
             protocol sr s from t { prefix sid 192.0.2.1/32 index 7 { php off; }; prefix sid 192.0.2.3/32 index 3; }",
        );
        let c = lab.proto("s").cf.spec::<SrConfig>();
        let own = |i: u8, index, egress_label| OwnPrefix {
            net: NetAddr::host(Ip4::new(192, 0, 2, i).into()),
            index,
            egress_label,
            anycast: false,
        };
        let expected =
            [own(1, 7, EgressLabel::Own), own(2, 2, EgressLabel::Implicit), own(3, 3, EgressLabel::Implicit)];
        assert_eq!(c.prefixes, expected);
        assert!(c.ifaces.is_empty());
        let options = c.options(0);
        assert_eq!((options.global, options.local), (block_of((50000, 50500)), block_of((15000, 16000))));
        assert_eq!((c.igp.get().name.as_ref(), c.end_of_blocks()), ("o", 50500));
    }
}
