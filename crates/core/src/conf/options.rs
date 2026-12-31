//! Options shared by protocols: channels, common protocol options, interface
//! patterns, passwords and BFD options (`nest/config.Y`, `nest/mpls.Y`,
//! `proto/bfd/config.Y`).

use super::lexer::Tok;
use super::{CfResult, Parser, ProtoConfig};
use crate::bfd::BfdOptions;
use crate::channel::{ChannelConfig, Limit, LimitAction};
use crate::filter::{Filter, FilterRef, Val};
use crate::iface::{IfacePatt, IfacePattNode};
use crate::mpls::{LabelPolicy, MplsChannelSpec};
use crate::password::Password;
use crate::proto::*;
use crate::table::RaMode;
use bird_lib::mac::MacAlg;
use bird_lib::{Btime, NetAddr, NetType};
use std::rc::Rc;
use std::sync::Arc;

/// Network types of tables and channels with their keywords. Longer sequences
/// go first.
const NET_TYPES: &[(&[&str], NetType)] = &[
    (&["ipv4"], NetType::Ip4),
    (&["ipv6", "sadr"], NetType::Ip6Sadr),
    (&["ipv6"], NetType::Ip6),
    (&["vpn4"], NetType::Vpn4),
    (&["vpn6"], NetType::Vpn6),
    (&["roa4"], NetType::Roa4),
    (&["roa6"], NetType::Roa6),
    (&["flow4"], NetType::Flow4),
    (&["flow6"], NetType::Flow6),
    (&["eth"], NetType::Eth),
    (&["aspa"], NetType::Aspa),
    (&["evpn"], NetType::Evpn),
];

const DEBUG_FLAGS: &[(&str, u32)] = &[
    ("states", D_STATES),
    ("routes", D_ROUTES),
    ("filters", D_FILTERS),
    ("interfaces", D_IFACES),
    ("events", D_EVENTS),
    ("packets", D_PACKETS),
];
const MRTDUMP_FLAGS: &[(&str, u32)] = &[("states", MD_STATES), ("messages", MD_MESSAGES)];

/// Authentication types of BFD, RFC 5880 section 4.1.
const BFD_AUTH_TYPES: &[(&[&str], u8, Option<MacAlg>)] = &[
    (&["none"], 0, None),
    (&["simple"], 1, None),
    (&["keyed", "md5"], 2, Some(MacAlg::Md5)),
    (&["meticulous", "keyed", "md5"], 3, Some(MacAlg::Md5)),
    (&["keyed", "sha1"], 4, Some(MacAlg::Sha1)),
    (&["meticulous", "keyed", "sha1"], 5, Some(MacAlg::Sha1)),
];

const PASSWORD_ALGORITHMS: &[(&[&str], MacAlg)] = &[
    (&["keyed", "md5"], MacAlg::Md5),
    (&["keyed", "sha1"], MacAlg::Sha1),
    (&["keyed", "sha256"], MacAlg::Sha256),
    (&["keyed", "sha384"], MacAlg::Sha384),
    (&["keyed", "sha512"], MacAlg::Sha512),
    (&["hmac", "md5"], MacAlg::HmacMd5),
    (&["hmac", "sha1"], MacAlg::HmacSha1),
    (&["hmac", "sha256"], MacAlg::HmacSha256),
    (&["hmac", "sha384"], MacAlg::HmacSha384),
    (&["hmac", "sha512"], MacAlg::HmacSha512),
    (&["blake2s128"], MacAlg::Blake2s128),
    (&["blake2s256"], MacAlg::Blake2s256),
    (&["blake2b256"], MacAlg::Blake2b256),
    (&["blake2b512"], MacAlg::Blake2b512),
];

/// Option of one password.
enum PasswordParam {
    GenerateFrom(Btime),
    GenerateTo(Btime),
    AcceptFrom(Btime),
    AcceptTo(Btime),
    From(Btime),
    To(Btime),
    Id(u32),
    Algorithm(MacAlg),
}

impl Parser<'_> {
    // Flags

    /// `all`, `off` or a list of flags in braces.
    pub(crate) fn flag_mask(&mut self, flags: &[(&str, u32)]) -> CfResult<u32> {
        if self.eat_kw("all")? {
            return Ok(!0);
        }
        if self.eat_kw("off")? {
            return Ok(0);
        }
        if !self.at("{") {
            return self.syntax_error();
        }
        self.advance()?;
        let mut mask = 0;
        loop {
            let Some((name, flag)) = flags.iter().find(|f| self.at_kw(f.0)) else {
                return self.syntax_error();
            };
            self.expect_kw(name)?;
            mask |= flag;
            if !self.eat(",")? {
                break;
            }
        }
        self.expect("}")?;
        Ok(mask)
    }
    /// Debug flags: `all`, `off` or `{ states, routes, ... }` (`debug_mask`).
    pub fn debug_mask(&mut self) -> CfResult<u32> {
        self.flag_mask(DEBUG_FLAGS)
    }
    pub fn mrtdump_mask(&mut self) -> CfResult<u32> {
        self.flag_mask(MRTDUMP_FLAGS)
    }
    /// Traffic class of sent packets: `class N` or `dscp N` (`tos`), `None` when
    /// there is neither.
    pub fn tos(&mut self) -> CfResult<Option<u8>> {
        if self.eat_kw("class")? {
            return Ok(Some(self.expr_range(0, 255, "TX class must be in range 0-255")? as u8 & 0xfc));
        }
        if self.eat_kw("dscp")? {
            return Ok(Some((self.expr_range(0, 63, "TX DSCP must be in range 0-63")? as u8) << 2));
        }
        Ok(None)
    }

    // Interface patterns

    /// List of interface patterns (`iface_patt_list`). Prefixes are refused
    /// unless `allow_prefix` is set.
    pub fn iface_patt(&mut self, allow_prefix: bool) -> CfResult<IfacePatt> {
        let mut list = vec![self.iface_patt_node()?];
        while self.eat(",")? {
            list.push(self.iface_patt_node()?);
        }
        if !allow_prefix && list.iter().any(|n| n.pattern.is_none() || n.prefix.is_some()) {
            self.look_ahead();
            return self.err("Interface name/mask expected, not IP prefix");
        }
        Ok(IfacePatt(list))
    }
    fn iface_patt_node(&mut self) -> CfResult<IfacePattNode> {
        let positive = !self.eat("-")?;
        let (pattern, prefix) = self.iface_patt_body()?;
        Ok(IfacePattNode { positive, pattern, prefix })
    }
    fn iface_patt_body(&mut self) -> CfResult<(Option<String>, Option<NetAddr>)> {
        if matches!(self.tok, Tok::Ip4(_) | Tok::Ip6(_)) {
            return Ok((None, Some(self.net_or_ipa()?)));
        }
        let v = match self.opttext()? {
            Some(s) => Val::String(s),
            None => self.conf_expr()?,
        };
        match v {
            Val::Ip(a) => Ok((None, Some(NetAddr::host(a)))),
            Val::Net(n) if n.net_type().is_ip() => Ok((None, Some(n))),
            Val::String(s) => {
                let net = matches!(self.tok, Tok::Ip4(_) | Tok::Ip6(_)) || self.at_conf_expr();
                let prefix = if net { Some(self.net_or_ipa()?) } else { None };
                Ok((Some(s.to_string()), prefix))
            }
            _ => self.err("String or IP address/prefix expected"),
        }
    }

    // Passwords

    pub fn at_password_list(&self) -> bool {
        self.at_kw("password") || self.at_kw("key") || self.at_kw("passwords")
    }
    /// `password ... [{ ... }]` or `passwords { password ...; ... }`. New items
    /// are appended to `list`, as implicit identifiers go on through all
    /// statements of a block.
    pub fn password_list(&mut self, list: &mut Vec<Password>) -> CfResult {
        if !self.eat_kw("passwords")? {
            return self.password_item(list);
        }
        self.expect("{")?;
        while !self.eat("}")? {
            self.password_item(list)?;
            self.expect(";")?;
        }
        Ok(())
    }
    fn password_item(&mut self, list: &mut Vec<Password>) -> CfResult {
        if self.one_of(&["password", "key"])?.is_none() {
            return self.syntax_error();
        }
        let key: Arc<[u8]> = match self.bytestring_or_text()? {
            Val::String(s) => bird_lib::text::encode(&s)[..].into(),
            Val::Bytestring(b) => b[..].into(),
            _ => return self.err("Bytestring or string expected"),
        };
        let mut p = Password {
            key,
            id: list.len() as u32 + 1,
            alg: None,
            accept_from: Btime::ZERO,
            accept_to: Btime::ZERO,
            generate_from: Btime::ZERO,
            generate_to: Btime::ZERO,
        };
        if self.eat("{")? {
            let mut params = vec![];
            while !self.eat("}")? {
                params.push(self.password_param()?);
                self.expect(";")?;
            }
            // The original applies parameters from the last one to the first
            // one, so that a repeated parameter has its first value.
            params.into_iter().rev().for_each(|x| x.apply(&mut p));
        }
        if p.id > 255 {
            // Without an explicit one in a long list. Packets have the lower bits.
            self.warn("Password ID must be in range 0-255");
        }
        p.validate_length().or_else(|e| self.err(e))?;
        list.push(p);
        Ok(())
    }
    fn password_param(&mut self) -> CfResult<PasswordParam> {
        use PasswordParam::*;
        type OfTime = fn(Btime) -> PasswordParam;
        const TIMES: &[(&[&str], OfTime)] = &[
            (&["generate", "from"], GenerateFrom),
            (&["generate", "to"], GenerateTo),
            (&["accept", "from"], AcceptFrom),
            (&["accept", "to"], AcceptTo),
            (&["from"], From),
            (&["to"], To),
        ];
        for (kws, f) in TIMES {
            if self.eat_kws(kws)? {
                return Ok(f(self.time()?));
            }
        }
        if self.eat_kw("id")? {
            return Ok(Id(self.expr_range(0, 255, "Password ID must be in range 0-255")?));
        }
        self.expect_kw("algorithm")?;
        match self.password_algorithm()? {
            Some(alg) => Ok(Algorithm(alg)),
            None => self.syntax_error(),
        }
    }
    /// Name of a hash function, such as `hmac sha1` (`password_algorithm`).
    pub fn password_algorithm(&mut self) -> CfResult<Option<MacAlg>> {
        for (kws, alg) in PASSWORD_ALGORITHMS {
            if self.eat_kws(kws)? {
                return Ok(Some(*alg));
            }
        }
        Ok(None)
    }

    // BFD

    /// Authentication type of BFD: its number and the hash function.
    pub fn bfd_auth_type(&mut self) -> CfResult<(u8, Option<MacAlg>)> {
        for (kws, ty, alg) in BFD_AUTH_TYPES {
            if self.eat_kws(kws)? {
                return Ok((*ty, *alg));
            }
        }
        self.syntax_error()
    }
    /// Final check of BFD passwords, which get the algorithm of the
    /// authentication type.
    pub fn bfd_passwords(&self, auth_type: u8, list: Vec<Password>) -> CfResult<Option<Rc<Vec<Password>>>> {
        if (auth_type == 0) != list.is_empty() {
            self.warn("Authentication and password options should be used together");
        }
        if list.iter().any(|p| p.alg.is_some()) {
            return self.err("Password algorithm option not available in BFD protocol");
        }
        let alg = BFD_AUTH_TYPES.iter().find(|t| t.1 == auth_type).and_then(|t| t.2);
        let list: Vec<_> = list.into_iter().map(|p| Password { alg, ..p }).collect();
        Ok((!list.is_empty()).then(|| Rc::new(list)))
    }
    /// BFD options of a protocol: `{ ... }` after the keyword `bfd` (`bfd_opts`).
    /// Options which are not mentioned are kept; zeros stand for defaults.
    pub fn bfd_options(&mut self, o: &mut BfdOptions) -> CfResult {
        let mut passwords = vec![];
        self.block(|p| p.bfd_option(o, &mut passwords))?;
        o.passwords = self.bfd_passwords(o.auth_type.unwrap_or(0), passwords)?;
        Ok(())
    }
    fn bfd_option(&mut self, o: &mut BfdOptions, passwords: &mut Vec<Password>) -> CfResult {
        if self.eat_kw("interval")? {
            o.min_rx_int = self.bfd_own_interval()?;
            o.min_tx_int = o.min_rx_int;
        } else if self.eat_kws(&["min", "rx", "interval"])? {
            o.min_rx_int = self.bfd_own_interval()?;
        } else if self.eat_kws(&["min", "tx", "interval"])? {
            o.min_tx_int = self.bfd_own_interval()?;
        } else if self.eat_kws(&["idle", "tx", "interval"])? {
            o.idle_tx_int = Some(self.bfd_idle_interval(0)?).filter(|v| v.0 > 0);
        } else if self.eat_kw("multiplier")? {
            let n = self.expr_clamped(0, 255, "BFD multiplier")? as u8;
            o.multiplier = (n > 0).then_some(n);
        } else if self.eat_kw("passive")? {
            o.passive = Some(self.bool()?);
        } else if self.eat_kw("graceful")? {
            o.mode = crate::bfd::BFD_MODE_GRACEFUL;
        } else if self.eat_kw("authentication")? {
            o.auth_type = Some(self.bfd_auth_type()?.0);
        } else if self.at_password_list() {
            self.password_list(passwords)?;
        } else {
            return self.syntax_error();
        }
        Ok(())
    }
    /// Detection multiplier, a nonzero octet of packets.
    pub fn bfd_multiplier(&mut self) -> CfResult<u8> {
        Ok(self.expr_clamped(1, 255, "BFD multiplier")? as u8)
    }
    /// Interval in a packet, 32 bits of microseconds. Zero has a special meaning
    /// there.
    pub fn bfd_interval(&mut self) -> CfResult<Btime> {
        self.bfd_interval_from(1)
    }
    /// Interval in options of a protocol, where zero stands for the default.
    fn bfd_own_interval(&mut self) -> CfResult<Option<Btime>> {
        Ok(Some(self.bfd_interval_from(0)?).filter(|v| v.0 > 0))
    }
    /// Value of `idle tx interval`.
    pub fn bfd_idle_interval(&mut self, least: i64) -> CfResult<Btime> {
        let v = self.bfd_interval_from(least)?;
        if v.0 > 0 && v < Btime::secs(1) {
            self.warn("BFD idle tx interval must be at least 1 s for sessions which are not up, using 1 s");
        }
        Ok(v)
    }
    fn bfd_interval_from(&mut self, least: i64) -> CfResult<Btime> {
        let v = self.expr_us()?;
        let used = v.clamp(Btime(least), Btime::secs(4294));
        if used != v {
            let limit = if v < used { format!("{least} us") } else { "4294 s".into() };
            self.warn(format!("BFD interval must be in range {least} us - 4294 s, using {limit}"));
        }
        Ok(used)
    }

    // Filters

    /// `filter X`, `filter { ... }`, `where term`, `all`, `none`
    /// (`imexport`).
    pub fn imexport(&mut self) -> CfResult<FilterRef> {
        if self.eat_kw("filter")? {
            self.filter()
        } else if self.eat_kw("where")? {
            Ok(FilterRef::Filter(crate::filter::parse::where_filter(self)?))
        } else {
            match self.one_of(&["all", "none"])? {
                Some(0) => Ok(FilterRef::Accept),
                Some(_) => Ok(FilterRef::Reject),
                None => self.syntax_error(),
            }
        }
    }

    /// Name of a filter or an anonymous one, after the keyword (`filter`).
    pub fn filter(&mut self) -> CfResult<FilterRef> {
        if self.at_symbol_known() {
            return match self.symbol_known()?.filter() {
                Some(f) => Ok(FilterRef::Filter(f)),
                None => self.err("Filter name required"),
            };
        }
        self.push_scope(None, true);
        let root = crate::filter::parse::filter_body(self)?;
        self.pop_scope();
        Ok(FilterRef::Filter(Rc::new(Filter { id: None, root })))
    }

    // Channels

    /// Type of a table or channel such as `ipv4` or `flow6` (`net_type_base`),
    /// without `mpls` and `neighbor`.
    pub fn net_type(&mut self) -> CfResult<Option<NetType>> {
        for (kws, ty) in NET_TYPES {
            if self.eat_kws(kws)? {
                // It might be `ipv6 sadr`.
                if *ty == NetType::Ip6 {
                    self.look_ahead();
                }
                return Ok(Some(*ty));
            }
        }
        Ok(None)
    }

    /// Channel with default options (`channel_config_new`).
    pub fn channel_new(&self, cf: &ProtoConfig, name: &str, ty: NetType) -> CfResult<ChannelConfig> {
        if !cf.class.channel_mask.contains(&ty) {
            return self.err("Unsupported channel type");
        }
        let common = matches!(ty, NetType::Mpls | NetType::Neighbor);
        if !common && cf.net_type.is_some_and(|t| t != ty) {
            return self.err("Different channel type");
        }
        let mut ch = self.channel_basic(cf, name, ty);
        ch.table = self.cf.def_tables.get(ty as usize).cloned().flatten();
        Ok(ch)
    }
    /// Channel without a table and checks of its type, as used by the pipe
    /// protocol.
    pub fn channel_basic(&self, cf: &ProtoConfig, name: &str, ty: NetType) -> ChannelConfig {
        ChannelConfig {
            name: name.into(),
            net_type: ty,
            table: None,
            in_filter: FilterRef::Accept,
            out_filter: FilterRef::Reject,
            rx_limit: Limit::default(),
            in_limit: Limit::default(),
            out_limit: Limit::default(),
            ra_mode: RaMode::Optimal,
            preference: cf.class.preference,
            debug: self.cf.channel_default_debug,
            merge_limit: 0,
            in_keep_filtered: false,
            rpki_reload: true,
            rpki_interval: Btime::ZERO,
            bmp_hack: false,
            copy: false,
            damping: None,
            spec: None,
        }
    }
    /// New channel or the one inherited from a template
    /// (`channel_config_get`). The latter has its `spec` already. The caller puts
    /// the channel back by [`Parser::channel_end`].
    pub fn channel_start(
        &mut self,
        cf: &mut ProtoConfig,
        name: &str,
        ty: NetType,
    ) -> CfResult<ChannelConfig> {
        match cf.channels.iter().find(|c| c.name == name) {
            Some(c) if !c.copy => self.err(format!("Multiple {name} channels")),
            Some(c) => Ok(ChannelConfig { copy: false, ..(**c).clone() }),
            None => self.channel_new(cf, name, ty),
        }
    }
    /// Common channel option without the final semicolon (`channel_item`);
    /// `false` when it is not one.
    pub fn channel_item(&mut self, _cf: &ProtoConfig, ch: &mut ChannelConfig) -> CfResult<bool> {
        if self.eat_kw("debug")? {
            ch.debug = self.debug_mask()?;
            return Ok(true);
        }
        let ty = ch.net_type;
        self.channel_item_basic(ch, Some(ty))
    }
    /// Channel options except `debug`, which has another meaning in the pipe
    /// protocol (`channel_item_`). The table must have the type `ty`.
    pub fn channel_item_basic(&mut self, ch: &mut ChannelConfig, ty: Option<NetType>) -> CfResult<bool> {
        if self.eat_kw("table")? {
            let t = self.rtable()?;
            if ty.is_some_and(|ty| ty != t.addr_type) {
                return self.err("Incompatible table type");
            }
            ch.table = Some(t);
        } else if self.eat_kw("import")? {
            self.channel_import(ch)?;
        } else if self.eat_kw("export")? {
            if self.eat_kw("limit")? {
                ch.out_limit = self.limit_spec()?;
            } else {
                ch.out_filter = self.imexport()?;
            }
        } else if self.eat_kws(&["receive", "limit"])? {
            ch.rx_limit = self.limit_spec()?;
        } else if self.eat_kw("preference")? {
            ch.preference = self.expr_u16()?;
        } else if self.eat_kws(&["rpki", "reload"])? {
            if self.eat_kw("interval")? {
                ch.rpki_interval = Btime::secs(self.expr()?.into());
            } else {
                ch.rpki_reload = self.bool()?;
            }
        } else {
            return Ok(false);
        }
        Ok(true)
    }
    fn channel_import(&mut self, ch: &mut ChannelConfig) -> CfResult {
        if self.eat_kw("limit")? {
            ch.in_limit = self.limit_spec()?;
        } else if self.eat_kws(&["keep", "filtered"])? {
            ch.in_keep_filtered = self.bool()?;
        } else if self.eat_kw("damping")? {
            ch.damping = crate::damping::parse_damping(self)?;
        } else {
            ch.in_filter = self.imexport()?;
        }
        Ok(())
    }
    fn limit_spec(&mut self) -> CfResult<Limit> {
        if self.eat_kw("off")? {
            return Ok(Limit::default());
        }
        let limit = self.expr()?;
        let mut action = LimitAction::Disable;
        if self.eat_kw("action")? {
            const ACTIONS: &[(&str, LimitAction)] = &[
                ("warn", LimitAction::Warn),
                ("block", LimitAction::Block),
                ("restart", LimitAction::Restart),
                ("disable", LimitAction::Disable),
            ];
            let Some((name, a)) = ACTIONS.iter().find(|a| self.at_kw(a.0)) else {
                return self.syntax_error();
            };
            self.expect_kw(name)?;
            action = *a;
        }
        Ok(Limit { limit, action, ..Limit::default() })
    }
    /// Checks at the end of a channel block; stores the channel.
    pub fn channel_end(&mut self, cf: &mut ProtoConfig, ch: ChannelConfig) -> CfResult {
        if ch.table.is_none() {
            return self.err("Routing table not specified");
        }
        match cf.channels.iter_mut().find(|c| c.name == ch.name) {
            Some(c) => *c = Rc::new(ch),
            None => cf.channels.push(Rc::new(ch)),
        }
        Ok(())
    }
    /// Whole block of a channel without special options.
    fn plain_channel(&mut self, cf: &mut ProtoConfig, name: &str, ty: NetType) -> CfResult {
        let mut ch = self.channel_start(cf, name, ty)?;
        self.opt_block(|p| if p.channel_item(cf, &mut ch)? { Ok(()) } else { p.syntax_error() })?;
        self.channel_end(cf, ch)
    }

    /// Whole MPLS channel after the keyword `mpls` (`mpls_channel`).
    fn mpls_channel(&mut self, cf: &mut ProtoConfig) -> CfResult {
        let mut ch = self.channel_start(cf, NetType::Mpls.label(), NetType::Mpls)?;
        if self.cf.mpls_domains.is_empty() {
            let name = self.default_name("mpls");
            self.mpls_domain_new(&name)?;
            self.warn("No MPLS domain defined");
        }
        if ch.spec.is_none() {
            let domain = self.cf.mpls_domains[0].clone();
            ch.spec =
                Some(Box::new(MplsChannelSpec { domain, range: None, label_policy: LabelPolicy::Prefix }));
        }
        self.opt_block(|p| {
            if p.channel_item(cf, &mut ch)? || p.mpls_channel_item(ch.spec_mut())? {
                Ok(())
            } else {
                p.syntax_error()
            }
        })?;
        let spec: &mut MplsChannelSpec = ch.spec_mut();
        // A predefined range is that of the domain, which may have been chosen later.
        let range = match spec.range.take() {
            Some(r) if !matches!(&*r.name, "static" | "dynamic") => r,
            Some(r) => spec.domain.range(&r.name),
            None => spec.domain.range("dynamic"),
        };
        spec.range = Some(range.clone());
        if range.domain != spec.domain.name {
            return self.err("MPLS label range from different MPLS domain");
        }
        self.channel_end(cf, ch)
    }
    fn mpls_channel_item(&mut self, spec: &mut MplsChannelSpec) -> CfResult<bool> {
        if self.eat_kw("domain")? {
            let Some(d) = self.symbol_known()?.mpls_domain() else {
                return self.err("MPLS domain name required");
            };
            spec.domain = d;
        } else if self.eat_kws(&["label", "range"])? {
            spec.range = Some(match self.one_of(&["static", "dynamic"])? {
                Some(i) => spec.domain.range(["static", "dynamic"][i]),
                None => match self.symbol_known()?.mpls_range() {
                    Some(r) => r,
                    None => return self.err("MPLS range name required"),
                },
            });
        } else if self.eat_kws(&["label", "policy"])? {
            const POLICIES: [LabelPolicy; 4] =
                [LabelPolicy::Static, LabelPolicy::Prefix, LabelPolicy::Aggregate, LabelPolicy::Vrf];
            let Some(i) = self.one_of(&["static", "prefix", "aggregate", "vrf"])? else {
                return self.syntax_error();
            };
            spec.label_policy = POLICIES[i];
        } else {
            return Ok(false);
        }
        Ok(true)
    }

    // Protocols

    /// Common protocol option (`proto_item`), and a channel without
    /// protocol-specific options.
    pub fn proto_item(&mut self, cf: &mut ProtoConfig) -> CfResult<bool> {
        if self.eat_kw("disabled")? {
            cf.disabled = self.bool()?;
        } else if self.eat_kw("debug")? {
            cf.debug = self.debug_mask()?;
        } else if self.eat_kw("mrtdump")? {
            cf.mrtdump = self.mrtdump_mask()?;
        } else if self.eat_kws(&["router", "id"])? {
            cf.router_id = self.idval()?;
        } else if self.eat_kw("hostname")? {
            cf.hostname = Some(self.text()?.to_string());
        } else if self.eat_kw("vrf")? {
            cf.vrf = if self.eat_kw("default")? {
                None
            } else {
                let name = self.text()?;
                Some(self.core.if_get_by_name(&name))
            };
            cf.vrf_set = true;
        } else {
            return self.proto_channel(cf);
        }
        Ok(true)
    }
    fn proto_channel(&mut self, cf: &mut ProtoConfig) -> CfResult<bool> {
        let mask = cf.class.channel_mask;
        if mask.is_empty() {
            return Ok(false);
        }
        if mask.contains(&NetType::Mpls) && self.eat_kw("mpls")? {
            self.mpls_channel(cf)?;
        } else if mask.contains(&NetType::Neighbor) && self.eat_kw("neighbors")? {
            self.plain_channel(cf, "neighbors", NetType::Neighbor)?;
        } else if let Some(ty) = self.net_type()? {
            self.plain_channel(cf, ty.label(), ty)?;
        } else {
            return Ok(false);
        }
        Ok(true)
    }
    /// Protocol without channel blocks gets the default main channel, for use
    /// in `postconfig` hooks.
    pub fn default_channel(&mut self, cf: &mut ProtoConfig, ty: NetType) -> CfResult {
        if cf.channels.is_empty() {
            let ch = self.channel_new(cf, ty.label(), ty)?;
            self.channel_end(cf, ch)?;
        }
        Ok(())
    }
}

impl PasswordParam {
    fn apply(self, p: &mut Password) {
        match self {
            PasswordParam::GenerateFrom(t) => p.generate_from = t,
            PasswordParam::GenerateTo(t) => p.generate_to = t,
            PasswordParam::AcceptFrom(t) => p.accept_from = t,
            PasswordParam::AcceptTo(t) => p.accept_to = t,
            PasswordParam::From(t) => {
                p.generate_from = t;
                p.accept_from = t;
            }
            PasswordParam::To(t) => {
                p.generate_to = t;
                p.accept_to = t;
            }
            PasswordParam::Id(n) => p.id = n,
            PasswordParam::Algorithm(a) => p.alg = Some(a),
        }
    }
}
