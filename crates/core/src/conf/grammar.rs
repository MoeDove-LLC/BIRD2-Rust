//! Top-level statements (`nest/config.Y`, `nest/mpls.Y`,
//! `sysdep/unix/config.Y`).

use super::lexer::{errno_text, Tok};
use super::{CfResult, CliConfig, Parser, ProtoConfig, ReadMode, SymClass, SymRef};
use crate::channel::ChannelConfig;
use crate::filter::Val;
use crate::log::{Level, LogConfig, LogTarget};
use crate::mpls::{MplsDomainConfig, MplsRangeConfig};
use crate::proto::{ProtoClass, ProtoId};
use crate::table::{TableConfig, TableId, TableOpts};
use bird_lib::time::TimeFormat;
use bird_lib::time::{MS, S};
use bird_lib::{Btime, IpAddr, NetMask, NetType};
use bird_sys::proc::{check_output, Access};
use std::cell::{Cell, RefCell};
use std::rc::Rc;

/// `MPLS_MAX_LABEL`, the first number which is not a label.
const MPLS_MAX_LABEL: u32 = 1 << 20;
const MIN_LOG_LIMIT: u32 = 16384;
const SYSLOG_PORT: u16 = 514;
/// Marks a table without a configured period until the end of parsing.
const GC_PERIOD_UNSET: Btime = Btime::INFINITY;

const LOG_CLASSES: &[(&str, u32)] = &[
    ("debug", 1 << Level::Debug as u32),
    ("trace", 1 << Level::Trace as u32),
    ("info", 1 << Level::Info as u32),
    ("remote", 1 << Level::Remote as u32),
    ("warning", 1 << Level::Warn as u32),
    ("error", 1 << Level::Err as u32),
    ("auth", 1 << Level::Auth as u32),
    ("fatal", 1 << Level::Fatal as u32),
    ("bug", 1 << Level::Bug as u32),
];

/// Names of protocols of the original. Some of them may be missing here, which
/// deserves a better message than a syntax error.
const UPSTREAM_PROTOCOLS: &[&str] = &[
    "aggregator",
    "babel",
    "bfd",
    "bgp",
    "bmp",
    "bridge",
    "device",
    "direct",
    "evpn",
    "kernel",
    "l3vpn",
    "mrt",
    "ospf",
    "perf",
    "pipe",
    "radv",
    "rip",
    "rpki",
    "static",
];

/// Parse the whole configuration.
pub(crate) fn parse_config(p: &mut Parser<'_>) -> CfResult {
    super::iproute::define_constants(p)?;
    for (name, ty) in [("master4", NetType::Ip4), ("master6", NetType::Ip6)] {
        let s = p.new_symbol(&name.into(), false)?;
        p.table_new(&s, ty)?;
    }
    while *p.peek() != Tok::End {
        p.statement()?;
    }
    p.check_table_orders()?;
    p.tables_postconfig()?;
    if p.cf.protos.is_empty() {
        // The original reports the position before the first token.
        p.last = super::lexer::Pos { line: 1, ..Default::default() };
        return p.err("No protocol is specified in the config file");
    }
    p.check_labelled();
    p.check_vpn_tables()?;
    p.run_end_checks()
}

impl Parser<'_> {
    fn statement(&mut self) -> CfResult {
        if self.eat(";")? {
            return Ok(());
        }
        if self.eat_kw("define")? {
            return self.define_constant();
        }
        if self.eat_kw("protocol")? {
            return self.protocol(false);
        }
        if self.eat_kw("template")? {
            return self.protocol(true);
        }
        if self.eat_kws(&["mpls", "domain"])? {
            return self.mpls_domain();
        }
        if let Some(ty) = self.table_type()? {
            return self.table(ty);
        }
        if crate::filter::parse::parse_definition(self)? {
            return Ok(());
        }
        let globals: Vec<_> = self.core.classes.iter().filter_map(|c| c.parse_global).collect();
        for f in globals {
            if f(self)? {
                return Ok(());
            }
        }
        self.simple_statement()
    }

    /// Statements setting some global option.
    fn simple_statement(&mut self) -> CfResult {
        if self.eat_kw("debug")? {
            return self.debug_defaults();
        }
        if self.eat_kw("watchdog")? {
            if self.eat_kw("warning")? {
                self.cf.watchdog_warning = self.expr_us()?;
            } else {
                self.expect_kw("timeout")?;
                // Alarms have a resolution of seconds.
                let t = self.expr_us()?;
                self.cf.watchdog_timeout = Btime::secs((t.0 + S.0 - 1).div_euclid(S.0));
            }
            return Ok(());
        }
        if self.eat_kws(&["router", "id"])? {
            self.router_id()?;
        } else if self.eat_kw("hostname")? {
            let name = self.text()?;
            *self.cf.hostname.borrow_mut() = Some(name.to_string());
        } else if self.eat_kws(&["graceful", "restart", "wait"])? {
            self.cf.gr_wait = self.expr()?;
        } else if self.eat_kw("timeformat")? {
            self.timeformat()?;
        } else if self.eat_kw("threads")? {
            // Accepted for compatibility with BIRD 3.
            self.expr()?;
        } else if self.eat_kw("log")? {
            self.log()?;
        } else if self.eat_kw("mrtdump")? {
            self.mrtdump()?;
        } else if self.eat_kw("cli")? {
            self.cli_socket()?;
        } else {
            return self.syntax_error();
        }
        self.expect(";")
    }

    fn define_constant(&mut self) -> CfResult {
        let s = self.symbol()?;
        self.expect("=")?;
        let v = self.const_term()?;
        self.expect(";")?;
        self.define(&s, SymClass::Constant(v))?;
        Ok(())
    }

    fn router_id(&mut self) -> CfResult {
        if self.eat_kw("from")? {
            self.cf.router_id_from = Some(self.iface_patt(true)?);
        } else {
            let id = self.idval()?;
            self.cf.router_id.set(id);
        }
        Ok(())
    }

    fn debug_defaults(&mut self) -> CfResult {
        match self.one_of(&["protocols", "channels", "tables", "commands", "latency"])? {
            Some(0) => self.cf.proto_default_debug = self.debug_mask()?,
            Some(1) => self.cf.channel_default_debug = self.debug_mask()?,
            Some(2) => {
                let mask = self.debug_mask()?;
                self.cf.table_default_debug = mask;
                // The predefined tables exist already.
                for t in [NetType::Ip4, NetType::Ip6].iter().filter_map(|ty| self.cf.def_tables[*ty as usize].as_ref()) {
                    let mut opts = t.opts.borrow_mut();
                    if opts.debug == 0 {
                        opts.debug = mask;
                    }
                }
            }
            Some(3) => self.cf.cli_debug = self.expr()?,
            Some(_) if self.eat_kw("limit")? => self.cf.latency_limit = self.expr_us()?,
            Some(_) => self.cf.latency_debug = self.bool()?,
            None => return self.syntax_error(),
        }
        Ok(())
    }

    fn timeformat(&mut self) -> CfResult {
        let Some(which) = self.one_of(&["route", "protocol", "base", "log"])? else {
            return self.syntax_error();
        };
        let tf = self.timeformat_spec()?;
        let cf = &mut self.cf;
        *[&mut cf.tf_route, &mut cf.tf_proto, &mut cf.tf_base, &mut cf.tf_log][which] = tf;
        Ok(())
    }
    /// Time format: `"fmt" [limit "fmt"]` or `iso (short|long) [ms|us]`.
    pub(crate) fn timeformat_spec(&mut self) -> CfResult<TimeFormat> {
        if self.eat_kw("iso")? {
            let Some(long) = self.one_of(&["short", "long"])? else { return self.syntax_error() };
            let unit = self.one_of(&["ms", "us"])?;
            return Ok(match (long, unit) {
                (0, None) => TimeFormat::iso_short_s(),
                (0, Some(0)) => TimeFormat::iso_short_ms(),
                (0, Some(_)) => TimeFormat::iso_short_us(),
                (_, None) => TimeFormat::iso_long_s(),
                (_, Some(0)) => TimeFormat::iso_long_ms(),
                (_, Some(_)) => TimeFormat::iso_long_us(),
            });
        }
        let recent = self.text()?.to_string();
        if !self.at_expr() {
            return Ok(TimeFormat { fmt1: recent.into(), fmt2: None, limit: Btime::ZERO });
        }
        let limit = Btime::secs(self.expr()? as i64);
        Ok(TimeFormat { fmt1: recent.into(), fmt2: Some(self.text()?.to_string().into()), limit })
    }

    // Logs and sockets

    fn log(&mut self) -> CfResult {
        let target = self.log_target()?;
        let mask = if self.eat_kw("all")? { !0 } else { self.log_mask_list()? };
        self.cf.logs.push(LogConfig { target, mask, terminal: false });
        Ok(())
    }
    fn log_target(&mut self) -> CfResult<LogTarget> {
        if self.eat_kw("syslog")? {
            let name = if self.eat_kw("name")? { self.text()?.to_string() } else { program_name() };
            self.cf.syslog_name = Some(name);
            return Ok(LogTarget::Syslog);
        }
        if self.eat_kw("stderr")? {
            return Ok(LogTarget::Stderr);
        }
        if self.eat_kw("udp")? {
            let (host, addr) = match self.text_or_ipa()? {
                Val::Ip(a) => (String::new(), a),
                v => (if let Val::String(s) = v { s.to_string() } else { String::new() }, IpAddr::NONE),
            };
            let port = if self.eat_kw("port")? { self.expr_u16()? } else { SYSLOG_PORT };
            return Ok(LogTarget::Udp { host, addr, port });
        }
        // Not a keyword of the original, so it may be the name of a constant.
        if self.at_kw("fixed") && matches!(self.peek_nth(1)?, Tok::Text(_)) {
            self.advance()?;
            let name = self.text()?.to_string();
            let limit = self.expr()?;
            let limit = self.log_limit(limit)?;
            self.check_append(&name, "log file", Access::ReadWrite)?;
            return Ok(LogTarget::FixedSize { name, limit });
        }
        let name = self.text()?.to_string();
        let (mut limit, mut backup) = (0, String::new());
        if self.at_expr() {
            let size = self.expr()?;
            backup = self.text()?.to_string();
            limit = self.log_limit(size)?;
        }
        self.check_append(&name, "log file", Access::Write)?;
        Ok(LogTarget::File { name, limit, backup })
    }
    fn log_limit(&self, limit: u32) -> CfResult<u64> {
        if limit < MIN_LOG_LIMIT {
            return self.err(format!("Log file size limit too low, must be at least {MIN_LOG_LIMIT}."));
        }
        Ok(limit as u64)
    }
    /// `{ class, ... }`
    pub(crate) fn log_mask_list(&mut self) -> CfResult<u32> {
        if !self.at("{") {
            return self.syntax_error();
        }
        self.flag_mask(LOG_CLASSES)
    }
    /// Check every declaration, including an MRT file superseded later.
    fn check_append(&self, name: &str, what: &str, access: Access) -> CfResult {
        let result = match self.read_mode {
            ReadMode::ParseOnly | ReadMode::Preflight => return Ok(()),
            ReadMode::Check => check_output(&bird_lib::text::path(name), access).map(drop),
            ReadMode::Load => std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(bird_lib::text::path(name))
                .map(drop),
        };
        result.map_err(|e| self.error(format!("Unable to open {what} '{name}': {}", errno_text(&e))))
    }

    fn mrtdump(&mut self) -> CfResult {
        if self.eat_kw("protocols")? {
            self.cf.proto_default_mrtdump = self.mrtdump_mask()?;
        } else {
            let name = self.text()?;
            self.check_append(&name, "MRTDump file", Access::Write)?;
            if let Some(previous) = self.cf.mrtdump_file.replace(name.to_string()) {
                self.earlier_mrtdumps.push(previous);
            }
        }
        Ok(())
    }

    fn cli_socket(&mut self) -> CfResult {
        let mut c =
            CliConfig { name: self.text()?.to_string(), restricted: false, uid: 0, gid: 0, mode: 0o660 };
        self.opt_block(|p| {
            c.restricted = true;
            p.expect_kw("restrict")
        })?;
        self.cf.cli.push(c);
        Ok(())
    }

    // Tables

    /// Type of a table when a definition of a table starts here.
    fn table_type(&mut self) -> CfResult<Option<NetType>> {
        for (kw, ty) in [("mpls", NetType::Mpls), ("neighbor", NetType::Neighbor)] {
            if self.at_kws(&[kw, "table"])? {
                self.advance()?;
                return Ok(Some(ty));
            }
        }
        self.net_type()
    }
    fn table(&mut self, ty: NetType) -> CfResult {
        self.expect_kw("table")?;
        let s = self.symbol()?;
        let t = self.table_new(&s, ty)?;
        let mut o = t.opts.borrow().clone();
        o.sorted |= self.eat_kw("sorted")?;
        self.opt_block(|p| p.table_option(ty, &mut o))?;
        t.opts.replace(o);
        Ok(())
    }
    /// New table, or the predefined one of the same type (`rt_new_table`).
    fn table_new(&mut self, s: &SymRef, ty: NetType) -> CfResult<Rc<TableConfig>> {
        let default = self.cf.def_tables[ty as usize].clone();
        if let (Some(old), Some(default), true) = (s.table(), &default, ty.is_ip()) {
            if Rc::ptr_eq(&old, default) {
                return Ok(old);
            }
        }
        let t = Rc::new(TableConfig {
            name: s.name.to_string(),
            addr_type: ty,
            opts: RefCell::new(TableOpts {
                gc_threshold: 1000,
                gc_period: GC_PERIOD_UNSET,
                debug: self.cf.table_default_debug,
                sorted: false,
                internal: false,
                trie: None,
                trie_needed: false,
                min_settle_time: Btime::secs(1),
                max_settle_time: Btime::secs(20),
            }),
            table: Cell::new(TableId::NONE),
            krt_attached: Default::default(),
        });
        self.define(s, SymClass::Table(t.clone()))?;
        self.cf.tables.push(t.clone());
        if default.is_none() {
            self.cf.def_tables[ty as usize] = Some(t.clone());
        }
        Ok(t)
    }
    fn table_option(&mut self, ty: NetType, o: &mut TableOpts) -> CfResult {
        const TRIE_TYPES: NetMask = NetMask::IP.or(NetMask::VPN).or(NetMask::ROA).or(NetType::Ip6Sadr.mask());
        if self.eat_kw("sorted")? {
            o.sorted = self.bool()?;
        } else if self.eat_kw("debug")? {
            o.debug = self.debug_mask()?;
        } else if self.eat_kw("trie")? {
            let on = self.bool()?;
            if !ty.is_in(TRIE_TYPES) {
                return self.err(format!("Trie option not supported for {} table", ty.label()));
            }
            o.trie = Some(on);
        } else if self.eat_kws(&["min", "settle", "time"])? {
            o.min_settle_time = self.expr_us()?;
        } else if self.eat_kws(&["max", "settle", "time"])? {
            o.max_settle_time = self.expr_us()?;
        } else if self.eat_kws(&["gc", "threshold"])? {
            o.gc_threshold = self.expr()?;
        } else if self.eat_kws(&["gc", "period"])? {
            o.gc_period = self.expr_us()?;
            if o.gc_period > Btime::secs(3600) {
                return self.err("GC period must be at most 3600 s");
            }
        } else {
            return self.syntax_error();
        }
        Ok(())
    }
    /// Check the final table options after all protocol declarations and
    /// possible redeclarations of master tables (`rt_postconfig`).
    fn tables_postconfig(&mut self) -> CfResult {
        let period = Btime(400 * MS.0 * self.cf.tables.len() as i64).clamp(Btime::secs(10), Btime::secs(600));
        for t in &self.cf.tables {
            let mut o = t.opts.borrow_mut();
            if o.trie_needed && o.trie == Some(false) {
                return self.err(format!("Flowspec validation requires base table ({}) with trie", t.name));
            }
            if o.gc_period == GC_PERIOD_UNSET {
                o.gc_period = period;
            }
        }
        Ok(())
    }

    // MPLS domains

    fn mpls_domain(&mut self) -> CfResult {
        let s = self.symbol()?;
        let d = self.mpls_domain_new(&s)?;
        self.opt_block(
            |p| {
                if p.eat_kws(&["label", "range"])? {
                    p.mpls_range(&d)
                } else {
                    p.syntax_error()
                }
            },
        )?;
        self.check_mpls_ranges(&d);
        Ok(())
    }
    /// Domain with predefined ranges (`mpls_domain_config_new`).
    pub(super) fn mpls_domain_new(&mut self, s: &SymRef) -> CfResult<Rc<MplsDomainConfig>> {
        let range = |name: &str, start, length| {
            let (domain, name) = (s.name.to_string(), name.to_string());
            Rc::new(MplsRangeConfig {
                domain,
                name,
                start: Some(start),
                length: Some(length),
                implicit: true,
            })
        };
        let ranges = vec![range("static", 16, 984), range("dynamic", 1000, 9000)];
        let d = Rc::new(MplsDomainConfig { name: s.name.to_string(), ranges: RefCell::new(ranges) });
        self.define(s, SymClass::MplsDomain(d.clone()))?;
        self.cf.mpls_domains.push(d.clone());
        Ok(d)
    }
    fn mpls_range(&mut self, d: &Rc<MplsDomainConfig>) -> CfResult {
        let s = self.symbol()?;
        let predefined = s.is_void() && s.keyword && matches!(&*s.name, "static" | "dynamic");
        let mut r = if predefined {
            MplsRangeConfig { implicit: false, ..(*d.range(&s.name)).clone() }
        } else {
            let (domain, name) = (d.name.clone(), s.name.to_string());
            MplsRangeConfig { domain, name, start: None, length: None, implicit: false }
        };
        let sym =
            if predefined { None } else { Some(self.define(&s, SymClass::MplsRange(Rc::new(r.clone())))?) };
        self.opt_block(|p| p.mpls_range_option(&mut r))?;
        let (Some(start), Some(length)) = (r.start, r.length) else {
            return self.err("MPLS label range start and length must be specified");
        };
        if start + length > MPLS_MAX_LABEL {
            return self.err("MPLS label range end must be less than 2^20");
        }
        let r = Rc::new(r);
        let mut ranges = d.ranges.borrow_mut();
        match sym {
            Some(sym) => {
                *sym.class.borrow_mut() = SymClass::MplsRange(r.clone());
                ranges.push(r);
            }
            None => ranges.iter_mut().filter(|x| x.name == r.name).for_each(|x| *x = r.clone()),
        }
        Ok(())
    }
    fn mpls_range_option(&mut self, r: &mut MplsRangeConfig) -> CfResult {
        if self.eat_kw("start")? {
            let msg = "MPLS label range start must be less than 2^20";
            r.start = Some(self.expr_range(0, MPLS_MAX_LABEL - 1, msg)?);
        } else if self.eat_kw("length")? {
            let msg = "MPLS label range length must be less than 2^20";
            let len = self.expr_range(0, MPLS_MAX_LABEL - 1, msg)?;
            if len == 0 {
                return self.err("MPLS label range length must be nonzero");
            }
            r.length = Some(len);
        } else {
            return self.syntax_error();
        }
        Ok(())
    }
    /// Warn about ranges which overlap (`mpls_domain_postconfig`).
    fn check_mpls_ranges(&self, d: &MplsDomainConfig) {
        let mut ranges: Vec<_> = d.ranges.borrow().iter().filter(|r| !r.implicit).cloned().collect();
        ranges.sort_by_key(|r| r.start);
        let mut last: Option<(Rc<MplsRangeConfig>, u32)> = None;
        for r in ranges {
            let (lo, hi) = (r.start.unwrap_or(0), r.start.unwrap_or(0) + r.length.unwrap_or(0));
            if let Some((prev, _)) = last.as_ref().filter(|l| lo < l.1) {
                self.warn(format!("MPLS label ranges {} and {} intersect", prev.name, r.name));
            }
            if last.as_ref().is_none_or(|l| hi > l.1) {
                last = Some((r, hi));
            }
        }
    }

    // Protocols

    /// Protocol or template after the first keyword.
    fn protocol(&mut self, is_template: bool) -> CfResult {
        let (class, keyword) = self.proto_class()?;
        let mut cf = ProtoConfig {
            class,
            name: class.name.into(),
            dsc: None,
            is_template,
            net_type: None,
            disabled: false,
            vrf: None,
            vrf_set: false,
            debug: self.cf.proto_default_debug,
            mrtdump: self.cf.proto_default_mrtdump,
            router_id: 0,
            hostname: None,
            channels: vec![],
            ls_areas: None,
            parent: None,
            proto: Cell::new(ProtoId::NONE),
            check_soft: None,
            spec: Box::new(()),
        };
        self.replaced_spec = None;
        (class.parse_start)(self, &mut cf, keyword)?;
        let sym = self.proto_name(&mut cf)?;
        self.block_of_items(&mut cf)?;
        (class.postconfig)(self, &mut cf)?;
        let cf = Rc::new(cf);
        *sym.class.borrow_mut() = proto_symbol(Some(cf.clone()), is_template);
        if !is_template {
            self.cf.protos.push(cf);
        }
        Ok(())
    }
    fn proto_class(&mut self) -> CfResult<(&'static ProtoClass, &'static str)> {
        let Tok::Ident(name) = self.peek().clone() else { return self.syntax_error() };
        let words = self.core.classes.iter().flat_map(|c| c.start_keywords.iter().map(move |k| (*c, *k)));
        let Some((class, keyword)) = words.into_iter().find(|w| *w.1 == *name && self.at_kw(w.1)) else {
            if self.is_keyword(&name) && !UPSTREAM_PROTOCOLS.contains(&&*name) {
                return self.syntax_error();
            }
            self.advance()?;
            return self.err(format!("Unknown protocol {name}"));
        };
        self.advance()?;
        Ok((class, keyword))
    }
    /// `[name] [from template]`, copies the template to `cf`.
    fn proto_name(&mut self, cf: &mut ProtoConfig) -> CfResult<SymRef> {
        // `from` may be a name too: `protocol static from from x`.
        let from = self.at_kw("from")
            && match self.peek_nth(1)? {
                Tok::Ident(n) => **n != *"from",
                t => *t != Tok::Op("{"),
            };
        let named = !from && !self.at("{");
        let given = if named { Some(self.symbol()?) } else { None };
        let template = if self.eat_kw("from")? { Some(self.symbol_known()?) } else { None };
        let source = match &template {
            Some(t) => Some(self.proto_source(t)?),
            None => None,
        };
        let sym = match given {
            Some(s) => self.define(&s, proto_symbol(None, cf.is_template))?,
            None => {
                let s = self.default_name(cf.class.template);
                *s.class.borrow_mut() = proto_symbol(None, cf.is_template);
                s
            }
        };
        cf.name = sym.name.clone();
        if let Some(src) = source {
            if !std::ptr::eq(src.class, cf.class) {
                return self.err("Can't copy configuration from a different protocol type");
            }
            let new = ProtoConfig { is_template: cf.is_template, ..src.duplicate(&cf.name) };
            self.replaced_spec = Some(std::mem::replace(cf, new).spec);
            for c in &mut cf.channels {
                *c = Rc::new(ChannelConfig { copy: true, ..(**c).clone() });
            }
        }
        Ok(sym)
    }
    /// Retain a declaration for `from` before postconfig fills defaults that
    /// depend on the instance. Only the resolved copy outlives the parser.
    pub fn preserve_declaration(&mut self, cf: &ProtoConfig) {
        self.declarations.insert(cf.name.clone(), Rc::new(cf.duplicate(&cf.name)));
    }
    fn proto_source(&self, s: &SymRef) -> CfResult<Rc<ProtoConfig>> {
        match &*s.class.borrow() {
            SymClass::Proto(Some(c)) => Ok(self.declarations.get(&c.name).unwrap_or(c).clone()),
            SymClass::Template(Some(c)) => Ok(c.clone()),
            _ => self.err("Template or protocol name expected"),
        }
    }
    fn block_of_items(&mut self, cf: &mut ProtoConfig) -> CfResult {
        let parse_item = cf.class.parse_item;
        self.block(|p| {
            // Generated configurations have one in each protocol. No class has an option of this
            // name, and there may be a hundred of others to compare it with.
            if p.eat_kw("description")? {
                cf.dsc = Some(p.text()?.to_string());
                return Ok(());
            }
            if parse_item(p, cf)? || p.proto_item(cf)? { Ok(()) } else { p.syntax_error() }
        })
    }
}

fn proto_symbol(cf: Option<Rc<ProtoConfig>>, template: bool) -> SymClass {
    if template {
        SymClass::Template(cf)
    } else {
        SymClass::Proto(cf)
    }
}

/// Name of the running program, as used by syslog.
fn program_name() -> String {
    let arg = std::env::args_os().next().unwrap_or_default();
    let name = std::path::Path::new(&arg).file_name().unwrap_or_default().to_string_lossy();
    if name.is_empty() {
        "bird".into()
    } else {
        name.into()
    }
}
