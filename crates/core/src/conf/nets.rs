//! Network literals (`net_*` in `conf/confbase.Y`, `conf/flowspec.Y`).

use super::lexer::Tok;
use super::{CfResult, Parser};
use crate::filter::parse::Word;
use crate::filter::Val;
use bird_lib::evpn::{EvpnEsi, EvpnNet, EVPN_VID_MAX};
use bird_lib::flowspec::{
    FlowBuilder, FlowType, FLOW_BIT_NOT, FLOW_OP_AND, FLOW_OP_EQ, FLOW_OP_FALSE, FLOW_OP_GEQ, FLOW_OP_GT,
    FLOW_OP_LEQ, FLOW_OP_LT, FLOW_OP_NEQ, FLOW_OP_OR, FLOW_OP_TRUE,
};
use bird_lib::ip::{IP4_MAX_PREFIX_LENGTH, IP6_MAX_PREFIX_LENGTH};
use bird_lib::{Ip4, Ip6, IpAddr, NetAddr, MAX_LABEL_STACK};
use std::rc::Rc;

const MAX_LABEL: u32 = (1 << 20) - 1;

impl Parser<'_> {
    /// Does an IP prefix start here, not just an address?
    fn at_prefix(&mut self) -> CfResult<bool> {
        let ip = matches!(self.tok, Tok::Ip4(_) | Tok::Ip6(_));
        Ok(ip && *self.peek_nth(1)? == Tok::Op("/"))
    }

    fn pxlen(&mut self, max: u8) -> CfResult<u8> {
        self.expect("/")?;
        let Tok::Num(n) = self.tok else { return self.expected("NUM") };
        self.advance()?;
        match u8::try_from(n) {
            Ok(n) if n <= max => Ok(n),
            _ => self.err(format!("Invalid prefix length {n}")),
        }
    }

    fn net_ip4_lit(&mut self) -> CfResult<(Ip4, u8)> {
        let Tok::Ip4(a) = self.tok else { return self.syntax_error() };
        self.advance()?;
        let len = self.pxlen(IP4_MAX_PREFIX_LENGTH)?;
        let net = a.and(Ip4::mkmask(len));
        if net != a {
            return self.err(format!("Invalid IPv4 prefix {a}/{len}, maybe you wanted {net}/{len}"));
        }
        Ok((a, len))
    }

    fn ip6_px(&mut self) -> CfResult<(Ip6, u8)> {
        let Tok::Ip6(a) = self.tok else { return self.syntax_error() };
        self.advance()?;
        Ok((a, self.pxlen(IP6_MAX_PREFIX_LENGTH)?))
    }

    fn check_ip6(&self, (a, len): (Ip6, u8)) -> CfResult {
        let net = a.and(Ip6::mkmask(len));
        if net != a {
            return self.err(format!("Invalid IPv6 prefix {a}/{len}, maybe you wanted {net}/{len}"));
        }
        Ok(())
    }

    /// `net_ip_`: an IP prefix literal.
    fn net_ip_lit(&mut self) -> CfResult<NetAddr> {
        if matches!(self.tok, Tok::Ip4(_)) {
            let (a, len) = self.net_ip4_lit()?;
            return Ok(NetAddr::ip4(a, len));
        }
        let px = self.ip6_px()?;
        self.check_ip6(px)?;
        Ok(NetAddr::ip6(px.0, px.1))
    }

    fn net_expr(&mut self, accept: fn(&NetAddr) -> bool, msg: &str) -> CfResult<NetAddr> {
        match self.conf_expr()? {
            Val::Net(n) if accept(&n) => Ok(n),
            _ => self.err(msg),
        }
    }
    pub fn net_ip4(&mut self) -> CfResult<NetAddr> {
        match self.tok {
            Tok::Ip4(_) => self.net_ip_lit(),
            _ => self.net_expr(|n| matches!(n, NetAddr::Ip4 { .. }), "IPv4 network expected"),
        }
    }
    pub fn net_ip6(&mut self) -> CfResult<NetAddr> {
        match self.tok {
            Tok::Ip6(_) => self.net_ip_lit(),
            _ => self.net_expr(|n| matches!(n, NetAddr::Ip6 { .. }), "IPv6 network expected"),
        }
    }
    pub fn net_ip(&mut self) -> CfResult<NetAddr> {
        match self.tok {
            Tok::Ip4(_) | Tok::Ip6(_) => self.net_ip_lit(),
            _ => self.net_expr(|n| n.net_type().is_ip(), "IP network expected"),
        }
    }
    /// Network or address of a lookup (`r_args_for`). An address means a network
    /// of full length.
    pub(crate) fn net_for(&mut self) -> CfResult<NetAddr> {
        let prefix = self.at_prefix()?;
        let from = matches!(self.peek_nth(1)?, Tok::Ident(n) if &**n == "from");
        match self.tok {
            Tok::Rd(rd) => {
                self.advance()?;
                Ok(match self.net_or_host_lit()? {
                    NetAddr::Ip4 { prefix, pxlen } => NetAddr::Vpn4 { rd, prefix, pxlen },
                    NetAddr::Ip6 { prefix, pxlen } => NetAddr::vpn6(rd, prefix, pxlen),
                    other => other,
                })
            }
            Tok::Ip6(d) if from => {
                self.advance()?;
                self.expect_kw("from")?;
                let Tok::Ip6(s) = self.tok else { return self.expected("IP6") };
                self.advance()?;
                self.net_sadr((d, IP6_MAX_PREFIX_LENGTH), (s, IP6_MAX_PREFIX_LENGTH))
            }
            Tok::Ip6(_) if prefix => self.net_ip6_px(false),
            Tok::Ip4(_) | Tok::Ip6(_) => self.net_or_host_lit(),
            _ if self.at_symbol_known() => match self.symbol_known()?.constant() {
                Some(Val::Ip(a)) => Ok(NetAddr::host(a)),
                Some(Val::Net(n)) if n.net_type().is_ip() || n.net_type().is_vpn() => Ok(n),
                _ => self.err("IP address or network constant expected"),
            },
            _ => self.syntax_error(),
        }
    }
    fn net_or_host_lit(&mut self) -> CfResult<NetAddr> {
        if self.at_prefix()? {
            return self.net_ip_lit();
        }
        let a = match self.tok {
            Tok::Ip4(a) => IpAddr::from(a),
            Tok::Ip6(a) => IpAddr::from(a),
            _ => return self.syntax_error(),
        };
        self.advance()?;
        Ok(NetAddr::host(a))
    }
    /// IP prefix, or an address as a prefix of full length.
    pub fn net_or_ipa(&mut self) -> CfResult<NetAddr> {
        if self.at_prefix()? {
            return self.net_ip_lit();
        }
        if matches!(self.tok, Tok::Ip4(_) | Tok::Ip6(_)) {
            return Ok(NetAddr::host(self.ipa()?));
        }
        match self.conf_expr()? {
            Val::Ip(a) => Ok(NetAddr::host(a)),
            Val::Net(n) if n.net_type().is_ip() => Ok(n),
            _ => self.err("IP address/prefix expected"),
        }
    }

    /// Network of any type (`net_any`), a literal or a constant.
    pub fn net_any(&mut self) -> CfResult<NetAddr> {
        if self.at_net()? {
            return self.net_literal();
        }
        if !self.at_symbol_known() {
            return self.syntax_error();
        }
        match self.symbol_known()?.constant() {
            Some(Val::Net(n)) => Ok(n),
            _ => self.err("Network expected"),
        }
    }
    /// May a network literal start here?
    pub fn at_net(&mut self) -> CfResult<bool> {
        if self.at_prefix()? || matches!(self.tok, Tok::Rd(_)) {
            return Ok(true);
        }
        Ok(matches!(&self.tok, Tok::Ident(n) if n.word == Word::Net) && !self.at_symbol_known())
    }

    /// `net_`: a literal of any type.
    pub fn net_literal(&mut self) -> CfResult<NetAddr> {
        match self.tok {
            Tok::Ip4(_) => return self.net_ip4_or_roa(),
            Tok::Ip6(_) => return self.net_ip6_px(true),
            Tok::Rd(rd) => {
                self.advance()?;
                return Ok(match self.net_ip_lit()? {
                    NetAddr::Ip4 { prefix, pxlen } => NetAddr::Vpn4 { rd, prefix, pxlen },
                    NetAddr::Ip6 { prefix, pxlen } => NetAddr::vpn6(rd, prefix, pxlen),
                    other => other,
                });
            }
            _ => {}
        }
        match self.one_of(&["flow4", "flow6", "eth", "mpls", "aspa", "evpn", "neighbor"])? {
            Some(0) => self.flow(false),
            Some(1) => self.flow(true),
            Some(2) => self.net_eth(),
            Some(3) => {
                let label = self.expr_cut(MAX_LABEL, "MPLS label")?;
                Ok(NetAddr::Mpls { label })
            }
            Some(4) => Ok(NetAddr::Aspa { asn: self.expr()? }),
            Some(5) => Ok(NetAddr::Evpn(Rc::new(self.net_evpn()?))),
            Some(_) => {
                let addr = self.ipa()?;
                self.expect("%")?;
                Ok(NetAddr::Neighbor { addr, ifindex: self.expr()? })
            }
            None => self.syntax_error(),
        }
    }

    /// Part of an address, whose upper bits the original loses.
    fn expr_cut(&mut self, max: u32, what: &str) -> CfResult<u32> {
        let v = self.expr()?;
        if v > max {
            self.warn(format!("{what} {v} is not in range 0-{max}, using {}", v & max));
        }
        Ok(v & max)
    }

    /// `max N as N` after a prefix.
    fn roa_tail(&mut self, pxlen: u8, max: u8) -> CfResult<Option<(u8, u32)>> {
        if !self.eat_kw("max")? {
            return Ok(None);
        }
        let m = self.expr()?;
        self.expect_kw("as")?;
        let asn = self.expr()?;
        match u8::try_from(m) {
            Ok(m) if m >= pxlen && m <= max => Ok(Some((m, asn))),
            _ => self.err(format!("Invalid max prefix length {m}")),
        }
    }
    fn net_ip4_or_roa(&mut self) -> CfResult<NetAddr> {
        let (prefix, pxlen) = self.net_ip4_lit()?;
        Ok(match self.roa_tail(pxlen, IP4_MAX_PREFIX_LENGTH)? {
            Some((max_pxlen, asn)) => NetAddr::Roa4 { prefix, pxlen, max_pxlen, asn },
            None => NetAddr::ip4(prefix, pxlen),
        })
    }
    /// IPv6 prefix, possibly with a source prefix or `roa` parameters.
    fn net_ip6_px(&mut self, roa: bool) -> CfResult<NetAddr> {
        let (prefix, pxlen) = self.ip6_px()?;
        if self.at_kw("from") && matches!(self.peek_nth(1)?, Tok::Ip6(_)) {
            self.advance()?;
            let (src, src_len) = self.ip6_px()?;
            return self.net_sadr((prefix, pxlen), (src, src_len));
        }
        self.check_ip6((prefix, pxlen))?;
        if !roa {
            return Ok(NetAddr::ip6(prefix, pxlen));
        }
        Ok(match self.roa_tail(pxlen, IP6_MAX_PREFIX_LENGTH)? {
            Some((max_pxlen, asn)) => NetAddr::Roa6 { prefix, pxlen, max_pxlen, asn },
            None => NetAddr::ip6(prefix, pxlen),
        })
    }
    fn net_sadr(&mut self, (d, dl): (Ip6, u8), (s, sl): (Ip6, u8)) -> CfResult<NetAddr> {
        let (dn, sn) = (d.and(Ip6::mkmask(dl)), s.and(Ip6::mkmask(sl)));
        if (dn, sn) != (d, s) {
            return self.err(format!(
                "Invalid SADR IPv6 prefix {d}/{dl} from {s}/{sl}, maybe you wanted {dn}/{dl} from {sn}/{sl}"
            ));
        }
        Ok(NetAddr::sadr(d, dl, s, sl))
    }
    fn net_eth(&mut self) -> CfResult<NetAddr> {
        let Tok::Mac(mac) = self.tok else { return self.expected("MAC_") };
        self.advance()?;
        let mut vid = 0;
        if self.eat_kw("vlan")? {
            let Tok::Num(_) = self.tok else { return self.expected("NUM") };
            vid = self.expr_cut(EVPN_VID_MAX, "VLAN ID")? as u16;
        }
        Ok(NetAddr::Eth { mac, vid })
    }

    fn net_evpn(&mut self) -> CfResult<EvpnNet> {
        let Some(kind) = self.one_of(&["ead", "mac", "imet", "es", "prefix"])? else {
            return self.syntax_error();
        };
        let Tok::Rd(rd) = self.tok else { return self.expected("VPN_RD") };
        self.advance()?;
        if kind == 3 {
            let esi = self.evpn_esi()?;
            return Ok(EvpnNet::Es { rd, esi, rtr: self.ipa()? });
        }
        let Tok::Num(tag) = self.tok else { return self.expected("NUM") };
        self.advance()?;
        match kind {
            0 => Ok(EvpnNet::Ead { rd, tag, esi: self.evpn_esi()? }),
            1 => {
                let Tok::Mac(mac) = self.tok else { return self.expected("MAC_") };
                self.advance()?;
                let ip = if self.eat("*")? { None } else { Some(self.ipa()?) };
                Ok(EvpnNet::Mac { rd, tag, mac, ip })
            }
            4 => {
                let n = self.net_ip_lit()?;
                Ok(EvpnNet::Prefix { rd, tag, prefix: n.prefix(), pxlen: n.pxlen() })
            }
            _ => Ok(EvpnNet::Imet { rd, tag, rtr: self.ipa()? }),
        }
    }
    pub fn evpn_esi(&mut self) -> CfResult<EvpnEsi> {
        let b = self.bytestring()?;
        match b[..].try_into() {
            Ok(esi) => Ok(EvpnEsi(esi)),
            Err(_) => self.err(format!("Invalid ESI length {}", b.len())),
        }
    }

    pub fn label_stack(&mut self) -> CfResult<Vec<u32>> {
        let mut stack = vec![self.expr()?];
        while self.eat("/")? {
            let l = self.expr()?;
            if stack.len() >= MAX_LABEL_STACK {
                return self.err("Too many labels in stack");
            }
            stack.push(l);
        }
        Ok(stack)
    }

    // Flow specifications

    /// `{ item; ... }` after `flow4` or `flow6`.
    fn flow(&mut self, ipv6: bool) -> CfResult<NetAddr> {
        let mut b = FlowBuilder::new(ipv6);
        self.expect("{")?;
        while !self.eat("}")? {
            self.flow_item(&mut b)?;
            self.expect(";")?;
        }
        match b.finalize() {
            Ok(f) if ipv6 => Ok(NetAddr::Flow6(Rc::new(f))),
            Ok(f) => Ok(NetAddr::Flow4(Rc::new(f))),
            Err(e) => self.err(format!("Invalid flow route: {}", e.text())),
        }
    }

    fn flow_item(&mut self, b: &mut FlowBuilder) -> CfResult {
        if let Some(i) = self.one_of(&["dst", "src"])? {
            return self.flow_prefix(b, [FlowType::DstPrefix, FlowType::SrcPrefix][i]);
        }
        if self.eat_kws(&["tcp", "flags"])? {
            self.flow_component(b, FlowType::TcpFlags);
            return self.flow_bitmask_ops(b);
        }
        if self.eat_kw("fragment")? {
            self.flow_component(b, FlowType::Fragment);
            return self.flow_fragment_ops(b);
        }
        let t = self.flow_numeric_type(b.is_ipv6())?;
        self.flow_component(b, t);
        self.flow_numeric_ops(b)
    }

    fn flow_prefix(&mut self, b: &mut FlowBuilder, t: FlowType) -> CfResult {
        let n = if b.is_ipv6() { self.net_ip6()? } else { self.net_ip4()? };
        let mut offset = 0;
        if b.is_ipv6() && self.eat_kw("offset")? {
            offset = self.expr()?;
            if offset > n.pxlen() as u32 {
                return self.err("Prefix offset is higher than prefix length");
            }
        }
        self.flow_component(b, t);
        let _ = b.add_prefix(&n, offset as u8);
        Ok(())
    }
    /// Begin a component. The original leaves out repeated ones without a word.
    fn flow_component(&self, b: &mut FlowBuilder, t: FlowType) {
        if b.is_repeated(t) {
            self.warn("Repeated component of a flow specification is ignored");
        }
        b.set_type(t);
    }

    fn flow_numeric_type(&mut self, ipv6: bool) -> CfResult<FlowType> {
        const TYPES: &[(&[&str], FlowType)] = &[
            (&["proto"], FlowType::IpProtocol),
            (&["next", "header"], FlowType::IpProtocol),
            (&["port"], FlowType::Port),
            (&["dport"], FlowType::DstPort),
            (&["sport"], FlowType::SrcPort),
            (&["icmp", "type"], FlowType::IcmpType),
            (&["icmp", "code"], FlowType::IcmpCode),
            (&["length"], FlowType::PacketLength),
            (&["dscp"], FlowType::Dscp),
            (&["label"], FlowType::Label),
        ];
        for (kws, t) in TYPES {
            if self.eat_kws(kws)? {
                if *t == FlowType::Label && !ipv6 {
                    return self.err("Flow label not valid in flow4");
                }
                return Ok(*t);
            }
        }
        self.syntax_error()
    }

    /// `&&` or `||` between two conditions.
    fn flow_logic_op(&mut self) -> CfResult<Option<u8>> {
        if self.eat("||")? {
            Ok(Some(FLOW_OP_OR))
        } else if self.eat("&&")? {
            Ok(Some(FLOW_OP_AND))
        } else {
            Ok(None)
        }
    }
    fn flow_num_op(&mut self) -> CfResult<Option<u8>> {
        const OPS: &[(&str, u8)] = &[
            ("=", FLOW_OP_EQ),
            ("!=", FLOW_OP_NEQ),
            ("<", FLOW_OP_LT),
            ("<=", FLOW_OP_LEQ),
            (">", FLOW_OP_GT),
            (">=", FLOW_OP_GEQ),
        ];
        for (op, code) in OPS {
            if self.eat(op)? {
                return Ok(Some(*code));
            }
        }
        Ok(self.one_of(&["false", "true"])?.map(|i| [FLOW_OP_FALSE, FLOW_OP_TRUE][i]))
    }

    /// Conditions `op value` and lists `value, lo..hi`.
    fn flow_numeric_ops(&mut self, b: &mut FlowBuilder) -> CfResult {
        let mut logic = FLOW_OP_OR;
        loop {
            match self.flow_num_op()? {
                Some(op) => self.flow_value(b, logic | op)?,
                // Without an operator, only alternatives may be joined.
                None if logic == FLOW_OP_AND => return self.syntax_error(),
                None => {
                    self.flow_range(b)?;
                    while self.eat(",")? {
                        self.flow_range(b)?;
                    }
                }
            }
            match self.flow_logic_op()? {
                Some(op) => logic = op,
                None => return Ok(()),
            }
        }
    }
    fn flow_value(&mut self, b: &mut FlowBuilder, op: u8) -> CfResult {
        let v = self.expr()?;
        self.flow_add(b, op, v)
    }
    fn flow_add(&mut self, b: &mut FlowBuilder, op: u8, v: u32) -> CfResult {
        b.check_numeric(v).or_else(|e| self.err(e))?;
        let _ = b.add_op_val(op, v);
        Ok(())
    }
    fn flow_range(&mut self, b: &mut FlowBuilder) -> CfResult {
        let lo = self.expr()?;
        if self.eat("..")? {
            self.flow_add(b, FLOW_OP_GEQ, lo)?;
            let hi = self.expr()?;
            if hi < lo {
                self.warn(format!("Range {lo}..{hi} is empty"));
            }
            self.flow_add(b, FLOW_OP_AND | FLOW_OP_LEQ, hi)
        } else {
            self.flow_add(b, FLOW_OP_EQ, lo)
        }
    }

    /// Operator joining bitmask conditions; a comma means `&&`.
    fn flow_mask_op(&mut self) -> CfResult<Option<u8>> {
        if self.eat(",")? {
            return Ok(Some(FLOW_OP_AND));
        }
        self.flow_logic_op()
    }
    fn flow_neg(&mut self) -> CfResult<bool> {
        self.eat("!")
    }
    fn flow_bitmask_ops(&mut self, b: &mut FlowBuilder) -> CfResult {
        let mut op = FLOW_OP_OR;
        loop {
            let neg = self.flow_neg()?;
            self.flow_value_mask(b, op, neg)?;
            match self.flow_mask_op()? {
                Some(o) => op = o,
                None => return Ok(()),
            }
        }
    }
    fn flow_value_mask(&mut self, b: &mut FlowBuilder, op: u8, neg: bool) -> CfResult {
        let val = self.expr()?;
        self.expect("/")?;
        let mask = self.expr()?;
        b.check_bitmask(neg, val, mask).or_else(|e| self.err(e))?;
        let _ = b.add_val_mask(op | if neg { FLOW_BIT_NOT } else { 0 }, val, mask);
        Ok(())
    }
    /// Names of flags, or numbers as for TCP flags. Conditions about several
    /// flags from other routers are shown as numbers.
    fn flow_fragment_ops(&mut self, b: &mut FlowBuilder) -> CfResult {
        const FLAGS: &[&str] = &["dont_fragment", "is_fragment", "first_fragment", "last_fragment"];
        let mut op = FLOW_OP_OR;
        loop {
            let neg = self.flow_neg()?;
            match self.one_of(FLAGS)? {
                Some(0) if b.is_ipv6() => return self.err("Flag dont_fragment not valid in flow6"),
                Some(i) => {
                    let flag = 1 << i;
                    let _ = b.add_val_mask(op, if neg { 0 } else { flag }, flag);
                }
                None if matches!(self.peek(), Tok::Num(_)) => self.flow_value_mask(b, op, neg)?,
                None => return self.syntax_error(),
            }
            match self.flow_mask_op()? {
                Some(o) => op = o,
                None => return Ok(()),
            }
        }
    }
}
