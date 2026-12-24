//! Operators and methods which depend only on their arguments (large part of
//! `filter/f-inst.c`).

use super::value::{clist_filter, eclist_filter, lclist_filter, null_adata, path_filter};
use super::{Tree, Ty, Val};
use crate::attrs::Adata;
use crate::sets::{self, Lc};
use crate::{aspath, attrs::EaType};
use bird_lib::flowspec::{FlowSpec, FlowType};
use bird_lib::{EvpnNet, Ip4, Ip6, IpAddr, MacAddr, NetAddr, NetType, Rd};
use std::cmp::Ordering;

/// Function of the filter language. Its arguments are type checked before the
/// call.
pub(super) struct Builtin {
    /// Name used in messages, `FI_*` without the prefix.
    pub name: &'static str,
    /// Name of the method, empty for operators. The first argument is the
    /// object then.
    pub method: &'static str,
    /// Types of arguments, `Void` for any type.
    pub args: &'static [Ty],
    pub ret: Ty,
    pub call: fn(&[Val]) -> Result<Val, String>,
    /// Warning for a use in the configuration.
    pub deprecated: Option<&'static str>,
}

impl PartialEq for Builtin {
    fn eq(&self, o: &Builtin) -> bool {
        self.name == o.name
    }
}
impl std::fmt::Debug for Builtin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name)
    }
}

macro_rules! def {
    ($name:literal, $method:literal, ($($t:ident $a:ident),*) -> $ret:ident, $body:expr) => {
        Builtin {
            name: $name,
            method: $method,
            args: &[$(Ty::$t),*],
            ret: Ty::$ret,
            call: |args| match args {
                [$(Val::$t($a)),*] => $body,
                _ => unreachable!("types of arguments are checked before"),
            },
            deprecated: None,
        }
    };
    // Arguments of any type
    ($name:literal, ($($a:ident),*) -> $ret:ident, $body:expr) => {
        Builtin {
            name: $name,
            method: "",
            args: &[$({ stringify!($a); Ty::Void }),*],
            ret: Ty::$ret,
            call: |args| match args {
                [$($a),*] => $body,
                _ => unreachable!("numbers of arguments are fixed"),
            },
            deprecated: None,
        }
    };
}

macro_rules! ops {
    ($($(#[$m:meta])* $id:ident = $def:expr;)*) => {
        $($(#[$m])* pub(super) static $id: Builtin = $def;)*
    };
}

fn ordering(a: &Val, b: &Val) -> Result<Ordering, String> {
    a.compare(b).ok_or_else(|| "Can't compare values of incompatible types".into())
}

const DIV_ZERO: &str = "Mother told me not to divide by 0";

ops! {
    ADD = def!("ADD", "", (Int a, Int b) -> Int, Ok(Val::Int(a.wrapping_add(*b))));
    SUBTRACT = def!("SUBTRACT", "", (Int a, Int b) -> Int, Ok(Val::Int(a.wrapping_sub(*b))));
    MULTIPLY = def!("MULTIPLY", "", (Int a, Int b) -> Int, Ok(Val::Int(a.wrapping_mul(*b))));
    DIVIDE = def!("DIVIDE", "", (Int a, Int b) -> Int, a.checked_div(*b).map(Val::Int).ok_or(DIV_ZERO.into()));
    MODULO = def!("MODULO", "", (Int a, Int b) -> Int, a.checked_rem(*b).map(Val::Int).ok_or(DIV_ZERO.into()));
    NOT = def!("NOT", "", (Bool a) -> Bool, Ok(Val::Bool(!a)));
    PAIR_CONSTRUCT = def!("PAIR_CONSTRUCT", "", (Int a, Int b) -> Pair, match (u16::try_from(*a), u16::try_from(*b)) {
        (Ok(a), Ok(b)) => Ok(Val::Pair(u32::from(a) << 16 | u32::from(b))),
        _ => Err("Can't operate with value out of bounds in pair constructor".into()),
    });
    LC_CONSTRUCT = def!("LC_CONSTRUCT", "", (Int a, Int b, Int c) -> Lc,
        Ok(Val::Lc(Lc { asn: *a, ldp1: *b, ldp2: *c })));
    FROM_HEX = def!("FROM_HEX", "", (String s) -> Bytestring,
        bird_lib::bytes::parse_hex(s).map(|b| Val::Bytestring(b.into())).ok_or("Invalid hex string".into()));

    EQ = def!("EQ", (a, b) -> Bool, Ok(Val::Bool(a.same(b))));
    NEQ = def!("NEQ", (a, b) -> Bool, Ok(Val::Bool(!a.same(b))));
    LT = def!("LT", (a, b) -> Bool, Ok(Val::Bool(ordering(a, b)?.is_lt())));
    LTE = def!("LTE", (a, b) -> Bool, Ok(Val::Bool(ordering(a, b)?.is_le())));
    MATCH = def!("MATCH", (a, b) -> Bool,
        a.matches(b).map(Val::Bool).ok_or("~ applied on unknown type pair".into()));
    NOT_MATCH = def!("NOT_MATCH", (a, b) -> Bool,
        a.matches(b).map(|r| Val::Bool(!r)).ok_or("!~ applied on unknown type pair".into()));
    DEFINED = def!("DEFINED", (a) -> Bool, Ok(Val::Bool(a.is_defined())));
}

fn flow(n: &NetAddr) -> Option<&FlowSpec> {
    match n {
        NetAddr::Flow4(f) | NetAddr::Flow6(f) => Some(f),
        _ => None,
    }
}

/// Prefix component of a flowspec, or the one matching everything.
fn flow_prefix(f: &FlowSpec, part: Option<NetAddr>) -> NetAddr {
    part.unwrap_or(if f.is_ipv6() {
        NetAddr::ip6(Ip6::default(), 0)
    } else {
        NetAddr::ip4(Ip4::default(), 0)
    })
}

fn net_src(n: &NetAddr) -> Result<Val, String> {
    match n {
        NetAddr::Ip6Sadr(s) => Ok(Val::Net(NetAddr::ip6(s.src, s.src_len))),
        _ => match flow(n) {
            Some(f) => Ok(Val::Net(flow_prefix(f, f.src_net()))),
            None => Err("Flow or SADR expected".into()),
        },
    }
}

fn net_dst(n: &NetAddr) -> Result<Val, String> {
    match n {
        NetAddr::Ip6Sadr(s) => Ok(Val::Net(NetAddr::ip6(s.dst, s.dst_len))),
        NetAddr::Flow4(f) => Ok(Val::Net(NetAddr::ip4(f.prefix.to_ip4(), f.pxlen))),
        NetAddr::Flow6(f) => Ok(Val::Net(NetAddr::ip6(f.prefix.to_ip6(), f.pxlen))),
        NetAddr::Evpn(e) => match **e {
            EvpnNet::Prefix { prefix, pxlen, .. } => Ok(Val::Net(NetAddr::from_ipa(prefix, pxlen))),
            _ => Err("EVPN PREFIX address expected".into()),
        },
        _ => Err("Flow or SADR expected".into()),
    }
}

/// Values accepted by a numeric component of a flowspec, all possible ones
/// when there is no such component.
fn flow_values(n: &NetAddr, t: FlowType, max: u32) -> Result<Val, String> {
    let f = flow(n).ok_or("Flow expected")?;
    let ranges = f.explicate(t).unwrap_or_else(|| vec![(0, u64::from(max))]);
    let int = |v: u64| Val::Int(v.min(u64::from(max)) as u32);
    let items = ranges.into_iter().filter(|r| r.0 <= u64::from(max)).map(|(a, b)| Tree::item(int(a), int(b)));
    Ok(Val::Set(Tree::build(items.collect(), true)))
}

fn evpn(n: &NetAddr) -> Result<&EvpnNet, String> {
    match n {
        NetAddr::Evpn(e) => Ok(e),
        _ => Err("EVPN address expected".into()),
    }
}

fn net_mac(n: &NetAddr) -> Result<MacAddr, String> {
    match n {
        NetAddr::Eth { mac, .. } => return Ok(*mac),
        NetAddr::Evpn(e) => {
            if let EvpnNet::Mac { mac, .. } = **e {
                return Ok(mac);
            }
        }
        _ => {}
    }
    Err("Ethernet or EVPN MAC expected".into())
}

fn net_rd(n: &NetAddr) -> Result<Rd, String> {
    if n.net_type().is_vpn() || n.net_type() == NetType::Evpn {
        Ok(n.rd())
    } else {
        Err("VPN or EVPN address expected".into())
    }
}

fn net_len(n: &NetAddr) -> u8 {
    match n {
        NetAddr::Evpn(e) => match **e {
            EvpnNet::Prefix { pxlen, .. } => pxlen,
            _ => n.pxlen(),
        },
        _ => n.pxlen(),
    }
}

fn net_ip(n: &NetAddr) -> IpAddr {
    match n {
        NetAddr::Evpn(e) => match **e {
            EvpnNet::Mac { ip: Some(ip), .. } => ip,
            EvpnNet::Prefix { prefix, .. } => prefix,
            _ => IpAddr::NONE,
        },
        _ => n.prefix(),
    }
}

fn mask(a: &IpAddr, len: u32) -> IpAddr {
    // Longer masks than the address have no further effect
    let len = len.min(128) as u8;
    if a.is_ip4() {
        a.to_ip4().and(Ip4::mkmask(len.min(32))).into()
    } else {
        a.to_ip6().and(Ip6::mkmask(len)).into()
    }
}

fn count<T: sets::SetItem>(l: &Adata) -> Result<Val, String> {
    Ok(Val::Int((l.len() / T::LEN) as u32))
}

fn ip4_word(a: &IpAddr) -> Result<u32, String> {
    if a.is_ip4() {
        Ok(a.to_ip4().0)
    } else {
        Err("Mismatched IP type".into())
    }
}

const fn deprecated(mut b: Builtin, msg: &'static str) -> Builtin {
    b.deprecated = Some(msg);
    b
}

/// All methods. Later ones have precedence when a constant argument fits to
/// more of them, and are named first in messages.
pub(super) static METHODS: &[Builtin] = &[
    def!("METHOD__T_NET__type", "type", (Net n) -> EnumNetType, Ok(Val::Enum(Ty::EnumNetType, n.net_type() as u32))),
    def!("METHOD__T_IP__is_v4", "is_v4", (Ip a) -> Bool, Ok(Val::Bool(a.is_ip4()))),
    def!("METHOD__T_PATH__empty", "empty", (Path _p) -> Path, Ok(Val::Path(null_adata()))),
    def!("METHOD__T_CLIST__empty", "empty", (Clist _l) -> Clist, Ok(Val::Clist(null_adata()))),
    def!("METHOD__T_ECLIST__empty", "empty", (Eclist _l) -> Eclist, Ok(Val::Eclist(null_adata()))),
    def!("METHOD__T_LCLIST__empty", "empty", (Lclist _l) -> Lclist, Ok(Val::Lclist(null_adata()))),
    // Networks
    def!("METHOD__T_NET__len", "len", (Net n) -> Int, Ok(Val::Int(net_len(&n).into()))),
    def!("NET_SRC", "src", (Net n) -> Net, net_src(n)),
    def!("NET_DST", "dst", (Net n) -> Net, net_dst(n)),
    def!("METHOD__T_NET__maxlen", "maxlen", (Net n) -> Int, match n {
        NetAddr::Roa4 { max_pxlen, .. } | NetAddr::Roa6 { max_pxlen, .. } => Ok(Val::Int((*max_pxlen).into())),
        _ => Err("ROA expected".into()),
    }),
    def!("METHOD__T_NET__asn", "asn", (Net n) -> Int, match n {
        NetAddr::Roa4 { asn, .. } | NetAddr::Roa6 { asn, .. } | NetAddr::Aspa { asn } => Ok(Val::Int(*asn)),
        _ => Err("ROA or ASPA expected".into()),
    }),
    def!("METHOD__T_NET__ip", "ip", (Net n) -> Ip, Ok(Val::Ip(net_ip(n)))),
    def!("METHOD__T_NET__rd", "rd", (Net n) -> Rd, net_rd(n).map(Val::Rd)),
    def!("METHOD__T_NET__mac", "mac", (Net n) -> Mac, net_mac(n).map(Val::Mac)),
    def!("METHOD__T_NET__vlan_id", "vlan_id", (Net n) -> Int, match n {
        NetAddr::Eth { vid, .. } => Ok(Val::Int((*vid).into())),
        _ => Err("Ethernet address expected".into()),
    }),
    def!("METHOD__T_NET__evpn_type", "evpn_type", (Net n) -> EnumNetEvpnType,
        Ok(Val::Enum(Ty::EnumNetEvpnType, evpn(n)?.subtype().into()))),
    def!("METHOD__T_NET__evpn_tag", "evpn_tag", (Net n) -> Int, match evpn(n)? {
        EvpnNet::Es { .. } | EvpnNet::Raw { .. } => Err("EVPN EAD/MAC/IMET address expected".into()),
        e => Ok(Val::Int(e.tag())),
    }),
    def!("METHOD__T_NET__evpn_esi", "evpn_esi", (Net n) -> Bytestring, match evpn(n)? {
        EvpnNet::Ead { esi, .. } | EvpnNet::Es { esi, .. } => Ok(Val::Bytestring(esi.0[..].into())),
        _ => Err("EVPN EAD/ES address expected".into()),
    }),
    def!("METHOD__T_NET__router_ip", "router_ip", (Net n) -> Ip, match evpn(n)? {
        EvpnNet::Imet { rtr, .. } | EvpnNet::Es { rtr, .. } => Ok(Val::Ip(*rtr)),
        _ => Err("EVPN IMET/ES address expected".into()),
    }),
    // Not in BIRD 2.20
    def!("METHOD__T_NET__label", "label", (Net n) -> Int, match n {
        NetAddr::Mpls { label } => Ok(Val::Int(*label)),
        _ => Err("MPLS label expected".into()),
    }),
    def!("METHOD__T_NET__ifindex", "ifindex", (Net n) -> Int, match n {
        NetAddr::Neighbor { ifindex, .. } => Ok(Val::Int(*ifindex)),
        _ => Err("Neighbor address expected".into()),
    }),
    def!("METHOD__T_NET__flow_proto", "flow_proto", (Net n) -> Set, flow_values(n, FlowType::IpProtocol, 0xff)),
    def!("METHOD__T_NET__flow_port", "flow_port", (Net n) -> Set, flow_values(n, FlowType::Port, 0xffff)),
    def!("METHOD__T_NET__flow_dport", "flow_dport", (Net n) -> Set, flow_values(n, FlowType::DstPort, 0xffff)),
    def!("METHOD__T_NET__flow_sport", "flow_sport", (Net n) -> Set, flow_values(n, FlowType::SrcPort, 0xffff)),
    def!("METHOD__T_NET__flow_icmp_type", "flow_icmp_type", (Net n) -> Set, flow_values(n, FlowType::IcmpType, 0xff)),
    def!("METHOD__T_NET__flow_icmp_code", "flow_icmp_code", (Net n) -> Set, flow_values(n, FlowType::IcmpCode, 0xff)),
    def!("METHOD__T_NET__flow_length", "flow_length", (Net n) -> Set, flow_values(n, FlowType::PacketLength, 0xffff)),
    def!("METHOD__T_NET__flow_dscp", "flow_dscp", (Net n) -> Set, flow_values(n, FlowType::Dscp, 0x3f)),
    def!("METHOD__T_NET__flow_label", "flow_label", (Net n) -> Set, flow_values(n, FlowType::Label, 0xf_ffff)),
    // Paths and lists
    def!("METHOD__T_PATH__len", "len", (Path p) -> Int, Ok(Val::Int(aspath::len(p)))),
    def!("METHOD__T_CLIST__len", "len", (Clist l) -> Int, count::<u32>(l)),
    def!("METHOD__T_ECLIST__len", "len", (Eclist l) -> Int, count::<u64>(l)),
    def!("METHOD__T_LCLIST__len", "len", (Lclist l) -> Int, count::<Lc>(l)),
    def!("METHOD__T_PATH__first", "first", (Path p) -> Int, Ok(Val::Int(aspath::first(p).unwrap_or(0)))),
    def!("METHOD__T_PATH__last", "last", (Path p) -> Int, Ok(Val::Int(aspath::last(p).unwrap_or(0)))),
    def!("METHOD__T_PATH__last_nonaggregated", "last_nonaggregated", (Path p) -> Int,
        Ok(Val::Int(aspath::last_nonaggregated(p)))),
    def!("METHOD__T_PAIR__asn", "asn", (Pair p) -> Int, Ok(Val::Int(p >> 16))),
    def!("METHOD__T_PAIR__data", "data", (Pair p) -> Int, Ok(Val::Int(p & 0xffff))),
    def!("METHOD__T_LC__asn", "asn", (Lc c) -> Int, Ok(Val::Int(c.asn))),
    def!("METHOD__T_LC__data1", "data1", (Lc c) -> Int, Ok(Val::Int(c.ldp1))),
    def!("METHOD__T_LC__data2", "data2", (Lc c) -> Int, Ok(Val::Int(c.ldp2))),
    def!("METHOD__T_CLIST__min", "min", (Clist l) -> Pair, Ok(Val::Pair(sets::iter(l).min().unwrap_or_default()))),
    def!("METHOD__T_CLIST__max", "max", (Clist l) -> Pair, Ok(Val::Pair(sets::iter(l).max().unwrap_or_default()))),
    def!("METHOD__T_ECLIST__min", "min", (Eclist l) -> Ec, Ok(Val::Ec(sets::iter(l).min().unwrap_or_default()))),
    def!("METHOD__T_ECLIST__max", "max", (Eclist l) -> Ec, Ok(Val::Ec(sets::iter(l).max().unwrap_or_default()))),
    def!("METHOD__T_LCLIST__min", "min", (Lclist l) -> Lc, Ok(Val::Lc(sets::iter(l).min().unwrap_or_default()))),
    def!("METHOD__T_LCLIST__max", "max", (Lclist l) -> Lc, Ok(Val::Lc(sets::iter(l).max().unwrap_or_default()))),
    def!("IP_MASK", "mask", (Ip a, Int n) -> Ip, Ok(Val::Ip(mask(a, *n)))),
    def!("PATH_PREPEND", "prepend", (Path p, Int a) -> Path,
        Ok(Val::Path(aspath::prepend(p, aspath::AS_PATH_SEQUENCE, *a)))),
    def!("STRING_APPEND", "append", (String a, String b) -> String, Ok(Val::String([&**a, b].concat().into()))),
    def!("BYTESTRING_APPEND", "append", (Bytestring a, Bytestring b) -> Bytestring,
        Ok(Val::Bytestring([&**a, b].concat().into()))),
    def!("CLIST_ADD_PAIR", "add", (Clist l, Pair v) -> Clist, Ok(Val::Clist(sets::add(l, *v)))),
    // For gw_mpls_stack
    def!("CLIST_ADD_INT", "add", (Clist l, Int v) -> Clist, Ok(Val::Clist(sets::add(l, *v)))),
    deprecated(
        def!("CLIST_ADD_IP", "add", (Clist l, Ip v) -> Clist, Ok(Val::Clist(sets::add(l, ip4_word(v)?)))),
        "Method add(clist, ip) is deprecated, please use add(clist, quad)",
    ),
    def!("CLIST_ADD_QUAD", "add", (Clist l, Quad v) -> Clist, Ok(Val::Clist(sets::add(l, *v)))),
    def!("CLIST_ADD_CLIST", "add", (Clist l, Clist v) -> Clist, Ok(Val::Clist(sets::union::<u32>(l, v)))),
    def!("ECLIST_ADD_EC", "add", (Eclist l, Ec v) -> Eclist, Ok(Val::Eclist(sets::add(l, *v)))),
    def!("ECLIST_ADD_ECLIST", "add", (Eclist l, Eclist v) -> Eclist, Ok(Val::Eclist(sets::union::<u64>(l, v)))),
    def!("LCLIST_ADD_LC", "add", (Lclist l, Lc v) -> Lclist, Ok(Val::Lclist(sets::add(l, *v)))),
    def!("LCLIST_ADD_LCLIST", "add", (Lclist l, Lclist v) -> Lclist, Ok(Val::Lclist(sets::union::<Lc>(l, v)))),
    def!("PATH_DELETE_INT", "delete", (Path p, Int a) -> Path, path_filter(p, &Val::Int(*a), false)),
    def!("PATH_DELETE_SET", "delete", (Path p, Set s) -> Path, path_filter(p, &Val::Set(s.clone()), false)),
    def!("CLIST_DELETE_PAIR", "delete", (Clist l, Pair v) -> Clist, Ok(Val::Clist(sets::del(l, *v)))),
    def!("CLIST_DELETE_INT", "delete", (Clist l, Int v) -> Clist, Ok(Val::Clist(sets::del(l, *v)))),
    deprecated(
        def!("CLIST_DELETE_IP", "delete", (Clist l, Ip v) -> Clist, Ok(Val::Clist(sets::del(l, ip4_word(v)?)))),
        "Method delete(clist, ip) is deprecated, please use delete(clist, quad)",
    ),
    def!("CLIST_DELETE_QUAD", "delete", (Clist l, Quad v) -> Clist, Ok(Val::Clist(sets::del(l, *v)))),
    def!("CLIST_DELETE_CLIST", "delete", (Clist l, Clist v) -> Clist, clist_filter(l, &Val::Clist(v.clone()), false)),
    def!("CLIST_DELETE_SET", "delete", (Clist l, Set s) -> Clist, clist_filter(l, &Val::Set(s.clone()), false)),
    def!("ECLIST_DELETE_EC", "delete", (Eclist l, Ec v) -> Eclist, Ok(Val::Eclist(sets::del(l, *v)))),
    def!("ECLIST_DELETE_ECLIST", "delete", (Eclist l, Eclist v) -> Eclist,
        eclist_filter(l, &Val::Eclist(v.clone()), false)),
    def!("ECLIST_DELETE_SET", "delete", (Eclist l, Set s) -> Eclist, eclist_filter(l, &Val::Set(s.clone()), false)),
    def!("LCLIST_DELETE_LC", "delete", (Lclist l, Lc v) -> Lclist, Ok(Val::Lclist(sets::del(l, *v)))),
    def!("LCLIST_DELETE_LCLIST", "delete", (Lclist l, Lclist v) -> Lclist,
        lclist_filter(l, &Val::Lclist(v.clone()), false)),
    def!("LCLIST_DELETE_SET", "delete", (Lclist l, Set s) -> Lclist, lclist_filter(l, &Val::Set(s.clone()), false)),
    def!("PATH_FILTER_SET", "filter", (Path p, Set s) -> Path, path_filter(p, &Val::Set(s.clone()), true)),
    def!("CLIST_FILTER_CLIST", "filter", (Clist l, Clist v) -> Clist, clist_filter(l, &Val::Clist(v.clone()), true)),
    def!("CLIST_FILTER_SET", "filter", (Clist l, Set s) -> Clist, clist_filter(l, &Val::Set(s.clone()), true)),
    def!("ECLIST_FILTER_ECLIST", "filter", (Eclist l, Eclist v) -> Eclist,
        eclist_filter(l, &Val::Eclist(v.clone()), true)),
    def!("ECLIST_FILTER_SET", "filter", (Eclist l, Set s) -> Eclist, eclist_filter(l, &Val::Set(s.clone()), true)),
    def!("LCLIST_FILTER_LCLIST", "filter", (Lclist l, Lclist v) -> Lclist,
        lclist_filter(l, &Val::Lclist(v.clone()), true)),
    def!("LCLIST_FILTER_SET", "filter", (Lclist l, Set s) -> Lclist, lclist_filter(l, &Val::Set(s.clone()), true)),
];

/// Overloads of the method `name` of objects of type `obj`, in the order in
/// which they are tried.
pub(super) fn find(obj: Ty, name: &str) -> impl Iterator<Item = &'static Builtin> + Clone + '_ {
    METHODS.iter().rev().filter(move |m| m.args[0] == obj && m.method == name)
}

/// Is it possible to add methods of the type? Reported in another way than an
/// unknown method.
pub(super) fn has_methods(obj: Ty) -> bool {
    !matches!(obj, Ty::Set | Ty::PrefixSet)
}

/// Attribute type for values of a type (`ca_lookup`, `f_type_attr`).
pub(super) fn attr_type(t: Ty) -> Option<EaType> {
    Some(match t {
        Ty::Int => EaType::Int,
        Ty::Ip => EaType::IpAddress,
        Ty::Mac => EaType::MacAddress,
        Ty::Quad => EaType::RouterId,
        Ty::Path => EaType::AsPath,
        Ty::Clist => EaType::IntSet,
        Ty::Eclist => EaType::EcSet,
        Ty::Lclist => EaType::LcSet,
        Ty::String => EaType::String,
        Ty::Bytestring => EaType::Opaque,
        _ => return None,
    })
}
