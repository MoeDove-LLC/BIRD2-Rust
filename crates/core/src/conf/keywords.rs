//! Words with a meaning in the grammar.
//!
//! The tables cover all modules of the original, whether they are present or
//! not. They are needed only for warnings, for error messages and to tell
//! which words cannot become names; the grammar itself compares words where it
//! expects them.

use std::collections::HashMap;

/// Keywords which may be used as names nevertheless.
const KEYWORDS: &[&str] = &[
    "accept", "action", "add", "address", "administrative", "advertise", "aes128", "after", "aggregate",
    "aggregator", "aigp", "algorithm", "all", "allow", "always", "ao", "append", "area", "as", "as4",
    "aspa", "aspa_check", "aspa_check_downstream", "aspa_check_upstream", "aspa_providers", "attribute",
    "attributes", "auth", "authentication", "autonomous", "aware", "babel", "babel_metric", "base", "bcast",
    "bfd", "bgp", "bgp_aggregator", "bgp_aigp", "bgp_atomic_aggr", "bgp_cluster_list", "bgp_community",
    "bgp_ext_community", "bgp_large_community", "bgp_local_pref", "bgp_med", "bgp_next_hop", "bgp_origin",
    "bgp_originator_id", "bgp_otc", "bgp_path", "bgp_pmsi_tunnel", "bgpmask", "bgppath", "bind", "bird",
    "blackhole", "blake2b256", "blake2b512", "blake2s128", "blake2s256", "block", "bmp", "bool", "bridge",
    "broadcast", "bt_assert", "bt_check_assign", "bt_test_same", "bt_test_suite", "buffer", "bug", "by",
    "bytestring", "capabilities", "case", "cease", "change", "channels", "check", "checksum", "circuit",
    "class", "clear", "cli", "client", "clist", "cluster", "cmac", "code", "collision", "commands",
    "communities", "confederation", "config", "configuration", "configure", "confirm", "connect",
    "connection", "cost", "cost2", "count", "cryptographic", "current", "custom", "customer", "damped",
    "damping", "dead", "debug", "decay", "deconfigured", "default", "define", "defined", "delay", "delete",
    "demand", "deprecated", "description", "dest", "deterministic", "dev", "device", "digits", "direct",
    "disable", "disabled", "discovery", "distinguisher", "dnssl", "do", "domain", "dont_fragment", "double",
    "down", "dport", "drop", "dscp", "dst", "dump", "dynamic", "ead", "ebgp", "ec", "echo", "eclist",
    "ecmp", "eligible", "else", "empty", "enable", "encapsulation", "enforce", "enhanced", "entries",
    "enum", "error", "es", "eth", "eval", "events", "evpn", "evpn_esi", "exit", "exp", "expire", "export",
    "exported", "extended", "external", "false", "fatal", "filename", "filter", "filtered", "filtering",
    "filters", "first", "first_fragment", "flags", "flow4", "flow6", "for", "forget", "format", "fragment",
    "free", "from", "from_hex", "function", "garbage", "gateway", "gc", "generate", "generic", "global",
    "graceful", "gw", "gw_mpls", "gw_mpls_stack", "half", "header", "hello", "help", "hidden", "high",
    "hit", "hmac", "hold", "hop", "horizon", "host", "hostname", "ibgp", "icmp", "id", "idle", "if",
    "ifindex", "ifname", "ignore", "igp", "igp_metric", "imet", "import", "infinity", "info", "instance",
    "int", "interface", "interfaces", "internal", "interpret", "interval", "ip", "ipv4", "ipv4_mc",
    "ipv4_mpls", "ipv6", "ipv6_mc", "ipv6_mpls", "ipv6_sadr", "is_fragment", "iso", "kbr_source", "keep",
    "keepalive", "kernel", "key", "keyed", "keys", "krt_advmss", "krt_congctl", "krt_cwnd",
    "krt_fastopen_no_cookie", "krt_feature_allfrag", "krt_feature_ecn", "krt_hoplimit", "krt_initcwnd",
    "krt_initrwnd", "krt_lock_advmss", "krt_lock_congctl", "krt_lock_cwnd", "krt_lock_fastopen_no_cookie",
    "krt_lock_hoplimit", "krt_lock_initcwnd", "krt_lock_initrwnd", "krt_lock_mtu", "krt_lock_quickack",
    "krt_lock_reordering", "krt_lock_rto_min", "krt_lock_rtt", "krt_lock_rttvar", "krt_lock_ssthresh",
    "krt_lock_sstresh", "krt_lock_window", "krt_metric", "krt_mtu", "krt_prefsrc", "krt_quickack",
    "krt_realm", "krt_reordering", "krt_rto_min", "krt_rtt", "krt_rttvar", "krt_scope", "krt_source",
    "krt_ssthresh", "krt_sstresh", "krt_window", "l3vpn", "label", "large", "last_fragment", "latency",
    "lc", "lclist", "learn", "length", "life", "lifetime", "limit", "linger", "link", "lived", "lladdr",
    "local", "log", "long", "low", "lsa", "lsadb", "lsid", "mac", "managed", "mandatory", "max", "md5",
    "med", "medium", "member", "memory", "merge", "messages", "meticulous", "metric", "min", "missing",
    "mode", "monitoring", "mpls", "mpls_class", "mpls_label", "mpls_policy", "mrt", "mrtdump", "ms", "mtu",
    "mult", "multicast", "multihop", "multiplier", "name", "native", "nbma", "neighbor", "neighbors", "net",
    "netlink", "netmask", "networks", "next", "no", "noexport", "nonbroadcast", "none", "normal", "ns",
    "nssa", "of", "off", "offset", "older", "on", "onlink", "only", "option", "originate", "ospf",
    "ospf_metric1", "ospf_metric2", "ospf_router_id", "ospf_tag", "otc", "other", "out", "packets", "pair",
    "passive", "password", "passwords", "path", "paths", "pd", "pe", "peer", "penalty", "perf", "period",
    "permissive", "persist", "pipe", "plaintext", "pointomultipoint", "pointopoint", "poison", "policy",
    "poll", "port", "post_policy", "pre_policy", "preexport", "prefer", "preference", "preferred", "prefix",
    "prepend", "pri", "primary", "print", "printn", "priority", "private", "prohibit", "propagate", "proto",
    "protocol", "protocols", "provider", "providers", "ptmp", "ptp", "public", "quad", "quit", "ra",
    "ra_lifetime", "ra_preference", "radv", "randomize", "range", "ranges", "rd", "rdnss", "reachable",
    "readvertise", "real", "receive", "recursive", "recv", "refresh", "reject", "rejected", "reload",
    "remote", "repeat", "require", "reset", "resources", "restart", "restrict", "retrans", "retransmit",
    "retry", "return", "reuse", "reverse", "rfc1583compat", "rfc5838", "rib", "rip", "rip_metric",
    "rip_tag", "ro", "roa4", "roa6", "roa_check", "role", "roles", "route", "router", "routes", "rpki",
    "rr", "rs", "rs_client", "rs_server", "rt", "rtt", "rx", "rxcost", "s", "sadr", "scan", "scope", "sec",
    "secondary", "secret", "security", "self", "send", "sensitive", "sessions", "set", "setkey", "sets",
    "settle", "sha1", "sha256", "sha384", "sha512", "short", "show", "shutdown", "simple", "single", "skip",
    "sockets", "soft", "solicited", "sorted", "source", "split", "sport", "src", "ssh", "stability",
    "stale", "start", "startup", "state", "states", "static", "station", "stats", "status", "stderr",
    "strict", "string", "stub", "stubnet", "summary", "suppress", "suppression", "symbols", "syslog",
    "system", "table", "tables", "tag", "target", "tcp", "template", "then", "threads", "threshold", "tick",
    "time", "timeformat", "timeout", "timer", "timestamps", "to", "topology", "trace", "transit",
    "translator", "transmit", "transport", "trie", "trigger", "true", "ttl", "tunnel", "tx", "type", "udp",
    "udp6", "undo", "unicast", "unknown", "unreachable", "unset", "update", "us", "user", "valid",
    "validate", "value", "version", "via", "vid", "virtual", "vlan", "vni", "vpn", "vpn4", "vpn4_mc",
    "vpn4_mpls", "vpn6", "vpn6_mc", "vpn6_mpls", "vrf", "vxlan", "wait", "warn", "warning", "watchdog",
    "weight", "where", "wired", "wireless", "withdraw", "yes", "zero",
];

/// Keywords which can never be used as names.
const EXCLUSIVE: &[&str] = &["af", "in", "net_evpn_type", "net_type", "ng", "roa", "rtd", "rts", "v2", "v3",];

/// Constants of enumeration types; no names either.
const ENUM_CONSTANTS: &[&str] = &[
    "NET_IP4", "NET_IP6", "NET_VPN4", "NET_VPN6", "NET_ROA4", "NET_ROA6", "NET_FLOW4", "NET_FLOW6",
    "NET_IP6_SADR", "NET_ETH", "NET_MPLS", "NET_ASPA", "NET_EVPN", "NET_NEIGHBOR", "RTS_STATIC",
    "RTS_INHERIT", "RTS_DEVICE", "RTS_STATIC_DEVICE", "RTS_REDIRECT", "RTS_RIP", "RTS_OSPF", "RTS_OSPF_IA",
    "RTS_OSPF_EXT1", "RTS_OSPF_EXT2", "RTS_BGP", "RTS_PIPE", "RTS_BABEL", "RTS_RPKI", "RTS_L3VPN",
    "RTS_AGGREGATED", "SCOPE_HOST", "SCOPE_LINK", "SCOPE_SITE", "SCOPE_ORGANIZATION", "SCOPE_UNIVERSE",
    "SCOPE_UNDEFINED", "RTD_UNICAST", "RTD_BLACKHOLE", "RTD_UNREACHABLE", "RTD_PROHIBIT", "ROA_UNKNOWN",
    "ROA_VALID", "ROA_INVALID", "ASPA_UNKNOWN", "ASPA_VALID", "ASPA_INVALID", "AF_IPV4", "AF_IPV6",
    "MPLS_POLICY_NONE", "MPLS_POLICY_STATIC", "MPLS_POLICY_PREFIX", "MPLS_POLICY_AGGREGATE",
    "MPLS_POLICY_VRF", "NET_EVPN_EAD", "NET_EVPN_MAC", "NET_EVPN_IMET", "NET_EVPN_ES", "ORIGIN_IGP",
    "ORIGIN_EGP", "ORIGIN_INCOMPLETE", "KBR_SRC_BIRD", "KBR_SRC_LOCAL", "KBR_SRC_STATIC", "KBR_SRC_DYNAMIC",
    "RA_PREF_LOW", "RA_PREF_MEDIUM", "RA_PREF_HIGH",
];

/// Role of a word which is not defined by the user.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Word {
    Keyword,
    /// Keyword which cannot name anything.
    Exclusive,
    Enum,
}

/// Lookup table of all keywords.
pub(crate) struct Words(HashMap<&'static str, Word>);

impl Words {
    /// Keywords of the core and additional ones of protocol classes.
    pub(crate) fn new(classes: &[&'static crate::proto::ProtoClass]) -> Words {
        let extra = classes.iter().flat_map(|c| c.keywords.iter().chain(c.start_keywords));
        let mut m: HashMap<_, _> =
            KEYWORDS.iter().chain(extra).map(|k| (*k, Word::Keyword)).collect();
        m.extend(EXCLUSIVE.iter().map(|k| (*k, Word::Exclusive)));
        m.extend(ENUM_CONSTANTS.iter().map(|k| (*k, Word::Enum)));
        Words(m)
    }
    pub(crate) fn get(&self, name: &str) -> Option<Word> {
        self.0.get(name).copied()
    }
}
