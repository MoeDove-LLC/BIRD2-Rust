"""Random histories of a router with many neighbors: bursts of UPDATE messages, slow and
lost neighbors, refreshes, reloads and reconfigurations at any moment."""

import random
import re
import time
import zlib

from netlab import Failure, check
from scenarios import seeded_rounds
from scenarios import _bgp_messages as msgs
from scenarios.bgp_update import Speaker, table_dump

IP4, IP6, VPN4, FLOW4, EVPN = "1/1", "2/1", "1/128", "1/133", "25/70"
LABELED4, LABELED6, VPN6 = "1/4", "2/4", "2/128"
CHANNELS = {IP4: "ipv4", IP6: "ipv6", VPN4: "vpn4 mpls", FLOW4: "flow4", EVPN: "evpn"}
CHANNELS |= {LABELED4: "ipv4 mpls", LABELED6: "ipv6 mpls", VPN6: "vpn6 mpls"}
MULTICAST4, MULTICAST6, VPN_MULTICAST4, VPN_MULTICAST6, FLOW6 = "1/2", "2/2", "1/129", "2/129", "2/133"
CHANNELS |= {MULTICAST4: "ipv4 multicast", MULTICAST6: "ipv6 multicast", FLOW6: "flow6"}
CHANNELS |= {VPN_MULTICAST4: "vpn4 multicast", VPN_MULTICAST6: "vpn6 multicast"}


# Few networks, so that they often meet in a burst.
NETS = {
    IP4: [f"18c0a8{i:02x}" for i in range(24)] + [f"20c0a8{i:02x}01" for i in range(8)] + ["10c0a8", "00"],
    IP6: [f"3020010db8{i:04x}" for i in range(12)] + ["8020010db8000500000000000000000001"],
    VPN4: [f"70{{label}}0000fde80000000{i % 2}0a01{i // 2:02x}" for i in range(12)],
    FLOW4: [f"0501180b02{i:02x}" for i in range(6)] + [f"0801180b02{i:02x}038106" for i in range(4)],
    LABELED4: [f"30{{label}}c0a9{i:02x}" for i in range(12)],
    LABELED6: [f"48{{label}}20010db81{i:03x}" for i in range(8)],
    VPN6: [f"88{{label}}0000fde80000000{i % 2}20010db82{i:03x}" for i in range(8)],
    # Those without a label come first, the original would give them the one of a network
    # before them.
    EVPN: [f"03110000fde80000000{i % 2}0000000520{0xA010000 + i:08x}" for i in range(4)]
    + [f"02210000fde800000001{'00' * 10}000000053002000000{i:04x}0000000a" for i in range(8)],
}
NETS |= {
    MULTICAST4: [f"18c0aa{i:02x}" for i in range(12)],
    MULTICAST6: [f"3020010db83{i:03x}" for i in range(8)],
    VPN_MULTICAST4: [f"580000fde80000000{i % 2}0a02{i // 2:02x}" for i in range(12)],
    VPN_MULTICAST6: [f"700000fde80000000{i % 2}20010db84{i:03x}" for i in range(8)],
    # Destinations, one with an offset, and next headers
    FLOW6: [f"09013000200101{i:02x}0000" for i in range(6)] + [f"0c013000200101{i:02x}0000038106" for i in range(4)]
    + [f"0701402000000{i:x}00" for i in range(1, 4)],
}
RD0 = "00" * 8
HOPS = {
    IP4: ["0a010009", "0a010008"],
    IP6: ["20010db8000100000000000000000009", "20010db8000100000000000000000008" + "fe800000000000000000000000000008"],
    VPN4: [RD0 + "0a010009", RD0 + "0a010008"],
    FLOW4: [""],
    EVPN: ["0a010009", "0a010008"],
}
HOPS |= {LABELED4: HOPS[IP4], LABELED6: HOPS[IP6], VPN6: [RD0 + HOPS[IP6][0]]}
HOPS |= {MULTICAST4: HOPS[IP4], MULTICAST6: HOPS[IP6], VPN_MULTICAST4: HOPS[VPN4], VPN_MULTICAST6: HOPS[VPN6], FLOW6: [""]}
FAR_HOPS = {**HOPS, IP4: ["0a630101", "0a630301", "0a630201", "0a010009"], VPN4: [RD0 + "0a630101", RD0 + "0a630301"]}


class Setup:
    """Families of networks and neighbors with their AS numbers, options of sessions and
    channels, and options of the neighbor itself. The first ones announce routes, others only
    receive them. `more` is the number of additional networks of IPv4 and IPv6."""

    def __init__(self, families, table, sources, receivers, more=0):
        self.families, self.table, self.sources, self.receivers = families, table, sources, receivers
        self.nets = {f: list(NETS[f]) for f in families}
        for i in range(more):
            self.nets[IP4].append(f"{24 + i % 9:02x}{0x0B000000 + (i << 8):08x}"[: 8 if i % 9 == 0 else 10])
            self.nets[IP6].append(f"3020020000{i:04x}")

    def neighbors(self):
        """Names, addresses and everything else for each neighbor."""
        for p, first, peers in (("i", 10, self.sources), ("o", 40, self.receivers)):
            for j, peer in enumerate(peers):
                yield f"{p}{j}", f"10.1.0.{first + j}", *peer


# Reflection, tables of routes, ADD-PATH, recursive next hops and slow neighbors
ROUTER = Setup(
    [IP4, IP6, VPN4],
    "",
    [
        (65002, "rs client;", "import filter from_ebgp;", []),
        (65003, "rs client;", "import all; add paths;", ["add_path"]),
        (65001, "rr client;", "import all; gateway recursive; /*new allow unresolved next hop;*/", []),
        (65001, "", "import filter from_ibgp; gateway recursive; /*new allow unresolved next hop;*/ add paths rx;", ["add_path"]),
        (65002, "enable as4 off;", "import all; import table;", ["no_as4"]),
        (65004, "enable extended messages;", "import filter from_ebgp; import keep filtered; import table;", ["ext_messages"]),
        (65001, "rr client; rr cluster id 10.0.0.77;", "import all; gateway direct;", []),
    ],
    [
        (65010, "", "export all;", []),
        (65011, "", "export all; add paths tx;", ["add_path"]),
        (65001, "rr client; enable extended messages;", "export filter changed;", ["ext_messages"]),
        (65001, "", "export all; next hop self ebgp;", ["small"]),
        (65012, "allow bgp_med;", "export filter selected; next hop self;", ["small"]),
        # The original loses MED set by the filter when there is an export table.
        (65013, "enable as4 off;", "export filter selected; export table;", ["no_as4"]),
        # Both daemons preserve the path between clients. C also suppresses
        # the local AS on non-client routes, covered in random_bgp.
        (65014, "rs client;", 'export where proto = "i0" || proto = "i1"; add paths;', ["add_path"]),
        (65001, "rr client; rr cluster id 10.0.0.78;", "export filter selected; add paths tx; next hop keep;", ["add_path", "small"]),
        (65015, "interpret communities off;", "export filter chosen;", []),
    ],
)
# Roles, a confederation, limits, graceful restarts, sorted tables and other families
MIXTURE = Setup(
    [IP4, IP6, FLOW4, EVPN],
    "sorted",
    [
        (65002, "local role customer;", "import all;", ["role=0", "restarts"]),
        (65003, "confederation 100; confederation member yes;", "import filter from_ebgp;", ["confederation"]),
        (65001, "rr client;", "import all; add paths;", ["add_path", "restarts"]),
        (65004, "", "import all; import limit 9 action warn;", []),
        (65005, "local role peer; enable extended messages;", "import filter from_ibgp; import table;", ["role=4", "restarts", "ext_messages"]),
        (65002, "", "import filter from_ebgp;", []),
    ],
    [
        # Let secondary peers receive the largest attributes. When they do
        # not fit, only Rust tries the next candidate (see flow6_size).
        (65010, "enable extended messages;", "export all; secondary;", ["ext_messages"]),
        (65011, "confederation 100; confederation member yes;", "export filter changed;", []),
        (65012, "confederation 100;", "export filter selected;", []),
        (65013, "local role provider;", "export all;", ["role=3"]),
        (65014, "local role customer;", "export all;", ["role=0"]),
        (65001, "rr client; confederation 100;", "export filter changed; add paths tx; next hop self ebgp;", ["add_path"]),
        (65015, "enable as4 off; enable extended messages;", "export filter selected; add paths tx;", ["add_path", "no_as4", "ext_messages", "small"]),
        (65001, "rr client; enable extended messages;", "export all; next hop keep; secondary;", ["restarts", "ext_messages"]),
    ],
)
# Thousands of networks, so that many messages are needed and queues are long. Some attributes
# do not fit into messages of the usual length. The limit only warns: which routes are blocked
# depends on whether the answer to `reload` comes before the next burst of the neighbor, so
# even two daemons of the original have different ones.
LARGE = Setup(
    [IP4, IP6],
    "",
    [
        (65002, "enable extended messages;", "import all;", ["ext_messages"]),
        (65003, "", "import filter from_ebgp; add paths; import limit 2000 action warn;", ["add_path"]),
        (65001, "rr client;", "import all; gateway recursive; /*new allow unresolved next hop;*/", ["restarts"]),
        (65004, "enable as4 off;", "import all; import table;", ["no_as4"]),
    ],
    [
        (65010, "", "export all;", ["small"]),
        (65011, "", "export filter changed; add paths tx;", ["add_path", "small"]),
        (65001, "rr client; enable extended messages;", "export filter selected;", ["ext_messages", "small"]),
        (65012, "enable as4 off;", "export filter chosen; next hop self;", ["no_as4"]),
    ],
    2500,
)


# Options for next hops and AS paths, and families with labels
OPTIONS = Setup(
    [IP4, IP6, LABELED4, LABELED6, VPN6],
    "",
    [
        (65002, "allow as sets; allow local as 1;", "import all; extended next hop; next hop prefer local;", ["ext_next_hop", "paths"]),
        (65001, "rr client; allow local as;", "import all; gateway recursive; /*new allow unresolved next hop;*/ aigp;", ["paths"]),
        (65003, "enforce first as off;", "import filter from_ebgp; next hop prefer global; cost 7;", ["paths"]),
        (65001, "allow as sets; default bgp_local_pref 150;", "import all; gateway direct; aigp; extended next hop;", ["ext_next_hop", "paths"]),
        (65004, "allow bgp_local_pref; enable as4 off;", "import all; extended next hop; next hop prefer global;", ["no_as4", "ext_next_hop", "paths"]),
    ],
    [
        (65010, "", "export all; extended next hop; link local next hop format single;", ["ext_next_hop"]),
        (65001, "rr client;", "export all; aigp originate; extended next hop; next hop self;", ["ext_next_hop"]),
        (65001, "allow bgp_local_pref;", "export filter changed; aigp;", []),
        (65011, "allow bgp_local_pref; allow bgp_med;", "export filter selected; next hop keep ibgp; extended next hop;", ["ext_next_hop"]),
        (65012, "enable as4 off;", "export all; aigp; next hop self ibgp;", ["no_as4"]),
        (65013, "multihop; interpret communities off;", "export filter changed; extended next hop; add paths tx;", ["add_path", "ext_next_hop"]),
    ],
)


# Families without labels which are seldom used, groups for MED, and sessions without the usual
# extensions
SELDOM = Setup(
    [IP4, IP6, MULTICAST4, MULTICAST6, VPN_MULTICAST4, VPN_MULTICAST6, FLOW6],
    "",
    [
        (65002, "med metric off;", "import all;", ["restarts", "stale"]),
        (65003, "med metric off; prefer older off;", "import filter from_ebgp; add paths;", ["add_path"]),
        (65001, "rr client; med metric off;", "import all; next hop prefer local;", ["restarts", "stale"]),
        (65001, "med metric off; path metric off;", "import table;", []),
        (65004, "enable extended messages; igp metric off;", "import all; import table;", ["ext_messages"]),
    ],
    [
        (65010, "", "export all;", ["restarts", "stale"]),
        (65011, "", "export filter changed; add paths tx;", ["add_path"]),
        (65001, "rr client;", "export filter selected; export table;", []),
        (65012, "enable enhanced route refresh off;", "export filter chosen; next hop self;", ["small"]),
        (65001, "rr client;", "export all; add paths tx; next hop keep;", ["add_path", "restarts", "small"]),
    ],
)


# Limits, whose results depend on the order of all changes
LIMITS = Setup(
    [IP4, IP6],
    "",
    [
        (65002, "", "import all; import limit 12 action block;", []),
        (65003, "", "import filter from_ebgp; receive limit 15 action block; import keep filtered; add paths;", ["add_path"]),
        (65004, "", "import filter from_ebgp; import table; receive limit 10 action block;", []),
        (65005, "", "import all; import table; import limit 9 action block; import keep filtered;", []),
    ],
    [
        (65010, "", "export all; export limit 9 action block;", []),
        (65011, "", "export filter changed; add paths tx; export limit 25 action block;", ["add_path"]),
        (65012, "", "export filter chosen; export table; export limit 9 action block;", []),
        (65013, "", "export all; export limit 5 action warn;", []),
    ],
)


# Other filters for each channel after each reconfiguration
FILTERS = Setup(
    [IP4, IP6, VPN4],
    "",
    [
        (65002, "", "import random;", ["paths"]),
        (65003, "", "import random; import table;", []),
        (65001, "rr client;", "import random; gateway recursive; /*new allow unresolved next hop;*/ aigp;", ["paths"]),
        # Of equal paths of one neighbor, the order of messages would decide.
        (65001, "", "import random;", []),
        (65004, "enable as4 off;", "import random; import keep filtered;", ["no_as4"]),
    ],
    [
        (65010, "", "export random;", []),
        (65001, "rr client;", "export random; aigp;", []),
        (65011, "allow bgp_med;", "export random; add paths tx;", ["add_path"]),
        (65001, "", "export random; next hop self ebgp;", []),
        (65012, "enable as4 off;", "export random; next hop keep;", ["no_as4"]),
        (65013, "interpret communities off; allow bgp_local_pref;", "export random;", []),
    ],
)
STATEMENTS = """bgp_med = N;|unset(bgp_med);|bgp_local_pref = N;|unset(bgp_local_pref);|bgp_origin = ORIGIN_EGP;|unset(bgp_origin);
bgp_path.prepend(N);|bgp_path.prepend(70000);|bgp_path.empty;|bgp_path.delete(8);|bgp_path.filter([1..100000]);|unset(bgp_path);
bgp_community.add((65000,N));|bgp_community.delete([(65000,*)]);|bgp_community.empty;|unset(bgp_community);|bgp_community.filter([(65000,*)]);
bgp_ext_community.add((rt,65001,N));|bgp_ext_community.add((generic,0x40040000,N));|bgp_ext_community.delete([(rt,65001,*)]);|unset(bgp_ext_community);
bgp_large_community.add((1,2,N));|bgp_large_community.empty;|unset(bgp_large_community);|bgp_otc = N;|unset(bgp_otc);
bgp_originator_id = 1.2.3.N;|unset(bgp_originator_id);|bgp_cluster_list.empty;|unset(bgp_cluster_list);|unset(bgp_aggregator);|unset(bgp_atomic_aggr);
unset(bgp_aigp);|if source = RTS_BGP then mine = hex:11:22;|unset(mine);|unset(bgp_next_hop);|bgp_next_hop = HOP;|igp_metric = N;|preference = 100 + N;
if defined(bgp_med) && bgp_med > N then reject;|if bgp_path.len > N then reject;|if (65000,N) ~ bgp_community then reject;|if bgp_path.last = 8 then reject;
if defined(bgp_local_pref) && bgp_local_pref > 100 then bgp_med = bgp_local_pref;|dest = RTD_BLACKHOLE;|gw = HOP;""".replace("\n", "|").split("|")


def random_filter(rnd, fam):
    """The original sets the flag Partial of unknown attributes also for own routes, so they
    are attached to others only."""
    out = []
    for x in rnd.sample(STATEMENTS, rnd.randint(1, 6)):
        if "HOP" in x and rnd.random() < 0.7:
            continue
        x = x.replace("HOP", rnd.choice(["2001:db8:1::8", "2001:db8:1::9"] if fam == IP6 else ["10.1.0.8", "10.1.0.9"]))
        x = re.sub(r"\bN\b", str(rnd.randint(1, 7)), x)
        out.append(rnd.choice(["", "", "if net.len > 24 then ", "if bgp_path.len > 1 then ", "if source = RTS_BGP then "]) * ("if" not in x) + x)
    return f"filter {{ {' '.join(out)} {rnd.choice(['accept', 'accept', 'accept', 'reject'])}; }}"


# Options of some channels depend on the value too.
CHANGING = {
    "i0": [" cost 5;", " next hop prefer local;"],
    "i4": ["", " cost 9;"],
    "i6": [" next hop prefer global;", ""],
    "o0": ["", " next hop self;"],
    "o2": [" next hop self ebgp;", " next hop keep ibgp;"],
    "o6": [" next hop keep;", ""],
}


def daemon(setup, impl, value=1, limit=4):
    """Filters have different results for every neighbor, network and value. The new
    implementation collects changes for some neighbors, that must not change the result."""
    tables = {f: CHANNELS[f].replace(" ", "_") for f in setup.families}
    conf = f"""router id 10.1.0.1;
protocol device {{ scan time 1; }}
ipv4 table hops;
{"".join(f"{t.split('_')[0]} table t_{t} {setup.table};" for t in tables.values())}
define VALUE = {value % 100};
attribute bgp 120 bytestring mine;
protocol static h0 {{ ipv4 {{ table hops; }}; route 10.99.0.0/16 via 10.1.0.9; }}
protocol static h1 {{ ipv4 {{ table hops; }}; route 10.99.1.0/24 via 10.1.0.8; route 10.99.2.0/24 blackhole; }}
protocol static own {{ ipv4 {{ table t_ipv4; }}; route 172.16.1.0/24 blackhole; route 172.16.2.0/24 via 10.1.0.9 {{ bgp_community.add((65000, VALUE)); }}; }}
filter from_ebgp {{
  if bgp_path ~ [= * 7 * =] then reject;
  if (65000, 3) ~ bgp_community then preference = 100 + VALUE;
  accept;
}}
filter from_ibgp {{ bgp_large_community.add((65001, VALUE, 1)); accept; }}
filter changed {{
  if (65000, 1) ~ bgp_community then reject;
  if defined(bgp_med) && bgp_med > 4 then bgp_med = VALUE;
  if bgp_path.len > {limit} then bgp_community.add((65001, VALUE));
  accept;
}}
filter selected {{
  if bgp_path.len > {limit} then reject;
  if (65000, 2) ~ bgp_community then {{ bgp_path.prepend(65001); bgp_community.delete([(65000, *)]); }}
  bgp_ext_community.add((rt, 65001, VALUE));
  accept;
}}
filter chosen {{ if net.len + VALUE ~ [25, 27, 33, 49] then reject; accept; }}
template bgp common {{ local 10.1.0.1 as 65001; passive; direct; error wait time 1, 1; hold time 240; med metric on; }}
"""
    for name, addr, asn, session, channel, _ in setup.neighbors():
        rest = "export none;" if name[0] == "i" else "import none;"
        conf += f"protocol bgp {name} from common {{ neighbor {addr} as {asn}; {session}\n"
        if setup is ROUTER:
            channel += CHANGING.get(name, ["", ""])[value % 2]
        if impl == "new" and name in ("o1", "o3", "o4"):
            channel += " advertisement interval 1;"
        for f, t in tables.items():
            options = channel
            if "recursive" in channel:
                options = f"{channel} igp table hops;" if f[0] == "1" else channel.replace("recursive", "direct")
            own = random_filter(random.Random(f"{value} {name} {f}"), f)
            options = options.replace("import random", f"import {own}").replace("export random", f"export {own}")
            conf += f"  {CHANNELS[f]} {{ table t_{t}; {rest} {options} }};\n"
        conf += "}\n"
    return msgs.as_original(impl, conf)


def attribute(flags, code, value):
    n = len(value) // 2
    size = f"{n:04x}" if n > 255 else f"{n:02x}"
    return f"{flags | (0x10 if n > 255 else 0):02x}{code:02x}{size}{value}"


def update(withdrawn="", attrs="", nets=""):
    body = f"{len(withdrawn) // 2:04x}{withdrawn}{len(attrs) // 2:04x}{attrs}{nets}"
    return "ff" * 16 + f"{19 + len(body) // 2:04x}02{body}"


def head(fam):
    afi, safi = map(int, fam.split("/"))
    return f"{afi:04x}{safi:02x}"


class Source:
    """Messages of one neighbor."""

    def __init__(self, rnd, setup, asn, _, channel, options):
        self.rnd, self.families, self.known = rnd, setup.families, setup.nets
        self.asn, self.channel, self.options = asn, channel, options
        # Random filters may clear every community. C then loses the
        # NO_EXPORT or NO_ADVERTISE restriction. Exercise those elsewhere.
        tail = ["fde90005", "fde90006"] if setup is FILTERS else ["ffffff01", "ffffff02"]
        self.communities = ["fde80001", "fde80002", "fde80003", "fde90004", *tail]
        self.attrs = [self.new_attrs() for _ in range(6)]

    def new_attrs(self):
        """Valid attributes except for the next hop, as a list of flags, codes and values."""
        rnd = self.rnd
        in_confed, size = "confederation" in self.options, 4 if "no_as4" in self.options else 8
        path = [] if self.asn == 65001 or in_confed else [self.asn]
        path += rnd.choice([[], [7], [8, 9], [70000], [8, 8, 8, 8], [100000, 9], list(range(200, 200 + rnd.randint(1, 90)))])
        out = [(0x40, 1, f"0{rnd.choice([0, 0, 1, 2])}")]
        segment = f"02{len(path):02x}" + "".join(f"{x if size == 8 or x < 65536 else 23456:0{size}x}" for x in path) if path else ""
        if "paths" in self.options:
            # Segments of other types and our own number
            segment += "".join(f"{rnd.choice([1, 1, 2]):02x}01{rnd.choice([30, 65001, 65009]):0{size}x}" for _ in range(rnd.choice([0, 0, 1, 2])))
            maybe = lambda p, *a: out.append(a) if rnd.random() < p else None
            maybe(0.4, 0x80, 26, "01000b" + rnd.choice(["000000000000000a", "0000000000000014", "ffffffffffffffff", "00000001ffffffff"]))
            maybe(0.2, 0xC0, 22, "0006000064" + "0a010009")
            maybe(0.2, 0xC0, 35, "0000fde9")
        out.append((0x40, 2, (f"0301{self.asn:08x}" if in_confed else "") + segment))
        maybe = lambda p, flags, code, value: out.append((flags, code, value)) if rnd.random() < p else None
        if self.asn == 65001 or in_confed:
            out.append((0x40, 5, rnd.choice(["00000064", "00000064", "00000096"])))
        if self.asn == 65001:
            maybe(0.2, 0x80, 9, rnd.choice(["0a000001", "0a000002"]))
            maybe(0.2, 0x80, 10, rnd.choice(["0a000005", "0a0000050a000006", "0a00004e"]))
        if size == 4 and 23456 in [min(x, 23456) if x > 65535 else x for x in path]:
            maybe(0.8, 0xC0, 17, f"02{len(path):02x}" + "".join(f"{x:08x}" for x in path))
        maybe(0.6, 0x80, 4, rnd.choice(["00000000", "00000005", "00000006"]))
        maybe(0.2, 0x40, 6, "")
        maybe(0.2, 0xC0, 7, "fdea0a000009" if size == 4 else "0001fdea0a000009")
        maybe(0.6, 0xC0, 8, "".join(sorted(rnd.sample(self.communities, rnd.randint(1, 3)), reverse=True)))
        maybe(0.2, 0xC0, 16, "0002fde8000000014004000000000001")
        maybe(0.2, 0xC0, 32, "000000010000000200000003")
        maybe(0.2, 0xC0, 99, "0102" * rnd.choice([1, 1, 100, 200]))
        maybe(0.1, 0x80, 98, "03")
        if "ext_messages" in self.options:
            # Leave room for the other attributes in C's 3 KiB budget or
            # exceed 4096 outright. Check the gap separately in flow6_size.
            maybe(0.2, 0xC0, 97, "0405" * rnd.choice([700, 900, 1000, 2500]))
        return out

    def some_attrs(self):
        """Usual attributes, the same ones with a different bit, or new ones."""
        rnd, i = self.rnd, self.rnd.randrange(len(self.attrs))
        if rnd.random() < 0.15:
            self.attrs[i] = self.new_attrs()
        attrs = list(self.attrs[i])
        if rnd.random() < 0.4:
            k = rnd.randrange(len(attrs))
            flags, code, value = attrs[k]
            if code in (4, 7, 8, 32, 99) and value:
                data = bytearray.fromhex(value)
                data[-1] ^= 1 << rnd.randrange(3)
                attrs[k] = (flags, code, data.hex())
            elif flags & 0xC0 == 0xC0:
                attrs[k] = (flags ^ 0x20, code, value)
        if rnd.random() < 0.05:
            # Networks announced with one of these mistakes are withdrawn.
            attrs = rnd.choice([attrs[1:], [attrs[0], *attrs[2:]], [(0x40, 1, "03"), *attrs[1:]], [*attrs[:2], (0x80, 4, "000007")], [*attrs[:2], (0x40, 8, "00010001")]])
        return attrs

    def nets(self, fam, withdrawn):
        rnd, out = self.rnd, ""
        known = self.known[fam]
        # They have to fit into a message with others and with attributes.
        start, count = rnd.randrange(len(known)), rnd.randint(1, rnd.choice([2, 5, min(len(known), 60)]))
        chosen = rnd.sample(known, count) if rnd.random() < 0.5 else (known + known)[start : start + count]
        if fam == EVPN:
            chosen.sort(key=known.index)
        for n in chosen:
            label = "800000" if withdrawn else f"{rnd.choice([100, 100, 200]) << 4 | 1:06x}"
            for path in rnd.sample([1, 2, 3], rnd.randint(1, 3)) if "add_path" in self.options else [None]:
                out += ("" if path is None else f"{path:08x}") + n.replace("{label}", label)
        return out

    def message(self):
        rnd = self.rnd
        fam, other = rnd.choice([IP4, *self.families]), rnd.choice(self.families)
        kind = rnd.random()
        if kind < 0.25:
            # Withdrawals only
            if fam == IP4 and rnd.random() < 0.7:
                return update(self.nets(IP4, True))
            return update(attrs=attribute(0x80, 15, head(fam) + self.nets(fam, True)))
        if kind < 0.28:
            return update() if fam == IP4 else update(attrs=attribute(0x80, 15, head(fam)))
        hops = (FAR_HOPS if "recursive" in self.channel else HOPS)[fam]
        attrs, hop = self.some_attrs(), rnd.choice(hops)
        if "add_path" in self.options and not any(code == 4 and len(value) != 8 for _, code, value in attrs):
            # The first one of equal paths would be the best, which depends on when routes of
            # others come and go.
            med = zlib.crc32(repr((attrs, hop)).encode())
            attrs = [a for a in attrs if a[1] != 4] + [(0x80, 4, f"{med:08x}")]
        attrs = "".join(attribute(*a) for a in attrs)
        if "ext_next_hop" in self.options and fam in (IP4, LABELED4) and rnd.random() < 0.5:
            hop = rnd.choice(HOPS[IP6])
            return update("", attrs + attribute(0x80, 14, head(fam) + f"{len(hop) // 2:02x}{hop}00{self.nets(fam, False)}"))
        if rnd.random() < 0.3:
            # Something is withdrawn too, maybe the same networks.
            attrs = attribute(0x80, 15, head(other) + self.nets(other, True)) + attrs
        withdrawn = self.nets(IP4, True) if rnd.random() < 0.2 else ""
        if fam == IP4 and rnd.random() < 0.8:
            return update(withdrawn, attrs + attribute(0x40, 3, hop), self.nets(IP4, False))
        nets = self.nets(fam, False)
        return update(withdrawn, attrs + attribute(0x80, 14, head(fam) + f"{len(hop) // 2:02x}{hop}00{nets}"))

    def error(self):
        """Something what ends the session."""
        announcement = update("", attribute(0x40, 1, "00") + attribute(0x40, 2, "") + attribute(0x40, 3, HOPS[IP4][0]), "180b0101" + "210b010101")
        twice = update(attrs=2 * attribute(0x80, 15, head(IP4) + "180b0101"))
        return self.rnd.choice([announcement, twice, update("180b01"), "00" * 19, "ff" * 16 + "ffff02"])

    def burst(self):
        sizes = [1, 3, 10, 40] if len(self.known[IP4]) < 1000 else [3, 100, 300]
        return "".join(self.message() for _ in range(self.rnd.choice(sizes)))


class World:
    """Both daemons and their neighbors, which do the same."""

    def __init__(self, lab, a, b, setup):
        self.setup, self.nodes, self.speakers = setup, [], []
        # Neighbors which have sent something wrong
        self.broken = set()
        for name, impl in (("n1", a), ("n2", b)):
            n, p = lab.node(name), lab.node("p" + name[1:])
            lab.link(n, p, ("10.1.0.1/16", "10.1.1.1/16"), ("2001:db8:1::1/64", "2001:db8:1::2/64"), ("fe80::1/64", "fe80::2/64"), names=("eth0", "eth0"))
            for _, addr, *_ in setup.neighbors():
                p.ip("addr", "add", f"{addr}/16", "dev", "eth0")
            # Only that address which both nodes have
            for x in re.findall(r"inet6 (fe80\S+/64)", n.ip("-6", "addr", "show", "dev", "eth0")):
                if x != "fe80::1/64":
                    n.ip("addr", "del", x, "dev", "eth0")
            n.start(impl, daemon(setup, impl))
            self.nodes.append(n)
            self.speakers.append(Speaker(p, "bgp_live.py"))
        self.neighbors([("open", name, addr, "10.1.0.1", asn, setup.families, options) for name, addr, asn, _, _, options in setup.neighbors()])

    def neighbors(self, commands):
        for s in self.speakers:
            s.ask(*commands, responses=len(commands))
        return [s.answer() for s in self.speakers]

    def wait_open(self, name):
        end = time.monotonic() + 60
        while not all(s[0][name]["up"] for s in self.neighbors([("state",)])):
            check(time.monotonic() < end, f"{name} is not open")
            time.sleep(0.05)

    def command(self, *commands):
        for n in self.nodes:
            n.session(commands)

    def reconfigure(self, command, *values):
        for n in self.nodes:
            reply = n.reconfigure(daemon(self.setup, n.impl, *values), command)
            check(all(code < 8000 for code, _ in reply), reply)


def tables(node):
    """Routes in tables without times. The order of those which are not the best depends
    on the order in which messages of different neighbors came. Long values are cut, as
    the original does not show them to the end."""
    text = re.sub(r" \d\d:\d\d:\d\d\.\d+", "", table_dump(node))
    text = re.sub(r"(BGP.6[13] \[t\]: (?:\w\w ){40}).*(?:\n\t\t.*)*", r"\1", text)
    routes, net = {}, ""
    for r in re.split(r"\n(?!\t)", text):
        if r.startswith("Table "):
            table = r
            continue
        net = r[:20].strip() or net
        routes.setdefault(f"{table} {net}", []).append(r[20:])
    return {n: sorted(r) for n, r in routes.items()}


def step(rnd, w, sources, state, has_errors):
    """One random event. Returns its description."""
    source, receiver = ([n for n, *_ in w.setup.neighbors() if n[0] == p] for p in "io")
    what = rnd.random() if has_errors else 0
    if w.setup is FILTERS and rnd.random() < 0.15:
        what = 1
    if what < 0.72:
        # Neighbors come back at different times, so they send nothing before the end of the
        # round, unless they are waited for.
        j = rnd.choice([j for j in range(len(sources)) if f"i{j}" not in state["closed"]] or [None])
        if j is None:
            return "nothing"
        data = sources[j].burst()
        if has_errors and rnd.random() < 0.05:
            data += sources[j].error() + sources[j].burst()
            state["closed"].add(f"i{j}")
            w.broken.add(f"i{j}")
        w.neighbors([("write", f"i{j}", data)])
        return f"write i{j} {data}"
    if what < 0.80:
        fam = rnd.choice(w.setup.families)
        n = rnd.choice(receiver)
        afi, safi = map(int, fam.split("/"))
        w.neighbors([("write", n, "ff" * 16 + f"001705{afi:04x}00{safi:02x}")])
        return f"refresh {n} {fam}"
    if what < 0.88:
        c = rnd.choice(["reload ", "reload in ", "reload out "]) + rnd.choice([rnd.choice(source), rnd.choice(receiver)])
        w.command(c)
        return c
    if what < 0.93:
        n = rnd.choice([rnd.choice(source), rnd.choice(receiver), rnd.choice(receiver)])
        # One which does not read would not come back.
        w.neighbors([("pause", n, False), ("close", n)])
        if rnd.random() < 0.5:
            state["closed"].add(n)
            return f"close {n}"
        w.wait_open(n)
        return f"reopen {n}"
    if what < 0.94:
        n = rnd.choice([rnd.choice(source), rnd.choice(receiver)])
        w.command(f"restart {n}")
        state["closed"].add(n)
        return f"restart {n}"
    if what < 0.965:
        c = ("enable " if state["off"] else "disable ") + "h1"
        state["off"] = not state["off"]
        w.command(c)
        return c
    if what < 0.98:
        n, state["paused"] = rnd.choice(receiver), state["paused"] or []
        state["paused"].append(n)
        w.neighbors([("pause", n, True)])
        return f"pause {n}"
    if any("block" in channel for _, _, channel, _ in w.setup.sources):
        # The new implementation asks for blocked routes when there is space for them again.
        return "nothing"
    state["conf"] = (rnd.randint(1, 3 if w.setup is not FILTERS else 1 << 30), rnd.randint(3, 5))
    c = rnd.choice(["configure", "configure soft"])
    w.reconfigure(c, *state["conf"])
    if c == "configure soft":
        w.command("reload all")
    return f"{c} {state['conf']}"


def announced(routes):
    """Routes known by a neighbor. The original replaces labels of EVPN together with next
    hops, so they are left out."""
    return {n: sorted(r[1:] if n.startswith(EVPN) and "next" not in r[0] else r for r in p) for n, p in routes.items()}


def has_unsent(node):
    """Do octets sent by the daemon wait in the kernel? The small windows of slow neighbors may
    cause pauses of many seconds."""
    connections = (x.split()[4] for x in node.run("cat", "/proc/net/tcp").splitlines()[1:])
    return any(int(queues.split(":")[0], 16) for queues in connections)


def settle(w, patience=90):
    """Wait until everything is sent and both daemons agree. Returns the difference."""
    end, last, since = time.monotonic() + patience, None, 0
    while True:
        states = [s[0] for s in w.neighbors([("state",)])]
        for n, s in zip(w.nodes, states, strict=True):
            check(set(s) == {name for name, *_ in w.setup.neighbors()}, f"{n.name}: unexpected peers {list(s)}")
            errors = {k: [x for x in v["notes"] if x[:2] in ("01", "02", "03", "04", "05")] for k, v in s.items()}
            wrong = {k: (v["wrong"], errors[k]) for k, v in s.items() if v["wrong"] or errors[k] and k not in w.broken}
            check(not wrong, f"{n.name} ({n.impl}) has sent wrong messages: {wrong}")
        ready = all(v["up"] for s in states for v in s.values())
        pick = [{k: (announced(v["routes"]), v["marks"]) for k, v in s.items()} for s in states]
        shown = [tables(n) for n in w.nodes]
        now = time.monotonic()
        if (pick, shown) != last:
            last, since = (pick, shown), now
        if ready and pick[0] == pick[1] and shown[0] == shown[1] and now - since > 1.2:
            return None, pick, shown
        if now > end or ready and now - since > 12 and not any(map(has_unsent, w.nodes)):
            return difference(pick, shown, states), pick, shown
        time.sleep(0.1)


def difference(pick, shown, states):
    out = []
    for k in pick[0]:
        (x, mx), (y, my) = pick[0][k], pick[1][k]
        for net in sorted({*x, *y}):
            if x.get(net) != y.get(net):
                out.append(f"{k} {net}\n    {x.get(net)}\n    {y.get(net)}")
        if mx != my:
            out.append(f"{k} end marks {mx} {my}")
        if not all(s[k]["up"] for s in states):
            out.append(f"{k} is not ready: {[s[k] | {'routes': len(s[k]['routes'])} for s in states]}")
    x, y = shown
    for net in sorted({*x, *y}):
        if x.get(net) != y.get(net):
            out.append("\n--\n".join([net, *x.get(net, []), "-- others:", *y.get(net, [])]))
    return "\n".join(out)


def run(lab, a, b, setup, sizes=(1, 2, 5, 15), has_errors=True):
    """Compare both daemons after each round, which has one of the given numbers of events."""
    rounds, seed = seeded_rounds("BGP", 12)
    rnd = random.Random(seed)
    w = World(lab, a, b, setup)
    history, state = [], {"off": False, "paused": None, "closed": set(), "conf": (1, 4)}
    sources = [Source(rnd, setup, *s) for s in setup.sources]
    routes, sent = 0, 0
    different, pick, shown = settle(w)
    for r in range(rounds):
        if different:
            break
        for _ in range(rnd.choice(sizes)):
            history.append(step(rnd, w, sources, state, has_errors))
            if rnd.random() < 0.2:
                time.sleep(rnd.random() / 5)
        for n in state["paused"] or []:
            w.neighbors([("pause", n, False)])
        state["paused"], state["closed"] = None, set()
        history.append(f"# end of round {r}")
        different, pick, shown = settle(w)
        routes += sum(map(len, shown[0].values()))
        sent += sum(len(x[0]) for x in pick[0].values())
    if different:
        w.nodes[0].write("different", "\n".join([*history, different]))
        for n in w.nodes:
            n.write("protocols", n.show("show protocols all"))
        short = "\n".join(different.split("\n")[:120])
        raise Failure(f"round {r}:\n{short}")
    check(routes > 10 * rounds and sent > 10 * rounds, f"{routes} routes, {sent} sent")
    return f"{len(history)} events, {routes} routes, {sent} sent"


def test_random_history(lab, a, b):
    """After any history, both implementations have the same tables, and neighbors know
    the same routes, whether they were told about them by changes or all at once. There are
    the variables BGP_ROUNDS and BGP_SEED."""
    return run(lab, a, b, ROUTER)


def test_random_mixture(lab, a, b):
    """The same for other kinds of sessions and families."""
    return run(lab, a, b, MIXTURE)


def test_random_options(lab, a, b):
    """The same for more options and families with labels."""
    return run(lab, a, b, OPTIONS)


def test_random_families(lab, a, b):
    """The same for families which are seldom used."""
    return run(lab, a, b, SELDOM)


def test_flow6_size(lab, a, b):
    """C reserves 1024 octets for NLRI. Rust can send the full 4096-octet UPDATE."""
    ext = "enable extended messages;"
    setup = Setup(
        [IP4, FLOW6], "sorted",
        [(65004, ext, "import all;", ["ext_messages"]), (65005, "", "import all; preference 50;", [])],
        [(65010, "", "export all;", []), (65011, ext, "export all;", ["ext_messages"]), (65012, "", "export all; secondary;", [])],
    )
    w = World(lab, a, b, setup)
    for name, *_ in setup.neighbors():
        w.wait_open(name)
    net = "09013000200101050000"
    reach = attribute(0x80, 14, head(FLOW6) + "0000" + net)
    backup = "42"

    def send(source, asn, value, fits):
        attrs = f"400101004002060201{asn:08x}" + reach + attribute(0xC0, 97, value)
        w.neighbors([("write", source, update(attrs=attrs))])

        def received():
            for node, (sessions,) in zip(w.nodes, w.neighbors([("state",)]), strict=True):
                ordinary = value if node.impl in fits else None
                secondary = ordinary or (backup if node.impl == "new" else None)
                for name, expected in (("o0", ordinary), ("o1", value), ("o2", secondary)):
                    peer = sessions[name]
                    who = f"{node.impl} {name}"
                    check(peer["up"] and peer["sessions"] == 1 and not peer["wrong"], f"{who} session failed {peer['wrong']}")
                    paths = peer["routes"].get(f"{FLOW6} {net}", [])
                    if expected:
                        check(len(paths) == 1 and f"e0 97 {expected}" in paths[0], f"{who} missing route or wrong attribute")
                    else:
                        check(not paths, f"{who} did not withdraw")
            return True

        lab.wait(received, 10, f"Flow6 attribute of {len(value) // 2} octets on ordinary, extended and secondary sessions")

    both = ("new", "ref")
    send("i1", 65005, backup, both)
    # Header and lengths (23), ORIGIN (4), AS_PATH (13), MP_REACH (18 or
    # 19), extended attribute header (4). Avoid depending on length width.
    for size, fits in [(2000, both), (3400, ("new",)), (4033, ("new",)), (4035, ()), (2000, both)]:
        send("i0", 65004, "0405" * (size // 2) + "04" * (size % 2), fits)


test_flow6_size.differential = True


def test_random_rules(lab, a, b):
    """The same for random filters."""
    return run(lab, a, b, FILTERS)


def test_random_limits(lab, a, b):
    """Limits stop the same routes. Therefore neighbors do not speak at the same time, and
    routes are not announced again: that has another order in the new implementation."""
    return run(lab, a, b, LIMITS, (1,), False)


def test_random_transfers(lab, a, b):
    """The same for thousands of networks."""
    return run(lab, a, b, LARGE)


for t in (test_random_history, test_random_mixture, test_random_options, test_random_families, test_random_rules, test_random_limits, test_random_transfers):
    t.weight = 5
    t.differential = True
