"""Link state database and routes of OSPF in networks with several areas.

Outputs of all commands on all routers are compared with those of the original,
which are in `expected/ospf_networks.<scenario>.txt`. They are written by a run with
the original program on all routers:

    NETLAB_BLESS=1 run.py --baseline ... ospf_networks
"""

import difflib
import os
import re
import time

from netlab import Failure, check, same_binary, sh
from scenarios._ospf_original import as_original

EXPECTED = os.path.join(os.path.dirname(os.path.abspath(__file__)), "../expected")
# OSPFv2, OSPFv3 and OSPFv3 with IPv4 (RFC 5838) run together. The last one uses
# another table, so that its routes do not compete with the first one.
PROTOS = ("o2", "o3", "o34")
COMMANDS = (
    "show ospf {}",
    "show ospf topology {}",
    "show ospf topology all {}",
    "show ospf state {}",
    "show ospf state all {}",
    "show ospf lsadb {}",
    "show route protocol {} all table all",
)
HEAD = """
router id 10.255.0.{i};
ipv4 table t4;
protocol device {{ scan time 1; }}
protocol kernel {{ ipv4 {{ export all; }}; }}
# Virtual links of OSPFv3 need routes to global addresses of their ends.
protocol kernel {{ ipv6 {{ export all; }}; }}
"""


def configure(node, config, *, may_queue=False):
    reply = node.reconfigure(config)
    accepted = (3, 4, 5) if may_queue else (3, 4)
    check(reply[-1][0] in accepted and all(code < 8000 for code, _ in reply), f"{node.name}: {reply}")


def command(node, cmd):
    reply = node.cli(cmd)
    check(reply[-1] == (0, "") and all(code < 8000 for code, _ in reply), f"{node.name}: {cmd}: {reply[-2:]}")


def outputs(node, commands):
    """Read every line, including intermediate errors before a successful terminator."""
    for command, reply in zip(commands, node.session(commands), strict=True):
        for code, line in reply:
            check(code < 8000, f"{node.name}: {command}: {code} {line}")
        yield command, "\n".join(line for code, line in reply if code)


class Net:
    """Routers r1, r2, ... Their interfaces have the same names, indices and
    addresses in each run: 10.<area>.<link>.<router> and
    2001:db8:<area>:<link>::<router>."""

    def __init__(self, lab, impls):
        self.lab = lab
        self.routers = [lab.node(f"r{i}") for i in range(1, len(impls) + 1)]
        self.impls = impls
        self.links = 0
        self.indexes = dict.fromkeys(range(1, len(impls) + 1), 100)
        # The first ones are for all protocols, the others are used once.
        self.commands, self.commands2 = COMMANDS, ()

    def index(self, i):
        """Arguments for the next interface of a router. The index is in the database of OSPFv3,
        and some kernels have interfaces of their own in every namespace."""
        self.indexes[i] += 1
        return "index", str(self.indexes[i])

    def prepare_iface(self, i, name, area, link, addr=None):
        n = self.routers[i - 1]
        self.links += 1
        n.ip("link", "set", name, "address", f"02:00:00:{link:02x}:{self.links:02x}:{i:02x}")
        n.ip("link", "set", name, "addrgenmode", "none")
        n.ip("addr", "add", addr or f"10.{area}.{link}.{i}/24", "dev", name)
        n.ip("addr", "add", f"2001:db8:{area}:{link}::{i}/64", "dev", name, "nodad")
        n.ip("addr", "add", f"fe80::{link}:{i}/64", "dev", name, "nodad")
        n.ip("link", "set", name, "up")

    def link(self, a, b, area, link):
        """Connect two routers directly, interfaces are called l<link>."""
        name = f"l{link}"
        sh("ip", "link", "add", name, *self.index(a), "netns", f"r{a}", "type", "veth", "peer", "name", name, *self.index(b), "netns", f"r{b}")
        for i in (a, b):
            self.prepare_iface(i, name, area, link)

    def lan(self, members, area, link):
        """Connect routers by a switch."""
        name, switch = f"l{link}", self.lab.node(f"sw{link}")
        switch.ip("link", "add", "br0", "type", "bridge")
        switch.ip("link", "set", "br0", "up")
        for i in members:
            port = f"p{i}"
            sh("ip", "link", "add", name, *self.index(i), "netns", f"r{i}", "type", "veth", "peer", "name", port, "netns", switch.ns)
            switch.ip("link", "set", port, "master", "br0")
            switch.ip("link", "set", port, "up")
            self.prepare_iface(i, name, area, link)

    def dummy(self, i, area, link, addr=None):
        """Network without other routers."""
        name = f"d{link}"
        self.routers[i - 1].ip("link", "add", name, *self.index(i), "type", "dummy")
        self.prepare_iface(i, name, area, link, addr)

    def start(self, configs):
        for i, (n, impl, c) in enumerate(zip(self.routers, self.impls, configs, strict=True), 1):
            n.start(impl, HEAD.format(i=i) + self.for_impl(impl, c))
        self.export_again()

    def for_impl(self, impl, config):
        """Everybody has to do what the original does, which is in the expected outputs."""
        return as_original(config) if impl == "new" else config

    def reconfigure(self, configs):
        for i, (n, c) in enumerate(zip(self.routers, configs, strict=True), 1):
            configure(n, HEAD.format(i=i) + self.for_impl(n.impl, c))
        self.export_again()

    def export_again(self):
        """The original finds next hops of exported routes in its networks only when
        its interfaces are known already, which is not so after a start."""
        for n in self.routers:
            for p in PROTOS:
                self.lab.wait_up(n, p, "Running", 60)
            command(n, 'reload out "o*"')

    def view(self):
        """Outputs of all commands without parts which depend on time."""
        queries = {c.format(p): p for p in PROTOS for c in self.commands}
        parts = []
        for n in self.routers:
            for cmd, reply in outputs(n, queries):
                parts.append(f"# {n.name}: {cmd}\n{normalize(reply, queries[cmd])}\n")
            # Unqualified queries deliberately include ambiguous and disabled
            # protocols. Their diagnostics are part of the expected transcript.
            for c in self.commands2:
                cmd = c.format("o2")
                parts.append(f"# {n.name}: {cmd}\n{normalize(n.show(cmd), 'o2')}\n")
        return "\n".join(parts)

    def compare(self, name, timeout=90, owner=True):
        """Wait until all routers show what is expected. `owner` is false in
        scenarios which use a file of another one."""
        path = os.path.join(EXPECTED, f"ospf_networks.{name}.txt")
        if owner and os.environ.get("NETLAB_BLESS") == "1":
            binaries = self.lab.binaries
            check(set(self.impls) == self.lab.started == {"ref"} and not same_binary(binaries["new"], binaries["ref"]),
                  "recording requires an independent reference on every router")
            view = self.stable_view()
            with open(path, "w") as f:
                f.write(view)
            return
        with open(path) as f:
            expected = f.read()
        view = ""

        def is_equal():
            nonlocal view
            view = self.view()
            return view == expected

        try:
            self.lab.wait(is_equal, timeout, "the expected state")
        except Failure:
            if not view:
                raise
            diff = difflib.unified_diff(expected.splitlines(), view.splitlines(), "expected", "seen", lineterm="", n=30)
            raise Failure("another state than expected\n" + "\n".join(list(diff)[:120])) from None

    def stable_view(self):
        view, since = self.view(), time.monotonic()
        end = since + 90
        while time.monotonic() - since < 15:
            check(time.monotonic() < end, "OSPF state did not stabilize for recording")
            time.sleep(1)
            new = self.view()
            if new != view:
                view, since = new, time.monotonic()
        return view


def normalize(text, proto):
    text = re.sub(r"(\[o\w+) \d\d:\d\d:\d\d\.\d+", r"\1", text)
    if "LS ID" in text:
        text = re.sub(r"  [0-9a-f]{8} +\d+    [0-9a-f]{4}$", "", text, flags=re.M)
    # It includes those which are only remembered for some time after removal.
    text = re.sub(r"(Number of LSAs in DB:\t)\d+", r"\1", text)
    # Neighbors are in the order of their discovery.
    text = sort_runs(text, r"\t\trouter ")
    if proto != "o2":
        # IDs of LSAs for prefixes, and so the order of LSAs, depend on the order of
        # events.
        text = re.sub(r"^( (?:2003|2004|2007|4005)  )[\d.]+ +", r"\1", text, flags=re.M)
        text = sort_runs(text, r" [0-9a-f]{4}  ")
        text = sort_runs(text, r"\t\t(xnetwork|xrouter|external|nssa-ext) ")
    return text


def sort_runs(text, pattern):
    """Sort lines next to each other which match a pattern."""
    out, run = [], []
    for line in text.splitlines() + [""]:
        if re.match(pattern, line):
            run.append(line)
            continue
        out += sorted(run) + [line]
        run = []
    return "\n".join(out[:-1])


class Family:
    """Translation of the common notation of prefixes in templates: <2> is a
    network of an area, <2.1> that of a link in it and <2.1.7> an address there;
    <n1.7> is the address of a neighbor on a link; <x5> and <x5a> are external
    networks, the second one is a half of the first."""

    def __init__(self, six, six_transport):
        self.six, self.six_transport = six, six_transport

    def __call__(self, text):
        kinds = {"": self.internal, "n": self.neighbor, "x": self.external}
        return re.sub(r"<([nx]?)([\da.]+)>", lambda m: kinds[m[1]](m[2]), text)

    def neighbor(self, s):
        link, router = s.split(".")
        return f"fe80::{link}:{router}" if self.six_transport else f"10.0.{link}.{router}"

    def internal(self, s):
        a = s.split(".")
        if self.six:
            return "2001:db8:" + ":".join(a[:2]) + "::" + (a[2] if len(a) > 2 else "/48" if len(a) == 1 else "/64")
        return ".".join((["10"] + a + ["0", "0"])[:4]) + ("" if len(a) > 2 else "/16" if len(a) == 1 else "/24")

    def external(self, s):
        half, s = s.endswith("a"), s.rstrip("a")
        if self.six:
            return f"2001:db8:f{s}::/{49 if half else 48}"
        # The original does not sort addresses more than 2^31 apart in the right order.
        return f"100.64.{s}.0/{25 if half else 24}"


FAMILIES = {"o2": Family(False, False), "o3": Family(True, True), "o34": Family(False, True)}


def protocols(areas, routes="", options="", export="all", *, v2_options=""):
    """The same configuration for all three protocols."""
    text = ""
    for name, family in FAMILIES.items():
        channel, table = {"o2": ("ipv4", ""), "o3": ("ipv6", ""), "o34": ("ipv4", "table t4; ")}[name]
        version = "v2" if name == "o2" else "v3"
        own = areas
        if name == "o34":
            # There are no virtual links in this address family.
            own = re.sub(r"virtual link [^{]*\{[^}]*\};", "", own)
        if name == "o2":
            own = own.replace("link lsa suppression yes;", "")
        if routes:
            text += f"protocol static s{name} {{ check link off; {channel} {{ {table}}};\n{family(routes)}\n}}\n"
        text += f"protocol ospf {version} {name} {{\n"
        if name == "o2" and v2_options:
            text += f"  {v2_options}\n"
        text += f"  {channel} {{ {table}import all; export {family(export) if routes else 'none'}; }};\n"
        text += f"  {options}\n{family(own)}\n}}\n"
    return text


FAST = "hello 1; dead 8; wait 2; retransmit 2;"


def areas_net(lab, a, b):
    r"""Seven routers in five areas:

    r1 --- r2 ---(LAN)--- r4 === r5 (stub area 2)
     NSSA 1   \-- r3 --/    \--- r6 --- r7
              (backbone)    area 3   area 4, connected by a virtual link
    """
    net = Net(lab, (a, b, a, b, a, b, a))
    net.link(1, 2, 1, 1)
    net.lan((2, 3, 4), 0, 2)
    net.link(4, 5, 2, 3)
    net.link(4, 5, 2, 4)
    net.link(4, 6, 3, 5)
    net.link(6, 7, 4, 6)
    net.link(3, 7, 9, 9)
    net.dummy(1, 1, 11)
    net.dummy(5, 2, 12)
    net.dummy(5, 2, 13)
    net.dummy(7, 4, 14)
    return net


def areas_configs():
    ptp, stub = f"{{ type ptp; {FAST} }}", "{ stub; cost 3; }"
    dr = lambda prio, cost=10: f"{{ type broadcast; priority {prio}; cost {cost}; {FAST} }}"  # noqa: E731
    r1 = protocols(
        f'area 1 {{ nssa; interface "l1" {ptp}; interface "d11" {stub}; }};',
        """
        route <x1a> blackhole { ospf_metric1 = 7; ospf_tag = 0x11; };
        route <x1> unreachable { ospf_metric1 = 9; };
        route <x2> prohibit { ospf_metric2 = 1000; ospf_tag = 0xabcdef01; };
        route <x3> via <1.11.9> { ospf_metric2 = 30; };
        route <x4> blackhole;
        """,
    )
    r2 = protocols(
        f"""
        area 0 {{ interface "l2" {dr(0, 5)}; }};
        area 1 {{
          nssa; default nssa; summary; default cost2 44;
          external {{ <x1> tag 99; <x4> hidden; }};
          interface "l1" {ptp};
        }};
        """
    )
    r3 = protocols(
        f'area 0 {{ interface "l2" {dr(9)}; }};',
        """
        route <x5> via <0.2.99> { ospf_metric2 = 5; };
        route <x6> blackhole { ospf_metric1 = 100; };
        route <x7> blackhole;
        """,
        export="where net != <x7>",
    )
    r4 = protocols(
        f"""
        area 0 {{ interface "l2" {dr(0, 7)}; }};
        area 2 {{
          stub; summary; default cost 77;
          networks {{ <2>; <2.13> hidden; }};
          interface "l3", "l4" {ptp};
        }};
        area 3 {{ interface "l5" {dr(9)}; virtual link 10.255.0.6 {{ {FAST} }}; }};
        """
    )
    r5 = protocols(
        f"""
        area 2 {{
          stub;
          stubnet <2.14> {{ cost 55; }};
          stubnet <2.15> {{ hidden; }};
          interface "l3", "l4" {ptp};
          interface "d12", "d13" {stub};
        }};
        """
    )
    r6 = protocols(
        f"""
        area 3 {{ interface "l5" {dr(0)}; virtual link 10.255.0.4 {{ {FAST} }}; }};
        area 4 {{ interface "l6" {ptp}; }};
        """
    )
    r7 = protocols(
        f'area 4 {{ interface "l6" {ptp}; interface "d14" {stub}; }};',
        """
        route <x6> blackhole { ospf_metric1 = 200; };
        route <x8> blackhole { ospf_metric2 = 8; };
        route <x8a> blackhole { ospf_metric2 = 9; };
        """,
    )
    return r1, r2, r3, r4, r5, r6, r7


def test_areas(lab, a, b):
    net = areas_net(lab, a, b)
    net.start(areas_configs())
    net.compare("areas")


def changed_configs():
    """Different metrics, aggregates and exported routes; r3 is another border
    router of area 4, a virtual link leads through it."""
    r1, r2, r3, r4, r5, r6, r7 = areas_configs()
    ptp = f"{{ type ptp; cost 15; {FAST} }}"
    r1 = r1.replace("ospf_metric1 = 9;", "ospf_metric2 = 9;").replace("cost 3;", "cost 33;")
    r1 = re.sub(r"route \S+ (via|prohibit) .*", "", r1)
    r2 = r2.replace("default nssa; summary; default cost2 44;", "summary off;").replace("hidden", "")
    r3 = re.sub(r"^area 0 .*", lambda m: m[0] + f' area 4 {{ interface "l9" {ptp}; }};', r3, flags=re.M)
    r4 = re.sub(r"networks \{[^}]*\};", "", r4)
    r5 = r5.replace("hidden;", "cost 200;").replace("cost 3;", "cost 1000;")
    r7 = r7.replace('interface "d14"', f'interface "l9" {ptp}; interface "d14"').replace("metric2 = 8", "metric1 = 8")
    return r1, r2, r3, r4, r5, r6, r7


def test_changes(lab, a, b):
    """The state follows changes of configurations. After the return to the first
    one, there are still LSAs of r3 in the area 4, as nobody may flush them."""
    net = areas_net(lab, a, b)
    net.start(areas_configs())
    net.compare("areas", owner=False)
    net.reconfigure(changed_configs())
    net.compare("changes")
    net.reconfigure(areas_configs())
    net.compare("restored")


def test_types(lab, a, b):
    """One area with interfaces of all types and less usual options:

    r1 --(NBMA)-- r2 --(PtMP)-- r3 === r4, r4 is also on the PtMP network
    """
    net = Net(lab, (a, b, a, b))
    net.link(1, 2, 0, 1)
    net.lan((2, 3, 4), 0, 2)
    net.link(3, 4, 0, 3)
    net.link(3, 4, 0, 4)
    net.dummy(1, 0, 5)
    net.dummy(1, 0, 6, "10.0.6.1/32")
    net.dummy(4, 0, 7)
    net.dummy(4, 0, 8)
    nbma = lambda peer, prio: f"{{ type nbma; priority {prio}; neighbors {{ <n1.{peer}> eligible; }}; {FAST} poll 2; }}"  # noqa: E731

    def ptmp(*peers, cost=10):
        return f"{{ type ptmp; cost {cost}; neighbors {{ {' '.join(f'<n2.{i}>;' for i in peers)} }}; {FAST} poll 2; }}"

    net.start((
        protocols(
            f'area 0 {{ interface "l1" {nbma(2, 5)}; interface "d5", "d6"; }};',
            "route <x1> blackhole { ospf_metric2 = 10; }; route <x2> blackhole { ospf_metric2 = 10; };",
            "tick 2;",
        ),
        protocols(
            f'area 0 {{ interface "l1" {nbma(1, 1)}; interface "l2" {ptmp(3, 4)}; }};',
            options="merge external yes; ecmp yes limit 2;",
        ),
        protocols(
            f"""area 0 {{ interface "l2" {ptmp(2, 4, cost=30)};
              interface "l3" {{ type ptp; ecmp weight 3; {FAST} }};
              interface "l4" {{ type ptp; ecmp weight 5; link lsa suppression yes; {FAST} }}; }};""",
            """route <x1> blackhole { ospf_metric2 = 10; }; route <x2> blackhole { ospf_metric2 = 11; };
              route <x3> blackhole { ospf_metric2 = 7; };""",
            options="merge external yes;",
        ),
        protocols(
            f"""area 0 {{ interface "l2" {ptmp(2, 3, cost=10)}; interface "l3", "l4" {{ type ptp; {FAST} }};
              interface "d7", "d8" {{ stub; cost 12; }}; }};""",
            "route <x3> blackhole { ospf_metric2 = 7; };",
            options="stub router yes;",
        ),
    ))
    net.compare("types")


test_areas.weight = 4
test_changes.weight = 9
test_types.weight = 3


FILTERS = (
    "global",
    "area 0",
    "area 0.0.0.1",
    "area 9",
    "link",
    "type 1",
    "type 0x2001",
    "type 5",
    "area 0 type 3",
    "router 10.255.0.1",
    "area 0 router 10.255.0.1",
    "area 1 self",
    "global self",
    "type 5 router 10.255.0.2",
    "router 10.99.9.9",
)
FILTERS2 = ("lsid 10.255.0.1", "area 0 type 1 lsid 10.255.0.2 router 10.255.0.2", "lsid 10.99.9.9")


def test_filters(lab, a, b):
    """Parts of the database shown by commands, and commands for disabled protocols."""
    net = Net(lab, (a, b))
    net.link(1, 2, 0, 1)
    net.dummy(1, 1, 2)
    net.dummy(2, 0, 3)
    routes = "route <x1> blackhole; route <x2> blackhole { ospf_metric1 = 5; };"
    ptp = f"{{ type ptp; {FAST} }}"
    net.start((
        protocols(f'area 0 {{ interface "l1" {ptp}; }}; area 1 {{ interface "d2"; }};', routes),
        protocols(f'area 0 {{ interface "l1" {ptp}; interface "d3"; }};', routes),
    ))
    net.commands = [f"show ospf lsadb {f} {{}}" for f in FILTERS]
    net.commands2 = [f"show ospf lsadb {f} {{}}" for f in FILTERS2] + [
        "show ospf",
        "show ospf state",
        "show ospf topology all",
        "show ospf lsadb self",
        "show ospf interface",
    ]
    net.compare("filters")
    for n in net.routers:
        for p in PROTOS:
            command(n, f"disable {p}")
    net.commands = ["show ospf {}", "show ospf state {}", "show ospf topology {}", "show ospf lsadb {}"]
    net.commands2 = ["show ospf", "show ospf state"]
    net.compare("disabled")
