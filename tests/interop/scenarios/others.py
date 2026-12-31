"""Interoperability with programs other than BIRD: FRR, StayRTR and OpenSSH.

They are not needed for the usual tests. The variable OTHERS is a directory with files of
their packages (`dpkg -x`), such as frr, stayrtr, openssh-server and their libraries.
Without it, or when a program is not there, a scenario is skipped.
"""

import contextlib
import glob
import json
import os
import re
import socket
import subprocess
import time
from unittest import SkipTest

from netlab import Failure, check, sh
from scenarios import vpn

ROOT = os.environ.get("OTHERS", "")
FRR = ROOT + "/usr/lib/frr/"
STAYRTR = ROOT + "/usr/bin/stayrtr"
SSHD = ROOT + "/usr/sbin/sshd"


def requires(path, *, example=None):
    def decorate(f):
        def run(lab, a):
            if not ROOT or not os.path.exists(path):
                raise SkipTest(f"{os.path.basename(path)} is not there")
            if example:
                program = os.path.join(os.path.dirname(lab.binaries["new"]), "examples", example)
                if not os.path.exists(program):
                    raise SkipTest(f"it needs cargo build -p bird-testkit --example {example}")
                lab.binaries[example] = program
            return f(lab, a)

        run.new_only = True
        run.example = example
        return run

    return decorate


def popen(node, *args):
    libraries = glob.glob(ROOT + "/usr/lib/*-linux-gnu") + glob.glob(ROOT + "/usr/lib/*-linux-gnu/frr")
    env = dict(os.environ, LD_LIBRARY_PATH=":".join(libraries))
    log = open(node.path(os.path.basename(args[0]) + ".log"), "w")
    return node.popen(*args, stdout=log, stderr=subprocess.STDOUT, env=env)


# --- FRR ------------------------------------------------------------------

BGPD = """
router bgp 65000
 bgp router-id 2.2.2.2
 no bgp default ipv4-unicast
 neighbor 192.0.2.1 remote-as 65000
 neighbor 192.0.2.1 timers connect 2
"""


def frr(lab, node, conf, zebra=""):
    """Zebra and bgpd. Returns a function for commands."""
    daemons = Frr(lab, node, zebra=zebra, bgpd=conf)
    return lambda command: daemons.show("bgpd", command)


class Frr:
    """Zebra and other daemons with their configurations, started in this order. They want to have a user of their own."""

    def __init__(self, lab, node, **confs):
        self.lab, self.node, self.procs = lab, node, {}
        for name, lines in (("passwd", "frr:x:0:0::/:/bin/sh\n"), ("group", "frr:x:0:\nfrrvty:x:0:\n")):
            copy = os.path.join(lab.dir, name)
            if os.path.exists(copy):
                continue
            with open("/etc/" + name) as f:
                text = f.read()
            with open(copy, "w") as f:
                f.write(text + lines)
            sh("mount", "--bind", copy, "/etc/" + name)
        # Sockets cannot be kept with files of the node.
        self.dir = os.path.join(lab.dir, "frr-" + node.name)
        os.mkdir(self.dir)
        for name, conf in (confs if "zebra" in confs else {"zebra": "", **confs}).items():
            node.write(name + ".conf", conf)
            self.start(name)

    def start(self, name):
        d = self.dir
        options = ["-u", "root", "-g", "root", "-z", d + "/zserv", "--vty_socket", d]
        if name == "ldpd":
            options += ["--ctl_socket", d]
        if name != "mgmtd":  # It reads no file.
            options += ["-f", self.node.path(name + ".conf")]
        self.procs[name] = popen(self.node, FRR + name, "-i", f"{d}/{name}.pid", *options)
        self.lab.wait(lambda: os.path.exists(d + ("/zserv" if name == "zebra" else f"/{name}.vty")), 10, name)

    def stop(self, name):
        """End a daemon. Another one cannot start as long as this one is there."""
        self.procs[name].terminate()
        self.procs[name].wait(10)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(f"{self.dir}/{name}.vty")

    def show(self, daemon, *commands):
        """Reply of a daemon to the last command. Each one ends by three zeros and a status."""
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(f"{self.dir}/{daemon}.vty")
            for c in ("enable", *commands):
                s.sendall(c.encode() + b"\0")
                reply = b""
                while reply[-4:-1] != b"\0\0\0":
                    reply += s.recv(65536)
        return reply[:-4].decode()


# Router X.X.X.X with the address 10.0.N.X on its links
OSPFD = """
{ifaces}
router ospf
 ospf router-id {id}
 network 0.0.0.0/0 area 0
"""
OSPFD_IFACE = """interface {}
 ip ospf network point-to-point
 ip ospf hello-interval 1
 ip ospf dead-interval 3
exit
"""
LDPD = """
mpls ldp
 router-id {id}
 {options}
 address-family ipv4
  discovery transport-address {id}
  discovery hello interval 1
  discovery hello holdtime 3
  {family}
  {ifaces}
 exit-address-family
"""
BIRD_LDP = """
router id {id};
ipv4 table lsp4; mpls domain labels; mpls table mtab;
protocol device {{ scan time 1; }}
protocol kernel {{ ipv4 {{ export all; }}; }}
protocol ospf v2 o {{ ipv4 {{ import all; }}; area 0 {{ interface "lo" {{ stub; }}; interface "to-*" {{ type ptp; hello 1; dead 3; }}; }}; }}
protocol ldp l {{ ipv4 {{ table lsp4; }}; mpls {{ table mtab; }}; interface "to-*" {{ hello 1; hold 3; }}; {options} }}
"""


class RouterChain:
    """Routers 1.1.1.1, 2.2.2.2 and so on in a line, each of which is BIRD or FRR."""

    def __init__(self, lab, a, kinds):
        self.lab, self.impl, self.kinds = lab, a, kinds
        self.nodes, self.frr = [lab.node(f"r{i + 1}") for i in range(len(kinds))], {}
        for i, n in enumerate(self.nodes):
            n.ip("addr", "add", f"{self.id(i)}/32", "dev", "lo")
        for i, (x, y) in enumerate(zip(self.nodes, self.nodes[1:])):
            lab.link(x, y, (f"10.0.{i}.{i + 1}/24", f"10.0.{i}.{i + 2}/24"))

    @staticmethod
    def id(i):
        return ".".join([str(i + 1)] * 4)

    def ifaces(self, i):
        """Names of interfaces to the neighbors of a router."""
        return [f"to-{other.name}" for other in self.nodes[max(i - 1, 0) : i + 2] if other is not self.nodes[i]]

    def wait(self, what, timeout=40):
        self.lab.wait(self.agree, timeout, what)


class LdpChain(RouterChain):
    """The routers have OSPF and LDP."""

    def start(self, i, options="", family="", more=""):
        """`options` are those of LDP, `family` those of ldpd for the address family, and `more` is for BIRD."""
        n = self.nodes[i]
        if self.kinds[i] == "bird":
            return n.start(self.impl, BIRD_LDP.format(id=self.id(i), options=options) + more)
        ifaces = self.ifaces(i)
        ospf = OSPFD.format(id=self.id(i), ifaces="".join(map(OSPFD_IFACE.format, ifaces)))
        ldp = LDPD.format(id=self.id(i), ifaces="\n  ".join(f"interface {x}\n  exit" for x in ifaces), options=options, family=family)
        self.frr[i] = Frr(self.lab, n, ospfd=ospf, ldpd=ldp)

    def labels(self, i):
        """What a router knows: `(network, router ID)` to labels of neighbors, and its own by the network."""
        theirs, own = {}, {}
        if self.kinds[i] == "bird":
            net = None
            for line in self.nodes[i].show("show ldp bindings").splitlines()[1:]:
                words = line.replace("label ", "").replace("implicit null", "3").replace("explicit null", "0").split()
                if words[0] == "from":
                    theirs[net, words[1][:-1]] = int(words[2])
                elif words[0] != "via":
                    net = words[0][:-1]
                    if words[1] != "no":
                        own[net] = int(words[1])
        else:
            reply = self.frr[i].show("ldpd", "show mpls ldp ipv4 binding json")
            check('"bindings"' in reply, "ldpd has no labels yet")
            for b in json.loads(reply)["bindings"]:
                number = lambda text: {"imp-null": 3, "exp-null": 0, "-": None}.get(text) if not text.isdigit() else int(text)
                if number(b["localLabel"]) is not None:
                    own[b["prefix"]] = number(b["localLabel"])
                if number(b["remoteLabel"]) is not None:
                    theirs[b["prefix"], b["neighborId"]] = number(b["remoteLabel"])
        return own, theirs

    def agree(self):
        """All neighbors know the labels of each other for all loopbacks, and all paths are there."""
        loopbacks = [f"{self.id(i)}/32" for i in range(len(self.nodes))]
        labels = [self.labels(i) for i in range(len(self.nodes))]
        for x, y in [p for i in range(len(self.nodes) - 1) for p in ((i, i + 1), (i + 1, i))]:
            for net in loopbacks:
                label = labels[x][0].get(net)
                check(label is not None and labels[y][1].get((net, self.id(x))) == label, f"{self.id(y)} knows another label for {net} than {self.id(x)}: {labels}")
        for i, n in enumerate(self.nodes):
            if self.kinds[i] == "bird":
                found = {net: r[1].split() for net, r in n.routes("table lsp4").items()}
                for j, net in enumerate(loopbacks):
                    hop = i + 1 if j > i else i - 1
                    want = labels[hop][0].get(net) if j != i else None
                    want = None if j == i else [] if want == 3 else ["mpls", str(want)]
                    check((found.get(net) or [None] * 4)[4:] == want if want is not None else net not in found, f"{self.id(i)}: path to {net}: {found}")
        return True


def says_where_it_is(host, address):
    """A broadcast frame, from which bridges learn the address."""
    host.run("python3", "-c", f"""
import socket, struct
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW); s.bind(("eth0", 0))
mac, ip = s.getsockname()[4], socket.inet_aton("{address}")
s.send(b"\\xff" * 6 + mac + struct.pack("!HHHBBH", 0x806, 1, 0x800, 6, 4, 1) + mac + ip + bytes(6) + ip)
""")


@requires(FRR + "bgpd")
def test_frr_evpn(lab, a):
    """Traffic through VXLAN and an address which moves between both routers."""
    s = vpn.Sites(lab, a, "new", options="vni 100; duplicate detection off;")
    n1, n2 = s.routers
    mac = "02:00:00:00:00:09"
    here, there = s.host("m1", 1, "10.0.0.9", mac=mac), s.host("m2", 2, "10.0.0.9", mac=mac)
    h1, _ = s.host("h1", 1, "10.0.0.1"), s.host("h2", 2, "10.0.0.2")
    n1.start(a, s.config(1).replace("(rt, 65000, 10)", "(rt, 65000, 100)"))
    frr(lab, n2, BGPD + " address-family l2vpn evpn\n  neighbor 192.0.2.1 activate\n  advertise-all-vni\n exit-address-family\n")
    lab.wait_up(n1, "b1", "Established")
    s.ping(h1, "10.0.0.2")
    entry = lambda n: "\n".join(x for x in n.run(vpn.BRIDGE_CMD, "fdb", "show").splitlines() if x.startswith(mac) and " vlan " not in x)
    for i in range(6):
        host, near, far = ((here, n1, n2), (there, n2, n1))[i % 2]
        says_where_it_is(host, "10.0.0.9")
        lab.wait(lambda: "dev p-m" in entry(near) and "dev vx0 dst" in entry(far) and "dev p-m" not in entry(far), 5, f"move {i}")
    route = next("\n".join(r) for n, r in n1.routes("table evpntab all").items() if mac in n)
    # Other frames of the hosts may have caused more moves at the beginning.
    number = re.search(r"\(generic, 0x6000000, 0x(\w+)\)", route)
    check(number and int(number[1], 16) >= 5, f"wrong sequence number in {route}")


@requires(FRR + "bgpd")
def test_frr_l3vpn(lab, a):
    """Routes of a VRF in both directions, with labels."""
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, ("192.0.2.1/24", "192.0.2.2/24"), ("2001:db8::1/64", "2001:db8::2/64"))
    n2.ip("link", "add", "red", "type", "vrf", "table", "100")
    n2.ip("link", "set", "red", "up")
    n1.start(a, vpn.L3VPN.format(i=1, j=2).replace("extended next hop on", "extended next hop off"))
    conf = BGPD
    for f in ("ipv4", "ipv6"):
        conf += f" address-family {f} vpn\n  neighbor 192.0.2.1 activate\n exit-address-family\n"
    conf += "router bgp 65000 vrf red\n bgp router-id 2.2.2.3\n no bgp network import-check\n"
    for f, net, label in (("ipv4", "10.2.0.0/16", 100), ("ipv6", "2001:db8:2::/48", 101)):
        conf += f""" address-family {f} unicast
  network {net}
  label vpn export {label}
  rd vpn export 65000:2
  rt vpn both 65000:1
  export vpn
  import vpn
 exit-address-family
"""
    show = frr(lab, n2, conf)
    lab.wait_up(n1, "b1", "Established")
    for table, net, label in (("vrf4", "10.2.0.0/16", 100), ("vrf6", "2001:db8:2::/48", 101)):
        lab.wait(lambda: net in n1.routes(f"table {table}"), 15, f"{net} from FRR")
        check(f"mpls {label}" in "\n".join(n1.routes(f"table {table} all")[net]), "wrong label")
    for f, net in (("ipv4", "10.1.0.0/16"), ("ipv6", "2001:db8:1::/48")):
        lab.wait(lambda: "Remote label" in show(f"show bgp vrf red {f} unicast {net}"), 5, f"{net} in FRR")


@requires(FRR + "ldpd")
def test_frr_ldp(lab, a):
    """LDP with ldpd in both roles and as a transit router, with restarts of both."""
    c = LdpChain(lab, a, ["bird", "frr", "bird", "frr"])
    for i in range(4):
        c.start(i)
    c.wait("labels")
    # Our end comes with a notification, that of ldpd without one.
    c.nodes[2].stop()
    lab.wait(lambda: "3.3.3.3" not in c.frr[1].show("ldpd", "show mpls ldp neighbor"), 10, "the end of the session")
    c.start(2)
    c.wait("labels after a restart of BIRD")
    c.frr[1].stop("ldpd")
    lab.wait(lambda: "Up" not in c.nodes[0].show("show ldp neighbors"), 10, "the end of the session with ldpd")
    c.frr[1].start("ldpd")
    c.wait("labels after a restart of ldpd")


@requires(FRR + "ldpd")
def test_frr_ldp_options(lab, a):
    """Passwords, explicit null, and targeted Hellos to a router which is not on the same link."""
    c = LdpChain(lab, a, ["bird", "frr", "frr"])
    keys = 'neighbor 2.2.2.2 { password "secret"; }; targeted 3.3.3.3 { password "other"; hello 1; hold 3; };'
    c.start(0, "explicit null; " + keys)
    c.start(1, "neighbor 1.1.1.1 password secret", "label local advertise explicit-null")
    c.start(2, "neighbor 1.1.1.1 password other", "discovery targeted-hello accept\n  label local advertise explicit-null")
    c.wait("labels")
    own, theirs = c.labels(0)
    check(own["1.1.1.1/32"] == theirs["2.2.2.2/32", "2.2.2.2"] == 0, f"no explicit null in {own} and {theirs}")
    lab.wait(lambda: ("3.3.3.3/32", "3.3.3.3") in c.labels(0)[1], 20, "labels of the targeted neighbor")
    path = c.nodes[0].routes("table lsp4")["3.3.3.3/32"]
    check("via 10.0.0.2" in path[1], f"the targeted neighbor is taken for a next hop in {path}")


# --- OSPF with link states ---

# In both programs: links with their attributes, and the segments of the router
OSPFD_SEGMENTS = """
interface lo
 ip ospf area 0
 ip ospf passive
interface p1
 ip ospf area 0
 ip ospf network point-to-point
 ip ospf hello-interval 1
 ip ospf dead-interval 4
interface b1
 ip ospf area 0
 ip ospf cost 7
 ip ospf hello-interval 1
 ip ospf dead-interval 4
interface p3
 ip ospf area 0
 ip ospf network point-to-point
 ip ospf hello-interval 1
 ip ospf dead-interval 4
router ospf
 ospf router-id 192.0.2.2
 capability opaque
 mpls-te on
 mpls-te router-address 192.0.2.2
 router-info area
 segment-routing on
 segment-routing global-block 17000 17999 local-block 18000 18999
 segment-routing node-msd 8
 segment-routing prefix 192.0.2.2/32 index 2 no-php-flag
"""
LINK_PARAMS = """link-params
metric 30
max-bw 1.25e+08
max-rsv-bw 1e+08
unrsv-bw 0 1e+08
unrsv-bw 7 5e+07
admin-grp 0x9
"""
SEGMENTS = """
router id 192.0.2.{i}; protocol device {{}}
protocol ospf v2 o {{
  traffic engineering; router information; ipv4 {{ import all; }};
  area 0 {{ interface "lo" {{ stub; }};
    interface "p*" {{ type ptp; te metric 20; admin group 1, 33; srlg 100, 200; hello 1; dead 4; }};
    interface "b*" {{ type broadcast; hello 1; dead 4; }}; }};
}}
{reader}
"""
# A protocol for tests announces bandwidth, as RSVP-TE will do, and another limit for each router. The other one is ours.
READERS = {
    "segments": """protocol segments s {{ igp "o"; global labels 16000 size 8000; local labels 15000 size 1000; adjacency labels 15000;
  prefix 192.0.2.{i}/32 index {i}; bandwidth {bandwidth}; stack limit {i}; }}""",
    "sr": """ipv4 table lsp4; mpls domain labels; mpls table mtab;
protocol sr {{ ipv4 {{ table lsp4; }}; mpls {{ table mtab; }}; prefix sid 192.0.2.{i}/32 index {i}; }}""",
}
UNITS = {"kbit": 125, "mbit": 125000, "gbit": 125000000}


def rates(text):
    """The free bandwidth by priorities from `400 mbit (priority 0-6), 100 mbit (priority 7)`."""
    free = []
    for number, unit, last in re.findall(r"([\d.]+) ([kmg]bit)(?: \(priority (?:\d-)?(\d)\))?", text):
        free += [float(number) * UNITS[unit]] * (int(last or 7) + 1 - len(free))
    return free


def our_topology(node):
    """What `show te topology` says and FRR knows, too."""
    routers, links, prefixes = {}, {}, set()
    rid = link = None
    for x in node.show("show te topology").splitlines():
        w = x.split()
        if m := re.match(r"\t(router|network) (\S+)$", x):
            rid = m[2] if m[1] == "router" else None
        elif rid is None or not w:
            continue
        elif m := re.match(r"\t\tglobal labels (\d+)-(\d+), local labels (\d+)-(\d+)(?:, stack limit (\d+))?", x):
            a, b, c, d, limit = (x and int(x) for x in m.groups())
            routers[rid] = a, b - a + 1, c, d - c + 1, limit
        elif m := re.match(r"\t\tprefix (\S+) index (\d+)", x):
            prefixes.add((rid, m[1], int(m[2])))
        elif re.match(r"\t\t(router|network) .* local ", x):
            is_ptp = w[0] == "router"
            values = dict(zip(w[::2], w[1::2]))
            link = links[values["local"]] = {"router": rid, "sids": set()}
            link |= {"to": values["router"], "metric": int(values["metric"])} if is_ptp else {}
            link |= {"remote": values["remote"]} if "remote" in values else {}
        elif w[0] == "adjacency":
            link["sids"].add(int(w[3]))
        elif w[0] == "bandwidth":
            whole, most, free = re.match(r"\t\t\tbandwidth (.*), reservable (.*), free (.*)", x).groups()
            if set(rates(free)) != {0}:
                link |= {"bandwidth": rates(whole)[:1] + rates(most)[:1] + rates(free)}
        else:
            for m in re.finditer(r"te metric (\d+)|groups ([\d ]+)", x):
                # FRR has just the first 32 groups here.
                link |= {"te metric": int(m[1])} if m[1] else {"groups": sum(1 << int(g) for g in m[2].split() if int(g) < 32)}
    return routers, links, prefixes


def frr_topology(ospfd):
    """The same from its database for traffic engineering."""
    ted = json.loads(ospfd("show ip ospf mpls-te database json"))["ted"]
    names = {v["vertex-id"]: v["router-id"] for v in ted["vertices"]}
    routers = {}
    for v in ted["vertices"]:
        if sr := v.get("segment-routing"):
            # Its own limit of the stack has a type which is not used (RFC 8491 5), so nobody can know it.
            limit = sr.get("msd") if v["router-id"] != "192.0.2.2" else None
            routers[v["router-id"]] = *(sr.get(k) for k in ("srgb-lower", "srgb-size", "srlb-lower", "srlb-size")), limit
    links = {}
    for e in ted["edges"]:
        a = e["edge-attributes"]
        link = links[a["local-address"]] = {"router": e["advertised-router"], "sids": {s["adj-sid"] for s in e.get("segment-routing", [])}}
        if "remote-vertex-id" in e:
            link |= {"to": names[e["remote-vertex-id"]], "metric": e["metric"]}
        for ours, theirs in (("te metric", "te-metric"), ("groups", "admin-group"), ("remote", "remote-address")):
            link |= {ours: a[theirs]} if theirs in a else {}
        if "max-link-bandwidth" in a:
            free = [next(iter(x.values())) for x in a["unreserved-bandwidth"]]
            link["bandwidth"] = [a["max-link-bandwidth"], a["max-resv-link-bandwidth"], *free]
    prefixes = {(s["advertised-router"], s["subnet-id"], s["segment-routing"]["pref-sid"]) for s in ted["subnets"] if "segment-routing" in s}
    return routers, links, prefixes


def as_in_lsas(links, others):
    """FRR finds the other end of a link by itself, when no LSA has its address. When a link of its own
    fails, it stays there, and it has no metric after its return, whatever the router-LSA says."""
    result = {}
    for k, l in links.items():
        other, is_own = others.get(k, {}), l["router"] == "192.0.2.2"
        if is_own and l.get("metric") == 0:
            l["metric"] = other.get("metric")
        if other or not is_own:
            result[k] = {x: v for x, v in l.items() if x != "remote" or x in other}
    return result


def segments_conf(i, bandwidth=125000000, reader="segments"):
    return SEGMENTS.format(i=i, reader=READERS[reader].format(i=i, bandwidth=bandwidth))


def start_ospfd(lab, node, conf):
    """Start ospfd with options of an interface for traffic engineering. Returns a function for commands."""
    # Zebra gets options of interfaces only from this daemon, whose socket has a fixed place.
    os.makedirs("/run/frr", exist_ok=True)
    f = Frr(lab, node, mgmtd="", zebra="", ospfd=conf)
    f.show("mgmtd", "configure terminal", "interface p1", *LINK_PARAMS.splitlines(), "end")
    return lambda command: f.show("ospfd", command)


def check_no_mistakes(*nodes):
    mistakes = [x for n in nodes for x in n.log().splitlines() if "Mistake" in x or "Bad" in x]
    check(not mistakes, "\n".join(mistakes))


@requires(FRR + "ospfd", example="segments")
def test_frr_ospf_segments(lab, a):
    """Links for traffic engineering and segments: ospfd between two of our routers has the same as they."""
    n1, n2, n3 = (lab.node(f"n{i}") for i in (1, 2, 3))
    for i, n in enumerate((n1, n2, n3), 1):
        n.ip("addr", "add", f"192.0.2.{i}/32", "dev", "lo")
    lab.link(n1, n2, ("10.1.0.1/24", "10.1.0.2/24"), names=("p1", "p1"))
    lab.link(n1, n2, ("10.2.0.1/24", "10.2.0.2/24"), names=("b1", "b1"))
    lab.link(n3, n2, ("10.3.0.3/24", "10.3.0.2/24"), names=("p3", "p3"))
    conf = segments_conf
    ospfd = start_ospfd(lab, n2, OSPFD_SEGMENTS)
    for i, n in ((1, n1), (3, n3)):
        n.start(a, conf(i))

    def is_same(count):
        theirs, ours = frr_topology(ospfd), our_topology(n1)
        links = as_in_lsas(theirs[1], ours[1])
        is_known = len(ours[0]) == 3 and len(ours[1]) == count and len(ours[2]) == 3
        if not is_known or (theirs[0], links, theirs[2]) != ours:
            raise Failure(f"ospfd has\n{theirs[0]}\n{links}\n{theirs[2]}\nand we have\n{ours[0]}\n{ours[1]}\n{ours[2]}")
        # Everything has been flooded by ospfd.
        return n1.show("show te topology") == n3.show("show te topology")

    lab.wait(lambda: is_same(6), 40, "the same links and segments")
    link = our_topology(n3)[1]["10.1.0.2"]
    check(link["te metric"] == 30 and link["groups"] == 9 and link["bandwidth"][2:] == [1e8] + [1.25e6] * 6 + [5e7], f"wrong link {link}")
    check("prefix 192.0.2.2/32 index 2 no php" in n1.show("show te topology"), "wrong flags of a prefix")
    # It computes labels from ours: the neighbor removes the last one.
    nodes = json.loads(ospfd("show ip ospf database segment-routing json"))["srNodes"]
    entry = next(x for x in nodes if x["routerID"] == "192.0.2.3")["extendedPrefix"][0]
    check((entry["sid"], entry["inputLabel"], entry["prefixRoute"][0]["outputLabel"]) == (3, 17003, 3), f"wrong label in {entry}")

    n1.reconfigure(conf(1, 50000000))
    lab.wait(lambda: is_same(6) and our_topology(n3)[1]["10.1.0.1"]["bandwidth"][0] == 5e7, 20, "another bandwidth")
    n1.ip("link", "set", "p1", "down")
    lab.wait(lambda: is_same(4), 20, "one link less")
    n1.ip("link", "set", "p1", "up")
    lab.wait(lambda: is_same(6), 40, "the link again")
    # Nothing is left of what we do not want any more.
    n3.reconfigure(re.sub(r"protocol segments.*", "", conf(3).replace("traffic engineering; router information;", ""), flags=re.S))
    lab.wait(lambda: " 000a " not in n1.show("show ospf lsadb router 192.0.2.3"), 20, "flushed LSAs")
    check_no_mistakes(n1, n3)


@requires(FRR + "ospfd")
def test_frr_ospf_unnumbered(lab, a):
    """Two links without addresses of their own. In LSAs about links, ospfd calls them by the address of the
    router, but by numbers of interfaces in the router-LSA."""
    n1, n2 = (lab.node(f"n{i}") for i in (1, 2))
    for name in ("p1", "p3"):
        lab.link(n1, n2, ("192.0.2.1/32", "192.0.2.2/32"), names=(name, name))
    start_ospfd(lab, n2, re.sub(r"interface b1\n( .*\n)+", "", OSPFD_SEGMENTS))
    n1.start(a, segments_conf(1, reader="sr"))
    numbers = [int(n2.run("cat", f"/sys/class/net/{x}/ifindex")) for x in ("p1", "p3")]

    def has_all():
        # Links of ospfd with what is said about each of them
        text = n1.show("show te topology").split("\trouter 192.0.2.2\n")[-1]
        links = [x.splitlines() for x in text.split("\t\trouter 192.0.2.1 ")[1:]]
        heads = [x[0] for x in links]
        sids = [sum("adjacency 192.0.2.1 label" in x for x in lines) for lines in links]
        is_first = [any("te metric 30" in x for x in lines) for lines in links]
        # Only the first one has options for traffic engineering.
        expected = [f"metric 10 local 192.0.2.2 remote 192.0.2.1 interface {numbers[0]}", f"metric 10 interface {numbers[1]}"]
        return (heads, sids, is_first) == (expected, [2, 2], [True, False])

    lab.wait(has_all, 40, "both links with their segments")
    check_no_mistakes(n1)


# --- Segment routing ---

OSPFD_SR = OSPFD + """ capability opaque
 mpls-te on
 router-info area
 segment-routing on
 segment-routing global-block {block} {end}
 segment-routing node-msd 8
 segment-routing prefix {id}/32 index {index} {flag}
"""
BIRD_SR = """
router id {id};
ipv4 table lsp4;
mpls domain labels {{ label range srgb {{ start {block}; length 1000; }}; }}
mpls table mtab;
protocol device {{ scan time 1; }}
protocol kernel {{ ipv4 {{ export all; }}; }}
protocol ospf v2 o {{ ipv4 {{ import all; }}; area 0 {{ interface "lo" {{ stub; }}; interface "to-*" {{ type ptp; hello 1; dead 3; }}; }}; }}
protocol sr s {{ ipv4 {{ table lsp4; }}; mpls {{ table mtab; }}; prefix sid {id}/32 index {index} {{ {flag} }}; {options} }}
"""


class SrChain(RouterChain):
    """The routers have OSPF and segment routing, with different blocks. `flags` is what each router wants for its own
    prefix: nothing, `php off` or `explicit null`."""

    FRR_FLAGS = {"": "", "php off;": "no-php-flag", "explicit null;": "explicit-null"}

    def __init__(self, lab, a, kinds):
        super().__init__(lab, a, kinds)
        count = len(kinds)
        self.blocks, self.indexes, self.flags = [16000 + 1000 * i for i in range(count)], [i + 1 for i in range(count)], [""] * count
        # Other options of protocol `sr`, and more protocols
        self.options, self.more = [""] * count, [""] * count

    def config(self, i):
        text = BIRD_SR.format(id=self.id(i), block=self.blocks[i], index=self.indexes[i], flag=self.flags[i], options=self.options[i])
        return text + self.more[i]

    def start(self, i):
        n = self.nodes[i]
        if self.kinds[i] == "bird":
            return n.start(self.impl, self.config(i))
        self.frr[i] = Frr(self.lab, n, ospfd=self.ospfd_config(i))

    def ospfd_config(self, i):
        block, flag = self.blocks[i], self.FRR_FLAGS[self.flags[i]]
        ifaces = "".join(map(OSPFD_IFACE.format, self.ifaces(i)))
        return OSPFD_SR.format(ifaces=ifaces, id=self.id(i), block=block, end=block + 999, index=self.indexes[i], flag=flag)

    def start_again(self, i):
        """Start ospfd with the present values."""
        self.nodes[i].write("ospfd.conf", self.ospfd_config(i))
        self.frr[i].start("ospfd")

    def change(self, i):
        """Use other values of a router."""
        if self.kinds[i] == "bird":
            return self.nodes[i].reconfigure(self.config(i))
        prefix = f"segment-routing prefix {self.id(i)}/32"
        block = f"segment-routing global-block {self.blocks[i]} {self.blocks[i] + 999}"
        new = f"{prefix} index {self.indexes[i]} {self.FRR_FLAGS[self.flags[i]]}".strip()
        self.frr[i].show("ospfd", "configure terminal", "router ospf", "no " + prefix, block, new, "end")

    def known(self, i):
        """What a router says: labels of prefixes, those which it wants and those which it sends, 3 for none, and SIDs
        of adjacencies by routers."""
        labels, adjacencies = {}, {self.id(j): set() for j in range(len(self.nodes))}
        if self.kinds[i] == "bird":
            text = self.nodes[i].show("show sr sids")
            for net, own, rest in re.findall(r"^(\S+/32): label (\d+)\n((?:\t.*\n?)*)", text, re.M):
                out = re.search(r"via .*: (?:label (\d+)|(implicit|explicit) null) of", rest)
                if out:
                    labels[net] = int(own), int(out[1]) if out[1] else {"implicit": 3, "explicit": 0}[out[2]]
            for part in self.nodes[i].show("show te topology").split("\n\trouter ")[1:]:
                adjacencies[part.split()[0]] |= {int(x) for x in re.findall(r"adjacency \S+ label (\d+)", part)}
            return labels, adjacencies
        for node in json.loads(self.frr[i].show("ospfd", "show ip ospf database segment-routing json"))["srNodes"]:
            # There is an empty place for a second one behind each SID of an adjacency.
            adjacencies[node["routerID"]] |= {x["sid"] for x in node.get("extendedLink", [])} - {0}
            for p in node.get("extendedPrefix", []) if node["routerID"] != self.id(i) else []:
                labels[p["prefix"]] = p["inputLabel"], p.get("prefixRoute", [{}])[0].get("outputLabel")
        return labels, adjacencies

    def agree(self):
        """Labels are those which follow from the blocks, indexes and flags, and everybody knows the same adjacencies."""
        known = [self.known(i) for i in range(len(self.nodes))]
        for i, (labels, adjacencies) in enumerate(known):
            wanted = {}
            for j in (j for j in range(len(self.nodes)) if j != i):
                hop = i + 1 if j > i else i - 1
                at_end = {"": 3, "explicit null;": 0}.get(self.flags[j])
                out = at_end if hop == j and at_end is not None else self.blocks[hop] + self.indexes[j]
                wanted[f"{self.id(j)}/32"] = self.blocks[i] + self.indexes[j], out
            check(labels == wanted, f"{self.id(i)} has the labels {labels} instead of {wanted}")
            check(adjacencies == known[0][1], f"adjacencies of {self.id(i)} are {adjacencies} instead of {known[0][1]}")
        # ospfd has two for each neighbor.
        links = lambda i: len(self.ifaces(i)) * (1 if self.kinds[i] == "bird" else 2)
        numbers = [len(s) for s in known[0][1].values()]
        check(numbers == [links(i) for i in range(len(self.nodes))], f"numbers of adjacencies are {numbers}")
        return True


@requires(FRR + "ospfd")
def test_frr_sr(lab, a):
    """Segment routing with ospfd in both directions, as a next router, as the last one and in transit."""
    c = SrChain(lab, a, ["bird", "frr", "bird", "frr"])
    c.options[0] = 'interface "to-r2" { adjacency sid 15007; };'
    for i in range(4):
        c.start(i)
    c.wait("labels")
    check("4.4.4.4         19000-19999" in c.nodes[0].show("show sr nodes"), "the block of ospfd is missing")
    check(c.known(1)[1]["1.1.1.1"] == {15007}, f"ospfd knows adjacencies {c.known(1)[1]}")
    # The next router looks at the flags of the last one.
    for flag in ("php off;", "explicit null;"):
        for i in (0, 3):
            c.flags[i] = flag
            c.change(i)
        c.wait(f"labels for {flag}")
    for i in range(4):
        c.flags[i], c.indexes[i], c.blocks[i] = "", 100 - i, c.blocks[i] + 20000
        c.change(i)
    c.wait("labels after changes of indexes and blocks")
    c.nodes[2].stop()
    c.frr[1].stop("ospfd")
    c.start(2)
    c.start_again(1)
    c.wait("labels after a restart of both")
    for n in (c.nodes[0], c.nodes[2]):
        check("Mistake" not in n.log() and "<BUG>" not in n.log(), n.log()[-2000:])


SRV6_ZEBRA = """
segment-routing
 srv6
  locators
   locator main
    prefix 2001:db8:a{i}::/48 block-len 32 node-len 16 func-bits 16
"""


def srv6_pe(i):
    """A router with the VRF red, whose routes have SIDs, and a prefix with an index for labels."""
    peer = f"neighbor 2001:db8:1{i}::1"
    vpn_family = f"""  {{}}
  sid vpn export auto
  rd vpn export 65000:{i}
  rt vpn both 65000:1
  nexthop vpn export 2001:db8:1{i}::{i}
  export vpn
  import vpn
 exit-address-family
"""
    families = "".join(f" address-family {f}\n  {peer} activate\n exit-address-family\n" for f in ("ipv4 vpn", "ipv6 vpn", "ipv4 labeled-unicast"))
    return f"""
router bgp 65000
 bgp router-id {i}.{i}.{i}.{i}
 no bgp default ipv4-unicast
 {peer} remote-as 65000
 {peer} timers connect 2
 {peer} capability extended-nexthop
 segment-routing srv6
  locator main
 exit
{families} address-family ipv4 unicast
  network 198.51.100.{i}/32 label-index {i}0
 exit-address-family
router bgp 65000 vrf red
 bgp router-id {i}.{i}.{i}.9
 no bgp network import-check
 address-family ipv4 unicast
{vpn_family.format(f"network 10.{i}.0.0/16")} address-family ipv6 unicast
{vpn_family.format(f"network 2001:db8:{i}00::/48")}"""


REFLECTOR = """
router id 1.1.1.1;
mpls domain labels; mpls table mt; vpn4 table v4; vpn6 table v6; ipv4 table l4; ipv4 table red4;
protocol device { scan time 1; }
protocol direct { ipv4; ipv6; }
template bgp pe {
  local as 65000; rr client; connect delay time 1; connect retry time 2;
  vpn4 mpls { table v4; import all; export all; extended next hop on; };
  vpn6 mpls { table v6; import all; export all; };
  ipv4 mpls { table l4; import all; export all; extended next hop on; };
  mpls { label policy prefix; };
}
protocol bgp p2 from pe { neighbor 2001:db8:12::2 as 65000; }
protocol bgp p3 from pe { neighbor 2001:db8:13::3 as 65000; }
protocol l3vpn red { ipv4 { table red4; }; vpn4 { table v4; }; mpls; rd 65000:1; route target (rt, 65000, 1); }
"""


@requires(FRR + "bgpd")
def test_frr_srv6_vpn(lab, a):
    """A reflector between two routers whose VPN has SIDs of SRv6 instead of labels."""
    n1, n2, n3 = lab.node("n1"), lab.node("n2"), lab.node("n3")
    show = {}
    for i, n in ((2, n2), (3, n3)):
        lab.link(n1, n, (f"2001:db8:1{i}::1/64", f"2001:db8:1{i}::{i}/64"))
        n.ip("link", "add", "red", "type", "vrf", "table", "100")
        n.ip("link", "set", "red", "up")
        n.ip("addr", "add", f"198.51.100.{i}/32", "dev", "lo")
        n.ip("-6", "route", "add", "default", "via", f"2001:db8:1{i}::1")
        show[i] = frr(lab, n, srv6_pe(i), SRV6_ZEBRA.format(i=i))
    # Before bgpd knows its interfaces from zebra, it withdraws routes with link-local next hops.
    for i in show:
        lab.wait(lambda: "Remote SID" in show[i](f"show bgp ipv4 vpn 10.{i}.0.0/16"), 15, f"a SID in FRR {i}")
    n1.start(a, REFLECTOR)
    for i in show:
        lab.wait_up(n1, f"p{i}", "Established")
    for f, table, net, behavior, label in (("ipv4", "v4", "10.2.0.0/16", "End.DT4", 16), ("ipv6", "v6", "2001:db8:200::/48", "End.DT6", 32)):
        lab.wait(lambda: f"65000:2 {net}" in n1.routes(f"table {table}"), 15, f"{net} from FRR")
        r = "\n".join(n1.routes(f"table {table} all")[f"65000:2 {net}"])
        for text in (f"prefix_sid: l3 2001:db8:a2:: {behavior} structure 32/16/16/0 bits 48-63 in label", f"mpls_label_stack: {label}", "not used as an MPLS route", "next_hop: 2001:db8:12::2"):
            check(text in r, f"{text!r} is not in {r}")
        # FRR gets the same SID and label as they were sent.
        shown = lambda: show[3](f"show bgp {f} vpn {net}")
        lab.wait(lambda: "Remote SID: 2001:db8:a2::" in shown() and f"Remote label: {label}\n" in shown(), 15, f"{net} in the other FRR")
        lab.wait(lambda: "valid" in show[3](f"show bgp vrf red {f} unicast {net}"), 5, f"{net} in its VRF")
    net = "198.51.100.2/32"
    lab.wait(lambda: len(n1.routes("table l4")) == 2, 5, "networks with an index")
    # Only these have labels which can be used here.
    check(not n1.routes("table red4") and len(n1.routes("table mt")) == 2, "a SID is used as a label")
    r = "\n".join(n1.routes("table l4 all")[net])
    check("prefix_sid: index 20" in r, r)
    lab.wait(lambda: "Label Index: 20" in show[3](f"show bgp ipv4 labeled-unicast {net}"), 5, "the index in FRR")


# --- RPKI -----------------------------------------------------------------

RPKI = """
router id 1.1.1.1; roa4 table r4; roa6 table r6; aspa table at;
protocol device {{}}
protocol rpki k {{ roa4 {{ table r4; }}; roa6 {{ table r6; }}; aspa {{ table at; }}; remote 192.0.2.2 port {}; retry keep 1; {} }}
"""


class Cache:
    """StayRTR with some records. It knows version 1 only."""

    def __init__(self, lab, a, *options):
        self.lab, self.impl = lab, a
        self.router, self.node = lab.node("r"), lab.node("c")
        lab.link(self.router, self.node, ("192.0.2.1/24", "192.0.2.2/24"))
        self.write(500)
        popen(self.node, STAYRTR, "-cache", self.node.path("rpki.json"), "-checktime=false", "-refresh", "1", "-metrics.addr", "", "-bind", ":8282", *options)

    def write(self, count):
        roas = [{"asn": f"AS{i + 1}", "prefix": p, "maxLength": n, "ta": "t"} for i in range(count) for p, n in ((f"10.{i >> 8}.{i & 255}.0/24", 28), (f"2001:db8:{i:x}::/48", 64))]
        self.node.write("rpki.json", json.dumps({"roas": roas, "metadata": {}}))
        self.count = count

    def key(self, node, name, kind="ed25519"):
        sh("ssh-keygen", "-q", "-t", kind, "-N", "", "-C", name, "-f", node.path(name))
        with open(node.path(name + ".pub")) as f:
            return node.path(name), f.read()

    def check(self, port, options=""):
        """Initial data and their change."""
        r = self.router
        r.start(self.impl, RPKI.format(port, options))
        for count in (self.count, 300):
            if count != self.count:
                self.write(count)
            self.lab.wait(lambda: [len(r.routes(f"table {t}")) for t in ("r4", "r6")] == [count] * 2, 20, f"{count} records")


@requires(STAYRTR)
def test_stayrtr(lab, a):
    Cache(lab, a).check(8282)


@requires(STAYRTR)
def test_stayrtr_ssh(lab, a):
    keys = lab.node("keys")
    host, known = Cache.key(None, keys, "host", "ecdsa")
    user, allowed = Cache.key(None, keys, "user")
    known = keys.write("known", "[192.0.2.2]:8284 " + known)
    options = ["-ssh.bind", ":8284", "-ssh.key", host, "-ssh.method.key", "-ssh.auth.key.file", keys.write("allowed", allowed)]
    Cache(lab, a, *options).check(8284, f'transport ssh {{ user "rpki"; bird private key "{user}"; remote public key "{known}"; }};')


@requires(SSHD)
def test_openssh(lab, a):
    """The subsystem is a program which connects to the cache. Keys of the connection change
    often."""
    if not os.path.exists(STAYRTR):
        raise SkipTest("stayrtr is not there")
    c = Cache(lab, a)
    n = c.node
    host, known = c.key(n, "host")
    user, allowed = c.key(n, "user")
    known = n.write("known", "[192.0.2.2]:2222 " + known)
    proxy = n.write("proxy.py", """
import os, select, socket
s = socket.create_connection(("127.0.0.1", 8282))
while True:
    for x in select.select([0, s], [], [])[0]:
        d = os.read(0, 65536) if x == 0 else s.recv(65536)
        if not d: raise SystemExit
        if x == 0: s.sendall(d)
        while d and x != 0: d = d[os.write(1, d):]
""")
    conf = f"""Port 2222
HostKey {host}
PidFile none
UsePAM no
StrictModes no
AuthorizedKeysFile {n.write("allowed", allowed)}
Subsystem rpki-rtr python3 {proxy}
SshdSessionPath {ROOT}/usr/lib/openssh/sshd-session
SshdAuthPath {ROOT}/usr/lib/openssh/sshd-auth
RekeyLimit 32K 2
"""
    # Without privileges, the server does not need a user of its own.
    os.chmod(lab.dir, 0o755)
    uid = open("/proc/self/uid_map").read().split()[1]
    name = next(x.split(":")[0] for x in open("/etc/passwd") if x.split(":")[2] == uid)
    popen(n, "unshare", "-U", f"--map-user={uid}", f"--map-group={uid}", SSHD, "-D", "-e", "-f", n.write("sshd.conf", conf))
    c.check(2222, f'transport ssh {{ user "{name}"; bird private key "{user}"; remote public key "{known}"; }};')
    time.sleep(3)
    c.write(100)
    lab.wait(lambda: len(c.router.routes("table r4")) == 100, 10, "records after new keys of the connection")
