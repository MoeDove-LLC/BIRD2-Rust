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

from netlab import check, sh
from scenarios import vpn

ROOT = os.environ.get("OTHERS", "")
FRR = ROOT + "/usr/lib/frr/"
STAYRTR = ROOT + "/usr/bin/stayrtr"
SSHD = ROOT + "/usr/sbin/sshd"


def requires(path):
    def decorate(f):
        def run(lab, a, b):
            return f(lab, a) if ROOT and os.path.exists(path) else f"skipped, {os.path.basename(path)} is not there"

        run.new_only = True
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


def frr(lab, node, conf):
    """Zebra and bgpd. Returns a function for commands."""
    daemons = Frr(lab, node, bgpd=conf)
    return lambda command: daemons.show("bgpd", command)


class Frr:
    """Zebra and other daemons with their configurations. They want to have a user of their own."""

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
        for name, conf in {"zebra": "", **confs}.items():
            node.write(name + ".conf", conf)
            self.start(name)

    def start(self, name):
        d = self.dir
        options = ["-u", "root", "-g", "root", "-z", d + "/zserv", "--vty_socket", d]
        if name == "ldpd":
            options += ["--ctl_socket", d]
        self.procs[name] = popen(self.node, FRR + name, "-f", self.node.path(name + ".conf"), "-i", f"{d}/{name}.pid", *options)
        self.lab.wait(lambda: os.path.exists(d + ("/zserv" if name == "zebra" else f"/{name}.vty")), 10, name)

    def stop(self, name):
        """End a daemon. Another one cannot start as long as this one is there."""
        self.procs[name].terminate()
        self.procs[name].wait(10)
        with contextlib.suppress(FileNotFoundError):
            os.unlink(f"{self.dir}/{name}.vty")

    def show(self, daemon, command):
        """Reply of a daemon, which ends by three zeros and a status."""
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(f"{self.dir}/{daemon}.vty")
            for c in ("enable", command):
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


class LdpChain:
    """Routers 1.1.1.1, 2.2.2.2 and so on in a line with OSPF and LDP, each of which is BIRD or FRR."""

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

    def start(self, i, options="", family="", more=""):
        """`options` are those of LDP, `family` those of ldpd for the address family, and `more` is for BIRD."""
        n = self.nodes[i]
        if self.kinds[i] == "bird":
            return n.start(self.impl, BIRD_LDP.format(id=self.id(i), options=options) + more)
        ifaces = [f"to-{other.name}" for other in self.nodes[max(i - 1, 0) : i + 2] if other is not n]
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

    def wait(self, what, timeout=40):
        self.lab.wait(self.agree, timeout, what)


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
        return "skipped, stayrtr is not there"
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
