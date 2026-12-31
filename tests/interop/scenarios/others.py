"""Interoperability with programs other than BIRD: FRR, StayRTR and OpenSSH.

They are not needed for the usual tests. The variable OTHERS is a directory with files of
their packages (`dpkg -x`), such as frr, stayrtr, openssh-server and their libraries.
Without it, or when a program is not there, a scenario is skipped.
"""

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


def frr(lab, node, conf, zebra=""):
    """Zebra and bgpd. They want to have a user of their own."""
    for name, lines in (("passwd", "frr:x:0:0::/:/bin/sh\n"), ("group", "frr:x:0:\nfrrvty:x:0:\n")):
        copy = os.path.join(lab.dir, name)
        with open("/etc/" + name) as f:
            text = f.read()
        with open(copy, "w") as f:
            f.write(text + lines)
        sh("mount", "--bind", copy, "/etc/" + name)
    # Sockets cannot be kept with files of the node.
    d = os.path.join(lab.dir, "frr-" + node.name)
    os.mkdir(d)
    common = ["-u", "root", "-g", "root", "-z", d + "/zserv", "--vty_socket", d]
    popen(node, FRR + "zebra", "-f", node.write("zebra.conf", zebra), "-i", d + "/zebra.pid", *common)
    lab.wait(lambda: os.path.exists(d + "/zserv"), 10, "zebra")
    popen(node, FRR + "bgpd", "-f", node.write("bgpd.conf", conf), "-i", d + "/bgpd.pid", *common)

    def show(command):
        """Reply of bgpd, which ends by three zeros and a status."""
        with socket.socket(socket.AF_UNIX) as s:
            s.connect(d + "/bgpd.vty")
            for c in ("enable", command):
                s.sendall(c.encode() + b"\0")
                reply = b""
                while reply[-4:-1] != b"\0\0\0":
                    reply += s.recv(65536)
        return reply[:-4].decode()

    return show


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
