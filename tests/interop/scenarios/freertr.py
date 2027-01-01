"""RSVP-TE with freeRtr (freertr.org), a router written in Java, as FRR does not have it.

It is not needed for the usual tests. The variable OTHERS_JAVA is a directory made by `tools/freertr.sh`, with the
runtime of Java in `usr` and the program in `freertr/classes`. Without it, the scenarios are skipped.
"""

import glob
import os
import re
import select
import socket
import subprocess
import threading
import time
from unittest import SkipTest

from netlab import Failure, check

from ._raw import inside

ROOT = os.environ.get("OTHERS_JAVA", "")
CLASSES = ROOT + "/freertr/classes"
PORT, BRIDGE = 26001, 27001
CONSOLE = 2323


class Bridge(threading.Thread):
    """freeRtr has no driver for interfaces of Linux: it sends every frame as a UDP datagram. This passes them on."""

    def __init__(self, node, ifaces):
        super().__init__(daemon=True)
        self.pairs, self.is_running = {}, True
        with inside(node):
            for i, name in enumerate(ifaces):
                frames = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
                frames.bind((name, 3))
                udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                udp.bind(("127.0.0.1", BRIDGE + i))
                udp.connect(("127.0.0.1", PORT + i))
                self.pairs[frames], self.pairs[udp] = udp, frames

    def run(self):
        while self.is_running:
            for s in select.select(list(self.pairs), [], [], 0.2)[0]:
                try:
                    data, *address = s.recvfrom(65535)
                    if s.family == socket.AF_PACKET and address[0][2] == socket.PACKET_OUTGOING:
                        continue
                    self.pairs[s].send(data)
                except OSError:
                    continue  # the other side is not there yet, or an interface is down


class FreeRtr:
    """freeRtr on a node, whose interfaces belong to it. Its first one is `eth1`."""

    def __init__(self, lab, node, ifaces, config):
        self.lab, self.node = lab, node
        for i in ifaces:
            node.ip("addr", "flush", "dev", i)
        self.bridge = Bridge(node, ifaces)
        hardware = [f"tcp2vrf {CONSOLE} v1 {CONSOLE} 127.0.0.1", "port 28000 28999"]
        hardware += [f"int eth{i + 1} eth 0000.0000.00{i + 1:02}{len(lab.nodes):02} 127.0.0.1 {PORT + i} 127.0.0.1 {BRIDGE + i}" for i in range(len(ifaces))]
        console = f"server telnet tel\n vrf v1\n port {CONSOLE}\n security protocol tel\n exit\n"
        head = f"hostname {node.name}\nbuggy\nvrf def v1\n rd 1:1\n exit\n"
        paths = [node.write("hardware.txt", "\n".join(hardware) + "\n"), node.write("software.txt", head + config + console)]
        java = glob.glob(ROOT + "/usr/lib/jvm/*/bin/java")[0]
        env = {"LD_LIBRARY_PATH": ":".join(glob.glob(ROOT + "/usr/lib/*-linux-gnu")), "PATH": "/usr/bin:/bin"}
        log = open(node.path("freertr.log"), "w")
        self.proc = node.popen(java, "-Xmx256m", "-cp", CLASSES, "org.freertr.router", "routers", *paths, cwd=node.dir, stdout=log, stderr=subprocess.STDOUT, env=env)
        lab.wait(lambda: self.show("show version"), 60, "freeRtr")
        # An interface may stay deaf for ever when a frame comes while freeRtr starts.
        self.bridge.start()

    def show(self, *commands):
        """Output of the last command."""
        with inside(self.node):
            s = socket.create_connection(("127.0.0.1", CONSOLE), 5)
        with s:
            s.settimeout(10)
            self.read(s)
            for c in ("terminal length 0", *commands):
                s.sendall(c.encode() + b"\r\n")
                text = self.read(s)
        # The line with the command is written several times.
        return "\n".join(line for line in text.splitlines() if not line.startswith(self.node.name))

    def configure(self, *lines):
        self.show("configure terminal", *lines, "end")

    def read(self, s):
        """Everything up to the next prompt"""
        data = b""
        while not re.search(rb"%s(\([^)]*\))?[#>]$" % self.node.name.encode(), data):
            more = s.recv(65536)
            if not more:
                raise Failure(f"the console of freeRtr was closed after {data[-200:]}")
            # Options of telnet have three octets.
            data = re.sub(rb"\xff[\xfb-\xfe].", b"", data + more, flags=re.DOTALL)
        return data.decode(errors="replace").replace("\r", "")

    def lsps(self):
        """Its LSPs by their names, with everything known about them. Those which begin there have the names of their
        tunnels."""
        found = {}
        for line in self.show("show ipv4 rsvp v1 sum").splitlines()[1:]:
            if len(row := line.split()) >= 7:
                detail = self.show(f"show ipv4 rsvp v1 detail {' '.join(row[:4])}")
                pairs = [re.split(r"\s{2,}", x.strip(), maxsplit=1) for x in detail.splitlines()]
                found[row[-1]] = dict(p for p in pairs if len(p) == 2)
        return found

    def is_up(self, name):
        """Has the next router given a label to the LSP?"""
        return int(self.lsps().get(name, {}).get("egress label", 0)) > 0

    def has_ended(self, name):
        """A tear takes the lifetime away. The LSP disappears at the next change of the tables, which may be later."""
        return self.lsps().get(name, {}).get("timeout", "00:00:00") == "00:00:00"


def is_there():
    return bool(ROOT) and os.path.isdir(CLASSES)


def needs_freertr(f):
    def run(lab, a):
        if not is_there():
            raise SkipTest("freeRtr is not there")
        return f(lab, a)

    run.new_only = True
    return run


def interface(name, address, more="mpls enable\n mpls rsvp4"):
    """freeRtr takes Path only when it goes to an address of an interface with RSVP, also of a loopback."""
    a, _, length = address.partition("/")
    mask = socket.inet_ntoa((0xFFFFFFFF << 32 - int(length) & 0xFFFFFFFF).to_bytes(4, "big"))
    return f"int {name}\n vrf for v1\n ipv4 addr {a} {mask}\n {more}\n exit\n"


def route(to, gateway):
    return f"ipv4 route v1 {to} 255.255.255.255 {gateway}\n"


def tunnel(number, source, to, more=""):
    head = f"int tun{number}\n tun sou {source}\n tun dest {to}\n tun vrf v1\n tun mod p2pte\n{more}"
    return head + f" vrf for v1\n ipv4 addr 10.99.{number}.1 255.255.255.0\n exit\n"


OURS = """
router id {id};
ipv4 table lsp4;
mpls domain labels;
mpls table mtab;
protocol device {{ scan time 1; }}
protocol kernel {{ ipv4 {{ export all; }}; }}
protocol static {{ ipv4; {routes} }}
protocol rsvp r {{
  ipv4 {{ table lsp4; }};
  mpls {{ table mtab; }};
  interface "to-*" {{ refresh 1; hello 1; }};
  {tunnels}
}}
"""


def ours(lab, node, a, id, routes, tunnels=""):
    routes = " ".join(f"route {to}/32 via {gateway};" for to, gateway in routes.items())
    config = lambda tunnels: OURS.format(id=id, routes=routes, tunnels=tunnels)
    node.ip("addr", "add", f"{id}/32", "dev", "lo")
    node.start(a, config(tunnels))
    lab.wait_up(node, "r")
    return config


def our_tunnels(node):
    """Tunnels of our daemon which are up"""
    return {line.split()[0] for line in node.show("show rsvp tunnels").splitlines() if " Up " in line}


def our_lsps(node):
    """Names of LSPs with labels in both directions"""
    found, lines = {}, node.show("show rsvp sessions").splitlines()[1:]
    for line in lines:
        if line.startswith("LSP "):
            name = line.split('"')[1]
        else:
            found.setdefault(name, []).append(line.strip())
    return found


def check_ours(node):
    check("<BUG>" not in node.log() and "<ERR>" not in node.log(), node.log()[-2000:])
    check("Bad message" not in node.log(), node.log()[-2000:])


@needs_freertr
def test_transit(lab, a):
    """freeRtr - our daemon - freeRtr: LSPs of both go through us, and each has tunnels to its neighbor."""
    f1, r, f2 = (lab.node(n) for n in ("f1", "r", "f2"))
    lab.link(f1, r, ("10.0.1.1/24", "10.0.1.2/24"))
    lab.link(r, f2, ("10.0.2.1/24", "10.0.2.2/24"))
    one, us, nine = "192.0.2.1", "192.0.2.5", "192.0.2.9"
    common = interface("lo0", one + "/32") + interface("eth1", "10.0.1.1/24") + route(us, "10.0.1.2") + route(nine, "10.0.1.2")
    x = FreeRtr(lab, f1, ["to-r"], common + tunnel(1, "eth1", nine) + tunnel(2, "eth1", us, " tunnel sequence-datagrams\n"))
    common = interface("lo0", nine + "/32") + interface("eth1", "10.0.2.2/24") + route(us, "10.0.2.1") + route(one, "10.0.2.1")
    y = FreeRtr(lab, f2, ["to-r"], common + tunnel(1, "eth1", one) + tunnel(2, "eth1", us))
    tunnels = {"a": f'tunnel "a" {{ to {one}; path {{ 10.0.1.1; loose {one}; }}; }};', "b": f'tunnel "b" {{ to {nine}; path {{ 10.0.2.2; loose {nine}; }}; }};'}
    config = ours(lab, r, a, us, {one: "10.0.1.1", nine: "10.0.2.2"}, "".join(tunnels.values()))

    lab.wait(lambda: our_tunnels(r) == {"a", "b"}, 30, "our tunnels")
    lab.wait(lambda: all(x.is_up(f"f1:{t}") and y.is_up(f"f2:{t}") for t in ("tunnel1", "tunnel2")), 60, "tunnels of freeRtr")
    names = {"a", "b", "f1:tunnel1", "f1:tunnel2", "f2:tunnel1", "f2:tunnel2"}
    found = our_lsps(r)
    check(set(found) == names, found)
    labelled = lambda line: line.split(": ")[1].startswith("label ")
    for name, before, behind in (("f1:tunnel1", "10.0.1.1 on to-f1", "10.0.2.2 on to-f2"), ("f2:tunnel1", "10.0.2.2 on to-f2", "10.0.1.1 on to-f1")):
        first, last = found[name]
        check(first.startswith(f"from {before}") and last.startswith(f"to {behind}") and labelled(first) and labelled(last), found[name])
        ours_, theirs = (line.split("label ")[1] for line in (first, last))
        entry = r.routes("table mtab")[ours_][1].strip()
        check(entry == f"via {behind} mpls {theirs}", entry)
    check(found["f1:tunnel2"] == ["from 10.0.1.1 on to-f1: implicit null", "ends here"], found["f1:tunnel2"])

    # They stay for several times the lifetime which we announce.
    before = r.show("show rsvp sessions")
    time.sleep(15)
    check(r.show("show rsvp sessions") == before, "LSPs have changed")
    check(x.is_up("f1:tunnel1") and y.is_up("f2:tunnel1"), "a tunnel of freeRtr is down")

    # Tears of both sides
    x.configure("interface tunnel1", "no tunnel mode p2pte")
    lab.wait(lambda: "f1:tunnel1" not in our_lsps(r), 10, "the end of an LSP of freeRtr")
    lab.wait(lambda: y.has_ended("f1:tunnel1"), 10, "its end at the other side")
    x.configure("interface tunnel1", "tunnel mode p2pte")
    lab.wait(lambda: x.is_up("f1:tunnel1") and len(our_lsps(r).get("f1:tunnel1", [])) == 2, 60, "the LSP again")
    r.reconfigure(config(tunnels["b"]))
    lab.wait(lambda: x.has_ended("a"), 10, "the end of our LSP at freeRtr")
    check(our_tunnels(r) == {"b"}, "the other tunnel is down")

    # Errors: the link behind us fails, and the ingress hears it at once.
    r.ip("link", "set", "to-f2", "down")
    lab.wait(lambda: not x.is_up("f1:tunnel1"), 10, "the end of the tunnel")
    check("f1:tunnel1" not in our_lsps(r), our_lsps(r))
    r.ip("link", "set", "to-f2", "up")
    lab.wait(lambda: x.is_up("f1:tunnel1") and y.is_up("f2:tunnel1"), 60, "the tunnels again")
    lab.wait(lambda: our_tunnels(r) == {"b"}, 60, "our tunnel")
    check_ours(r)


@needs_freertr
def test_ends(lab, a):
    """Our daemon - freeRtr - our daemon, with one more link between both of ours: given hops, errors from behind freeRtr,
    another way, and tears."""
    r1, f, r2 = (lab.node(n) for n in ("r1", "f", "r2"))
    lab.link(r1, f, ("10.0.1.1/24", "10.0.1.9/24"))
    lab.link(f, r2, ("10.0.2.9/24", "10.0.2.2/24"))
    lab.link(r1, r2, ("10.0.3.1/24", "10.0.3.2/24"))
    one, two = "192.0.2.1", "192.0.2.2"
    x = FreeRtr(lab, f, ["to-r1", "to-r2"], interface("eth1", "10.0.1.9/24") + interface("eth2", "10.0.2.9/24") + route(one, "10.0.1.1") + route(two, "10.0.2.2"))
    text = lambda hops, name="there": f'tunnel "{name}" {{ to {two}; switch delay 1; path {{ {hops}; }}; }};'
    config = ours(lab, r1, a, one, {two: "10.0.1.9"}, text(f"10.0.1.9; loose {two}"))
    ours(lab, r2, a, two, {one: "10.0.2.9"}, f'tunnel "back" {{ to {one}; path {{ 10.0.2.9; 10.0.1.1; }}; }};')
    lab.wait(lambda: our_tunnels(r1) == {"there"} and our_tunnels(r2) == {"back"}, 30, "the tunnels")
    check(set(x.lsps()) == {"there", "back"}, x.lsps())
    end = our_lsps(r2)["there"]
    check(end == ["from 10.0.2.9 on to-f: implicit null", "ends here"], end)
    path = r1.routes("table lsp4")[two + "/32"][1]
    check(path.strip().startswith("via 10.0.1.9 on to-f mpls "), path)
    # The way which freeRtr and our other router have recorded
    way = next(line for line in r1.show('show rsvp tunnels "there"').splitlines() if "way: " in line)
    check("10.0.1.9" in way and "10.0.2.2" in way, way)
    time.sleep(10)
    check(our_tunnels(r1) == {"there"} and our_tunnels(r2) == {"back"}, "a tunnel is down")

    # A step which our router behind freeRtr does not know: its error comes back through freeRtr.
    r1.reconfigure(config(text(f"10.0.1.9; loose {two}") + text("10.0.1.9; 10.0.2.2; 198.51.100.1", "bad")))
    reason = "Bad strict node in the explicit route (from 10.0.2.2)"
    lab.wait(lambda: reason in r1.show("show rsvp tunnels"), 10, "the error")

    # Over the direct link and back: there is always a path.
    for hops, gateway in ((f"10.0.3.2; {two}", "10.0.3.2 on to-r2"), (f"10.0.1.9; loose {two}", "10.0.1.9 on to-f")):
        r1.reconfigure(config(text(hops)))
        seen = set()
        end = time.monotonic() + 15
        while time.monotonic() < end and not any(gateway in p for p in seen):
            seen.add(r1.routes("table lsp4").get(two + "/32", ["", "none"])[1].strip())
        check("none" not in seen and any(gateway in p for p in seen), f"paths {seen}")
        lab.wait(lambda: len(our_lsps(r2)["there"]) == 2, 10, "the end of the old LSP")
    r1.stop()
    lab.wait(lambda: "there" not in our_lsps(r2), 150, "the tear through freeRtr")
    for n in (r1, r2):
        check_ours(n)
