"""EVPN and the bridge of the kernel under random changes of routes, addresses, devices
and configuration: at the end, everything is as after a fresh start."""

import os
import random
import re

from netlab import Failure, check
from scenarios import _bgp_messages as msgs
from scenarios.bgp_update import Speaker, shown
from scenarios.vpn import BRIDGE_CMD

ROUTERS = ["0a010007", "0a010008", "0a010009"]
CONF = """
router id 10.1.0.1;
evpn table evpntab;
eth table etab;
protocol device {{ scan time 1; }}
protocol bridge br1 {{ eth {{ table etab; import all; export all; }}; bridge device "br0"; {bridge} scan time 1 s; }}
protocol evpn e1 {{
  eth {{ table etab; }}; evpn {{ table evpntab; }};
  rd 65000:1; import target {imports}; export target (rt, 65000, {export});
  encapsulation vxlan {{ tunnel device "vx0"; router address 10.1.0.1; }};
  {options} duplicate detection off;
}}
protocol bgp b1 {{
  local 10.1.0.1 as 65000; neighbor 10.1.0.21 as 65000; direct; passive; hold time 240; error wait time 1, 1;
  evpn {{ table evpntab; import all; export all; }};
}}
"""
VLANS = {10: "vlan 10;", 20: "vlan 20 { vid 21; vni 2020; };", 30: "vlan 30 { range 3; vni 3030; };"}


def mac_route(rd, tag, mac, ip, vni):
    ip = f"20{ip}" if ip else "00"
    body = f"0000fde8{rd:08x}" + "00" * 10 + f"{tag:08x}" + f"3002000000{mac:04x}" + ip + f"{vni:06x}"
    return f"02{len(body) // 2:02x}{body}"


def imet_route(rd, tag, router):
    body = f"0000fde8{rd:08x}{tag:08x}20{router}"
    return f"03{len(body) // 2:02x}{body}"


def announce(net, router, targets, vni=None):
    communities = "".join(sorted(f"0002fde8{t:08x}" for t in targets)) + "030c000000000008"
    attrs = [msgs.ORIGIN, (0x40, 2, ""), (0x40, 5, "00000064"), (0xC0, 16, communities)]
    if vni is not None:
        attrs.append((0xC0, 22, f"0006{vni:06x}{router}"))
    return msgs.Message(attrs=[*attrs, msgs.reach(msgs.EVPN, [net], router)]).hex()


def without_order(text):
    """Destinations of flooded frames are equal, any of them may be the first."""
    if not text.startswith("00:00:00:00:00:00"):
        return text
    net = text.split(" mpls ")[0]
    routes = re.split(r"^(?=\S| {5})", text.replace("] * (", "] ("), flags=re.M)
    return net + "".join(sorted(re.sub(r"^.*?unicast", "", x, count=1) for x in routes))


class Router:
    def __init__(self, lab, name, vlans):
        self.lab, self.vlans = lab, vlans
        self.n, self.p = lab.node(name), lab.node("p" + name)
        lab.link(self.n, self.p, ("10.1.0.1/16", "10.1.1.1/16"), names=("eth0", "eth0"))
        self.p.ip("addr", "add", "10.1.0.21/16", "dev", "eth0")
        n = self.n
        n.ip("link", "add", "br0", "address", "02:00:00:00:00:ff", "type", "bridge", *(("vlan_filtering", "1") if vlans else ()))
        for i in (0, 1):
            n.ip("link", "add", f"port{i}", "address", f"02:00:00:00:00:e{i}", "type", "dummy")
            n.ip("link", "set", f"port{i}", "master", "br0")
            n.ip("link", "set", f"port{i}", "up")
            for vid in (10, 21, 30, 31, 32) if vlans else ():
                n.run(BRIDGE_CMD, "vlan", "add", "dev", f"port{i}", "vid", vid)
        self.add_tunnel()
        n.ip("link", "set", "br0", "up")
        self.speaker = None

    def add_tunnel(self):
        n = self.n
        tunnel = ("external",) if self.vlans else ("id", "100", "local", "10.1.0.1")
        n.ip("link", "add", "vx0", "address", "02:00:00:00:00:ee", "type", "vxlan", *tunnel, "dstport", "4789", "nolearning")
        n.ip("link", "set", "vx0", "master", "br0")
        n.run(BRIDGE_CMD, "link", "set", "dev", "vx0", "learning", "off", *(("vlan_tunnel", "on") if self.vlans else ()))
        n.ip("link", "set", "vx0", "up")

    def start(self, impl, conf):
        self.n.start(impl, conf)
        self.speaker = Speaker(self.p)
        self.connect()

    def connect(self):
        self.speaker.do("open", "s", "10.1.0.21", "10.1.0.1", 65000, [msgs.EVPN], [])

    def address(self, what, key, port):
        """Odd addresses are learned from traffic, so they may move."""
        mac, vid = key
        kind = "dynamic" if mac % 2 else "static"
        vlan = ("vlan", vid) if vid else ()
        self.n.run(BRIDGE_CMD, "fdb", what, f"02:00:00:01:00:{mac:02x}", "dev", f"port{port}", "master", *((kind,) if what != "del" else ()), *vlan)

    def state(self):
        """Entries of the kernel, VLANs of the tunnel and routes."""
        n = self.n
        fdb = sorted(x.strip() for x in n.run(BRIDGE_CMD, "fdb", "show").splitlines() if x.startswith(("02:", "00:")))
        vlans = "\n".join(n.run(BRIDGE_CMD, "vlan", *x, "show", "dev", "vx0") for x in ((), ("tunnelshow",))) if self.vlans else ""
        tables = {t: sorted(map(without_order, re.split(r"^(?=\S)", x, flags=re.M))) for t, x in shown(n).items()}
        # Numbers of moves depend on history.
        tables = {t: [re.sub(r" ?\(generic, 0x6000000, \S+\)", "", e) for e in x] for t, x in tables.items()}
        return {"fdb": fdb, "vlans": sorted(vlans.splitlines()), **tables}


class World:
    def __init__(self, lab, rnd, vlans):
        self.lab, self.rnd, self.vlans = lab, rnd, vlans
        self.routes, self.locals = {}, {}
        self.tags = [10, 20] if vlans else [0]
        self.imports, self.export = "(rt, 65000, 10)", 10

    def config(self):
        options = " ".join(VLANS[t] for t in self.tags) if self.vlans else "vni 100;"
        return CONF.format(bridge="vlan filtering;" if self.vlans else "", imports=self.imports, export=self.export, options=options)

    def messages(self):
        """Random routes of three other routers."""
        rnd, out = self.rnd, []
        for _ in range(rnd.randint(1, 5)):
            tag = rnd.choice([10, 20, 30, 31, 40]) if self.vlans else rnd.choice([0, 0, 0, 5])
            i = rnd.randrange(3)
            # Two of them have the same distinguisher.
            rd = (2, 3, 3)[i]
            if rnd.random() < 0.3:
                net, vni = imet_route(rd, tag, ROUTERS[i]), 7000 + tag
            else:
                net, vni = mac_route(rd, tag, rnd.randint(1, 4), rnd.choice([None, "0a000001"]), 5000 + tag), None
            if rnd.random() < 0.3:
                self.routes.pop(net, None)
                out.append(msgs.Message(attrs=[msgs.unreach(msgs.EVPN, [net])]).hex())
            else:
                m = announce(net, ROUTERS[i], rnd.choice([[10], [10, 11], [11], []]), vni)
                self.routes.pop(net, None)
                self.routes[net] = m
                out.append(m)
        return out

    def change(self, r):
        rnd, n = self.rnd, r.n
        what = rnd.randrange(12)
        if what < 3:
            key = (rnd.randint(1, 4), rnd.choice([10, 21, 31]) if self.vlans else 0)
            port = self.locals.pop(key, None)
            if port is None:
                port = self.locals[key] = rnd.randrange(2)
                r.address("add", key, port)
            else:
                r.address("del", key, port)
        elif what == 3 and self.vlans:
            self.tags = sorted(rnd.sample([10, 20, 30], rnd.randint(1, 3)))
        elif what == 4:
            self.imports = rnd.choice(["(rt, 65000, 10)", "[(rt, 65000, 10..11)]", "(rt, 65000, 11)"])
        elif what == 5:
            self.export = rnd.choice([10, 12])
        elif what == 6:
            n.ip("link", "set", "vx0", "down")
            if rnd.random() < 0.5:
                self.lab.wait(lambda: n.proto_state("e1")[0] == "start", 10, "reaction to the tunnel")
            n.ip("link", "set", "vx0", "up")
        elif what == 7:
            # A new device of the same name
            n.ip("link", "del", "vx0")
            if rnd.random() < 0.5:
                self.lab.wait(lambda: n.proto_state("e1")[0] == "start", 10, "reaction to the tunnel")
            r.add_tunnel()
        elif what == 8:
            n.cli(f"restart {rnd.choice(['e1', 'br1'])}")
        elif what == 9:
            # Somebody else removes an entry of the daemon.
            list = [x.split() for x in n.run(BRIDGE_CMD, "fdb", "show", "dev", "vx0").splitlines() if "extern_learn" in x and " dst " in x]
            if list:
                x = rnd.choice(list)
                more = [w for k in ("dst", "vni", "src_vni") if k in x for w in (k, x[x.index(k) + 1])]
                n.run(BRIDGE_CMD, "fdb", "del", x[0], "dev", "vx0", *more, check=False)
        elif what == 10:
            n.ip("link", "set", "br0", "down")
            n.ip("link", "set", "br0", "up")
            # The bridge forgets what it has learned.
            self.locals = {k: p for k, p in self.locals.items() if k[0] % 2 == 0}
        else:
            n.cli("reload e1")
        if what in (3, 4, 5):
            check(n.reconfigure(self.config())[-1][0] in (3, 4), "configure")
        return what


def run(lab, a, b, vlans):
    rounds, seed = (int(os.environ.get(n, d)) for n, d in (("EVPN_ROUNDS", 30), ("EVPN_SEED", 1)))
    rnd = random.Random(seed)
    w = World(lab, rnd, vlans)
    r = Router(lab, "n1", vlans)
    r.start(a, w.config())
    history = []
    for _ in range(rounds):
        r.speaker.do("send", "s", w.messages())
        history.append(w.change(r))
    # The same without history
    f = Router(lab, "n2", vlans)
    for key, port in w.locals.items():
        f.address("add", key, port)
    f.start(b, w.config() if b == "new" else w.config().replace("duplicate detection off;", ""))
    lab.wait(lambda: f.n.proto_state("e1")[0] == "up", 10, "the fresh router")
    f.speaker.do("send", "s", [*w.routes.values()])

    def compare():
        x, y = r.state(), f.state()
        text = [f"--- {k}\n" + "\n".join(["only after changes:", *(e for e in x[k] if e not in y[k]), "only fresh:", *(e for e in y[k] if e not in x[k])]) for k in x if x[k] != y[k]]
        if text:
            raise Failure("\n".join(text))
        return y

    try:
        state = lab.wait(compare, 15, "the same state")
    except Failure as e:
        raise Failure(f"seed {seed}, changes {history}\n{w.config()}\n{e}")
    # Nothing stays after the end of the daemon, except for VLANs which were there before.
    r.n.stop()
    left = [x for x in r.n.run(BRIDGE_CMD, "fdb", "show").splitlines() if "extern_learn" in x]
    check(not left, f"entries left in the kernel: {left}")
    if vlans:
        text = r.n.run(BRIDGE_CMD, "vlan", "show", "dev", "vx0").split()
        check(text[-4:] == ["vx0", "1", "PVID", "Egress"] or text[-5:] == ["vx0", "1", "PVID", "Egress", "Untagged"], f"VLANs left: {text}")
    return f"{len(state['fdb'])} entries, {len(state['etab'])} addresses"


def test_bridge(lab, a, b):
    return run(lab, a, b, False)


def test_vlans(lab, a, b):
    return run(lab, a, b, True)


for t in (test_bridge, test_vlans):
    t.new_only = True
