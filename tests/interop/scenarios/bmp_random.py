"""BMP under random changes: what a station knows after them is what another one gets
when it connects at the end. The variables BMP_ROUNDS and BMP_SEED make longer or other
tests, BMP_CONF adds something to the configuration."""

import os
import random
import re

from netlab import check
from scenarios import seeded_rounds
from scenarios import _bgp_messages as msgs
from scenarios._bmp_model import decode
from scenarios.bgp_update import CHANNELS, Speaker
from scenarios.services import tool

# Options of the session and of its channels, AS number, options of the speaker,
# tables, address
PEERS = [
    ("", "", 65002, [], "a", "10.1.0.10"),
    ("", "import keep filtered;", 65003, [], "a", "10.1.0.11"),
    ("", "add paths;", 65002, ["add_path"], "a", "10.1.0.12"),
    ("enable as4 off;", "add paths rx;", 65004, ["no_as4", "add_path"], "b", "10.1.0.13"),
    ("rr client;", "secondary;", 65001, [], "a", "10.1.0.14"),
    ("rr client;", "", 65001, [], "b", "10.1.0.15"),
]
# Changes of a channel which need another session, or not
OPTIONS = ["", "import table off;", "export table off;", "import table off; export table off;", "import limit 1000;", "import keep filtered;", "receive limit 1000; export limit 1000;"]
FILTERS = ["all", "where bgp_med = 7", "none", "filter { bgp_med = 1; accept; }", "where !defined(bgp_community)"]


def daemon(peers, exp, imp, selected, views, ref=False, options={}):
    conf = "router id 10.1.0.1;\nprotocol device { scan time 1; }\n" + os.environ.get("BMP_CONF", "")
    for t in "ab":
        conf += "".join(f"{c.split()[0]} table {t}_{c.split()[0]} sorted;\n" for c in CHANNELS)
    conf += "protocol static s4 { ipv4 { table a_ipv4; }; route 10.77.0.0/16 blackhole; route 11.1.2.0/24 blackhole; }\n"
    for k in peers:
        opts, copts, asn, _, t, addr = PEERS[k]
        hop = lambda c: "gateway direct;" if c.startswith(("ipv", "vpn")) else ""
        extra = lambda c: copts if c != "evpn" and not c.startswith("flow") or "secondary" not in copts else ""
        channels = "\n".join(f"  {c} {{ table {t}_{c.split()[0]}; import table; export table; import {FILTERS[imp[k]]}; export {FILTERS[exp[k]]}; {extra(c)} {hop(c)} {options.get(k, '')} }};" for c in CHANNELS)
        conf += f"protocol bgp p{k} {{ local 10.1.0.1 as 65001; passive; error wait time 1, 1; hold time 240; direct; neighbor {addr} as {asn}; {opts}\n{channels}\n}}\n"
    for name, station in (("m1", 1), ("m2", 2)):
        conf += f"""protocol bmp {name} {{ {'disabled;' if station == 2 else ''} station address ip 198.51.{station}.2 port 1790;
  {'' if ref else f'connect retry time 1; statistics interval 1; monitoring protocols "{selected}";'} {views} }}\n"""
    return conf


class World:
    def __init__(self, lab, name, impl, seed, views):
        self.lab, self.impl, self.views = lab, impl, views
        self.rnd = random.Random(seed)
        r, p = lab.node("r" + name), lab.node("p" + name)
        lab.link(r, p, ("10.1.0.1/16", "10.1.1.1/16"), ("2001:db8:1::1/64", "2001:db8:1::2/64"), names=("eth0", "eth0"))
        for *_, addr in PEERS:
            p.ip("addr", "add", f"{addr}/16", "dev", "eth0")
        self.stations, self.procs = [], []
        for i in (1, 2):
            c = lab.node(f"c{name}{i}")
            lab.link(r, c, (f"198.51.{i}.1/24", f"198.51.{i}.2/24"), names=(f"st{i}", "eth0"))
            self.stations.append(c)
            self.procs.append(None)
            self.start_station(i - 1)
        self.r = r
        self.peers = list(range(len(PEERS)))
        self.imp, self.exp, self.selected = [0] * len(PEERS), [0] * len(PEERS), "*"
        self.options = {}
        r.start(impl, self.config())
        self.speaker = Speaker(p)
        self.speaker.do("together", [("open", f"p{k}", addr, "10.1.0.1", asn, msgs.FAMILIES, opts) for k, (_, _, asn, opts, _, addr) in enumerate(PEERS)])

    def config(self):
        conf = daemon(self.peers, self.exp, self.imp, self.selected, self.views, self.impl == "ref", self.options)
        return msgs.as_original(self.impl, conf)

    def start_station(self, i):
        c = self.stations[i]
        n = len([f for f in os.listdir(c.dir) if f.startswith("out")])
        self.procs[i] = tool(c, "bmp_collector.py", c.path(f"out{n}"), "--hex")
        self.lab.wait(lambda: ":1790" in c.run("ss", "-ltn"), 10, "station")

    def messages(self, damage):
        commands = []
        for k in self.peers:
            asn, options = PEERS[k][2], PEERS[k][3]
            base = [msgs.ORIGIN, (0x40, 2, f"0202{asn:04x}0007") if "no_as4" in options else (0x40, 2, f"0202{asn:08x}00000007") if asn != 65001 else (0x40, 2, "")]
            if asn == 65001:
                base.append(msgs.LOCAL_PREF)
            list = []
            for _ in range(self.rnd.randint(1, 4)):
                m = msgs.valid(self.rnd, self.rnd.choice(msgs.FAMILIES), base)
                if "add_path" in options:
                    m = with_paths(self.rnd, m)
                elif damage and self.rnd.random() < 0.2:
                    m = msgs.damaged(self.rnd, m)
                list.append(m.hex())
            commands.append(("send", f"p{k}", list))
        self.speaker.do("together", commands)

    def change(self):
        """One random change of the router or of the station."""
        rnd, r = self.rnd, self.r
        what = rnd.randrange(11)
        k = rnd.randrange(len(PEERS))
        if what == 0:
            self.imp[k] = rnd.randrange(len(FILTERS))
        elif what == 1:
            self.exp[k] = rnd.randrange(len(FILTERS))
        elif what == 2 and self.impl != "ref":
            self.selected = rnd.choice(["*", "p[12]*", "p?", "*3", "p*"])
        elif what == 10:
            self.options[k] = rnd.choice(OPTIONS)
        elif what == 9 and k in self.peers and len(self.peers) > 2:
            self.peers.remove(k)
        elif what == 9 and k not in self.peers:
            self.peers.append(k)
        elif what == 3:
            r.cli("disable s4")
        elif what == 4:
            r.cli("enable s4")
        elif what == 5 and k in self.peers:
            r.cli(f"reload {rnd.choice(['in', 'out'])} p{k}")
        elif what == 6:
            self.procs[0].terminate()
            self.procs[0].wait(5)
            self.start_station(0)
        elif what == 7 and k in self.peers:
            r.cli(f"restart p{k}")
        elif k in self.peers:
            self.connect()
            self.speaker.do("clean", f"p{k}", rnd.sample(msgs.FAMILIES, 3))
        if what < 3 or what >= 9:
            t = r.reconfigure(self.config(), "configure" if what >= 9 else rnd.choice(["configure", "configure soft"]))
            check(any(c in (3, 4, 18) for c, _ in t), f"configure: {t}")
        self.connect()
        return what

    def connect(self):
        """Open sessions which were closed by the router."""
        lost = [k for k in self.peers if self.r.proto_state(f"p{k}")[1] != "Established"]
        self.speaker.do("together", [("open", f"p{k}", PEERS[k][5], "10.1.0.1", PEERS[k][2], msgs.FAMILIES, PEERS[k][3]) for k in lost])

    def state(self, i, name):
        """The last state known to a station when nothing comes any more."""
        c, r = self.stations[i], self.r

        def files():
            return sorted((f for f in os.listdir(c.dir) if f.startswith("out")), key=lambda f: int(f[3:]))

        def is_quiet():
            if r.proto_state(name) != ("up", "Established"):
                return False
            size = os.path.getsize(c.path(files()[-1]))
            return self.lab.wait(lambda: True, 1, "") and quiet(self.lab, c.path(files()[-1]), size)

        self.lab.wait(is_quiet, 60, f"synchronisation of {name}")
        for f in files()[:-1]:
            decode(c.path(f), self.impl == "ref")
        s = decode(c.path(files()[-1]), self.impl == "ref")
        check(s, "nothing was received")
        return s[-1]


def quiet(lab, path, size):
    """Only statistics come."""
    import time

    time.sleep(1.5)
    with open(path) as f:
        f.seek(size)
        return not any(l and l[2:4] != "01" for l in f.read().split("\n"))


def with_paths(rnd, m):
    """Networks get path identifiers."""
    path = lambda: rnd.choice(["00000001", "00000002", "00000101"])
    split = lambda f, data: "".join(path() + n for n in networks_of(data, f))
    m.withdrawn = bytes.fromhex(split((1, 1), m.withdrawn))
    m.nets = bytes.fromhex(split((1, 1), m.nets))
    for i, (f, c, v) in enumerate(m.attrs):
        if c == 14:
            n = 5 + v[3]
            m.attrs[i] = (f, c, v[:n] + bytes.fromhex(split((v[0] << 8 | v[1], v[2]), v[n:])))
        elif c == 15:
            m.attrs[i] = (f, c, v[:3] + bytes.fromhex(split((v[0] << 8 | v[1], v[2]), v[3:])))
    return m


def networks_of(data, f):
    from bgp_speaker import networks

    return networks(data, *f, False)


ALL_VIEWS = "monitoring rib in pre_policy; monitoring rib in post_policy; monitoring rib out pre_policy; monitoring rib out post_policy; monitoring rib local; route mirroring;"


def test_station(lab, a):
    rounds, seed = seeded_rounds("BMP", 12)
    w = World(lab, "1", a, seed, ALL_VIEWS)
    history = []
    for _ in range(rounds):
        w.messages(damage=True)
        history.append(w.change())
    w.connect()
    w.messages(damage=False)
    w.r.cli("enable m2")
    s2, s1 = w.state(1, "m2"), w.state(0, "m1")
    compare(s1, s2, f"seed {seed}, changes {history}")
    check(s1.counts[0] > 20 and s2.routes(), f"only {s1.counts} messages, {len(s2.routes())} routes")
    check_statistics(s1)
    kinds = {m[18] for _, m in s1.mirrored}
    # There is none when the station came back just before the end.
    check(kinds <= {2, 3, 4, 5}, f"types of mirrored messages {kinds}")
    return f"{len(s2.routes())} routes, {len(s2.peers)} peers, {s1.counts}, unknown withdrawals {s1.unknown} {s2.unknown}"


def check_statistics(s):
    """Reported numbers are those of known routes."""
    wrong = []
    for key, p in s.peers.items():
        count = lambda view, f: sum(n.startswith(f"{f[0]}/{f[1]} ") for n in p.routes.get(view, {}))
        if key[0] == 3:
            pairs, sums = {10: "best"}, {8: "best"}
        else:
            pairs, sums = {9: "pre", 16: "out-pre", 17: "out-post", 21: "post"}, {7: "pre", 14: "out-pre", 15: "out-post", 20: "post"}
        check(p.statistics, f"no statistics of {key}")
        # Without a table in the channel, the router knows numbers, but it cannot send routes.
        is_sent = lambda view, f: (view, f) in p.ends
        for t, view in pairs.items():
            for f in p.families:
                if is_sent(view, f) and p.statistics.get((t, *f), 0) != count(view, f):
                    wrong.append(f"{key} {t} {f}: {p.statistics.get((t, *f))}, but {count(view, f)} routes")
        for t, view in sums.items():
            if all(is_sent(view, f) for f in p.families) and p.statistics.get(t) != len(p.routes.get(view, {})):
                wrong.append(f"{key} {t}: {p.statistics.get(t)}, but {len(p.routes.get(view, {}))} routes")
    check(not wrong, "wrong statistics:\n" + "\n".join(wrong))


def compare(s1, s2, what):
    check(set(s1.peers) == set(s2.peers), f"{what}: peers {set(s1.peers) ^ set(s2.peers)}")
    x, y = s1.routes(), s2.routes()
    diff = [f"{n}\n   {x.get(n)}\n   {y.get(n)}" for n in sorted(set(x) | set(y)) if x.get(n) != y.get(n)]
    check(not diff, f"{what}: {len(diff)} differences\n" + "\n".join(diff[:6]))
    check(s1.ends() == s2.ends(), f"{what}: End-of-RIB {s1.ends() ^ s2.ends()}")
    check(s2.unknown == 0, f"{what}: withdrawals of unknown routes in the initial synchronisation: {s2.unknown}")


test_station.new_only = True
test_station.weight = 4


def test_same_as_original(lab, a, b):
    """The initial synchronisation after random messages."""
    rounds, seed = seeded_rounds("BMP", 6)
    out = []
    for i, impl in enumerate((a, b)):
        w = World(lab, str(i), impl, seed, "monitoring rib in pre_policy; monitoring rib in post_policy;")
        for _ in range(rounds):
            w.messages(damage=False)
        w.r.cli("enable m2")
        out.append(w.state(1, "m2"))
    compare(*out, f"seed {seed}")
    check(out[0].routes() and not any(s.unknown for s in out), "empty or inconsistent initial synchronization")
    return f"{len(out[0].routes())} routes"


test_same_as_original.differential = True
