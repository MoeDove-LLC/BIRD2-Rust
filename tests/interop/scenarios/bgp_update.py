"""UPDATE messages of BGP: attributes, networks, next hops, selection of routes."""

import json
import os
import random
import re
import socket
import subprocess
import sys
import time

from netlab import Failure, check
from scenarios import _bgp_messages as msgs
from scenarios import bgp

SPEAKER = os.path.join(os.path.dirname(__file__), "../tools/bgp_speaker.py")


class Speaker:
    """Raw neighbors in the namespace of a node, see `tools/bgp_speaker.py`."""

    def __init__(self, node):
        self.proc = node.popen(sys.executable, SPEAKER, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

    def ask(self, *command):
        self.proc.stdin.write(json.dumps(command) + "\n")
        self.proc.stdin.flush()

    def answer(self):
        line = self.proc.stdout.readline()
        check(line, "the raw neighbor has ended")
        return json.loads(line)

    def do(self, *command):
        self.ask(*command)
        return self.answer()


# Kinds of sessions: options of the daemon for the session from which routes come and
# for the one they are sent to, AS numbers of the neighbors, and options of the
# speaker.
KINDS = [
    # External neighbors
    ("", "", "", "", 65002, 65003, [], []),
    ("enable as4 off;", "", "", "add paths;", 65002, 65001, ["no_as4"], ["add_path"]),
    # A reflector
    ("rr client;", "gateway direct;", "", "", 65001, 65001, [], []),
    ("", "gateway direct; aigp;", "rr client;", "next hop self; aigp;", 65001, 65001, [], []),
    # A confederation
    ("confederation 100; confederation member yes;", "", "confederation 100;", "", 65002, 65003, [], []),
    # Roles
    ("local role customer;", "add paths;", "enable as4 off;", "", 65002, 65003, ["role=0", "add_path"], ["no_as4"]),
    ("local role provider;", "", "local role peer;", "", 65002, 65003, ["role=3"], ["role=4"]),
]
CHANNELS = ("ipv4", "ipv6", "vpn4 mpls", "vpn6 mpls", "flow4", "flow6", "evpn")


def daemon():
    conf = "router id 10.1.0.1;\nprotocol device { scan time 1; }\n"
    for k, (opts, copts, out_opts, out_copts, asn, out_asn, *_) in enumerate(KINDS):
        channels = lambda filters, extra: "\n".join(f"  {c} {{ table t{k}_{c.split()[0]}; {filters} {'' if c == 'evpn' and 'aigp' in extra else extra} }};" for c in CHANNELS)
        conf += "".join(f"{c.split()[0]} table t{k}_{c.split()[0]};\n" for c in CHANNELS)
        conf += f"""
template bgp common{k} {{ local 10.1.0.1 as 65001; passive; error wait time 1, 1; hold time 240; direct; }}
protocol bgp i{k} from common{k} {{ neighbor 10.1.0.{10 + k} as {asn}; {opts}
{channels("import all; export none;", copts)}
}}
protocol bgp o{k} from common{k} {{ neighbor 10.1.0.{40 + k} as {out_asn}; {out_opts}
{channels("import none; export all;", out_copts)}
}}
"""
    return conf


def shown(node):
    """Routes of all tables without times, and without the default LOCAL_PREF: the
    original forgets it when a wrong one was received. Marks of routes suppressed by
    `deterministic med` are left out, too: here they are shown just when MED decides."""
    text = node.show("show route all table all").replace("\tBGP.local_pref: 100\n", "")
    text = re.sub(r" \((\d+)-(\S*)\) \[", r" (\1\2) [", text)
    return {t[0]: t[1] for t in re.findall(r"^Table (\S+):\n(.*?)(?=^Table |\Z)", re.sub(r" \d\d:\d\d:\d\d\.\d+", "", text), re.M | re.S)}


def twins(lab, a, b):
    """Two nodes with the same configuration, each of them with neighbors having the
    same addresses."""
    nodes, speakers = [], []
    for name, impl in (("n1", a), ("n2", b)):
        n, p = lab.node(name), lab.node("p" + name[1:])
        lab.link(n, p, ("10.1.0.1/16", "10.1.1.1/16"), ("2001:db8:1::1/64", "2001:db8:1::2/64"), names=("eth0", "eth0"))
        for k in range(len(KINDS)):
            for i in (10 + k, 40 + k):
                p.ip("addr", "add", f"10.1.0.{i}/16", "dev", "eth0")
        n.start(impl, msgs.as_original(impl, daemon()))
        s = Speaker(p)
        commands = []
        for k, (*_, asn, out_asn, opts, out_opts) in enumerate(KINDS):
            commands.append(("open", f"i{k}", f"10.1.0.{10 + k}", "10.1.0.1", asn, msgs.FAMILIES, opts))
            commands.append(("open", f"o{k}", f"10.1.0.{40 + k}", "10.1.0.1", out_asn, msgs.FAMILIES, out_opts))
        s.do("together", commands)
        nodes.append(n)
        speakers.append(s)
    return nodes, speakers


def both(speakers, commands):
    """Answers to commands from the neighbors of both daemons, as pairs."""
    for s in speakers:
        s.ask("together", commands)
    return list(zip(*(s.answer() for s in speakers)))


def comparable(node, routes):
    """Announced routes without what is specific to a node: path identifiers chosen by
    the daemon and the link-local address."""
    link = re.search(r"inet6 (fe80\S+)/", node.ip("-6", "addr", "show", "dev", "eth0"))
    link = socket.inet_pton(socket.AF_INET6, link[1]).hex() if link else "none"
    paths = {}
    for net, attrs in routes.items():
        fam, *_, net = net.split()
        paths.setdefault(f"{fam} {net}", []).append([a.replace(link, "<link-local>") for a in attrs])
    return {n: sorted(p) for n, p in paths.items()}


def test_random_messages(lab, a, b):
    """Both implementations have the same opinion about random messages: about errors,
    routes and what is announced to others. For a longer test, there are the variables
    BGP_ROUNDS and BGP_SEED; it may find known defects of the original, see
    `docs/DIFFERENCES.md`."""
    rounds, seed = (int(os.environ.get(n, d)) for n, d in (("BGP_ROUNDS", 20), ("BGP_SEED", 1)))
    nodes, speakers = twins(lab, a, b)
    rnd = random.Random(seed)
    different, count, refused, shown_nets, sent_nets = [], 0, 0, 0, 0
    for r in range(rounds):
        sent = {}
        for k, (opts, *_, asn, _, options, _) in enumerate(KINDS):
            base = [msgs.ORIGIN, msgs.PATH2 if "no_as4" in options else msgs.PATH4]
            if asn == 65001 or "member" in opts:
                base.append(msgs.LOCAL_PREF)
            m = msgs.valid(rnd, rnd.choice(msgs.FAMILIES), base)
            if "add_path" not in options and rnd.random() < 0.8:
                m = msgs.damaged(rnd, m)
            sent[k] = m.hex()
        for (x, y), (k, m) in zip(both(speakers, [("send", f"i{k}", [m]) for k, m in sent.items()]), sent.items()):
            count += 1
            refused += x is not None
            if x != y:
                different.append((k, m, f"notifications {x} {y}"))
        tables = [shown(n) for n in nodes]
        exported = both(speakers, [("routes", f"o{k}", msgs.FAMILIES) for k in sent])
        for k, m in sent.items():
            x, y = ({n: t[n] for n in t if n.startswith(f"t{k}_")} for t in tables)
            if x != y:
                different.append((k, m, f"routes\n{x}\n{y}"))
            shown_nets += sum(t.count("Type: BGP") for t in x.values())
            x, y = map(comparable, nodes, exported[k])
            sent_nets += len(x)
            if x != y:
                different.append((k, m, f"exported\n{x}\n{y}"))
        both(speakers, [("clean", f"i{k}", msgs.FAMILIES) for k in sent])
    for k, m, text in different:
        nodes[0].write(f"different-{len(os.listdir(nodes[0].dir))}", f"{k} {m}\n{text}\n")
    check(not different, f"{len(different)} differences in {count} messages, the first one: " + "{} {}\n{}".format(*(different or [(0, "", "")])[0]))
    # Otherwise it would not be a test of much.
    check(refused > 0 and shown_nets > count // 3 and sent_nets > count // 3, f"{refused} refused, {shown_nets} routes, {sent_nets} sent")
    return f"{count} messages, {refused} refused, {shown_nets} routes, {sent_nets} sent"


test_random_messages.weight = 5


# Options of the sessions of a table from which the best route is chosen, options of
# the table, and of the channel which announces the result.
SELECTIONS = [
    ("", "", ""),
    ("deterministic med on;", "", "add paths tx;"),
    ("med metric on;", "sorted", "secondary;"),
    ("deterministic med on; med metric off; default bgp_med 7;", "", ""),
    ("path metric off; prefer older on;", "", ""),
    ("igp metric off; default bgp_local_pref 150;", "", "add paths tx;"),
    ("prefer older on;", "sorted", "secondary;"),
]
# AS number of the neighbor, and options of its session and channel. The last ones are
# internal, one of them with next hops which are not directly connected.
SOURCES = [
    (65002, "", ""),
    (65002, "", ""),
    (65003, "", ""),
    (65001, "", "gateway recursive; /*new allow unresolved next hop;*/ aigp;"),
    (65001, "rr client;", "gateway direct;"),
]
CHOICES = ["0c0b10", "180b0202", "200b030303"]


def selecting_daemon():
    conf = """router id 10.1.0.1;
protocol device { scan time 1; }
protocol static hops {
  ipv4;
  route 10.99.1.0/24 via 10.1.0.9 { igp_metric = 10; };
  route 10.99.2.0/24 via 10.1.0.8 { igp_metric = 20; };
  route 10.99.3.0/24 unreachable;
}
"""
    for v, (opts, table, out) in enumerate(SELECTIONS):
        conf += f"""
ipv4 table s{v} {table};
template bgp sel{v} {{ local 10.1.0.1 as 65001; passive; error wait time 1, 1; hold time 240; }}
protocol bgp o{v} from sel{v} {{ neighbor 10.1.{v + 2}.40 as 65009; ipv4 {{ table s{v}; import none; export all; {out} }}; }}
"""
        for j, (asn, session, channel) in enumerate(SOURCES):
            if "rr client" in session and v % 2:
                session = ""
            if table:
                # The original does not allow recursive next hops in sorted tables.
                channel = channel.replace("recursive", "direct")
            conf += f"protocol bgp i{v}x{j} from sel{v} {{ neighbor 10.1.{v + 2}.{10 + j} as {asn}; direct; {opts} {session} ipv4 {{ table s{v}; import all; export none; igp table master4; {channel} }}; }}\n"
    return conf


def candidate(rnd, v, j):
    """Announcement of networks by a neighbor, or a withdrawal."""
    nets = "".join(rnd.sample(CHOICES, rnd.randint(1, 3)))
    if rnd.random() < 0.25:
        return msgs.Message(nets)
    asn = SOURCES[j][0]
    if asn != 65001:
        path = [asn]
    elif "deterministic" in SELECTIONS[v][0]:
        # The original chooses a wrong route when the best one gets another neighboring
        # AS, as it compares the new one with the old one in a wrong way.
        path = [65002 + j % 2]
    else:
        path = rnd.choice([[], [65002], [65003]])
    path = path + rnd.choice([[], [7], [8], [7, 8]])
    attrs = [
        (0x40, 1, f"0{rnd.choice([0, 0, 0, 1, 2])}"),
        (0x40, 2, (f"02{len(path):02x}" + "".join(f"{x:08x}" for x in path)) if path else ""),
    ]
    maybe = lambda code, flags, values: attrs.append((flags, code, rnd.choice(values))) if rnd.random() < 0.6 else None
    maybe(4, 0x80, ["00000000", "00000005", "0000000a"])
    if asn == 65001:
        attrs.append((0x40, 5, rnd.choice(["00000064", "00000064", "00000096"])))
        maybe(9, 0x80, ["0a000001", "0a000002"])
        maybe(10, 0x80, ["0a000005", "0a0000050a000006"])
        maybe(26, 0x80, ["01000b000000000000000a", "01000b0000000000000014"])
    hops = ["0a010009", "0a010008"] if j != 3 or SELECTIONS[v][1] else ["0a630101", "0a630201", "0a630301", "0a630401"]
    attrs.append((0x40, 3, rnd.choice(hops)))
    if rnd.random() < 0.15:
        # Long-lived stale
        attrs.append((0xC0, 8, "ffff0006"))
    return msgs.Message(attrs=attrs, nets=nets)


def test_random_selection(lab, a, b):
    """Both implementations choose the same routes among those of several neighbors,
    whatever the order of changes is."""
    rounds, seed = (int(os.environ.get(n, d)) for n, d in (("BGP_ROUNDS", 60), ("BGP_SEED", 1)))
    nodes, speakers = [], []
    for name, impl in (("n1", a), ("n2", b)):
        n, p = lab.node(name), lab.node("p" + name[1:])
        lab.link(n, p, ("10.1.0.1/16", "10.1.1.1/16"), names=("eth0", "eth0"))
        commands = []
        for v, (*_, out) in enumerate(SELECTIONS):
            for j, (asn, *_) in enumerate(SOURCES):
                p.ip("addr", "add", f"10.1.{v + 2}.{10 + j}/16", "dev", "eth0")
                commands.append(("open", f"i{v}x{j}", f"10.1.{v + 2}.{10 + j}", "10.1.0.1", asn, [msgs.IP4], []))
            p.ip("addr", "add", f"10.1.{v + 2}.40/16", "dev", "eth0")
            commands.append(("open", f"o{v}", f"10.1.{v + 2}.40", "10.1.0.1", 65009, [msgs.IP4], ["add_path"] if "add paths" in out else []))
        n.start(impl, msgs.as_original(impl, selecting_daemon()))
        s = Speaker(p)
        s.do("together", commands)
        nodes.append(n)
        speakers.append(s)
    rnd = random.Random(seed)
    different, history, shown_nets = {}, {v: [] for v in range(len(SELECTIONS))}, 0
    for r in range(rounds):
        commands = []
        for v in history:
            # The order of messages of different neighbors is important, too.
            steps = [(j, candidate(rnd, v, j).hex()) for j in (rnd.randrange(len(SOURCES)) for _ in range(3))]
            history[v] += steps
            commands.append(("sequence", [("send", f"i{v}x{j}", [m]) for j, m in steps]))
        for x, y in both(speakers, commands):
            check(x == y == [None] * 3, f"notifications {x} {y}")
        tables = [shown(n) for n in nodes]
        exported = both(speakers, [("routes", f"o{v}", [msgs.IP4]) for v in history])
        for v in history:
            x, y = (t[f"s{v}"] for t in tables)
            shown_nets += x.count("Type: BGP")
            x, y = ([x], [y]) if x != y else map(comparable, nodes, exported[v])
            if x != y and v not in different:
                different[v] = (r, x, y)
    for v, (r, x, y) in different.items():
        steps = "\n".join(f"{j} {m}" for j, m in history[v][: 3 * r + 3])
        nodes[0].write(f"different-{v}", f"{SELECTIONS[v]}\n{steps}\n{x}\n{y}\n")
    check(not different, "\n".join(f"table {v} {SELECTIONS[v]} in round {r}:\n{x}\n{y}" for v, (r, x, y) in different.items()))
    check(shown_nets > rounds * len(SELECTIONS), f"{shown_nets} routes")
    return f"{shown_nets} routes"


test_random_selection.weight = 5


# Neighbors whose unicast routes decide about flowspec rules of the others.
RULERS = [(65002, "direct;"), (65003, "direct;"), (65004, "multihop;"), (65001, "direct;")]
RULES = ["0501180b0202", "0401100b02", "0501180b0303", "0301080b"]
UNICAST = ["180b0202", "100b02", "200b020201", "180b0303", "080b"]


def depending_daemon(copts="", hole="route 10.99.2.0/24 unreachable;"):
    conf = """router id 10.1.0.1;
protocol device { scan time 1; }
ipv4 table prefixes { trie; }; flow4 table rules; ipv4 table hops;
protocol static h0 { ipv4 { table hops; }; route 10.99.0.0/16 via 10.1.0.9; }
protocol static h1 { ipv4 { table hops; }; route 10.99.1.0/24 via 10.1.0.8; """ + hole + """ }
protocol static h2 { ipv4 { table hops; }; route 10.99.1.0/25 via 10.1.0.7 { igp_metric = 5; }; }
"""
    for j, (asn, session) in enumerate(RULERS):
        conf += f"""
protocol bgp i{j} {{
  local 10.1.0.1 as 65001; neighbor 10.1.0.{10 + j} as {asn}; {session} passive; error wait time 1, 1; hold time 240;
  ipv4 {{ table prefixes; igp table hops; gateway recursive; /*new allow unresolved next hop;*/ import all; export none; {copts} }};
  flow4 {{ table rules; base table prefixes; validate; import all; export none; {copts} }};
}}
"""
    return conf + """
protocol bgp o {
  local 10.1.0.1 as 65001; neighbor 10.1.0.40 as 65009; passive; error wait time 1, 1; hold time 240;
  ipv4 { table prefixes; igp table hops; import none; export all; };
  flow4 { table rules; import none; export all; };
}
"""


def dependence_step(rnd):
    """Neighbor and its message, or an instance to be switched."""
    if rnd.random() < 0.2:
        return rnd.choice(["h0", "h1", "h2", "reload"]), None
    j = rnd.randrange(len(RULERS))
    fam = rnd.choice([msgs.IP4, msgs.FLOW4])
    nets = "".join(rnd.sample(UNICAST, 2) if fam == msgs.IP4 else rnd.sample(RULES, 2))
    if rnd.random() < 0.3:
        return j, msgs.Message(nets) if fam == msgs.IP4 else msgs.Message(attrs=[msgs.unreach(fam, [nets])])
    path = [] if RULERS[j][0] == 65001 else [RULERS[j][0]]
    path = path + rnd.choice([[], [7], [65002]])
    attrs = [msgs.ORIGIN, (0x40, 2, (f"02{len(path):02x}" + "".join(f"{x:08x}" for x in path)) if path else "")]
    if RULERS[j][0] == 65001:
        attrs.append(msgs.LOCAL_PREF)
        if rnd.random() < 0.5:
            attrs.append((0x80, 9, rnd.choice(["0a01000a", "0a01000b"])))
    if fam == msgs.FLOW4:
        return j, msgs.Message(attrs=[*attrs, msgs.reach(fam, [nets])])
    return j, msgs.Message("", [*attrs, (0x40, 3, rnd.choice(["0a630101", "0a630181", "0a630201", "0a630301"]))], nets)


def test_random_dependences(lab, a, b, copts=("", ""), hole=()):
    """Recursive next hops follow changes of the IGP table, and validation of flowspec
    rules follows unicast routes, in the same way."""
    rounds, seed = (int(os.environ.get(n, d)) for n, d in (("BGP_ROUNDS", 60), ("BGP_SEED", 1)))
    nodes, speakers = [], []
    for name, impl, options in (("n1", a, copts[0]), ("n2", b, copts[1])):
        n, p = lab.node(name), lab.node("p" + name[1:])
        lab.link(n, p, ("10.1.0.1/16", "10.1.1.1/16"), names=("eth0", "eth0"))
        commands = []
        for j, asn in [*((10 + j, asn) for j, (asn, _) in enumerate(RULERS)), (40, 65009)]:
            p.ip("addr", "add", f"10.1.0.{j}/16", "dev", "eth0")
            commands.append(("open", "o" if j == 40 else f"i{j - 10}", f"10.1.0.{j}", "10.1.0.1", asn, [msgs.IP4, msgs.FLOW4], []))
        n.start(impl, depending_daemon(options, *hole))
        s = Speaker(p)
        s.do("together", commands)
        nodes.append(n)
        speakers.append(s)
    rnd, history, off, rules = random.Random(seed), [], set(), 0
    for r in range(rounds):
        for _ in range(rnd.randint(1, 3)):
            who, m = dependence_step(rnd)
            history.append(f"{who} {m.hex() if m else 'switched'}")
            if m:
                x, y = both(speakers, [("send", f"i{who}", [m.hex()])])[0]
                check(x == y is None, f"notifications {x} {y} after {m.hex()}")
            elif who == "reload":
                nodes[0].cli("reload in all")
            else:
                off ^= {who}
                for n in nodes:
                    n.cli(("disable " if who in off else "enable ") + who)
                    # Next hops are resolved by an event. It is done before later commands.
                    n.session(["show status"] * 3)
        state = []

        def same():
            state[:] = [shown(n) for n in nodes]
            return state[0] == state[1]

        try:
            lab.wait(same, 6, "the same routes")
            exported = both(speakers, [("routes", "o", [msgs.IP4, msgs.FLOW4])])[0]
            check(exported[0] == exported[1], f"exported\n{exported[0]}\n{exported[1]}")
        except Failure as e:
            nodes[0].write("different", "\n".join([*history, *map(str, state)]))
            raise Failure(f"round {r}, {e}:\n{state[0]}\n{state[1]}") from None
        rules += state[0]["rules"].count("Type: BGP")
    check(rules > rounds, f"{rules} rules")
    return f"{len(history)} changes, {rules} rules"


test_random_dependences.weight = 5


def test_import_table(lab, a, b):
    """Routes received through import tables follow the changes too, also after they
    were loaded from these tables again. In the original they do not, so this one has no
    import table.

    There is no unreachable IGP route: routes depending on it keep its metric when it
    disappears, but not when they are received again. That would be another difference,
    as repeated routes stop at the import table."""
    return test_random_dependences(lab, a, b, ("import table;", "import table;" if b == "new" else ""), ("",))


test_import_table.weight = 5
test_import_table.new_only = True


ATTR = "BGP.next_hop: "


def test_extended_next_hop(lab, a, b):
    """IPv4 routes with IPv6 next hops, RFC 8950, on a session with global addresses and
    on another one with link-local ones."""
    conf = """
router id {i}.{i}.{i}.{i};
protocol device {{ scan time 1; }}
protocol static s4 {{ ipv4; route 10.{i}.0.0/16 blackhole; }}
template bgp t {{
  hold time 9; connect delay time 1; connect retry time 2; error wait time 1, 2;
  ipv4 {{ extended next hop; import all; export where source = RTS_STATIC; next hop self; }};
}}
protocol bgp global from t {{ local 2001:db8::{i} as 65001; neighbor 2001:db8::{j} as 65001; direct; }}
protocol bgp link from t {{ local fe80::{i} as 65001; neighbor fe80::{j}%'{iface}' as 65001; direct; }}
"""
    n1, n2 = lab.node("n1"), lab.node("n2")
    ifaces = lab.link(n1, n2, ("2001:db8::1/64", "2001:db8::2/64"), ("fe80::1/64", "fe80::2/64"))
    for i, (n, impl) in enumerate(((n1, a), (n2, b)), 1):
        n.start(impl, conf.format(i=i, j=3 - i, iface=ifaces[i - 1]))
    for n, j in ((n1, 2), (n2, 1)):
        for p, hop, via in (("global", f"2001:db8::{j}", f"2001:db8::{j}"), ("link", f"fe80::{j}", f"fe80::{j}")):
            lab.wait_up(n, p, "Established")
            lab.wait(lambda: f"10.{j}.0.0/16" in n.routes(f"protocol {p}"), 10, f"route of {p} on {n.name}")
            text = "\n".join(n.routes(f"protocol {p} all")[f"10.{j}.0.0/16"])
            check(f"via {via} on " in text and hop in text.split(ATTR)[1].split("\n")[0], text)


def test_labelled_unicast(lab, a, b):
    """Labels allocated for routes are sent with them and used for next hops."""
    conf = """
router id {i}.{i}.{i}.{i};
mpls domain md; mpls table mtab;
protocol device {{ scan time 1; }}
protocol static s4 {{ ipv4; mpls {{ table mtab; label policy prefix; }}; route 10.{i}.0.0/16 via 192.0.2.9; route 10.1{i}.0.0/16 via 192.0.2.9; }}
protocol bgp b1 {{
  local 192.0.2.{i} as 6500{i}; neighbor 192.0.2.{j} as 6500{j};
  hold time 9; connect delay time 1; connect retry time 2; error wait time 1, 2;
  ipv4 mpls {{ import all; export where source = RTS_STATIC; next hop self; }};
  mpls {{ table mtab; label policy prefix; }};
}}
"""
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, ("192.0.2.1/24", "192.0.2.2/24"))
    for i, (n, impl) in enumerate(((n1, a), (n2, b)), 1):
        n.start(impl, conf.format(i=i, j=3 - i))
    label = lambda n, args, net, what: re.search(what + r"(\d+)", "\n".join(n.routes(args)[net]))[1]
    for n, other, j in ((n1, n2, 2), (n2, n1, 1)):
        lab.wait_up(n, "b1", "Established")
        for net in (f"10.{j}.0.0/16", f"10.1{j}.0.0/16"):
            lab.wait(lambda: net in n.routes("protocol b1"), 10, f"{net} on {n.name}")
            # The label is that which the neighbor has for the network.
            theirs = label(other, "protocol s4 all", net, "mpls_label: ")
            check(label(n, "protocol b1 all", net, f"via 192.0.2.{j} on .* mpls ") == theirs, f"{net} without the label {theirs}")
            check(label(n, "protocol b1 all", net, "mpls_label_stack: ") == theirs, f"{net} without the label {theirs}")


def test_evpn_prefix(lab, a, b):
    """EVPN routes of type 5 are networks in the new implementation. The original keeps
    them as octets."""
    conf = """
router id {i}.{i}.{i}.{i};
evpn table etab;
protocol device {{ scan time 1; }}
{static}
protocol bgp b1 {{
  local 192.0.2.{i} as 65001; neighbor 192.0.2.{j} as 65001; direct;
  hold time 9; connect delay time 1; connect retry time 2; error wait time 1, 2;
  evpn {{ import all; export all; next hop keep; }};
}}
"""
    static = """protocol static s {
  evpn { import filter { evpn_gateway = 10.0.0.9; bgp_ext_community.add((rt, 65001, 7)); accept; }; };
  route evpn prefix 65001:1 5 10.5.0.0/16 via 192.0.2.9 mpls 100;
  route evpn prefix 65001:1 5 2001:db8:5::/48 via 192.0.2.9 mpls 200;
}"""
    n1, n2 = lab.node("n1"), lab.node("n2")
    lab.link(n1, n2, ("192.0.2.1/24", "192.0.2.2/24"))
    n1.start(a, conf.format(i=1, j=2, static=static))
    n2.start(b, conf.format(i=2, j=1, static=""))
    lab.wait_up(n2, "b1", "Established")
    lab.wait(lambda: n2.show("show route count table etab").startswith("2 of 2"), 10, "routes")
    text = n2.show("show route all table etab")
    check(text.count("(rt, 65001, 7)") == 2, text)
    if b == "new":
        for x in ("evpn prefix 65001:1 5 10.5.0.0/16", "evpn prefix 65001:1 5 2001:db8:5::/48", "evpn_gateway: 10.0.0.9", "mpls_label_stack: 100"):
            check(x in text, f"{x} not in:\n{text}")
    else:
        value = "0000fde900000001" + "00" * 10 + "00000005" + "10" + "0a050000" + "0a000009" + "000064"
        check("evpn type 5" in text and value in re.sub(r"[:\s]", "", text), f"{value} not in:\n{text}")
    # The original compares all octets, but labels and gateways are not repeated in
    # withdrawals.
    if b == "new":
        n1.cli("disable s")
        lab.wait(lambda: "evpn" not in n2.show("show route table etab"), 10, "withdraw")


def test_full_messages(lab, a, b):
    """Attributes may take the whole message except for one network. The original does not send
    routes with more than 3072 octets of them."""
    n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False)
    # The header and lengths take 23 octets, other attributes 27, the head of this one 4 and the network 4.
    most = (4096 - 23 - 27 - 4 - 4) // 4
    counts = {"10.50.1.0/24": 700, "10.50.2.0/24": 800, "10.50.3.0/24": most, "10.50.4.0/24": most + 1}
    add = lambda count: " ".join(f"bgp_community.add((65000, {i}));" for i in range(count))
    routes = "".join(f"route {n} blackhole {{ {add(count)} }};\n" for n, count in counts.items())
    n1.start(a, c1 + f"protocol static long {{ ipv4; {routes} }}\n")
    n2.start(b, c2)
    for n in (n1, n2):
        lab.wait_up(n, "b1", "Established")
    bgp.exchange(lab, n1, n2)
    received = {n: "\n".join(r).count("(65000,") for n, r in n2.routes("protocol b1 all").items() if n in counts}
    check(received == {n: count for n, count in counts.items() if count <= most}, str(received))
    lab.wait(lambda: "b1: - withdrawing 10.50.4.0/24" in n1.log() or "10.50.4.0/24 does not fit" in n1.log(), 5, "message about the last route")


def test_advertisement_interval(lab, a, b):
    """Changes are collected during the interval and only the last state is sent."""
    n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False)
    c1 = c1.replace("ipv4 { import all;", "ipv4 { advertisement interval 4; import all;")
    n1.start(a, c1)
    n2.start(b, c2)
    for n in (n1, n2):
        lab.wait_up(n, "b1", "Established")
    bgp.exchange(lab, n1, n2)
    updates = lambda: int(re.search(r"Import updates:\s+(\d+)", n2.show("show protocols all b1"))[1])
    before, start = updates(), time.monotonic()
    # Not by the export filter, a repeated feed does not wait.
    for i in range(1, 21):
        n1.reconfigure(c1.replace("(65000,65001)", f"(65000,{i})"))
    lab.wait(lambda: "(65000,20)" in "\n".join(n2.routes("protocol b1 all")["10.11.0.0/16"]), 15, "the last state")
    # Rounds are 3 seconds apart at least.
    rounds = (time.monotonic() - start) // 3 + 1
    check(0 < updates() - before <= rounds, f"{updates() - before} updates in {rounds} rounds")
    # Withdrawals do not wait.
    n1.cli("disable s4")
    lab.wait(lambda: "10.1.0.0/16" not in n2.routes("protocol b1"), 2, "withdraw")


def test_damping_and_refresh(lab, a, b):
    """Routes announced again after requests, or loaded from an import table, are not
    flaps, and suppressed routes stay suppressed."""
    n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False)
    damp = "import table; import damping { half life 6; reuse 750; suppress 1500; max suppress time 60; withdraw penalty 1000; change penalty 500; };"
    n1.start(a, c1.replace("ipv4 { import all;", "ipv4 { import all; " + damp))
    n2.start(b, c2 + "protocol static flappy { ipv4; route 10.77.0.0/16 blackhole; }\n")
    for n in (n1, n2):
        lab.wait_up(n, "b1", "Established")
    lab.wait(lambda: "10.77.0.0/16" in n1.routes(), 10, "the flapping route")
    for _ in range(5):
        n1.cli("reload in b1")
        n2.cli("reload out b1")
    bgp.exchange(lab, n1, n2)
    check(not n1.routes("damped"), "routes were suppressed without flaps")
    for _ in range(2):
        n2.cli("disable flappy")
        lab.wait(lambda: "10.77.0.0/16" not in n1.routes("all") and "10.77.0.0/16" not in n1.routes("damped"), 5, "withdraw")
        n2.cli("enable flappy")
        lab.wait(lambda: "10.77.0.0/16" in n1.routes() or "10.77.0.0/16" in n1.routes("damped"), 5, "return")
    check("10.77.0.0/16" not in n1.routes(), "not suppressed")
    for cmd, n in (("reload in b1", n1), ("reload out b1", n2)):
        n.cli(cmd)
        lab.wait(lambda: "10.2.0.0/16" in n1.routes("protocol b1"), 5, "stable routes")
        check("10.77.0.0/16" not in n1.routes(), f"released by `{cmd}`")
        check("10.77.0.0/16" in "\n".join(n1.routes("import table b1.ipv4")), "not in the import table")
    lab.wait(lambda: "10.77.0.0/16" in n1.routes(), 30, "reuse of the route")


for t in (test_evpn_prefix, test_full_messages, test_advertisement_interval, test_damping_and_refresh):
    t.new_only = True
