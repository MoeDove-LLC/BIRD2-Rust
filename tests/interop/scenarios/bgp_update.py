"""UPDATE messages of BGP: attributes, networks, next hops, selection of routes."""

import json
import os
import random
import re
import socket
import subprocess
import sys

from netlab import check
from scenarios import _bgp_messages as msgs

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
    original forgets it when a wrong one was received."""
    text = node.show("show route all table all").replace("\tBGP.local_pref: 100\n", "")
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
        n.start(impl, daemon())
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
