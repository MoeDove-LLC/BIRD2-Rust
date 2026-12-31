"""Random networks with several areas and random changes of them. The same network runs
twice, once with the original and once with this implementation on all routers, and
both have to come to the same routes and LSAs after each change. The original calculates
everything again after a change, so this verifies also what is remembered here.

The seed is in BIRD_SEED, the number of changes in BIRD_PROGRAMS."""

import difflib
import os
import random
import re
import time

from netlab import Failure, check, sh
from scenarios import rounds
from scenarios._ospf_original import as_original
from scenarios.ospf_networks import PROTOS, command, configure, normalize, outputs, protocols, sort_runs

HEAD = """
router id 10.255.0.{i};
ipv4 table t4;
protocol device {{ scan time 1; }}
protocol kernel {{ ipv4 {{ export all; }}; }}
protocol kernel {{ ipv6 {{ export all; }}; }}
debug protocols {{ states, interfaces }};
"""
FAST = "hello 1; dead 12; wait 2; retransmit 2;"
COMMANDS = ("show ospf {}", "show ospf topology {}", "show ospf state {}", "show route protocol {} all table all")
KINDS = ("", "", "stub;", "nssa;")


class Model:
    """Topology and options of all routers."""

    # This implementation has options for what the original does, except for three things. Of more
    # translators, just one originates equal LSAs (RFC 3101 3.2). External LSAs with a forwarding
    # address in a stub area or an NSSA are neither originated nor used by border routers (2.5).
    # And a border router without a backbone takes part in the election of translators (3.1),
    # which may be the reason of a difference in `NSSA translation`.
    is_original = True

    def __init__(self, rnd):
        self.rnd = rnd
        self.count = rnd.randrange(4, 8)
        self.routers = range(1, self.count + 1)
        # A change of this restarts the protocol.
        self.rfc1583 = rnd.choice(("", "rfc1583compat yes;"))
        self.has_merging = rnd.random() < 0.5
        self.areas = [0] + rnd.sample([1, 2, 3], rnd.randrange(1, 4))
        self.kinds = {a: rnd.choice(KINDS) if a else "" for a in self.areas}
        # Members of links by their numbers, more than two or none of them on a LAN
        self.links = {}
        for n in range(1, rnd.randrange(self.count, self.count + 5)):
            area = rnd.choice(self.areas + [0, 0])
            if n < self.count:
                members = [n + 1, rnd.randrange(1, n + 1)]
            else:
                members = rnd.sample(self.routers, 2)
            is_lan = rnd.random() < 0.5
            if is_lan:
                rest = [r for r in self.routers if r not in members]
                members += rnd.sample(rest, rnd.randrange(min(3, len(rest)) + 1))
            self.links[n] = (area, is_lan, members)
        # Links with virtual links between their first two members. When packets of OSPFv3 come
        # by an interface of the backbone, they are taken for those of a direct neighbor.
        in_backbone = {r for a, _, members in self.links.values() if a == 0 for r in members}
        good = lambda a, is_lan, m: a and is_lan and not self.kinds[a] and not in_backbone.issuperset(m[:2])
        self.vlinks = {n for n, link in self.links.items() if good(*link) and rnd.random() < 0.8}
        self.up = {(n, r): True for n, (_, _, m) in self.links.items() for r in m}
        self.cost = {k: rnd.randrange(1, 5) for k in self.up}
        self.dummies = {n: (rnd.choice(self.areas), rnd.choice(self.routers)) for n in range(21, 26)}
        self.dummy_cost = {n: rnd.randrange(1, 5) for n in self.dummies}
        self.options = {r: self.new_options(r) for r in self.routers}
        self.area_options = {(r, a): self.new_area_options(a) for r in self.routers for a in self.areas}
        self.exports = {r: self.new_exports(r) for r in self.routers}
        # Interfaces of links which are not in the configuration
        self.hidden = set()

    def new_options(self, r):
        rnd = self.rnd
        ecmp = rnd.choice(("ecmp no;", "ecmp no;", "ecmp yes;", "ecmp yes limit 2;"))
        merge = rnd.choice(("", "merge external yes;")) if self.has_merging else ""
        maybe = lambda text: text if rnd.random() < 0.25 else ""
        return f"{ecmp} {merge} {maybe('stub router yes;')} {maybe('graceful restart yes;')}"

    def new_area_options(self, area):
        rnd = self.rnd
        maybe = lambda p, text: text if rnd.random() < p else ""
        text = maybe(0.4, f"networks {{ <{area}>{maybe(0.3, ' hidden')}; }};")
        text += maybe(0.3, f"networks {{ <{area}.{rnd.randrange(20, 27)}>{maybe(0.3, ' hidden')}; }};")
        text += maybe(0.2, f"stubnet <{area}.40> {{ {rnd.choice(('hidden', 'cost 7', 'summary'))}; }};")
        if area and self.kinds[area]:
            text += rnd.choice(("", "summary;", "summary off;")) + maybe(0.5, f"default cost {rnd.randrange(1, 9)};")
        if self.kinds[area] == "nssa;":
            text += "translator stability 2;" + maybe(0.4, "default nssa; summary;") + maybe(0.2, "translator;")
            text += maybe(0.5, f"external {{ <x{area}>{rnd.choice(('', ' hidden', ' tag 77'))}; }};")
        return text

    def new_exports(self, r):
        rnd = self.rnd
        if rnd.random() < 0.4:
            return ""
        nets = {f"<x{rnd.randrange(1, 6)}{rnd.choice(('', 'a'))}>" for _ in range(rnd.randrange(1, 5))}
        text = ""
        for n in sorted(nets):
            via = "blackhole"
            if rnd.random() < 0.6:
                links = [x for x in self.links.items() if r in x[1][2]]
                if self.is_original and len({area for _, (area, _, _) in links}) > 1:
                    links = [x for x in links if not self.kinds[x[1][0]]] or links
                link, (area, _, _) = rnd.choice(links)
                # When a merged route has the address of the router itself among next hops, the
                # original removes all of them.
                gw = rnd.choice((98, 99, 99, rnd.randrange(1, 8))[: 3 if self.has_merging else 4])
                via = f"via <{area}.{link}.{gw}>"
                if via.endswith(f".{r}>"):
                    via = "blackhole"
            attrs = rnd.choice(("", "ospf_metric1 = 3;", "ospf_metric1 = 4;", "ospf_metric2 = 5;", "ospf_metric2 = 5; ospf_metric1 = 1;"))
            attrs += rnd.choice(("", "", "ospf_tag = 5;"))
            text += f"route {n} {via} {{ {attrs} }};\n"
        return text

    def config(self, i):
        areas = ""
        for a in self.areas:
            ifaces, vlinks = "", ""
            for n, (area, is_lan, members) in self.links.items():
                if area != a or i not in members or (n, i) in self.hidden:
                    continue
                kind = f"type broadcast; priority {int(i == members[0])};" if is_lan else "type ptp;"
                ifaces += f'interface "l{n}" {{ {kind} cost {self.cost[n, i]}; {self.weight_of(n)} {FAST} }};\n'
                if n in self.vlinks and i in members[:2]:
                    vlinks += f"virtual link 10.255.0.{members[members[0] == i]} {{ {FAST} }};\n"
            for n, (area, r) in self.dummies.items():
                if area == a and r == i:
                    ifaces += f'interface "d{n}" {{ stub; cost {self.dummy_cost[n]}; }};\n'
            options = self.area_options[i, a]
            if self.is_original and any("translator;" in self.area_options[j, a] for j in range(1, i)):
                options = options.replace("translator;", "")
            if ifaces:
                areas += f"area {a} {{ {self.kinds[a]} {options}\n{ifaces}{vlinks} }};\n"
        # Two virtual links to the same router
        lines, seen = [], set()
        for line in areas.splitlines():
            if not line.startswith("virtual") or line not in seen:
                lines.append(line)
            seen.add(line)
        areas = "\n".join(lines) + "\n"
        is_stub = areas.count("area ") == 1 and "stub;" in areas.split("\n")[0]
        exports = "" if is_stub else self.exports[i]
        text = protocols(areas, exports, self.options[i], v2_options=self.rfc1583)
        if "area 0 {" not in areas and "\narea" not in areas:
            text = re.sub(r"virtual link [^{]*\{[^}]*\};", "", text)
        return HEAD.format(i=i) + text

    def weight_of(self, link):
        return ""

    def step(self):
        """Change a rendered configuration or a link, even on hidden interfaces."""
        before = self.up.copy(), [self.config(i) for i in self.routers]
        changes = [self.change() for _ in range(self.rnd.randrange(1, 4))]
        if before == (self.up, [self.config(i) for i in self.routers]):
            # Changing a hidden area or choosing an old cost can be a no-op.
            key = self.rnd.choice(sorted(self.up))
            self.up[key] = not self.up[key]
            changes.append(f"up {key} {self.up[key]}")
        return "; ".join(changes)

    def change(self):
        """Returns a description of the change."""
        rnd = self.rnd
        r = rnd.choice(self.routers)
        kind = rnd.randrange(10)
        if kind < 4:
            key = rnd.choice(sorted(self.cost))
            self.cost[key] = rnd.randrange(1, 5)
            return f"cost {key} {self.cost[key]}"
        if kind < 6:
            key = rnd.choice(sorted(self.up))
            self.up[key] = not self.up[key]
            return f"up {key} {self.up[key]}"
        if kind == 6:
            self.exports[r] = self.new_exports(r)
            return f"exports {r}"
        if kind == 7:
            key = rnd.choice(sorted(self.area_options))
            self.area_options[key] = self.new_area_options(key[1])
            return f"area {key}"
        if kind == 8:
            n = rnd.choice(sorted(self.dummies))
            self.dummy_cost[n] = rnd.randrange(1, 5)
            return f"dummy {n}"
        self.options[r] = self.new_options(r)
        return f"options {r}"


class ModelOfAreas(Model):
    """Areas of routers come and go, too, and their kinds change. There are also options which the
    original does not have."""

    is_original = False

    def new_options(self, r):
        maybe = lambda text: text if self.rnd.random() < 0.3 else ""
        return super().new_options(r) + maybe("spf delay yes;") + maybe("router information yes;")

    def weight_of(self, link):
        # Next hops of the original are wrong with them.
        return f"ecmp weight {1 + link % 3};"

    def change(self):
        rnd = self.rnd
        kind = rnd.randrange(10)
        if kind < 5:
            key = rnd.choice(sorted(self.up))
            self.hidden ^= {key}
            has_iface = any(key[1] in m and (n, key[1]) not in self.hidden for n, (_, _, m) in self.links.items())
            if not has_iface:
                self.hidden ^= {key}
            return f"hidden {key} {key in self.hidden}"
        if kind < 7 and len(self.areas) > 1:
            in_vlinks = {self.links[n][0] for n in self.vlinks}
            area = rnd.choice(self.areas[1:])
            if area not in in_vlinks:
                self.kinds[area] = rnd.choice(KINDS[1:])
                for r in self.routers:
                    self.area_options[r, area] = self.new_area_options(area)
            return f"kind {area} {self.kinds[area]}"
        return super().change()


class Side:
    """All routers with one implementation."""

    def __init__(self, lab, model, impl, name):
        self.lab, self.model, self.impl = lab, model, impl
        self.nodes = {i: lab.node(f"{name}{i}") for i in model.routers}
        self.switch = lab.node(f"{name}-sw")
        self.up, self.configs = {}, {}
        for link, (area, is_lan, members) in model.links.items():
            name = f"l{link}"
            if is_lan:
                self.switch.ip("link", "add", f"br{link}", "type", "bridge")
                self.switch.ip("link", "set", f"br{link}", "up")
                for i in members:
                    port = f"p{link}-{i}"
                    peer = ("peer", "name", port, "netns", self.switch.ns)
                    sh("ip", "link", "add", name, "netns", self.nodes[i].ns, "type", "veth", *peer)
                    self.switch.ip("link", "set", port, "master", f"br{link}")
                    self.switch.ip("link", "set", port, "up")
            else:
                a, b = (self.nodes[i].ns for i in members)
                sh("ip", "link", "add", name, "netns", a, "type", "veth", "peer", "name", name, "netns", b)
            for i in members:
                self.prepare(i, name, area, link)
                self.add_neighbors(i, link)
        for n, (area, i) in model.dummies.items():
            self.nodes[i].ip("link", "add", f"d{n}", "type", "dummy")
            self.prepare(i, f"d{n}", area, n, host=n % 5 == 0)

    def prepare(self, i, name, area, link, host=False):
        n = self.nodes[i]
        n.ip("link", "set", name, "address", f"02:00:00:00:{link:02x}:{i:02x}", "addrgenmode", "none")
        n.ip("addr", "add", f"10.{area}.{link}.{i}/{32 if host else 24}", "dev", name)
        self.add_ip6(i, name, area, link, host)
        n.ip("link", "set", name, "up")

    def add_ip6(self, i, name, area, link, host=False):
        n = self.nodes[i]
        n.ip("addr", "add", f"2001:db8:{area}:{link}::{i}/{128 if host else 64}", "dev", name, "nodad")
        n.ip("addr", "add", f"fe80::{link}:{i}/64", "dev", name, "nodad")

    def add_neighbors(self, i, link):
        """The ARP cache of the kernel is shared by all namespaces and may be full when many
        tests run. That does not concern permanent entries."""
        area, _, members = self.model.links[link]
        lines = [f"neigh replace 224.0.0.{n} lladdr 01:00:5e:00:00:0{n} dev l{link} nud permanent" for n in (5, 6)]
        for j in members:
            if j != i:
                mac = f"02:00:00:00:{link:02x}:{j:02x}"
                lines.append(f"neigh replace 10.{area}.{link}.{j} lladdr {mac} dev l{link} nud permanent")
        self.nodes[i].ip("-batch", self.nodes[i].write("neighbors", "\n".join(lines) + "\n"))

    def apply(self):
        """Make the network as in the model."""
        for (link, i), up in self.model.up.items():
            if self.up.get((link, i), True) != up:
                self.up[link, i] = up
                self.nodes[i].ip("link", "set", f"l{link}", "up" if up else "down")
                if up:
                    # They were removed by the kernel.
                    self.add_ip6(i, f"l{link}", self.model.links[link][0], link)
                    self.add_neighbors(i, link)
        for i, n in self.nodes.items():
            config = self.model.config(i)
            if self.impl == "new" and self.model.is_original:
                config = as_original(config)
            old, self.configs[i] = self.configs.get(i), config
            if old is None:
                n.start(self.impl, config)
            elif old != config:
                configure(n, config)

    def help_original(self):
        """It finds usable next hops of exported routes only when its interfaces are known
        already, and forgets requests for a calculation which come during another one."""
        for n in self.nodes.values():
            command(n, 'reload "o*"')

    def view(self):
        lines = {}
        commands = {c.format(p): p for p in PROTOS for c in COMMANDS}
        for i, n in self.nodes.items():
            for c, reply in outputs(n, commands):
                p = commands[c]
                text = normalize(reply, p)
                # Whether the kernel has accepted the route
                text = re.sub(r"(\[o\w+\]) [*!]", r"\1", text)
                lines[i, p, c] = text
        return lines


def canonical_routes(text):
    """Compare all paths within each route, ignoring display order and default weight."""
    text = re.sub(r"^(\t(?:via|dev) .*) weight 1$", r"\1", text, flags=re.M)
    return sort_runs(text, r"\t(?:via|dev) ")


def differences(ref, new):
    check(ref.keys() == new.keys() and ref, "empty or mismatched OSPF views")
    out = []
    for key in ref:
        r, n = ref[key], new[key]
        command = key if isinstance(key, str) else key[2].format(key[1])
        if command.startswith("show route"):
            r, n = canonical_routes(r), canonical_routes(n)
        if r != n:
            diff = difflib.unified_diff(r.splitlines(), n.splitlines(), "original", "new", lineterm="", n=5)
            label = command if isinstance(key, str) else f"r{key[0]}: {command}"
            out.append(label + "\n" + "\n".join(diff))
    return out


def keep(directory, sides):
    """Write configurations and states of all routers for an investigation."""
    for s in sides:
        for i, n in s.nodes.items():
            with open(os.path.join(directory, n.name), "w") as f:
                f.write(s.configs[i])
                for p in PROTOS:
                    for c in COMMANDS + ("show ospf lsadb {}", "show ospf interface {}", "show ospf neighbors {}"):
                        f.write(f"\n### {c.format(p)}\n{n.show(c.format(p))}\n")


def original_first(a, b):
    return sorted((a, b), key=["ref", "new"].index)


def seed_for(a, b):
    """Another one for every pair of implementations"""
    return int(os.environ.get("BIRD_SEED", 1 + (a == "ref") + 2 * (a == b)))


def restart_ospf(nodes):
    for node in nodes:
        command(node, 'disable "o*"')
    time.sleep(1)
    for node in nodes:
        command(node, 'enable "o*"')


def compare_networks(lab, a, b, model_type):
    steps = rounds("BIRD_PROGRAMS", 6)
    seed = seed_for(a, b)
    model = model_type(random.Random(seed))
    compare = differences if model.is_original else differences_of_history
    sides = [Side(lab, model, impl, "xy"[i]) for i, impl in enumerate(original_first(a, b))]
    history = []
    for step in range(steps + 1):
        if step:
            history.append(model.step())
        for s in sides:
            s.apply()
        if not model.is_original:
            time.sleep(1)
            restart_ospf(sides[1].nodes.values())
        time.sleep(4)
        end, reloaded = time.monotonic() + 70, 0
        while True:
            if model.is_original and time.monotonic() - reloaded > 10:
                sides[0].help_original()
                reloaded = time.monotonic()
            found = compare(*(s.view() for s in sides))
            if not found:
                break
            if time.monotonic() > end:
                text = "\n".join(found[:12])
                if directory := os.environ.get("BIRD_KEEP"):
                    keep(directory, sides)
                raise Failure(f"seed {seed}, step {step}, changes: {history}\n{text}")
            time.sleep(0.5)
    return f"seed {seed}"


def test_networks(lab, a, b):
    return compare_networks(lab, a, b, Model)


test_networks.weight = 5
test_networks.differential = True


def test_history(lab, a):
    """Changes of configuration lead to the same state as a new start with the last one. All
    routers of the second network are restarted after each change."""
    return compare_networks(lab, a, a, ModelOfAreas)


test_history.weight = 5
test_history.new_only = True


def differences_of_history(old, new):
    # Interfaces and their networks are in the order of creation. External LSAs stay in a part of
    # the backbone which has lost the connection to their router.
    in_order = lambda text: sort_runs(re.sub(r"\n\t\texternal .*", "", text), r"\t\t(stubnet|address|network) ")
    old, new = ({key: in_order(text) for key, text in v.items()} for v in (old, new))
    return differences(old, new)


MANY = 6000


def churn_networks():
    return {
        "o4": [f"100.{64 + n // 256}.{n % 256}.0/24" for n in range(MANY)],
        "o6": ["3fff::/32"] + [f"3fff:{n:x}::/32" for n in range(1, MANY)],
    }


def churn_config(i, rnd=None):
    """Routers 1 - 2 - 3 with an NSSA and the backbone. The first one exports many routes, and the
    second one, whose options are random, translates them."""
    text = f"router id 10.255.0.{i}; protocol device {{ scan time 1; }}\n"
    inputs = churn_networks() if i == 1 else {"o4": (), "o6": ()}
    for proto, nets in inputs.items():
        routes = " ".join(f"route {net} blackhole;" for net in nets)
        text += f"protocol static s{proto[1]} {{ ipv{proto[1]}; {routes} }}\n"
    choose = lambda *list: rnd.choice(list) if rnd else ""
    preference = choose("", "preference 140;", "preference 160;")
    area1 = f"nssa; {choose('', 'external { 100.64.0.0/12; 3fff::/20; };', 'default nssa; summary;', 'networks { 192.0.2.0/24; };')}"
    for name, family, channel in (("o4", "v2", "ipv4"), ("o6", "v3", "ipv6")):
        if family == "v3":
            area1 = re.sub(r"(networks|external) \{[^}]*\};", lambda m: m[0] if "3fff" in m[0] else "", area1).replace("100.64.0.0/12;", "")
        else:
            area = area1.replace("3fff::/20;", "")
        areas = {1: "to-n2", 2: "to-n1", 3: ""}[i], {1: "", 2: "to-n3", 3: "to-n2"}[i]
        text += f"protocol ospf {family} {name} {{ {channel} {{ import all; export where source = RTS_STATIC; {preference} }}; "
        for n, iface in zip((1, 0), areas):
            options = (area if family == "v2" else area1) if n else ""
            text += f'area {n} {{ {options} interface "{iface}" {{ type ptp; {FAST} }}; }};' if iface else ""
        text += "}\n"
    return text


def test_churn(lab, a, b):
    """Commands come while thousands of changes are being announced. At the end, routes are the
    same as those after a new start."""
    steps = rounds("BIRD_PROGRAMS", 40)
    rnd = random.Random(seed_for(a, b))
    nodes = [lab.node(f"n{i}") for i in (1, 2, 3)]
    lab.link(nodes[0], nodes[1], ("192.0.2.1/30", "192.0.2.2/30"), ("2001:db8:12::1/64", "2001:db8:12::2/64"))
    lab.link(nodes[1], nodes[2], ("192.0.2.5/30", "192.0.2.6/30"), ("2001:db8:23::1/64", "2001:db8:23::2/64"))
    # The original forgets routes exported to an NSSA before its interfaces are up.
    for i, (n, impl) in enumerate(zip(nodes, (a, a, b)), 1):
        n.start(impl, churn_config(i))
    expected = {p: set(nets) for p, nets in churn_networks().items()}

    def has_all():
        for n in nodes[1:]:
            for p, nets in expected.items():
                missing = nets.difference(n.routes(f"protocol {p}"))
                if missing:
                    raise Failure(f"{n.name} {p} missing {len(missing)} routes, including {min(missing)}")
        return True

    lab.wait(has_all, 120, "all routes")
    middle = nodes[1]
    for _ in range(steps):
        kind, proto = rnd.randrange(8), rnd.choice(("o4", "o6"))
        if kind < 2:
            command(nodes[0], f"{rnd.choice(('disable', 'enable'))} s{proto[1]}")
        elif kind < 4:
            configure(middle, churn_config(2, rnd), may_queue=True)
        elif kind == 4:
            command(middle, f"disable {proto}")
            time.sleep(rnd.random() / 5)
            command(middle, f"enable {proto}")
        elif kind == 5:
            command(nodes[rnd.randrange(3)], f"reload {rnd.choice(('', 'in ', 'out '))}{proto}")
        else:
            command(middle, rnd.choice(("show ospf state {}", "show ospf lsadb {}", "show ospf topology all {}")).format(proto))
        time.sleep(rnd.choice((0, 0.01, 0.1, 1, 3)))
    command(nodes[0], 'enable "s*"')
    configure(middle, churn_config(2), may_queue=True)
    lab.wait(has_all, 120, "all routes after the churn")
    time.sleep(3)

    def state():
        result = {}
        for i, n in enumerate(nodes, 1):
            cmds = ["show ospf state {}"]
            if i > 1:
                cmds.append("show route protocol {} all")
            queries = {cmd.format(p): p for cmd in cmds for p in expected}
            for cmd, text in outputs(n, queries):
                p = queries[cmd]
                result[i, p, cmd] = normalize(text, "o2" if p == "o4" else "o3")
        return result

    old = state()
    restart_ospf(nodes)
    lab.wait(has_all, 120, "all routes after a restart")
    end = time.monotonic() + 60
    while found := differences(old, state()):
        if time.monotonic() > end:
            raise Failure("\n".join(found[0].splitlines()[:80]))
        time.sleep(0.5)


test_churn.weight = 5
test_churn.new_only = True
