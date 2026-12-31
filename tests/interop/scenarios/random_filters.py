"""Random programs and expressions of the filter language: both implementations have to
print the same. The seed is in BIRD_SEED, their number in BIRD_PROGRAMS."""

import re
from concurrent.futures import ThreadPoolExecutor

from netlab import check
from scenarios.random_config import programs

TYPES = {"int": "int", "bool": "bool", "string": "string", "pair": "pair", "ip": "ip", "path": "bgppath",
         "clist": "clist", "eclist": "eclist", "lclist": "lclist", "lc": "lc", "ec": "ec", "net": "prefix",
         "numbers": "int set", "pairs": "pair set", "nets": "prefix set", "mask": "bgpmask"}
NAMES = "a b x y z n".split()
LABELS = {"int": ["1", "2..3", "4", "7..200"], "pair": ["(1,2)", "(2..5,*)"], "ip": ["10.0.0.0..10.0.0.5", "::1 "]}
MATCHES = [("int", "numbers"), ("pair", "pairs"), ("net", "nets"), ("ip", "net"), ("path", "mask"), ("path", "numbers"),
           ("clist", "pairs"), ("string", "string"), ("int", "path"), ("pair", "clist"), ("lc", "lclist"), ("ec", "eclist")]
ITEMS = {"path": "int", "clist": "pair", "eclist": "ec", "lclist": "lc"}


class Program:
    """Functions which call the previous ones, with nested blocks and variables."""

    def __init__(self, rnd):
        self.rnd, self.functions = rnd, []

    def text(self):
        rnd, functions = self.rnd, []
        for i in range(rnd.randrange(1, 4)):
            args = [rnd.choice(list(TYPES)) for _ in range(rnd.randrange(4))]
            names = rnd.sample(NAMES, len(args))
            self.result, self.budget = rnd.choice(list(TYPES)), 50
            scopes = [dict(zip(names, args))]
            body = f"{self.commands(scopes, 3)} {self.commands(scopes, 2)} return {self.value(scopes, self.result, 1)};"
            declared = "; ".join(f"{TYPES[t]} {n}" for t, n in zip(args, names))
            functions.append(f"function f{i}({declared}) -> {TYPES[self.result]} {{ {body} }}")
            self.functions.append((f"f{i}", args, self.result))
        # The original loses text printed before a run-time error.
        calls = [
            f'{TYPES[f[2]]} {f[0]}r{n} = {self.call([{}], f, 2)}; print "{f[0]} ", {f[0]}r{n};'
            for f in self.functions for n in range(3)
        ]
        functions.append(f"function run() -> bool {{ {' '.join(calls)} return true; }}\ndefine done = run();")
        return "\n".join(functions) + "\nprotocol device {}\n"

    # Values

    def call(self, scopes, function, depth):
        return f"{function[0]}({', '.join(self.value(scopes, t, depth) for t in function[1])})"

    def value(self, scopes, kind, depth=1):
        """Expression of the type, with parentheses unless it is simple."""
        rnd = self.rnd
        variables = [n for n, t in self.visible(scopes).items() if t == kind]
        if variables and rnd.random() < 0.5:
            return rnd.choice(variables)
        functions = [f for f in self.functions if f[2] == kind]
        if functions and depth and rnd.random() < 0.15:
            return self.call(scopes, rnd.choice(functions), depth - 1)
        if depth and rnd.random() < 0.7:
            return self.operation(kind, lambda t: self.value(scopes, t, depth - 1))
        return self.literal(kind)

    def literal(self, kind):
        rnd = self.rnd
        n = lambda: rnd.choice([rnd.randrange(12), rnd.randrange(12), 255, 65535])
        some = lambda f: ", ".join(f() for _ in range(rnd.randrange(1, 5)))
        nets = ["10.0.0.0/8", "10.1.0.0/16", "192.168.1.0/24", "0.0.0.0/0", "10.0.0.1/32"]
        return {
            "int": lambda: str(n()),
            "bool": lambda: rnd.choice(["true", "false"]),
            "string": lambda: rnd.choice(['"s"', '"abc"', '"a*"', '""']),
            "pair": lambda: f"({n()},{n()})",
            "ip": lambda: rnd.choice(["10.0.0.1", "10.0.0.9", "192.168.1.1", "::1", "fe80::1"]),
            "path": lambda: "+empty+",
            "clist": lambda: "-empty-",
            "eclist": lambda: "--empty--",
            "lclist": lambda: "---empty---",
            "lc": lambda: f"({n()},{n()},{n()})",
            "ec": lambda: f"({rnd.choice(['rt', 'ro', 'generic'])},{n()},{n()})",
            "net": lambda: rnd.choice([*nets, "::/0", "2001:db8::/32", "1:2 10.0.0.0/8", "10.0.0.0/8 max 16 as 5"]),
            "numbers": lambda: f"[{some(lambda: rnd.choice([str(n()), '1..5', '3..9']))}]",
            "pairs": lambda: f"[{some(lambda: rnd.choice([f'({n()},{n()})', f'({n()},*)', '(9..12,2..5)', '(1..3,4)']))}]",
            "nets": lambda: f"[{some(lambda: rnd.choice(nets) + rnd.choice(['', '+', '-']))}]",
            "mask": lambda: f"[= {' '.join(rnd.choice(['*', '?', str(n()), '1..5', '[1, 2]']) for _ in range(rnd.randrange(5)))} =]",
        }[kind]()

    def operation(self, kind, value):
        rnd = self.rnd
        listed = rnd.choice(["path", "clist", "eclist", "lclist"])
        same = rnd.choice([t for t in TYPES if t not in ("numbers", "pairs", "nets", "mask", "path")])
        x, y = rnd.choice(MATCHES)
        compared, equal, matched = rnd.choice(["<", ">", "<=", ">="]), rnd.choice(["=", "!="]), rnd.choice(["~", "!~"])
        forms = {
            "int": [f"({{int}} {rnd.choice('+-*')} {{int}})", f"{{{listed}}}.len", "{path}.first", "{path}.last",
                    "{pair}.asn", "{lc}.data2", "{net}.len"],
            "bool": [f"({{int}} {compared} {{int}})", f"({{{same}}} {equal} {{{same}}})", f"({{{x}}} {matched} {{{y}}})",
                     f"({{{x}}} {matched} {{{y}}})", "({bool} && {bool})", "({bool} || {bool})", "(! {bool})",
                     f"defined({{{listed}}})"],
            "string": [f"format({{{rnd.choice(list(TYPES))}}})", "({string} ++ {string})"],
            "pair": ["{clist}.min", "{clist}.max"],
            "ip": [f"{{ip}}.mask({rnd.randrange(33)})", "{net}.ip"],
            "path": ["prepend({path}, {int})", "{path}.delete({numbers})", "{path}.filter({numbers})"],
            "clist": ["add({clist}, {pair})", "{clist}.add({clist})", "{clist}.delete({clist})", "{clist}.filter({clist})",
                      "{clist}.delete({pairs})", "{clist}.filter({pairs})"],
            "eclist": ["add({eclist}, {ec})", "{eclist}.delete({ec})"],
            "lclist": ["add({lclist}, {lc})", "{lclist}.delete({lclist})"],
            "lc": ["({int}, {int}, {int})", "{lclist}.max"],
            "ec": ["(generic, {int}, {int})", "{eclist}.min"],
        }
        if kind not in forms:
            return self.literal(kind)
        text = re.sub(r"\{(\w+)\}(?=\.)", r"({\1})", rnd.choice(forms[kind]))
        return re.sub(r"\{(\w+)\}", lambda m: value(m[1]), text)

    # Commands

    @staticmethod
    def visible(scopes):
        return {n: t for s in scopes for n, t in s.items()}

    def commands(self, scopes, depth):
        return " ".join(self.command(scopes, depth) for _ in range(self.rnd.randrange(5)))

    def block(self, scopes, depth):
        if self.rnd.random() < 0.3:
            return self.simple(scopes)
        return f"{{ {self.commands([*scopes, {}], depth - 1)} }}"

    def command(self, scopes, depth):
        rnd = self.rnd
        self.budget -= 1
        kind = rnd.random() if depth and self.budget > 0 else 1
        if kind < 0.25:
            text = f"if {self.value(scopes, 'bool', 2)} then {self.block(scopes, depth)}"
            while rnd.random() < 0.3:
                text += f" else if {self.value(scopes, 'bool', 2)} then {self.block(scopes, depth)}"
            return text + (f" else {self.block(scopes, depth)}" if rnd.random() < 0.5 else "")
        if kind < 0.35:
            of = rnd.choice(list(LABELS))
            labels = [[x] for x in rnd.sample(LABELS[of], 2)]
            branches = [f"{x[0]}: {self.commands([*scopes, {}], depth - 1)}" for x in labels]
            branches += [f"else: {self.commands([*scopes, {}], depth - 1)}"] * (rnd.random() < 0.6)
            return f"case {self.value(scopes, of)} {{ {' '.join(branches)} }}"
        # BIRD 2.20.1 can abort when evaluating generated loops with local
        # variables. The shared filter/test.conf fixtures cover loops explicitly.
        name, of = rnd.choice(NAMES), rnd.choice(list(TYPES))
        if kind < 0.6 or rnd.random() < 0.4 and name not in scopes[-1]:
            if name not in scopes[-1]:
                value = f" = {self.value(scopes, of, 2)}" if rnd.random() < 0.85 else ""
                scopes[-1][name] = of
                return f"{TYPES[of]} {name}{value};"
        return self.simple(scopes)

    def simple(self, scopes):
        rnd, seen = self.rnd, self.visible(scopes)
        kind = rnd.random()
        if kind < 0.08:
            return f"return {self.value(scopes, self.result)};"
        if kind < 0.6 and seen:
            name = rnd.choice(list(seen))
            return f"{name} = {self.value(scopes, seen[name], 2)};"
        shown = rnd.sample(list(seen), min(len(seen), 4))
        return f"print {', '.join([str(abs(self.budget)), *shown])};".replace(", ", ', " ", ')


def output(parse, text):
    status, message = parse(text)
    lines = [re.sub(r"^(bird: )?(\S+:\d+:\d+:? )?", "", x) for x in message.splitlines()]
    # Names of joined instructions
    lines = [re.sub(r"Argument 1 of (AND|OR) must", "Argument 1 of CONDITION must", x) for x in lines]
    return status, lines


def test_programs(lab, a, b):
    count, rnd = programs(1500)
    parsers = [lab.config_parser(impl) for impl in (a, b)]
    texts = (Program(rnd).text() for _ in range(count))

    def compare(text):
        x, y = (output(parse, text) for parse in parsers)
        if x == y:
            return x[0]
        n = next((n for n, (p, q) in enumerate(zip(x[1], y[1])) if p != q), min(len(x[1]), len(y[1])))
        shown = lambda side: (side[0], [line[:300] for line in side[1][n : n + 2]])
        return f"program:\n{text}\n  {a}: {shown(x)}\n  {b}: {shown(y)}"

    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(compare, texts))
    failed = [r for r in results if isinstance(r, str)]
    check(not failed, f"{len(failed)} of {count} programs differ, the shortest one is\n{min(failed, key=len, default='')}")
    done = results.count(0)
    check(done > count // 2, f"only {done} of {count} programs are valid")
    return f"{done} programs, {results.count(1)} with an error"


# Attributes of routes by types of values
ATTRIBUTES = {"int": ["bgp_med", "bgp_local_pref", "preference"], "path": ["bgp_path"], "clist": ["bgp_community"],
              "eclist": ["bgp_ext_community"], "lclist": ["bgp_large_community"], "net": ["net"], "string": ["proto"]}
LISTS = {"path": "bgp_path", "clist": "bgp_community", "eclist": "bgp_ext_community", "lclist": "bgp_large_community"}


class RouteProgram(Program):
    """Functions which read and change attributes of a route. Arguments of operators may call
    others, so it matters when an attribute is read."""

    def text(self):
        rnd = self.rnd
        functions = []
        for i in range(rnd.randrange(1, 5)):
            args = [rnd.choice(["int", "path", "clist", "pair"]) for _ in range(rnd.randrange(3))]
            names = rnd.sample(NAMES, len(args))
            self.result, self.budget = rnd.choice(["int", "bool", *LISTS]), 30
            scopes = [dict(zip(names, args))]
            body = f"{self.commands(scopes, 2)} {self.change(scopes)} return {self.value(scopes, self.result, 2)};"
            declared = "; ".join(f"{TYPES[t]} {n}" for t, n in zip(args, names))
            functions.append(f"function f{i}({declared}) -> {TYPES[self.result]} {{ {body} }}")
            self.functions.append((f"f{i}", args, self.result))
        self.result, self.budget, scopes = None, 30, [{}]
        all_attributes = ', " ", '.join(["bgp_med", "bgp_local_pref", "preference", *LISTS.values()])
        changes = " ".join(f"{self.change(scopes)} {self.commands(scopes, 2)}" for _ in range(4))
        # What is defined after an error or with an empty list is told by the table.
        functions.append(f'filter changed {{ print "NUMBER ", net, " is ", {all_attributes}; {{ {changes} }}\n'
                         f'print "NUMBER ", net, " end ", {all_attributes}; accept; }}')
        routes = "".join(f"route 10.{i}.0.0/16 blackhole {{ {self.initial()} }};\n" for i in range(8))
        return (
            "router id 192.0.2.1; protocol device {} ipv4 table t;\n" + "\n".join(functions)
            + f"\nprotocol static s {{ ipv4 {{ table t; }};\n{routes}}}\n"
            "protocol pipe p { table t; peer table master4; import none; export filter changed; }\n"
        )

    def initial(self):
        rnd = self.rnd
        parts = ["bgp_med = 10;", "bgp_path.prepend(3); bgp_path.prepend(7);", "bgp_community.add((1,2)); bgp_community.add((9,5));",
                 "bgp_ext_community.add((rt,1,2));", "bgp_large_community.add((1,2,3));", "bgp_local_pref = 7;"]
        return " ".join(p for p in parts if rnd.random() < 0.7)

    def change(self, scopes):
        rnd, value = self.rnd, lambda t: self.value(scopes, t, 2)
        kind = rnd.random()
        if kind < 0.3:
            # The original cuts a high preference to 16 bits.
            low = f"({value(rnd.choice(list(LISTS)))}).len"
            return rnd.choice([f"bgp_med = {value('int')};", f"bgp_local_pref = {value('int')};", f"preference = {low};"])
        of, name = rnd.choice(list(LISTS.items()))
        if kind < 0.4:
            return f"unset({name});" if rnd.random() < 0.5 else f"{name}.empty;"
        if kind < 0.5:
            return f"{name} = {value(of)};"
        item = value(ITEMS[of])
        if of == "path":
            return rnd.choice([f"bgp_path.prepend({item});", f"bgp_path.delete({value('numbers')});", f"bgp_path.delete({item});",
                               f"bgp_path.filter({value('numbers')});"])
        return rnd.choice([f"{name}.add({item});", f"{name}.delete({item});", f"{name}.add({value(of)});",
                           f"{name}.delete({value(of)});", f"{name}.filter({value(of)});"])

    def literal(self, kind):
        # The original stops at attributes which are not defined, so numbers are used seldom.
        if kind in ATTRIBUTES and self.rnd.random() < (0.2 if kind == "int" else 0.6):
            return self.rnd.choice(ATTRIBUTES[kind])
        return super().literal(kind)

    def simple(self, scopes):
        # A filter does not return anything.
        if self.rnd.random() < 0.5 or not self.result:
            return self.change(scopes)
        return super().simple(scopes)


def test_routes(lab, a, b):
    """Random programs which change attributes of routes"""
    count, rnd = programs(250)
    parsers = [lab.config_parser(impl) for impl in (a, b)]
    nodes = [(lab.node("n1"), a), (lab.node("n2"), b)]
    counts = {"same": 0, "invalid": 0}
    for i in range(0, count, 5):
        # Several programs are examined by one daemon.
        # During a reconfiguration, old filters may see new routes.
        text = RouteProgram(rnd).text().replace("NUMBER", f"program {i}:")
        x, y = (output(parse, text) for parse in parsers)
        if x[0] or y[0]:
            check(x == y, f"program:\n{text}\n{x}\n{y}")
            counts["invalid"] += 1
            continue
        results = []
        for n, impl in nodes:
            n.write("bird.log", "")
            done = lambda: all(f"program {i}: 10.{k}.0.0/16 is" in n.log() for k in range(8))
            if n.proc:
                reply = n.reconfigure(text)
                check(reply[-1][0] in (3, 4) and all(c < 8000 for c, _ in reply), reply)
            else:
                n.start(impl, text)
            lab.wait(lambda: done() or n.proc.poll() is not None, 10, "the end of filters")
            check(n.proc.poll() is None and done(), f"{impl} stopped during program:\n{text}")
            reply = n.cli("show route table master4 all")
            check(reply[-1] == (0, "") and all(c < 8000 for c, _ in reply), reply)
            shown = [re.sub(r"\[[^\]]*\]", "", t) for _, t in reply]
            # Messages about errors are limited, but routes with an error are not accepted.
            log = [line.split("> ", 1)[1] for line in n.log().splitlines() if f"<INFO> program {i}:" in line]
            # Routes may be exported more than once.
            results.append((shown, sorted(set(log))))
        x, y = results
        only = lambda p, q: "\n    ".join([t for k in (0, 1) for t in p[k] if t not in q[k]][:12])
        check(x == y, f"program:\n{text}\nonly {a}:\n    {only(x, y)}\nonly {b}:\n    {only(y, x)}")
        counts["same"] += 1
    check(counts["same"], "no valid route program executed")
    return ", ".join(f"{n} {k}" for k, n in counts.items())


test_programs.differential = test_routes.differential = True
