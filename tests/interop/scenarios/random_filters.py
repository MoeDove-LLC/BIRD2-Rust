"""Random programs and expressions of the filter language: both implementations have to
print the same. The seed is in BIRD_SEED, their number in BIRD_PROGRAMS."""

import os
import random
import re
import subprocess
from concurrent.futures import ThreadPoolExecutor

from netlab import check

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

    def block(self, scopes, depth, braces=False):
        if not braces and self.rnd.random() < 0.3:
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
        if kind < 0.45:
            of, name = rnd.choice(list(ITEMS)), rnd.choice(NAMES)
            # Without braces, the original reads the next word before the variable ends.
            inner = [*scopes, {name: ITEMS[of]}]
            return f"for {TYPES[ITEMS[of]]} {name} in {self.value(scopes, of, 2)} do {self.block(inner, depth, True)}"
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
        return f"print {', '.join([f'{self.budget:d}', *shown])};".replace(", ", ', " ", ')


def output(lab, impl, path):
    """Printed lines without positions; `None` after a crash."""
    env = dict(os.environ, LD_LIBRARY_PATH=lab.ref_libs or "") if impl == "ref" else None
    r = subprocess.run([lab.binaries[impl], "-p", "-c", path], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, env=env, timeout=60)
    if r.returncode < 0 and impl == "ref":
        return None
    lines = r.stdout.decode(errors="replace").splitlines()
    lines = [re.sub(r"^(bird: )?(\S+:\d+:\d+:? )?", "", x) for x in lines]
    # Names of joined instructions
    lines = [re.sub(r"Argument 1 of (AND|OR) must", "Argument 1 of CONDITION must", x) for x in lines]
    return [f"exit code {r.returncode}", *lines]


def test_programs(lab, a, b):
    node = lab.node("n1")
    rnd = random.Random(int(os.environ.get("BIRD_SEED", 1)))
    texts = [Program(rnd).text() for _ in range(int(os.environ.get("BIRD_PROGRAMS", 1500)))]

    def compare(i):
        path = node.write(f"{i}.conf", texts[i])
        x, y = output(lab, a, path), output(lab, b, path)
        os.unlink(path)
        if x is None or y is None:
            return "crash"
        if x == y:
            return "error" if "exit code 0" not in x else "same"
        n = next((n for n, (p, q) in enumerate(zip(x, y)) if p != q), min(len(x), len(y)))
        shown = lambda lines: [x[:300] for x in lines[n : n + 2]]
        return f"program:\n{texts[i]}\n  {a}: {shown(x)}\n  {b}: {shown(y)}"

    with ThreadPoolExecutor(4) as pool:
        results = list(pool.map(compare, range(len(texts))))
    failed = [r for r in results if r not in ("same", "error", "crash")]
    check(not failed, f"{len(failed)} of {len(texts)} programs differ, the shortest one is\n{min(failed, key=len, default='')}")
    done = results.count("same")
    check(done > len(texts) // 2, f"only {done} of {len(texts)} programs are valid")
    return f"{done} programs, {results.count('error')} with an error, {results.count('crash')} crashes of the original"
