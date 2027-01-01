"""Router advertisements of both implementations after the same random changes.
`BIRD_SEED` chooses another sequence of them."""

import os
import random
import time

from netlab import check

from .radv import Host, config, options

SEED = int(os.environ.get("BIRD_SEED", 1))
ADDRS = [f"2001:db8:{i}::1/64" for i in range(1, 5)] + ["2001:db8:1:7::1/80", "fd00:1::1/48", "2001:db8:9::1/128", "10.9.0.1/24"]
ROUTES = ["::/0", "2001:db8:71::/48", "2001:db8:72::/49", "2001:db8:73::1/128", "2001:db8:74::/64", "2001:db8:75::/65"]
TRIGGER = "2001:db8:99::/48"


class Options:
    """Random options, valid for both implementations."""

    def __init__(self, rnd):
        self.rnd = rnd
        self.trigger = rnd.choice(["", f"trigger {TRIGGER};"])
        self.propagate = rnd.choice(["", "propagate routes;", "propagate routes yes;"])

    def some(self, *items):
        """About a half of the items."""
        return " ".join(x() if callable(x) else x for x in items if self.rnd.random() < 0.5)

    def switch(self):
        return self.rnd.choice(["", " yes", " no", " on", " off"])

    def sensitive(self):
        return self.rnd.choice(["", " sensitive", " sensitive yes", " sensitive no"])

    def prefix(self):
        rnd = self.rnd
        valid = rnd.choice([0, 60, 86400, 0xFFFFFFFF])
        items = self.some(
            f"onlink{self.switch()};", f"autonomous{self.switch()};", f"pd preferred{self.switch()};", f"skip{rnd.choice(['', ' no', ' no'])};"
        )
        lifetimes = f"valid lifetime {valid}; preferred lifetime {rnd.choice([0, valid // 2, valid])}{self.sensitive()};"
        if rnd.random() < 0.3:
            lifetimes = "valid lifetime 100 sensitive; preferred lifetime 90 sensitive;"
        net = rnd.choice(["::/0", "2001:db8::/32", "2001:db8:1::/48", "2001:db8:2::/64", "2001:db8:3::/64", "fd00::/8"])
        return f"prefix {net}" + rnd.choice([";", f" {{ {items} }};", f" {{ {items} {lifetimes} }};"])

    def lifetime(self):
        return self.rnd.choice(["", "lifetime 0;", "lifetime 77;", "lifetime mult 1;", "lifetime mult 254;", "lifetime 4294967295;"])

    def servers(self):
        ns = lambda: f"2001:db8::{self.rnd.randrange(1, 0xffff):x}"  # noqa: E731
        block = " ".join(f"ns {ns()};" for _ in range(self.rnd.randint(1, 4)))
        return self.rnd.choice([f"rdnss {ns()};", f"rdnss {{ {self.lifetime()} {block} }};", f"rdnss {{ {block} {self.lifetime()} }};"])

    def domains(self):
        name = lambda: ".".join("abcdefghijk"[: self.rnd.randint(1, 11)] for _ in range(self.rnd.randint(1, 4)))  # noqa: E731
        block = " ".join(f'domain "{name()}";' for _ in range(self.rnd.randint(1, 3)))
        return self.rnd.choice([f'dnssl "{name()}";', f"dnssl {{ {self.lifetime()} {block} }};", f"dnssl {{ {block} {self.lifetime()} }};"])

    def custom(self):
        data = ":".join(f"{self.rnd.randrange(256):02x}" for _ in range(self.rnd.randint(1, 20)))
        return f"custom option type {self.rnd.choice([0, 38, 253, 255])} value hex:{data};"

    def lists(self):
        makers = [self.prefix, self.prefix, self.servers, self.servers, self.domains, self.domains, self.custom, self.custom]
        self.rnd.shuffle(makers)
        return self.some(*makers)

    def interface(self):
        rnd = self.rnd
        level = lambda: rnd.choice(["low", "medium", "high"])  # noqa: E731
        return self.some(
            f"managed{self.switch()};", f"other config{self.switch()};", f"link mtu {rnd.choice([0, 1280, 1500, 65536])};",
            f"reachable time {rnd.choice([0, 1, 3600000])};", f"retrans timer {rnd.choice([0, 1, 4294967295])};",
            f"current hop limit {rnd.choice([0, 1, 255])};", f"default lifetime {rnd.choice([0, 4, 1800, 9000])}{self.sensitive()};",
            f"default preference {level()};", f"route lifetime {rnd.choice([0, 4, 100000])}{self.sensitive()};",
            f"route preference {level()};", f"rdnss local{self.switch()};", f"dnssl local{self.switch()};",
            f"custom option local{self.switch()};", f"solicited ra unicast{self.switch()};",
        ) + " " + self.lists()  # fmt: skip

    def protocol(self):
        timing = "max ra interval 4; min delay 1; prefix linger time 6; route linger time 6;"
        return f"""{self.trigger} {self.propagate} ipv6 {{ export all; }};
          {self.lists()}
          interface "to-h*" {{ {timing} {self.interface()} }};"""

    def static(self):
        out = ""
        for r in [TRIGGER] + ROUTES:
            if self.rnd.random() < 0.5:
                attrs = self.some(f"ra_preference = RA_PREF_{self.rnd.choice(['LOW', 'MEDIUM', 'HIGH'])};", f"ra_lifetime = {self.rnd.choice([0, 5, 4294967295])};")
                out += f"route {r} unreachable {{ {attrs} }};\n" if attrs else f"route {r} unreachable;\n"
        return f"protocol static s {{ ipv6;\n{out}\n}}\n"


def test_same_changes(lab, a, b):
    rnd = random.Random(SEED)
    o = Options(rnd)
    present = set(rnd.sample(ADDRS, 3))
    protocol, static = o.protocol(), o.static()
    routers, hosts = [], []
    for i, impl in enumerate((a, b)):
        r = lab.node(f"r{i}")
        hosts.append(Host(lab, r, f"h{i}", sorted(present)))
        routers.append(r)
        r.start(impl, config(protocol, static))

    def contents(ra):
        """Neither prefixes nor routes have a defined order."""
        free = ("prefix", "route")
        others = [x for x in ra["options"] if x.split()[0] not in free]
        return [ra["to"], ra["from"], ra["size"], ra["lifetime"], ra["header"], others, *(sorted(options(ra, kind)) for kind in free)]

    def same(what, start):
        """The last advertisements say the same, and there were new ones."""
        ras = [h.received() for h in hosts]
        check(all(len(x) > n for x, n in zip(ras, start)), f"no advertisement {what}")
        x, y = (contents(r[-1]) for r in ras)
        check(x == y, f"different advertisements {what}:\n{x}\n{y}\n{config(protocol, static)}")
        return True

    lab.wait(lambda: same("at the beginning", [0, 0]), 15, "the first advertisements")
    for step in range(12):
        what = rnd.choice(["options", "routes", "routes", "addresses", "addresses", "solicitation"])
        start = [len(h.received()) for h in hosts]
        if what == "options":
            protocol = o.protocol()
        elif what == "routes":
            static = o.static()
        elif what == "solicitation":
            for h in hosts:
                h.send("rs")
        else:
            x = rnd.choice(ADDRS)
            for r, h in zip(routers, hosts):
                r.ip("addr", "del" if x in present else "add", x, "dev", h.iface)
            present ^= {x}
        if what in ("options", "routes"):
            for r in routers:
                r.reconfigure(config(protocol, static))
        if rnd.random() < 0.2:
            # Withdrawn prefixes and routes disappear at the end of the linger time.
            time.sleep(7)
        lab.wait(lambda: same(f"after step {step} ({what})", start), 15, "the same advertisements")
    # Nothing withdrawn is left, which one of them might still advertise.
    time.sleep(7)
    start = [len(h.received()) for h in hosts]
    for r in routers:
        r.stop()
    lab.wait(lambda: same("at the end", start), 5, "the last advertisements")


test_same_changes.differential = True
