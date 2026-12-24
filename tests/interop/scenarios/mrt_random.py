"""Dumps of tables with random routes. MRT_ROUNDS and MRT_SEED make longer or other tests."""

import os
import random

from netlab import check
from scenarios import _bgp_messages as msgs
from scenarios._mrt_model import table_dump
from scenarios.bgp_update import CHANNELS
from scenarios.bmp_random import World


def test_tables(lab, a, b):
    """IPv4 and IPv6 tables are the same as those of the original, tables of other
    families have the routes which BGP announces."""
    rounds, seed = (int(os.environ.get(n, d)) for n, d in (("MRT_ROUNDS", 8), ("MRT_SEED", 1)))
    worlds = [World(lab, str(i), impl, seed, "") for i, impl in enumerate((a, b))]
    different, count = [], 0
    for r in range(rounds):
        for w in worlds:
            w.messages(damage=False)
        dumps = []
        for w in worlds:
            path = w.r.path(f"dump{r}")
            reply = w.r.cli(f'mrt dump table "?_*" to "{path}"' if w.impl != "ref" else f'mrt dump table "?_ipv?" to "{path}"')
            check(reply[-1][0] == 0, str(reply))
            dumps.append(dict(table_dump(path)))
        for t in sorted(set(dumps[0]) & set(dumps[1])):
            x, y = dumps[0][t], dumps[1][t]
            count += len(y)
            if x != y:
                different += [f"{t} {n}\n  {x.get(n)}\n  {y.get(n)}" for n in sorted(set(x) | set(y)) if x.get(n) != y.get(n)]
        for w, dump in zip(worlds, dumps):
            shown = w.r.cli("show route table all count")
            for t in dump:
                total = next(int(l.split()[0]) for c, l in shown if f"in table {t}" in l)
                check(len(dump[t]) == total, f"table {t}: {len(dump[t])} routes in the dump, {total} in the table")
    check(not different, f"{len(different)} differences\n" + "\n".join(different[:5]))
    return f"{count} routes, last dump {[(t, len(x)) for t, x in dumps[0].items()]}"
