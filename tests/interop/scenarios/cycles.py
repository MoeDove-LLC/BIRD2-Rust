"""Memory does not grow when the same is repeated for many times."""

import os
import re
import time

from netlab import check
from scenarios import rounds
from scenarios.services import tool

COUNT = 400
CONF = """
router id 1.1.1.1;
protocol device {{ scan time 1; }}
ipv4 table t1; ipv4 table t2; vpn4 table vt; mpls domain md; mpls table mt;
ipv4 table agg; eth table e1; eth table e2; evpn table et; roa4 table r4; aspa table at;
protocol static st {{ ipv4 {{ table t1; import filter {{ bgp_path = +empty+; bgp_path.prepend(65010); accept; }}; }}; {routes} }}
protocol static se {{ eth {{ table e1; }}; {macs} }}
protocol l3vpn l1 {{ ipv4 {{ table t1; }}; vpn4 {{ table vt; }}; mpls {{ label policy prefix; }}; rd 1:1; import target none; export target (rt, 1, 1); }}
protocol l3vpn l2 {{ ipv4 {{ table t2; }}; vpn4 {{ table vt; }}; mpls {{ label policy aggregate; }}; rd 1:2; import target (rt, 1, 1); export target none; }}
protocol aggregator g {{ table t1; peer table agg; export all; aggregate on net, bgp_path; merge by {{ accept; }}; }}
protocol evpn n1 {{ eth {{ table e1; }}; evpn {{ table et; }}; rd 2:1; route target (rt, 1, 1); encapsulation vxlan {{ tunnel device "vx1"; router address 192.0.2.1; }}; vni 1; }}
protocol evpn n2 {{ eth {{ table e2; }}; evpn {{ table et; }}; rd 2:2; route target (rt, 1, 1); encapsulation vxlan {{ tunnel device "vx2"; router address 192.0.2.3; }}; vni 2; }}
protocol bridge b2 {{ eth {{ table e2; export all; import all; }}; bridge device "br2"; }}
protocol rpki r {{ roa4 {{ table r4; }}; aspa {{ table at; }}; remote 192.0.2.2 port 3323; retry keep 1; }}
protocol bmp m {{ station address ip 192.0.2.2 port 1790; monitoring rib in post_policy; monitoring rib local; statistics interval 1; connect retry time 1; }}
protocol bgp b {{ local 192.0.2.1 as 65001; neighbor 192.0.2.2 as 65002; passive; vpn4 mpls {{ table vt; import none; export all; }}; ipv4 {{ table t1; import table; import none; export all; }}; mpls; }}
protocol mrt d {{ table "t*"; filename "/run/cycle-%N"; period 1000; messages to "/run/log"; }}
{more}
"""


def test_memory(lab, a, b):
    count = rounds("CYCLES", 60)
    check(count >= 4, "CYCLES needs separate early and late memory samples")
    n, p = lab.node("n1"), lab.node("p1")
    lab.link(n, p, ("192.0.2.1/24", "192.0.2.2/24"))
    n.ip("addr", "add", "192.0.2.3/24", "dev", "to-p1")
    for i, addr in ((1, "192.0.2.1"), (2, "192.0.2.3")):
        n.ip("link", "add", f"br{i}", "type", "bridge")
        n.ip("link", "add", f"vx{i}", "type", "vxlan", "id", i, "local", addr, "dstport", 4788 + i, "nolearning")
        n.ip("link", "set", f"vx{i}", "master", f"br{i}")
        n.ip("link", "set", f"br{i}", "up")
        n.ip("link", "set", f"vx{i}", "up")
    p.write("data", "".join(f"4 10.{i >> 8}.{i & 255}.0/24 24 {i + 1}\naspa {i + 1} {i + 2} {i + 3}\n" for i in range(COUNT)))
    tool(p, "rtr_cache.py", p.path("data"))
    tool(p, "bmp_collector.py", "/dev/null", "--hex")
    routes = " ".join(f"route 10.{i >> 8}.{i & 255}.0/24 blackhole;" for i in range(COUNT))
    macs = " ".join(f'route eth 02:00:00:00:{i >> 8:02x}:{i & 255:02x} via "br1";' for i in range(COUNT))
    conf = lambda more="": CONF.format(routes=routes, macs=macs, more=more)
    n.start(a, conf())
    p.start(b, """router id 2.2.2.2; protocol device {} vpn4 table vt; mpls domain md; mpls table mt;
        protocol bgp b { local 192.0.2.2 as 65002; neighbor 192.0.2.1 as 65001; connect retry time 1; connect delay time 0; error wait time 1, 1; vpn4 mpls { table vt; import all; export none; }; ipv4 { import all; export none; }; mpls; }""")

    def is_ready():
        count = lambda t: int(n.show(f"show route table {t} count").split()[0])
        return (
            [count(t) for t in ("t2", "vt", "agg", "r4", "at")] == [COUNT] * 5
            and count("e2") >= COUNT
            and all(n.proto_state(x)[1] == "Established" for x in ("r", "m", "b"))
        )

    def memory():
        # What waits for the next pruning does not matter.
        n.cli("mrt dump table \"t*\" to \"/run/dump\"")
        time.sleep(0.2)
        os.unlink("/run/dump")
        return int(re.search(r"VmRSS:\s+(\d+)", open(f"/proc/{n.proc.pid}/status").read())[1])

    names = ["l1", "l2", "g", "n1", "n2", "b2", "r", "m", "b", "st", "se"]
    values = []
    for i in range(count):
        lab.wait(is_ready, 40, f"everything before the cycle {i}")
        values.append(memory())
        name = names[i % len(names)]
        n.cli(f"restart {name}")
        n.cli("reload all")
        check(n.reconfigure(conf(f"# {i}\nprotocol static x{i} {{ ipv4 {{ table t2; }}; }}"))[-1][0] in (3, 4), "configure")
    first, last = max(values[count // 3 : count // 2]), max(values[-count // 6 :])
    check(last < first * 1.04 + 300, f"memory grows: {values}")
    return f"{values[0]} kB at the beginning, {first} kB, {last} kB at the end"


test_memory.new_only = True
test_memory.weight = 5
