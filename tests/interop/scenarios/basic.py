"""Core features: static routes, kernel synchronisation, pipes, commands."""

import re

from netlab import check

STATIC = """
router id 1.1.1.1;
ipv4 table t2;
protocol device { scan time 1; }
protocol direct { ipv4; ipv6; }
protocol kernel k4 { ipv4 { export all; }; }
protocol kernel k6 { ipv6 { export all; }; }
protocol static s4 { ipv4;
  route 10.1.0.0/16 via 192.0.2.2;
  route 10.2.0.0/16 blackhole;
  route 10.3.0.0/16 unreachable;
  route 10.4.0.0/16 via 192.0.2.2 weight 2 via 192.0.2.3;
  route 10.5.0.0/16 via "to-b";
  route 10.6.0.0/16 recursive 10.1.0.1;
}
protocol static s6 { ipv6; route 2001:db8:1::/48 via 2001:db8::2; }
protocol pipe p1 { table master4; peer table t2; export where net ~ [10.0.0.0/14+]; import none; }
"""


def normalise(text):
    """Output of `show route` without times and with sorted networks, as their
    order depends on the hash function."""
    text = re.sub(r"\d\d:\d\d:\d\d\.\d{3}", "TIME", text)
    # The original forgets the weight of device next hops, see DIFFERENCES.md.
    text = re.sub(r"(?m)^(\tdev .*) weight \d+$", r"\1", text)
    out = []
    for t in filter(None, re.split(r"(?m)^(?=Table )", text)):
        head, _, routes = t.strip().partition("\n")
        out += [head, *sorted(re.split(r"\n(?=[0-9a-f:])", routes))]
    return "\n".join(out)


def test_static_kernel_pipe(lab, a, b):
    """Two nodes with the same configuration must show the same."""
    n1, n2, p1, p2 = (lab.node(x) for x in ("n1", "n2", "p1", "p2"))
    out = []
    for n, p, impl in ((n1, p1, a), (n2, p2, b)):
        lab.link(n, p, ("192.0.2.1/24", "192.0.2.2/24"), ("2001:db8::1/64", "2001:db8::2/64"), names=("to-b", "to-a"))
        n.start(impl, STATIC)
        lab.wait(lambda: "10.6.0.0/16" in n.kernel_routes(), 10, "kernel routes")
        lab.wait(lambda: "2001:db8:1::/48" in n.ip("-6", "route"), 10, "kernel IPv6 routes")
        out.append(
            [n.kernel_routes(), n.ip("-6", "route", "show", "proto", "bird")]
            + [normalise(n.show(c)) for c in ("show route all", "show route table t2", "show route count", "show route for 10.1.2.3", "show route where net.len > 16")]
        )
    for x, y in zip(*out):
        check(x == y, f"different output:\n--- {a}\n{x}\n--- {b}\n{y}")
    n1.ip("link", "set", "to-b", "down")
    lab.wait(lambda: "10.1.0.0/16" not in n1.routes(), 10, "removal of the route through a dead link")
    n1.ip("link", "set", "to-b", "up")
    lab.wait(lambda: "10.1.0.0/16" in n1.kernel_routes(), 10, "return of the route")
