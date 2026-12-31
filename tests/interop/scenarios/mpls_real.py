"""MPLS route installation, changes and forwarding in Linux network namespaces."""

from pathlib import Path
import re
import subprocess

from netlab import check
from scenarios._kernel import capture, requires, Unavailable

R1 = """router id 1.1.1.1; mpls domain mdom; mpls table mtab;
protocol device { scan time 1; }
protocol kernel km { scan time 2; learn; mpls { table mtab; import all; export all; }; }
protocol kernel k4 { scan time 2; learn; ipv4 { import all; export all; }; }
protocol kernel k6 { scan time 2; ipv6 { export all; }; }
protocol static sm { mpls { table mtab; };
  route mpls 100 via 192.0.2.2 mpls 200;
  route mpls 101 via 192.0.2.2 mpls 201/202;
  route mpls 102 via 192.0.2.2;
  route mpls 103 via 2001:db8::2 mpls 300;
  MULTI
}
protocol static s4 { ipv4;
  route 10.20.0.0/16 via 192.0.2.2 mpls 500;
  route 10.21.0.0/16 via 192.0.2.2 mpls 501/502;
  route 10.22.0.0/16 via 192.0.2.2 mpls 503 via 198.51.100.2 mpls 504 weight 2;
  route 10.23.0.0/16 via 192.0.2.2;
}
protocol static s6 { ipv6; route 2001:db8:20::/48 via 2001:db8::2 mpls 600; }
"""
MULTI = "route mpls 105 via 192.0.2.2 mpls 200 via 198.51.100.2 mpls 205 weight 3;"


def probe():
    if not Path("/proc/sys/net/mpls/platform_labels").exists():
        raise Unavailable("MPLS: no platform_labels (mpls_router unavailable)")


def enable(n, devices=()):
    n.run("sh", "-ec", "echo 1000 > /proc/sys/net/mpls/platform_labels")
    for dev in devices:
        path = f"/proc/sys/net/mpls/conf/{dev}/input"
        with n.popen_once("test", "-e", path) as p:
            if p.wait() == 1:
                raise Unavailable(f"MPLS: missing {path}")
            if p.returncode:
                raise RuntimeError(f"cannot check {path}: exit {p.returncode}")
        n.run("sh", "-ec", f"echo 1 > {path}")
    route = "198.18.0.0/24"
    with n.popen_once("env", "LC_ALL=C", "ip", "route", "add", route, "encap", "mpls", "999", "dev", "lo",
                      stderr=subprocess.PIPE, text=True) as p:
        _, err = p.communicate()
    if p.returncode:
        if "Operation not supported" in err or "encap type not supported" in err:
            raise Unavailable(f"MPLS encapsulation: {err.strip()}")
        raise RuntimeError(err)
    n.ip("route", "del", route, "dev", "lo")


def routes(lab, a, multi=""):
    r1, r2 = lab.node("r1"), lab.node("r2")
    enable(r1)
    lab.link(r1, r2, ("192.0.2.1/24", "192.0.2.2/24"), ("2001:db8::1/64", "2001:db8::2/64"))
    lab.link(r1, r2, ("198.51.100.1/24", "198.51.100.2/24"), names=("e2", "f2"))
    conf = R1.replace("MULTI", multi)
    r1.start(a, conf)
    return r1, conf


def table(n, family="mpls"):
    text = n.run("ip", "-f", family, "route", "show", "proto", "bird")
    return [" ".join(row.split()) for row in re.split(r"\n(?=\S)", text.strip()) if row]


def has(n, prefix, family="mpls"):
    return any(row.startswith(prefix + " ") for row in table(n, family))


@requires(probe)
def test_multipath(lab, a):
    """The original 2.20.1 fails to install the two next hops of label 105. The usual module of the kernel has no weights,
    so the second one is there three times (docs/RFC.md). The enhanced one has a version, and weights, which iproute2 does not show."""
    r1, _ = routes(lab, a, MULTI)

    def both():
        rows = [row for row in table(r1) if row.startswith("105 ")]
        if len(rows) != 1:
            return False
        hops = re.findall(r"\bnexthop as to (\d+) via inet ([\d.]+)", rows[0])
        times = 1 if Path("/sys/module/mpls_router/version").exists() else 3
        return sorted(hops) == [("200", "192.0.2.2")] + times * [("205", "198.51.100.2")]

    lab.wait(both, 10, "both next hops of label 105")


test_multipath.new_only = True


@requires(probe)
def test_routes(lab, a):
    r1, conf = routes(lab, a)
    want = ["100 as to 200 via inet 192.0.2.2", "101 as to 201/202 via inet 192.0.2.2",
            "102 via inet 192.0.2.2", "103 as to 300 via inet6 2001:db8::2"]

    def installed():
        mpls = table(r1)
        ipv4 = table(r1, "inet")
        ipv6 = table(r1, "inet6")
        return (all(any(row.startswith(prefix + " ") for row in mpls) for prefix in want)
                and any("10.20.0.0/16 encap mpls 500 " in row for row in ipv4)
                and any("10.21.0.0/16 encap mpls 501/502 " in row for row in ipv4)
                and any(row.startswith("10.22.0.0/16 ") and "encap mpls 503 " in row
                        and "encap mpls 504 " in row for row in ipv4)
                and any("2001:db8:20::/48 encap mpls 600 " in row for row in ipv6))

    lab.wait(installed, 12, "MPLS and IP routes with labels")
    r1.reconfigure(conf.replace("mpls 200;", "mpls 222;", 1).replace("  route mpls 102 via 192.0.2.2;\n", ""))
    lab.wait(lambda: has(r1, "100 as to 222") and not has(r1, "102"), 10, "changed and removed labels")
    r1.run("ip", "-f", "mpls", "route", "add", "700", "as", "701", "via", "inet", "192.0.2.2", "proto", "99")
    r1.run("ip", "-f", "mpls", "route", "del", "101")
    lab.wait(lambda: has(r1, "101 as to 201/202"), 10, "return of a removed route")
    lab.wait(lambda: "701" in r1.show("show route mpls 700 table mtab all"), 10, "import from the kernel")
    r1.stop()
    external = r1.ip("-f", "mpls", "route", "show", "proto", "99")
    check("700 as to 701 via inet 192.0.2.2" in external, f"external label changed: {external}")
    for family in ("mpls", "inet", "inet6"):
        left = table(r1, family)
        check(not left, f"routes left after shutdown: {left}")


@requires(probe, "ping", "tcpdump")
def test_forwarding(lab, a, b):
    r1, r2, r3 = (lab.node(x) for x in ("r1", "r2", "r3"))
    l12 = lab.link(r1, r2, ("192.0.2.1/24", "192.0.2.2/24"))
    l23 = lab.link(r2, r3, ("198.51.100.2/24", "198.51.100.3/24"))
    r1.ip("addr", "add", "10.1.0.1/32", "dev", "lo")
    r3.ip("addr", "add", "10.3.0.1/32", "dev", "lo")
    for n, devs in ((r1, l12[:1]), (r2, (l12[1], l23[0])), (r3, l23[1:])):
        enable(n, devs)
    base = "router id {i}; mpls domain mdom; mpls table mtab; protocol device {{}} protocol kernel km {{ mpls {{ table mtab; export all; }}; }} protocol kernel k4 {{ ipv4 {{ export all; }}; }}\n"
    # Label 0 is explicit null.
    r1.start(a, base.format(i="1.1.1.1") + 'protocol static { ipv4; route 10.3.0.0/16 via 192.0.2.2 mpls 100 { krt_prefsrc = 10.1.0.1; }; }')
    r2.start(b, base.format(i="2.2.2.2") + "protocol static { mpls { table mtab; }; route mpls 100 via 198.51.100.3 mpls 0; route mpls 400 via 192.0.2.1 mpls 0; }")
    r3.start(a, base.format(i="3.3.3.3") + 'protocol static { ipv4; route 10.1.0.0/16 via 198.51.100.2 mpls 400 { krt_prefsrc = 10.3.0.1; }; }')
    with capture(lab, r1, l12[0], "mpls") as path:
        def ping():
            result = r1.run("env", "LC_ALL=C", "ping", "-c", "3", "-i", "0.2", "-W", "1",
                            "-I", "10.1.0.1", "10.3.0.1", check=False)
            return " 0% packet loss" in result

        lab.wait(ping, 12, "three successful pings through the label switched path")
    trace = r1.run("tcpdump", "-Z", "root", "-nn", "-r", path)
    for label in (100, 0):
        check(re.search(rf"\blabel {label}\b", trace), trace)
