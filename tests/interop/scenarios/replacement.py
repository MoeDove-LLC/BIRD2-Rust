"""One implementation takes the place of the other one while packets are forwarded: routes in the
kernel persist and this implementation does not touch those which stay the same."""

import signal

from netlab import check

CONF = """
router id 10.9.9.1;
protocol device { scan time 1; }
protocol kernel k4 { persist; graceful restart; scan time 2; merge paths; ipv4 { export all; }; }
protocol kernel k6 { persist; graceful restart; scan time 2; ipv6 { export all; }; }
protocol static { ipv4;
  route 10.1.0.0/16 via 192.0.2.5; route 10.2.0.0/16 via 192.0.2.5 via 192.0.2.6 weight 3;
  route 10.3.0.0/16 blackhole; route 10.4.0.0/16 unreachable; route 10.5.0.0/16 prohibit; route 10.7.0.0/16 via "to-n2";
  route 10.6.0.0/16 via 192.0.2.5 { krt_mtu = 1400; krt_lock_mtu = true; krt_prefsrc = 192.0.2.1; krt_metric = 50; }; }
protocol static { ipv6; route 2001:db8:1::/48 blackhole; route 2001:db8:2::/48 via fe80::1 dev "to-n2"; route 2001:db8:3::/48 via fe80::1 dev "to-n2" via fe80::2 dev "to-n2"; }
protocol bgp b1 { local 192.0.2.1 as 65001; neighbor 192.0.2.2 as 65002; graceful restart; connect delay time 1; connect retry time 1; error wait time 1, 2;
  ipv4 { import all; export where source = RTS_STATIC; }; }
"""
PEER = """
router id 10.9.9.2;
protocol device {}
protocol static { ipv4 { preference 50; }; %s }
protocol bgp b1 { local 192.0.2.2 as 65002; neighbor 192.0.2.1 as 65001; graceful restart; connect delay time 1; connect retry time 1; error wait time 1, 2;
  ipv4 { import all; export where net ~ 20.0.0.0/8; }; }
""" % " ".join(f"route 20.0.{i}.0/24 blackhole;" for i in range(50))


def test_takeover(lab, a, b):
    n, peer = lab.node("n1"), lab.node("n2")
    lab.link(n, peer, ("192.0.2.1/24", "192.0.2.2/24"))
    peer.start("ref", PEER)
    n.start(a, CONF)

    def kernel():
        return sorted((n.kernel_routes() + n.ip("-6", "route", "show", "proto", "bird")).splitlines())

    def ready():
        state, info = n.proto_state("b1")
        return info == "Established" and sum("20.0." in r for r in kernel()) == 50 and len(peer.routes("protocol b1")) == 7

    lab.wait(ready, 40, "routes")
    before = kernel()
    n.popen("ip", "monitor", "route", stdout=open(n.path("changes"), "w"))
    changes = open(n.path("changes"))
    for i, (impl, how) in enumerate(((b, "graceful restart"), (a, "kill"), (b, "graceful restart"))):
        if how == "kill":
            n.stop(signal.SIGKILL)
        else:
            n.cli(how)
            lab.wait(lambda: n.proc.poll() is not None, 20, "the end of the old daemon")
            n.proc = None
        check(kernel() == before, f"routes have changed when {i} ended by {how}")
        changes.read()
        n.start(impl, CONF, "-R")
        lab.wait(ready, 40, f"routes after the start of {impl}")
        lab.wait(lambda: "Wait timer" not in n.show("show status"), 40, f"the end of recovery of {impl}")
        check(kernel() == before, f"different routes of {impl} in the kernel")
        text = [t for t in changes.read().splitlines() if "proto bird" in t]
        # The original installs all routes again.
        check(impl == "ref" or not text, f"changes in the kernel: {text[:6]}")
    return f"{len(before)} lines of routes, 3 replacements"
