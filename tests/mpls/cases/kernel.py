"""What protocol `kernel` does with label routes and settings of the kernel."""

import os
import random
import re
import socket
import time

from netlab import check
from scenarios._raw import inside
from traffic import PORT, Capture, Changes, label_routes, link, refused, router, send_flows

# Do not fragment. Python has no names for these.
IP_MTU_DISCOVER, IP_PMTUDISC_PROBE = 10, 3

COMMON = """
router id 192.0.2.{number};
mpls domain labels;
mpls table mtab;
protocol device {{ scan time 1; }}
protocol kernel {{ ipv4 {{ export all; }}; }}
protocol kernel klabels {{ scan time 1; debug {{ events, packets }}; mpls {{ table mtab; {export} }}; {options} }}
protocol static swaps {{ mpls {{ table mtab; }}; {swaps} }}
protocol static pushes {{ ipv4; {pushes} }}
"""


def conf(number, swaps="", pushes="", export="export all;", options=""):
    return COMMON.format(number=number, swaps=swaps, pushes=pushes, export=export, options=options)


def scans(node):
    return node.log().count("Scanning routing table")


def check_scans(lab, node, what):
    """Three scans find what is there and change nothing."""
    updates = lambda: len(re.findall(": (updating|installing|deleting)", node.log()))
    changes, count, before = Changes(node), scans(node), updates()
    lab.wait(lambda: scans(node) >= count + 3, 10, "three scans")
    check(changes.read() == [] and updates() == before, f"{what}: scans change routes")
    check(not refused(node), f"{what}: {refused(node)}")


def test_weights(lab):
    """a sends packets of many flows with a label to p, which divides them among three links to b."""
    a, p, b = (router(lab, n, f"192.0.2.{i}/32") for i, n in enumerate("apb", 1))
    link(lab, a, p, ("10.0.1.1/24", "10.0.1.2/24"))
    for i in (2, 3, 4):
        names = lab.link(p, b, (f"10.0.{i}.1/24", f"10.0.{i}.2/24"), names=(f"b{i}", f"p{i}"))
        lab.wait(lambda: "state UP" in p.ip("link", "show", "dev", names[0]), 10, names[0])
    # The whole networks belong to the routers.
    a.ip("addr", "add", "10.9.0.0/16", "dev", "lo")
    b.ip("addr", "add", "198.51.100.0/24", "dev", "lo")
    a.start("new", conf(1, pushes="route 198.51.100.0/24 via 10.0.1.2 mpls 100;"))
    lab.wait(lambda: "encap mpls  100" in a.kernel_routes(), 10, "the route of a")
    sources = [f"10.9.{i // 200}.{i % 200 + 1}" for i in range(400)]
    targets = [f"198.51.100.{i}" for i in range(1, 11)]
    counts = Capture(*((b, f"p{i}") for i in (2, 3, 4)))
    is_enhanced = "enhanced" in lab.kernel

    def shares(weights):
        hops = "".join(f" via 10.0.{i}.2 mpls 200 weight {w}" for i, w in enumerate(weights, 2))
        config = conf(2, swaps=f"route mpls 100{hops};")
        if p.proc:
            p.reconfigure(config)
        else:
            p.start("new", config)
        lab.wait(lambda: 100 in label_routes(p), 10, "the label route")
        # The present version of it, not the one before
        p.cli("show route table mtab all")
        check_scans(lab, p, weights)
        counts.read()
        send_flows(a, sources, targets)
        found = counts.read()
        check(set(k[2] for k in found) <= {(200,)}, f"labels are {found}")
        total = sum(found.values())
        check(total == len(sources) * len(targets), f"{total} packets came")
        return [found.get(("b", f"p{i}", (200,)), 0) / total for i in range(2, 2 + len(weights))]

    # With the usual module, there are at most 16 parts.
    cases = [((1, 3), None), ((2, 2, 2), None), ((10, 20, 30), None), ((1, 256), (1, 15)), ((90, 100), (7, 8))]
    texts = []
    for weights, parts in cases:
        wanted = weights if is_enhanced or not parts else parts
        found = shares(weights)
        for share, w in zip(found, wanted):
            check(abs(share - w / sum(wanted)) < 0.03, f"weights {weights}: shares are {found}")
        texts.append(":".join(map(str, weights)) + " " + " ".join(f"{100 * s:.1f}" for s in found))
    p.stop()
    check(label_routes(p) == {}, f"p left {label_routes(p)}")
    return "per cent: " + ", ".join(texts)


def test_mtu(lab):
    """Only mpls-router-enhanced knows the MTU of a label route, and the usual module refuses it."""
    p = one_router(lab)
    mtus = [None, 1400, 68, 9000, 67, 70000]
    swaps = "".join(f"route mpls {100 + i} via 10.0.1.2 mpls 200;" for i in range(len(mtus)))
    cases = "".join(f"{100 + i}: krt_mtu = {m};" for i, m in enumerate(mtus) if m)
    p.start("new", conf(1, swaps=swaps, export=f"export filter {{ case net.label {{ {cases} }} accept; }};"))
    lab.wait(lambda: len(label_routes(p)) == len(mtus), 10, "label routes")
    check_scans(lab, p, "routes with an MTU")
    found = [re.findall(r"mtu (\d+)", r) for _, r in sorted(label_routes(p).items())]
    # Values which the kernel would refuse are left out.
    wanted = [[], ["1400"], ["68"], ["9000"], [], []] if "enhanced" in lab.kernel else [[]] * len(mtus)
    check(found == wanted, f"MTU of routes is {found}")
    return f"{sum(map(len, found))} routes with an MTU"


def test_wrong_version(lab):
    """The module says that it is the enhanced one, but refuses weights and MTU."""
    if "enhanced" in lab.kernel:
        return "only for the usual module"
    p = one_router(lab)
    # The daemon sees another description of the module than there is.
    fake(lab, p, "mount -t tmpfs tmp /sys/module", "mkdir /sys/module/mpls_router", "echo 9.9 > /sys/module/mpls_router/version")
    swaps = "route mpls 100 via 10.0.1.2 mpls 200 weight 3 via 10.0.1.3 mpls 300; route mpls 101 via 10.0.1.2;"
    p.start("new", conf(1, swaps=swaps, export="export filter { krt_mtu = 1400; accept; };"))
    lab.wait(lambda: len(label_routes(p)) == 2, 10, "label routes")
    route = label_routes(p)[100]
    check(route.count("as to 200") == 3 and route.count("as to 300") == 1, f"the route is {route}")
    warnings = p.log().count("Kernel refuses weights and MTU of label routes")
    check(warnings == 1, f"{warnings} warnings")
    check_scans(lab, p, "repeated next hops")
    p.reconfigure(conf(1, swaps=swaps.replace("weight 3", "weight 2"), export="export filter { krt_mtu = 1300; accept; };"))
    lab.wait(lambda: label_routes(p)[100].count("as to 200") == 2, 10, "the changed route")
    check(p.log().count("Kernel refuses weights") == 1 and not refused(p), "the same is tried again")


def test_mtu_of_packets(lab):
    """The MTU of a label route is that of packets with all their labels."""
    a, p, b = (router(lab, n, f"192.0.2.{i}/32") for i, n in enumerate("apb", 1))
    link(lab, a, p, ("10.0.1.1/24", "10.0.1.2/24"))
    link(lab, p, b, ("10.0.2.1/24", "10.0.2.2/24"))
    b.ip("addr", "add", "198.51.100.1/32", "dev", "lo")
    a.start("new", conf(1, pushes="route 198.51.100.1/32 via 10.0.1.2 mpls 100;"))
    p.start("new", conf(2, swaps="route mpls 100 via 10.0.2.2 mpls 200/300;", export="export filter { krt_mtu = 1000; accept; };"))
    lab.wait(lambda: "encap mpls  100" in a.kernel_routes() and 100 in label_routes(p), 10, "routes")
    counts = Capture((b, "to-p"))
    came = {}
    # Labels of 8 octets and the headers of IP and UDP
    for size in (1000 - 8 - 28, 1001 - 8 - 28):
        with inside(a), socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.setsockopt(socket.IPPROTO_IP, IP_MTU_DISCOVER, IP_PMTUDISC_PROBE)
            s.sendto(bytes(size), ("198.51.100.1", PORT))
        time.sleep(0.3)
        came[size] = sum(counts.read().values())
    check(list(came.values()) == [1, 0 if "enhanced" in lab.kernel else 1], f"packets by their size: {came}")
    return f"packets by their size: {came}"


def fake(lab, node, *commands):
    """Change what the daemon sees of the system by commands before its start."""
    with open(node.path("bird"), "w") as f:
        f.write("\n".join(["#!/bin/sh", "set -e", *commands, f'exec {lab.binaries["new"]} "$@"', ""]))
    os.chmod(node.path("bird"), 0o755)
    lab.binaries["new"] = node.path("bird")


def one_router(lab):
    p = router(lab, "p", "192.0.2.1/32")
    p.ip("link", "add", "d0", "type", "dummy")
    p.ip("addr", "add", "10.0.1.1/24", "dev", "d0")
    p.ip("link", "set", "d0", "up")
    return p


def setting(node, name, value=None):
    """Read or change `net.mpls.NAME`."""
    path = "/proc/sys/net/mpls/" + name
    if value is not None:
        node.run("sh", "-c", f"echo {value} > '{path}'")
    return int(node.run("cat", path))


def enter(node, command):
    """The program sysctl is not everywhere."""
    prefix, _, assignment = command.partition(" net.mpls.")
    check(prefix == "sysctl -w", f"unknown command {command}")
    name, _, value = assignment.partition("=")
    setting(node, name.translate(str.maketrans("./", "/.")), value)


def settings(node):
    return setting(node, "platform_labels"), setting(node, "conf/lo/input"), setting(node, "conf/d0/input")


def test_settings(lab):
    """The daemon says which settings are missing, and changes them only when it is told to."""
    p = lab.node("p")
    p.ip("link", "add", "d0", "type", "dummy")
    p.ip("addr", "add", "10.0.1.1/24", "dev", "d0")
    p.ip("link", "set", "d0", "up")
    check(settings(p) == (0, 0, 0), f"this kernel begins with {settings(p)}")
    swaps = "route mpls 100 via 10.0.1.2 mpls 200;"
    more = swaps + "route mpls 20000 via 10.0.1.2; route mpls 20001 unreachable;"
    has = lambda *labels: lambda: sorted(label_routes(p)) == [*labels] and not refused(p)

    def stop():
        p.stop()
        check(not refused(p), refused(p))
        os.remove(p.path("bird.log"))

    p.start("new", conf(1, swaps=swaps))
    message = lambda: re.findall(r"<WARN> klabels: (.*), run: (.*)", p.log())
    lab.wait(message, 10, "a message")
    count = scans(p)
    lab.wait(lambda: scans(p) > count + 2, 10, "scans")
    check([m[0] for m in message()] == ["Kernel accepts no labels"], f"messages are {message()}")
    check(settings(p) == (0, 0, 0) and not refused(p), f"{settings(p)} {refused(p)}")
    check("!" in p.show("show route table mtab"), p.show("show route table mtab"))
    enter(p, message()[0][1])
    lab.wait(has(100), 10, "the route after the command")
    check("!" not in p.show("show route table mtab"), p.show("show route table mtab"))
    p.reconfigure(conf(1, swaps=more))
    lab.wait(lambda: len(message()) == 2, 10, "another message")
    check(message()[1][0] == "Kernel accepts only labels below 10000", f"messages are {message()}")
    stop()
    check(settings(p) == (10000, 0, 0), f"settings are {settings(p)}")

    setting(p, "platform_labels", 0)
    p.start("new", conf(1, swaps=swaps, options="mpls setup;"))
    lab.wait(has(100), 10, "the route")
    check(settings(p) == (128, 1, 0), f"settings are {settings(p)}")
    p.reconfigure(conf(1, swaps=more, options="mpls setup;"))
    lab.wait(has(100, 20000), 10, "both routes")
    check(settings(p) == (32768, 1, 0) and message() == [], f"{settings(p)} {message()}")
    text = p.show("show mpls kernel")
    check(re.search(r"Labels: +below 32768\n", text) and re.search(r"\nlo +accepted +---", text), text)
    check(re.search(r"Settings by: +BIRD\n", text) and "d0" not in text, text)
    stop()
    check(settings(p) == (0, 0, 0), f"settings are {settings(p)} at the end")

    # A lower limit would remove the route of somebody else.
    setting(p, "platform_labels", 20)
    p.start("new", conf(1, swaps=swaps, options="mpls setup;"))
    lab.wait(has(100), 10, "the route")
    p.ip("-f", "mpls", "route", "add", "50", "via", "inet", "10.0.1.9")
    stop()
    check(has(50)() and settings(p) == (128, 0, 0), f"{label_routes(p)} {settings(p)}")
    p.ip("-f", "mpls", "route", "del", "50")

    # Settings which are left to the administrator, or changed by him
    p.start("new", conf(1, swaps=more, options="mpls setup;"))
    lab.wait(has(100, 20000), 10, "the route")
    setting(p, "platform_labels", 40000)
    stop()
    check(settings(p) == (40000, 0, 0), f"settings are {settings(p)}")
    setting(p, "platform_labels", 0)
    p.start("new", conf(1, swaps=swaps, options="mpls setup;"))
    lab.wait(has(100), 10, "the route")
    p.reconfigure(conf(1, swaps=swaps))
    stop()
    check(settings(p) == (128, 1, 0), f"settings are {settings(p)}")

    # As long as the routes stay, so do the settings.
    setting(p, "platform_labels", 0)
    setting(p, "conf/lo/input", 0)
    p.start("new", conf(1, swaps=swaps, options="mpls setup; persist;"))
    lab.wait(has(100), 10, "the route")
    stop()
    check(has(100)() and settings(p) == (128, 1, 0), f"{label_routes(p)} {settings(p)}")
    # A protocol with another name gets them.
    p.start("new", conf(1, swaps=swaps, options="mpls setup;"))
    lab.wait(has(100), 10, "the route")
    setting(p, "platform_labels", 0)
    setting(p, "conf/lo/input", 0)
    lab.wait(has(100), 10, "the route after somebody has changed the settings")
    p.reconfigure(conf(1, swaps=swaps, options="mpls setup;").replace("klabels", "other"))
    lab.wait(lambda: p.proto_state("other")[0] == "up", 10, "the other protocol")
    stop()
    check(settings(p) == (0, 0, 0), f"settings are {settings(p)} after another protocol")


def warnings(node):
    return re.findall(r"<WARN> klabels: (.*)", node.log())


def test_late_module(lab):
    """The module is loaded after the start of the daemon."""
    p = one_router(lab)
    fake(lab, p, "mount -t tmpfs tmp /proc/sys/net/mpls")
    setting(p, "platform_labels", 0)
    p.start("new", conf(1, swaps="route mpls 100 via 10.0.1.2 mpls 200;", options="mpls setup;"))
    lab.wait(lambda: scans(p) > 2, 10, "scans")
    check(warnings(p) == ["Kernel has no MPLS, run: modprobe mpls_router"], f"messages are {warnings(p)}")
    check("!" in p.show("show route table mtab") and not refused(p), f"{p.show('show route table mtab')} {refused(p)}")
    check("Module: " in p.show("show mpls kernel") and "none" in p.show("show mpls kernel"), p.show("show mpls kernel"))
    p.run("nsenter", "-t", p.proc.pid, "-m", "umount", "/proc/sys/net/mpls")
    lab.wait(lambda: 100 in label_routes(p), 10, "the route")
    check(len(warnings(p)) == 1 and not refused(p), f"{warnings(p)} {refused(p)}")
    p.stop()
    check(settings(p)[0] == 0 and not refused(p), f"{settings(p)} {refused(p)}")


def test_read_only_settings(lab):
    """The daemon has to change settings, but may not do that. This is usual in containers."""
    p = one_router(lab)
    fake(lab, p, "mount --bind /proc/sys /proc/sys", "mount -o remount,ro,bind /proc/sys")
    setting(p, "platform_labels", 0)
    setting(p, "conf/lo/input", 0)
    p.start("new", conf(1, swaps="route mpls 100 via 10.0.1.2 mpls 200;", options="mpls setup;"))
    lab.wait(lambda: scans(p) > 2, 10, "scans")
    why = " and does not let us change that (Read-only file system), run: "
    found = [w.split(why) for w in warnings(p)]
    check([w[0] for w in found] == ["Kernel drops packets with labels from lo", "Kernel accepts no labels"], f"{warnings(p)}")
    for _, command in found:
        enter(p, command)
    lab.wait(lambda: 100 in label_routes(p), 10, "the route")
    p.stop()
    check(settings(p) == (128, 1, 0) and len(warnings(p)) == 2 and not refused(p), f"{settings(p)} {p.log()}")


def test_routes_to_nowhere(lab):
    """The kernel refuses label routes which are not unicast. They are not sent, are not taken for
    refused ones, and cause no work."""
    p = one_router(lab)
    p.ip("link", "add", "d1", "type", "dummy")

    def seldom(swaps, export="export all;"):
        return conf(1, swaps=swaps, export=export).replace("klabels { scan time 1;", "klabels { scan time 1000;")

    good, lost = "route mpls 101 via 10.0.1.2 mpls 200;", "route mpls 100 unreachable; route mpls 102 blackhole;"
    p.start("new", seldom(good + lost))
    lab.wait(lambda: 101 in label_routes(p), 10, "the label route")
    count = scans(p)

    def interface_comes_up():
        p.ip("link", "set", "d1", "up")
        lab.wait(lambda: "d1 up" in p.show("show interfaces"), 5, "the interface to be up")
        time.sleep(1.5)
        p.ip("link", "set", "d1", "down")
        lab.wait(lambda: "d1 up" not in p.show("show interfaces"), 5, "the interface to be down")

    interface_comes_up()
    check(scans(p) == count and p.log().count("installing") == 1, p.log())
    check("!" not in p.show("show route table mtab"), p.show("show route table mtab"))
    check(", 1 exported" in p.show("show protocols all klabels"), p.show("show protocols all klabels"))
    # A route which gets lost is removed, and comes back.
    p.reconfigure(seldom("route mpls 101 unreachable;" + lost))
    lab.wait(lambda: label_routes(p) == {}, 5, "the lost route to be removed")
    p.reconfigure(seldom(good + lost))
    lab.wait(lambda: 101 in label_routes(p), 5, "the route again")
    # The same when it is the filter who does not want them
    p.reconfigure(seldom(good + "route mpls 103 via 10.0.1.2;", "export filter { if net.label = 103 then dest = RTD_BLACKHOLE; accept; };"))
    lab.wait(lambda: "103: installing" in p.log(), 5, "the scan after the change")
    count = scans(p)
    interface_comes_up()
    check(sorted(label_routes(p)) == [101] and scans(p) == count, f"{label_routes(p)}\n{p.log()}")
    check(not refused(p), refused(p))


def test_routes_of_others(lab):
    """Another program has a route for a label. The kernel does not look at the origin of a label route
    when it is told to delete or to replace it."""
    p = one_router(lab)
    others = lambda what, *args: p.ip("-f", "mpls", "route", what, "100", *args)
    others("add", "via", "inet", "10.0.1.99")

    def expect(what, *lines, **options):
        """The kernel has these label routes, here with the last numbers of their gateways."""
        swaps = "".join(f"route mpls {label} via 10.0.1.{a} weight 2 via 10.0.1.{b};" for label, a, b in lines)
        if p.proc:
            p.reconfigure(conf(1, swaps=swaps))
        else:
            # After a restart, too, it is not a route of the previous daemon.
            p.start("new", conf(1, swaps=swaps), "-R")
        wanted = {label: {str(a), str(b)} for label, a, b in lines}
        wanted[100] = options.get("other", {"99"})
        found = lambda: {label: set(re.findall(r"10\.0\.1\.(\d+)", r)) for label, r in label_routes(p).items()}
        lab.wait(lambda: found() == wanted, 5, f"{what}, there are {found()}")
        count = scans(p)
        lab.wait(lambda: scans(p) >= count + 2, 10, "scans")
        check(found() == wanted, f"{what}: {found()} after a scan")

    expect("the route of somebody else", (100, 2, 3))
    expect("another label", (100, 2, 3), (101, 4, 5))
    check("weights and MTU" not in p.log(), "this has nothing to do with weights")
    expect("a changed route", (100, 6, 7), (101, 4, 6))
    expect("no route of ours", (101, 4, 6))
    expect("the same again", (100, 6, 7), (101, 4, 6))
    others("del")
    expect("our own route", (100, 6, 7), (101, 4, 6), other={"6", "7"})
    others("replace", "via", "inet", "10.0.1.98")
    expect("somebody else has replaced it", (100, 6, 7), (101, 4, 6), other={"98"})
    p.stop()
    check(list(label_routes(p)) == [100], f"{label_routes(p)}")


def test_refused_changes(lab):
    """The kernel does not accept a new version of a route and still has the old one."""
    p = one_router(lab)

    def configure(route):
        text = conf(1, swaps=route).replace("klabels { scan time 1;", "klabels { scan time 1000;")
        p.reconfigure(text) if p.proc else p.start("new", text)

    old, new = ("route mpls 100 via 10.0.1.2 mpls 200;", "route mpls 100 via 10.0.1.3 mpls 200;")
    # Implicit null is not a label for packets.
    bad = "route mpls 100 via 10.0.1.4 mpls 3;"
    configure(old)
    lab.wait(lambda: "10.0.1.2 " in label_routes(p).get(100, ""), 5, "the route")
    count = scans(p)
    for route, gateway in ((new, "10.0.1.3 "), ("", None), (old, "10.0.1.2 ")):
        configure(bad)
        lab.wait(lambda: "!" in p.show("show route table mtab"), 5, "a refused change")
        configure(route)
        found = lambda: label_routes(p).get(100)
        lab.wait(lambda: gateway in (found() or "") if gateway else not found(), 5, f"the route after {gateway}")
    check(scans(p) == count, "it takes scans to repair the routes")
    p.stop()
    check(label_routes(p) == {}, f"{label_routes(p)}")


def test_random_routes(lab):
    """Thousands of label routes of all kinds: the kernel takes each of them, and shows it as expected."""
    p = one_router(lab)
    p.ip("link", "add", "d1", "type", "dummy")
    p.ip("link", "set", "d1", "up")
    p.ip("addr", "add", "2001:db8::1/64", "dev", "d1", "nodad")
    seed = 1
    rnd = random.Random(seed)

    def hop():
        gateway = rnd.choice([f"10.0.1.{rnd.randint(2, 200)}", f"2001:db8::{rnd.randint(2, 200):x}"])
        labels = [str(rnd.choice([0, 2, 16, 1048575, rnd.randint(17, 1048574)])) for _ in range(rnd.choice([0, 1, 1, 2, 3, 16]))]
        return f" via {gateway}" + (" mpls " + "/".join(labels) if labels else "")

    def route(label):
        if rnd.random() < 0.1:
            return f'route mpls {label} via "{rnd.choice(["lo", "d0"])}";'
        # Next hops of one route are different.
        hops = {hop(): None for _ in range(rnd.choice([1, 1, 2, 3, 5, 15, 16, 17, 20]))}
        weights = rnd.choice([[1], [1, 2, 3], [1, 256], range(1, 257)])
        return f"route mpls {label}" + "".join(f"{h} weight {rnd.choice(weights)}" for h in hops) + ";"

    count = 2000
    config = lambda: conf(1, swaps="\n".join(route(1000 + i) for i in range(count)), export="export filter { if net.label % 3 = 0 then krt_mtu = net.label; accept; };")
    p.start("new", config())
    lab.wait(lambda: len(label_routes(p)) == count, 20, "routes")
    check_scans(lab, p, f"random routes with the seed {seed}")
    # Every route changes.
    p.reconfigure(config())
    lab.wait(lambda: "!" not in p.show("show route table mtab"), 10, "changed routes")
    check_scans(lab, p, "changed routes")
    p.stop()
    check(label_routes(p) == {} and not refused(p), f"{len(label_routes(p))} routes are left")
    return f"{2 * count} routes"
