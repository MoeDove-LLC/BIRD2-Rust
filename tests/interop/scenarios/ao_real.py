"""TCP-AO sessions and changes of keys on Linux."""

import errno
from pathlib import Path
import re
import socket
import struct
import time

from netlab import check
from scenarios import bgp
from scenarios._kernel import capture, requires, Unavailable
from scenarios.bgp_state import edited, start, up


def probe(family=socket.AF_INET, algorithm="hmac(sha256)"):
    try:
        with socket.socket(family, socket.SOCK_STREAM) as s:
            s.setsockopt(socket.IPPROTO_TCP, 40, bytes(48))  # TCP_AO_INFO
            v6 = family == socket.AF_INET6
            addr = struct.pack("=H", family) + bytes(6 if v6 else 2)
            addr += socket.inet_pton(family, "2001:db8::2" if v6 else "192.0.2.2")
            key = struct.pack("=128s64siIH6B80s", addr, algorithm.encode(), 0, 0, 0,
                              128 if v6 else 32, 1, 1, 0, 0, 6, b"secret")
            try:
                s.setsockopt(socket.IPPROTO_TCP, 38, key)  # TCP_AO_ADD_KEY
            except OSError as e:
                if e.errno == errno.ENOENT:
                    raise Unavailable(f"TCP-AO algorithm {algorithm} unavailable") from e
                raise
    except OSError as e:
        if e.errno in (errno.ENOPROTOOPT, errno.EOPNOTSUPP, errno.EAFNOSUPPORT):
            raise Unavailable(f"TCP-AO {family.name} {algorithm}: {e.strerror}") from e
        raise


def key(i, secret, more="", algo="hmac sha256", ids=None):
    ids = ids or f"id {i};"
    return f'key {{ {ids} secret "{secret}"; algorithm {algo}; {more} }}; '


def keys(*ks):
    return "authentication ao; keys { " + "".join(ks) + "};"


def config(c, *ks):
    return edited(c, ("hold time 9;", "hold time 9; " + keys(*ks)))


def on_wire(path):
    data = Path(path).read_bytes()
    check(len(data) >= 24 and struct.unpack_from("=I", data, 20)[0] == 1, "expected Ethernet pcap")
    seen = set()
    pos = 24
    while pos < len(data):
        size = struct.unpack_from("=I", data, pos + 8)[0]
        pos += 16
        frame = data[pos:pos + size]
        pos += size
        check(len(frame) == size and frame[12:14] == b"\x08\x00", "expected IPv4")
        tcp = frame[14 + (frame[14] & 15) * 4:]
        options = tcp[20:(tcp[12] >> 4) * 4]
        ao = []
        while options and options[0]:
            if options[0] == 1:
                options = options[1:]
                continue
            check(len(options) >= 2 and 2 <= options[1] <= len(options), "bad TCP option")
            if options[0] == 29:
                ao.append(options[2:options[1]])
            options = options[options[1]:]
        check(len(ao) == 1 and len(ao[0]) == 14, f"expected one AO option with a 12-byte MAC: {ao}")
        seen.add((frame[26:30], ao[0][0], ao[0][1]))
    check(len({src for src, _, _ in seen}) == 2, f"expected AO in both directions: {seen}")
    return {(key_id, rnext) for _, key_id, rnext in seen}


def counters(n):
    lines = n.run("cat", "/proc/net/netstat").splitlines()
    for h, v in zip(lines[::2], lines[1::2]):
        if h.startswith("TcpExt:"):
            return {k: int(x) for k, x in zip(h.split()[1:], v.split()[1:]) if k.startswith("TCPAO")}
    raise Unavailable("no TcpExt counters")


def active(n):
    s = n.show("show protocols all b1")
    return tuple(int(x) for x in re.findall(r"(?:Current|RNext) key: +(\d+)", s))


@requires(probe, "tcpdump")
def test_wire(lab, a, b):
    n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False)
    # A connection collision could be counted in TCPAOBad.
    c2 = edited(c2, ("hold time 9;", "hold time 9; passive;"))
    with capture(lab, n1, "to-n2", "tcp", "port", "179") as path:
        for n, impl, c in ((n1, a, c1), (n2, b, c2)):
            n.start(impl, config(c, key(1, "one"), key(2, "two", "preferred;")))
        up(lab, n1, n2)
        bgp.exchange(lab, n1, n2)
        lab.wait(lambda: all(counters(n)["TCPAOGood"] > 5 for n in (n1, n2)), 10, "authenticated packets")
        lab.wait(lambda: all(active(n) == (2, 2) for n in (n1, n2)), 10, "the preferred key")
    seen = on_wire(path)
    check((2, 2) in seen, seen)
    for n in (n1, n2):
        c = counters(n)
        check(c["TCPAOBad"] == 0, c)


def refused(lab, a, b, other, counter):
    good = keys(key(1, "one"))
    n1, n2, _, c2 = start(lab, a, b, opts1=good, opts2=other)
    for _ in range(80):
        for n in (n1, n2):
            check(n.proto_state("b1")[1] != "Established", "unexpected session")
        time.sleep(0.1)
    counts = [counters(n)[counter] for n in (n1, n2)]
    check(sum(counts) > 0, f"{counter}: {counts}")
    n2.reconfigure(edited(c2, ("hold time 9; " + other, "hold time 9; " + good)))
    up(lab, n1, n2)
    bgp.exchange(lab, n1, n2)


@requires(probe)
def test_wrong_secret(lab, a, b):
    refused(lab, a, b, keys(key(1, "other")), "TCPAOBad")


@requires(probe)
def test_wrong_id(lab, a, b):
    refused(lab, a, b, keys(key(7, "one")), "TCPAOKeyNotFound")


@requires(probe)
def test_wrong_algorithm(lab, a, b):
    probe(algorithm="hmac(sha1)")
    refused(lab, a, b, keys(key(1, "one", algo="hmac sha1")), "TCPAOBad")


@requires(probe)
def test_no_auth(lab, a, b):
    refused(lab, a, b, "", "TCPAORequired")


def connection(n):
    endpoints = n.run("ss", "-tnH", "state", "established").split()[2:4]
    check(len(endpoints) == 2, "no established socket")
    return endpoints


@requires(probe, "tcpdump", "ss")
def test_rotation(lab, a, b):
    n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False)
    c2 = edited(c2, ("hold time 9;", "hold time 9; passive;"))
    one, two = key(1, "one"), key(2, "two")
    preferred = key(2, "two", "preferred;")

    def step(k1, k2, want):
        for n, c, ks in ((n1, c1, k1), (n2, c2, k2)):
            reply = n.reconfigure(config(c, *ks))
            check(any(code in (3, 4) for code, _ in reply), reply)
        lab.wait(lambda: (active(n1), active(n2)) == want, 15, f"keys {want}")
        check(connection(n1) == ports, "another connection")
        check(all(n.proto_state("b1")[1] == "Established" for n in (n1, n2)), "session lost")

    with capture(lab, n1, "to-n2", "tcp", "port", "179") as path:
        n1.start(a, config(c1, one))
        n2.start(b, config(c2, one))
        up(lab, n1, n2)
        bgp.exchange(lab, n1, n2)
        ports = connection(n1)
        step([one], [one], ((1, 1), (1, 1)))
        step([one, two], [one, two], ((1, 1), (1, 1)))
        step([one, preferred], [one, two], ((1, 2), (2, 1)))
        step([one, preferred], [one, preferred], ((2, 2), (2, 2)))
        old = key(1, "one", "deprecated;")
        step([old, two], [old, two], ((2, 2), (2, 2)))
        step([two], [two], ((2, 2), (2, 2)))
        n2.cli("disable s4")
        lab.wait(lambda: "10.2.0.0/16" not in n1.routes("protocol b1"), 10, "withdraw after rotation")
        check(connection(n1) == ports, "connection changed during withdrawal")
    seen = on_wire(path)
    check({(1, 1), (2, 2)} <= seen, seen)
    for n in (n1, n2):
        check(counters(n)["TCPAOBad"] == 0, n.log())
        # The link-local address may appear only after the start.
        bad = [line for line in n.log().splitlines()
               if re.search(r"<(ERR|WARN|BUG)>", line)
               and not line.endswith("<WARN> b1: Missing link-local address")]
        check(not bad, bad)


@requires(probe)
def test_forced_removal(lab, a, b):
    """Removing the active key may restart the session."""
    n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False)
    one, two = key(1, "one", "preferred;"), key(2, "two")
    n1.start(a, config(c1, one, two))
    n2.start(b, config(c2, one, two))
    up(lab, n1, n2)
    for n, c in ((n1, c1), (n2, c2)):
        reply = n.reconfigure(config(c, two))
        check(any(code in (3, 4) for code, _ in reply), reply)
    lab.wait(lambda: all(active(n) == (2, 2) and n.proto_state("b1")[1] == "Established"
                         for n in (n1, n2)), 45, "both peers using key 2")
    bgp.exchange(lab, n1, n2)
    n2.cli("disable s4")
    lab.wait(lambda: "10.2.0.0/16" not in n1.routes("protocol b1"), 10, "withdraw after key removal")
    up(lab, n1, n2)
    n2.cli("enable s4")
    bgp.exchange(lab, n1, n2)


def algorithm_test(family, name):
    algorithm = "cmac(aes128)" if name == "cmac aes128" else f"hmac({name.split()[1]})"

    @requires(lambda: probe(family, algorithm))
    def run(lab, a, b):
        n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False)
        for n, impl, c, tx, rx in ((n1, a, c1, 11, 22), (n2, b, c2, 22, 11)):
            if family == socket.AF_INET6:
                c = c.replace("192.0.2.", "2001:db8::")
                c = edited(c, ("ipv4 { import all;", "ipv4 { import all; extended next hop;"))
            n.start(impl, config(c, key(0, "secret", algo=name, ids=f"send id {tx}; recv id {rx};")))
        up(lab, n1, n2)
        bgp.exchange(lab, n1, n2)
        for n in (n1, n2):
            check("TCP-AO:" in n.show("show protocols all b1"), name)
    return run


for version, family in ((4, socket.AF_INET), (6, socket.AF_INET6)):
    for name in ("hmac md5", "hmac sha1", "hmac sha256", "hmac sha384", "hmac sha512", "cmac aes128"):
        globals()[f"test_ipv{version}_{name.replace(' ', '_')}"] = algorithm_test(family, name)


@requires(probe)
def test_other_preference(lab, a, b):
    """Only the new active peer tries another key when the preferred one is not shared."""
    n1, n2, *_ = start(lab, a, b, opts1=keys(key(1, "one"), key(2, "two", "preferred;")),
                       opts2=keys(key(1, "one")) + " passive;")
    lab.wait_up(n1, "b1", "Established", 60)
    bgp.exchange(lab, n1, n2)


test_other_preference.new_only = True


@requires(probe)
def test_neighbor_range(lab, a, b):
    """The original does not accept AO with a dynamic neighbor range."""
    n1, n2, c1, c2 = bgp.pair(lab, a, b, start=False)
    ks = key(1, "one"), key(2, "two", "preferred;")
    c1 = edited(c1, ("neighbor 192.0.2.2 as 65002;", 'neighbor range 192.0.2.0/24 as 65002; dynamic name "dyn";'))
    n1.start(a, config(c1, *ks))
    n2.start(b, config(c2, *ks))
    lab.wait_up(n2, "b1", "Established", 40)
    lab.wait(lambda: "10.1.0.0/16" in n2.routes("protocol b1"), 10, "routes from the dynamic peer")


test_neighbor_range.new_only = True
