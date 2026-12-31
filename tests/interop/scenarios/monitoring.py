"""BMP and MRT: contents of messages and files. Two routers with the same
configuration and equal neighbors must produce the same."""

import glob
import ipaddress
import os
import re
import socket
import struct

from netlab import check, sh
from scenarios._raw import inside
from scenarios.services import tool

NEIGHBOR = """
router id 2.2.2.2;
protocol device {}
protocol static s4 { ipv4;
  route 10.1.0.0/16 blackhole;
  route 10.2.0.0/16 blackhole { bgp_community.add((65002,1)); bgp_large_community.add((65002,1,2)); };
  route 10.3.0.0/17 blackhole { bgp_path.prepend(100000); bgp_origin = ORIGIN_EGP; };
}
protocol static s6 { ipv6; route 2001:db8:1::/48 blackhole; route 2001:db8:2::/48 blackhole { bgp_ext_community.add((rt,1,2)); }; }
protocol bgp b1 {
  /* as original */
  local 192.0.2.2 as 65002; neighbor 192.0.2.1 as 65001;
  hold time 60; connect delay time 0; connect retry time 1; error wait time 1, 1;
  ipv4 { import all; export where source = RTS_STATIC; %s };
  ipv6 { import all; export where source = RTS_STATIC; next hop self; %s };
}
"""
ROUTER = """
router id 1.1.1.1;
protocol device {}
protocol bgp b1 {
  /* as original */
  local 192.0.2.1 as 65001; neighbor 192.0.2.2 as 65002;
  hold time 60; error wait time 1, 1; passive;
  ipv4 { export all; import table; import filter { if net = 10.1.0.0/16 then reject; bgp_med = 5; accept; }; %s };
  ipv6 { export all; import table; import all; %s };
}
"""
BMP = """
protocol bmp m1 { %s station address ip 198.51.100.2 port 1790;
  monitoring rib in pre_policy; monitoring rib in post_policy; }
"""


def pair(lab, i=0):
    """A router and its neighbor."""
    r, p = lab.node(f"r{i}"), lab.node(f"p{i}")
    names = lab.link(r, p, ("192.0.2.1/24", "192.0.2.2/24"))
    # Link-local addresses must be the same everywhere.
    for k, n, name in ((1, r, names[0]), (2, p, names[1])):
        n.ip("link", "set", name, "down")
        n.ip("link", "set", name, "address", f"02:00:00:00:00:0{k}")
        n.ip("link", "set", name, "up")
        n.ip("addr", "add", f"2001:db8::{k}/64", "dev", name)
    return r, p


def connect(lab, r, p, impl, other, conf, channel="", more=""):
    p.start(other, NEIGHBOR % (channel, channel) + more)
    r.start(impl, conf + ROUTER % (channel, channel))
    for n in (r, p):
        lab.wait_up(n, "b1", "Established")


def both(lab, a, b, run):
    """Run the same with both implementations; the neighbor is always the second."""
    results = [run(impl, *pair(lab, i)) for i, impl in enumerate((a, b))]
    for x, y in zip(*results):
        check(x == y, "different results:\n" + "\n".join(f"{s} {m}" for s, m in differences(x, y)))


def differences(x, y):
    return [("first ", m) for m in x if m not in y] + [("second", m) for m in y if m not in x] or [("counts", (len(x), len(y)))]


# --- BMP ------------------------------------------------------------------


class Collector:
    def __init__(self, lab, router, *args):
        self.lab, self.node, self.args = lab, lab.node("c" + router.name), args
        lab.link(router, self.node, ("198.51.100.1/24", "198.51.100.2/24"))
        self.path = self.node.path("out")
        self.start()

    def start(self):
        self.position = 0
        self.proc = tool(self.node, "bmp_collector.py", self.path, "--hex", *self.args)
        self.lab.wait(lambda: ":1790" in self.node.run("ss", "-ltn"), 10, "monitoring station")

    def stop(self):
        self.proc.terminate()
        self.proc.wait(5)

    def messages(self):
        with open(self.path) as f:
            lines = f.read().split("\n")[:-1]
        return [message(bytes.fromhex(l)) for l in lines]

    def take(self, what, *counts):
        """Messages after the last call, when there are so many of the given kinds."""

        def found():
            new = self.messages()[self.position :]
            return all(sum(k in m for m in new) >= n for k, n in counts)

        self.lab.wait(found, 25, what)
        new = self.messages()[self.position :]
        self.position += len(new)
        return sorted(new)


VIEWS = {0: "pre", 0x40: "post", 0x10: "out-pre", 0x50: "out-post"}


def message(m):
    """Text of a message without times and ports."""
    check(m[0] == 3, "wrong version")
    typ, b = m[1], m[2:]
    if typ in (4, 5):
        return f"{'initiation' if typ == 4 else 'termination'} {b.hex()}"
    kind, flags, rd, addr, asn, rid = struct.unpack("!BBQ16sII", b[:34])
    peer = f"peer {kind} {rd:x} {ipaddress.ip_address(addr if any(addr[:12]) else addr[12:])} {asn} {rid:x}"
    b = b[42:]
    if typ == 0:
        view = VIEWS.get(flags & 0x7F, f"flags {flags:x}")
        return f"route {peer} {view} {update(b)}"
    if typ == 2:
        return f"down {peer} {flags:x} {b.hex()}"
    if typ == 3:
        return f"up {peer} {flags:x} {b[:16].hex()} {b[20:].hex()}"
    return f"type {typ} {peer} {b.hex()}"


def update(b):
    """Kind and body of an UPDATE message with a single network."""
    check(b[:16] == b"\xff" * 16 and struct.unpack("!HB", b[16:19]) == (len(b), 2), "wrong header of UPDATE")
    b = b[19:]
    if len(b) == 4 or (b[:4] == b"\0\0\0\6" and b[5] == 15):
        return f"eor {b.hex()}"
    is_withdraw = b[:2] != b"\0\0" or b[5] == 15
    return f"{'withdraw' if is_withdraw else 'announce'} {b.hex()}"


def test_bmp_messages(lab, a, b):
    """Initial synchronisation, changes and ends of sessions."""

    def run(impl, r, p):
        c = Collector(lab, r)
        connect(lab, r, p, impl, b, BMP % "disabled;")
        lab.wait(lambda: len(r.routes()) == 4, 10, "routes")
        r.cli("enable m1")
        out = [c.take("synchronisation", ("eor", 4), (" pre announce", 5), (" post announce", 4))]
        check(len(out[0]) == 1 + 1 + 4 + 9, f"number of messages: {out[0]}")
        p.cli("disable s4")
        out.append(c.take("withdrawals", (" pre withdraw", 3), (" post withdraw", 2)))
        p.cli("disable s6")
        out.append(c.take("withdrawals", (" pre withdraw", 2), (" post withdraw", 2)))
        p.cli("enable s4")
        out.append(c.take("announcements", (" pre announce", 3), (" post announce", 2)))
        # The neighbor ends the session, then we do.
        p.cli("disable b1")
        out.append(c.take("end of the session", ("down", 1)))
        p.cli("enable b1")
        new = c.take("new session", ("up", 1), ("eor", 4), (" pre announce", 3), (" post announce", 2))
        # The original sends routes twice when they have come before it sends the table.
        out.append(sorted(set(new)))
        r.cli("disable b1")
        out.append(c.take("end of the session", ("down", 1)))
        r.cli("disable m1")
        out.append(c.take("termination", ("termination", 1)))
        return out

    both(lab, a, b, run)


def test_bmp_add_path(lab, a, b):
    """Several paths for a network."""

    def run(impl, r, p):
        c = Collector(lab, r)
        second = "protocol static x4 { ipv4 { preference 150; }; route 10.2.0.0/16 blackhole { bgp_med = 7; }; }"
        connect(lab, r, p, impl, b, BMP % "disabled;", "add paths;", second)
        lab.wait(lambda: len(r.routes("where net = 10.2.0.0/16").get("10.2.0.0/16", [])) >= 2, 10, "both paths")
        r.cli("enable m1")
        out = [c.take("synchronisation", ("eor", 4), (" pre announce", 6), (" post announce", 5))]
        p.cli("disable x4")
        out.append(c.take("withdrawal", (" pre withdraw", 1), (" post withdraw", 1)))
        return out

    both(lab, a, b, run)


def test_bmp_station_returns(lab, a, b):
    """Everything is sent again after a loss of the station."""

    def run(impl, r, p):
        c = Collector(lab, r)
        connect(lab, r, p, impl, b, BMP % "disabled;")
        lab.wait(lambda: len(r.routes()) == 4, 10, "routes")
        r.cli("enable m1")
        kinds = (("up", 1), ("eor", 4), (" pre announce", 5), (" post announce", 4))
        first = c.take("synchronisation", *kinds)
        c.stop()
        lab.wait(lambda: r.proto_state("m1")[0] == "start", 10, "loss of the station")
        c.start()
        second = c.take("another synchronisation", *kinds)
        check(first == second, f"different messages: {differences(first, second)}")
        return [first]

    both(lab, a, b, run)


def test_bmp_short_session(lab, a, b):
    """The end of a session comes in the same segment as its beginning."""

    def bgp(kind, data=b""):
        return b"\xff" * 16 + struct.pack("!HB", 19 + len(data), kind) + data

    def run(impl, r, p):
        c = Collector(lab, r)
        r.start(impl, BMP % "" + ROUTER % ("", ""))
        lab.wait_up(r, "m1", "Established")

        def session():
            with inside(p), socket.create_connection(("192.0.2.1", 179), 2, ("192.0.2.2", 0)) as s:
                s.settimeout(2)
                # IPv4 and AS numbers of 4 octets: the original marks Peer Down when they are missing.
                capabilities = bytes([1, 4, 0, 1, 0, 1, 65, 4]) + struct.pack("!I", 65002)
                parameters = bytes([2, len(capabilities)]) + capabilities
                s.sendall(bgp(1, struct.pack("!BHHIB", 4, 65002, 60, 0x02020202, len(parameters)) + parameters))
                if not s.recv(4096):
                    raise ConnectionError("refused")
                s.sendall(bgp(4) + bgp(3, bytes([6, 7])))
                while s.recv(4096):
                    pass
            return True

        for _ in range(3):
            lab.wait(session, 15, "a connection")
        messages = c.take("the sessions", ("up", 3), ("down", 3))
        r.cli("show protocols")
        return [[m for m in messages if m.startswith(("up", "down"))]]

    both(lab, a, b, run)


def test_bmp_exported(lab, a, b):
    """What a router reports as sent is what its neighbor reports as received."""
    r, p = pair(lab)
    cr, cp = Collector(lab, r), Collector(lab, p)
    # The first one exports, so the roles are changed.
    opts = "monitoring rib out pre_policy; monitoring rib out post_policy; monitoring rib local;"
    conf = NEIGHBOR % (("export table;",) * 2) + (BMP % "disabled;").replace("monitoring rib in pre_policy; monitoring rib in post_policy;", opts)
    p.start(a, conf)
    r.start(b, ROUTER % ("", "") + BMP % "disabled;")
    lab.wait_up(r, "b1", "Established")
    lab.wait(lambda: len(r.routes()) == 4, 10, "routes")
    for n in (r, p):
        n.cli("enable m1")

    def compare(what, count):
        out = cp.take(what, *((f" {v} {k}", n) for v in ("out-pre", "out-post") for k, n in count))
        received = cr.take(what, *((f" pre {k}", n) for k, n in count))
        view = lambda list, name: sorted(m.split(f" {name} ")[1] for m in list if f" {name} " in m)
        # The receiver adds LOCAL_PREF, which changes the length of attributes too.
        plain = lambda m: (m[:13] + m[17:].replace("40050400000064", "")) if m.startswith("announce 0000") else m
        sent, got = sorted(map(plain, view(out, "out-post"))), sorted(map(plain, view(received, "pre")))
        check(sent == got, f"different routes in {what}: {differences(sent, got)}")
        return out

    first = compare("synchronisation", (("announce", 5), ("eor", 2)))
    local = [m for m in first if m.startswith("route peer 3")]
    check(sum("announce" in m for m in local) == 5, f"best routes: {local}")
    p.cli("disable s4")
    compare("withdrawals", (("withdraw", 3),))
    p.cli("enable s4")
    compare("announcements", (("announce", 3),))


test_bmp_exported.new_only = True


def test_bmp_vrf(lab, a, b):
    """The neighbor and the station are reachable only in a VRF; the connection with
    the station has a password."""
    r, p = pair(lab)
    c = Collector(lab, r, "secret")
    r.ip("link", "add", "red", "type", "vrf", "table", "100")
    r.ip("link", "set", "red", "up")
    for name in (p.name, c.node.name):
        r.ip("link", "set", f"to-{name}", "master", "red")
    # Addresses of IPv6 are lost by that.
    r.ip("addr", "replace", "2001:db8::1/64", "dev", f"to-{p.name}")
    tables = "ipv4 table t4; ipv6 table t6;"
    conf = ROUTER.replace("protocol bgp b1 {", 'protocol bgp b1 { vrf "red";') % ("table t4;", "table t6;")
    opts = 'vrf "red"; route distinguisher 65000:7 vrf "red"; monitoring rib local; authentication md5; password "%s";'
    p.start(b, NEIGHBOR % ("", ""))
    r.start(a, tables + conf + BMP % (opts % "wrong"))
    lab.wait_up(r, "b1", "Established")
    lab.wait(lambda: all(len(r.routes(f"table {t}")) == 2 for t in ("t4", "t6")), 10, "routes")
    check(r.proto_state("m1")[0] == "start", "connected with a wrong password")
    r.reconfigure(tables + conf + BMP % (opts % "secret"))
    messages = c.take("synchronisation", ("eor", 6), ("announce", 5 + 4 + 4))
    peers = {" ".join(m.split()[1:4]) for m in messages if m.startswith(("route", "up"))}
    check(peers == {"peer 1 fde800000007", "peer 3 fde800000007"}, f"identification of peers: {peers}")
    p.cli("disable b1")
    c.take("end of the session", ("down", 1))


test_bmp_vrf.new_only = True


# --- MRT ------------------------------------------------------------------


def records(path, tail=0):
    with open(path, "rb") as f:
        data = f.read()
    pos, end = 0, len(data) - tail
    while pos < end:
        check(pos + 12 <= end, f"truncated header in {path}")
        _, typ, sub, length = struct.unpack_from("!IHHI", data, pos)
        pos += 12
        check(pos + length <= end, f"truncated record in {path}")
        yield typ, sub, data[pos : pos + length]
        pos += length


def table_dump(path):
    """Text of a dump without times and sequence numbers."""
    out = []
    for typ, sub, b in records(path):
        check(typ == 13, f"type {typ}")
        if sub == 1:
            out.append(f"index {b.hex()}")
            continue
        check(sub in (2, 4, 8, 10), f"subtype {sub}")
        size = 1 + (b[4] + 7) // 8
        net, b = b[4 : 4 + size], b[4 + size :]
        (count,), b = struct.unpack("!H", b[:2]), b[2:]
        text = f"net {sub} {net.hex()}"
        for _ in range(count):
            peer, b = struct.unpack("!H", b[:2])[0], b[6:]
            if sub > 7:
                text, b = text + f" id {b[:4].hex()}", b[4:]
            (length,) = struct.unpack("!H", b[:2])
            text, b = text + f" [{peer} {b[2 : 2 + length].hex()}]", b[2 + length :]
        check(not b, "octets after the last route")
        out.append(text)
    return sorted(out)


def test_mrt_tables(lab, a, b):
    """The command and the protocol with both forms of records."""

    def run(impl, r, p):
        second = "protocol static x4 { ipv4 { preference 150; }; route 10.2.0.0/16 blackhole { bgp_med = 7; }; }"
        own = f"""protocol static own {{ ipv4; route 10.9.0.0/24 blackhole; }}
            protocol mrt d1 {{ table "master*"; filename "{r.path("%N-%s")}"; period 1; always add path; }}"""
        connect(lab, r, p, impl, b, own, "add paths;", second)
        lab.wait(lambda: len(r.routes("where net = 10.2.0.0/16").get("10.2.0.0/16", [])) >= 2, 10, "both paths")
        lab.wait(lambda: len(r.routes()) == 5, 10, "routes")
        dumps = {
            "one": 'table master4 to "%s"',
            "all": 'table "master*" to "%s"',
            "some": 'table master4 to "%s" filter { if net = 10.9.0.0/24 then reject; bgp_med = 9; accept; }',
        }
        for name, args in dumps.items():
            r.cli("mrt dump " + args % r.path(name))
        out = [table_dump(r.path(name)) for name in dumps]
        # Periodic dumps begun after all routes were there. The last one may be
        # incomplete.
        for t, count in (("master4", 4), ("master6", 3)):
            files = lambda: sorted(f for f in glob.glob(r.path(t + "-*")) if not f.endswith(".tmp"))
            start = len(files())
            lab.wait(lambda: len(files()) > start + 2, 10, "periodic dumps")
            dump = table_dump(files()[-2])
            check(len(dump) == count, f"records of {t}: {dump}")
            out.append(dump)
        return out

    both(lab, a, b, run)


def test_mrt_messages(lab, a, b):
    """Log of received messages and changes of states."""

    def run(impl, r, p):
        conf = f'mrtdump "{r.path("log")}"; mrtdump protocols {{ messages, states }};'
        connect(lab, r, p, impl, b, conf)
        lab.wait(lambda: len(r.routes()) == 4, 10, "routes")
        p.cli("disable b1")
        lab.wait(lambda: r.proto_state("b1")[1] != "Established", 10, "end of the session")
        states, messages = [], []
        for typ, sub, body in records(r.path("log")):
            check(typ == 16, f"type {typ}")
            if sub == 5:
                # Interfaces have other numbers.
                states.append(f"state {body[:8].hex()} {body[10:].hex()}")
            else:
                messages.append((sub, body))
        end = next((i for i, s in enumerate(states) if s.endswith("00060001")), None)
        check(end is not None, f"no end of the session in {states}")
        out, updates = [], set()
        for sub, body in messages:
            head = 4 if sub == 1 else 8
            afi = struct.unpack("!H", body[head + 2 : head + 4])[0]
            m = head + 4 + (8 if afi == 1 else 32)
            typ = body[m + 18]
            if typ == 2:
                updates.add(f"update {sub} {body[:head].hex()} {body[head + 2 : m].hex()} {body[m:].hex()}")
            elif typ != 4 and len(out) < 2:
                out.append(f"message {sub} {body[:head].hex()} {body[head + 2 : m].hex()} {body[m:].hex()}")
        return [states[: end + 1], out, sorted(updates)]

    both(lab, a, b, run)


def test_mrt_message_file(lab, a, b):
    """The file of the protocol has messages in both directions with exact times;
    those sent are what the neighbor has received."""
    r, p = pair(lab)
    conf = f"""protocol mrt log1 {{ messages to "{r.path('log-%Y')}" {{ protocols "b*"; sent on; }}; }}"""
    p.start(b, f'mrtdump "{p.path("log")}"; mrtdump protocols {{ messages }};' + NEIGHBOR % ("", ""))
    static = "protocol static s4 { ipv4; route 10.8.0.0/16 blackhole; route 10.9.0.0/16 blackhole { bgp_med = 3; }; }"
    r.start(a, conf + static + ROUTER % ("", ""))
    lab.wait_up(p, "b1", "Established")
    lab.wait(lambda: len(r.routes("protocol b1")) == 4 and len(p.routes("protocol b1")) == 2, 10, "routes")
    r.cli("disable b1")
    lab.wait(lambda: p.proto_state("b1")[1] != "Established", 10, "end of the session")

    def payload(sub, body):
        """Type and contents of a message with 4-octet AS numbers or without them."""
        head = 4 if sub in (1, 6) else 8
        afi = struct.unpack("!H", body[head + 2 : head + 4])[0]
        m = body[head + 4 + (8 if afi == 1 else 32) :]
        return (m[18], m[19:].hex())

    log = lambda: list(records(glob.glob(r.path("log-*"))[0]))
    # Messages are written after they were sent.
    lab.wait(lambda: any(sub in (6, 7) and payload(sub, m[4:])[0] == 3 for _, sub, m in log()), 5, "NOTIFICATION in the log")
    own = log()
    check({t for t, _, _ in own} == {17}, "extended times expected")
    own = [(sub, body[4:]) for _, sub, body in own]
    states = [s[-2:].hex() for sub, s in own if sub == 5]
    check(states[-2:] == ["0006", "0001"] or states[-1] == "0001", f"changes of states: {states}")
    # Types of messages sent by the router itself
    sent = [payload(s, m) for s, m in own if s in (6, 7)]
    received = [payload(s, m) for _, s, m in records(p.path("log"))]
    updates = lambda list: sorted(m for t, m in list if t == 2)
    check(updates(sent) == updates(received), f"different UPDATEs: {updates(sent)} {updates(received)}")
    check({1, 2, 3, 4} <= {t for t, _ in sent}, f"types of sent messages: {sent}")
    check({1, 2, 4} <= {t for t, _ in (payload(s, m) for s, m in own if s in (1, 4))}, "types of received messages")


test_mrt_message_file.new_only = True


def test_mrt_full_disk(lab, a, b):
    """Account for partial records on ENOSPC and resume on rotation."""
    r, p = pair(lab)
    d = r.path("small")
    os.makedirs(d)
    page = os.sysconf("SC_PAGE_SIZE")
    sh("mount", "-t", "tmpfs", "-o", f"size={8 * page}", "tmpfs", d)
    with open(d + "/ballast", "wb") as f:
        f.write(bytes(6 * page))
    p.start(b, NEIGHBOR % ("", ""))
    conf = f"""mrtdump "{d}/global"; mrtdump protocols {{ messages, states }};
        protocol mrt log1 {{ messages to "{d}/log" {{ sent on; }}; }}"""
    r.start(a, conf + ROUTER % ("", ""))
    lab.wait_up(p, "b1", "Established")

    paths = {d + "/global": 16, d + "/log": 17}

    def full():
        p.session(["restart s4", "restart s6"] * 10)
        return all(f"'{path}' failed: No space left on device" in r.log() for path in paths)

    lab.wait(full, 30, "both MRT outputs to fill")
    r.cli("disable b1")
    lab.wait(lambda: r.proto_state("b1")[0] == "down", 10, "BGP down")
    for path, kind in paths.items():
        m = re.search(rf"'{re.escape(path)}' failed: No space left on device after (\d+) bytes", r.log())
        tail = int(m[1]) if m else 0
        check(os.path.getsize(path) == page, f"bytes lost after short write to {path}")
        check({t for t, _, _ in records(path, tail)} == {kind}, f"damaged records in {path}")
        os.rename(path, path + ".old")

    os.unlink(d + "/ballast")
    r.cli("enable b1")
    lab.wait_up(r, "b1", "Established")
    for path, kind in paths.items():
        lab.wait(lambda: {t for t, _, _ in records(path)} == {kind}, 10, f"new MRT records in {path}")


test_mrt_full_disk.new_only = True
