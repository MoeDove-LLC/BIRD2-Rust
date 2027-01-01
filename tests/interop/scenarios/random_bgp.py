"""Sessions of BGP driven to all states by hand-made neighbors: messages in any order,
two connections at once, commands, changes of the configuration, loss of the link."""

import os
import random
import re
import signal
import socket
import struct
import time
from collections import Counter

from netlab import Failure, check
from scenarios import _bgp_messages as msgs
from scenarios import seeded_rounds
from scenarios._bmp_model import capabilities
from scenarios._raw import inside, no_generated_address, wait_ready
from tools.bgp_wire import changes, family, nlris

OPEN, UPDATE, NOTIFICATION, KEEPALIVE, REFRESH = range(1, 6)
DUT, PEER = "10.1.0.1", "10.1.0.2"

CONF = """
{glob}
protocol device {{ scan time 1; }}
protocol static s4 {{ ipv4; route 10.10.0.0/16 blackhole; route 10.11.0.0/16 blackhole {{ bgp_med = 5; }}; }}
protocol static s6 {{ ipv6; route 2001:db8:10::/48 blackhole; }}
protocol bgp b1 {{
  debug {{ states, events }};
  local {dut} as 65001; neighbor {peer} as 65002;
  capabilities on; /* as original */
  connect delay time 1; connect retry time 3; error wait time 2, 3;
  {opts}
  ipv4 {{ import all; export where source = RTS_STATIC; {ch4} }};
  ipv6 {{ import all; export where source = RTS_STATIC; {ch6} }};
}}
"""

# Alternatives of each option, the first one is the default.
GLOBAL = [
    ["router id 10.1.0.1;", "router id 10.1.0.3;"],
    ["", 'hostname "changed";'],
    ["graceful restart wait 6;", ""],
]
SESSION = [
    ["", "hold time 90;", "hold time 0;", "hold time 65535;", "hold time 40;", "hold time 100; keepalive time 100;"],
    ["", "startup hold time 0;", "startup hold time 100;"],
    ["", "min hold time 100;", "min keepalive time 20;"],
    ["", "send hold time 0;", "send hold time 300;"],
    ["", "disable after error;", "disable after cease;", "disable after cease { connection rejected, out of resources };"],
    ["", "passive;"],
    ["", "graceful restart on;", "graceful restart off; long lived graceful restart off;", "graceful restart aware; long lived graceful restart off;"],
    ["", "graceful restart time 0;", "graceful restart time 4095;", "min graceful restart time 100;", "max graceful restart time 2;"],
    ["", "long lived graceful restart aware;"],
    ["", "min long lived stale time 100;", "max long lived stale time 2;", "long lived stale time 16777215;"],
    ["", "enable route refresh off;", "enable enhanced route refresh off;", "require route refresh;", "require enhanced route refresh;"],
    ["", "enable as4 off;", "require as4;"],
    ["", "enable extended messages;", "enable extended messages; require extended messages;"],
    ["", "advertise hostname;", "require hostname;"],
    ["", "local role customer;", "local role peer; require roles;"],
    ["", "require graceful restart;", "require long lived graceful restart;"],
    ["", "check link off;"],
    ["", "bfd;", "bfd graceful;"],
    ["", "ttl security off;", "strict bind;", "free bind;", "direct;"],
    ["", "path metric off;", "med metric;", "igp metric off;", "prefer older;", "deterministic med;"],
    ["", "default bgp_med 7;", "default bgp_local_pref 7;"],
    ["", "interpret communities off;", "allow local as;", "allow bgp_local_pref;", "allow bgp_med;", "allow as sets;", "enforce first as;"],
    ["", "rs client;", "confederation 100;", "confederation 100; confederation member yes;"],
    ["", 'description "a text";', "error forget time 5;", "connect retry time 4;"],
    ["", "disabled;"],
]
CHANNEL = [
    ["", "import none;", "import where net != 10.20.0.0/16;", "export none;", "import filter { bgp_med = 77; accept; };"],
    ["", "preference 200;", "cost 10;", "gateway recursive;", "next hop prefer local;", "aigp;"],
    ["", "next hop self;", "next hop keep;", "next hop address 10.1.0.9;"],
    ["", "mandatory;", "graceful restart off;", "long lived graceful restart off;", "graceful restart;"],
    ["", "import table;", "export table;", "import table; export table;"],
    ["", "add paths;", "add paths rx;", "add paths tx; require add paths;"],
    ["", "receive limit 1 action disable;", "import limit 1 action restart;", "export limit 1 action disable;", "receive limit 1 action warn;"],
    ["", "long lived stale time 5;", "min long lived stale time 7;"],
]


class Config:
    """Chosen alternatives of all options."""

    def __init__(self):
        self.lists = [GLOBAL, SESSION, CHANNEL, CHANNEL]
        self.chosen = [[0] * len(x) for x in self.lists]

    def change(self, rnd, count, back=0.5):
        for _ in range(count):
            part = rnd.choices(range(4), (1, 8, 4, 1))[0]
            i = rnd.randrange(len(self.lists[part]))
            self.chosen[part][i] = 0 if rnd.random() < back else rnd.randrange(len(self.lists[part][i]))

    def text(self):
        glob, opts, ch4, ch6 = (" ".join(x[c] for x, c in zip(alt, ch) if x[c]) for alt, ch in zip(self.lists, self.chosen))
        ch6 = ch6.replace("10.1.0.9", "2001:db8::9").replace("net != 10.20.0.0/16", "net != 2001:db8:20::/48")
        return CONF.format(dut=DUT, peer=PEER, glob=glob, opts=opts, ch4=ch4, ch6=ch6)


def cap(code, data=""):
    data = bytes.fromhex(data)
    return bytes([code, len(data)]) + data


MP4, MP6 = cap(1, "00010001"), cap(1, "00020001")
AS4 = cap(65, "0000fdea")
CAPS = [
    cap(2),
    cap(70),
    cap(6),
    cap(64, "4000"),
    cap(64, "0002" + "00010180"),
    cap(64, "8064" + "00010180" + "00020180"),
    cap(64, "0064" + "00010100" + "00020180"),
    cap(64, "0003" + "00010180"),
    cap(71, "00010180000003" + "00020100000064"),
    cap(71, "00010180000000"),
    cap(71, ""),
    cap(69, "00010103"),
    cap(69, "00010101" + "00020102"),
    cap(9, "00"),
    cap(9, "04"),
    cap(73, "0468657265" + "00"),
    cap(73, "056100620163" + "00"),
    cap(5, "000100010002"),
    cap(200, "010203"),
    AS4,
]
BAD_CAPS = [cap(1, "0001"), cap(2, "00"), cap(64, "00"), cap(65, "00"), cap(69, "0001"), cap(71, "00"), cap(9, "ff"), cap(9, ""), cap(73, "0561"), cap(6, "01"), cap(65, "0000fdeb"), b"\x01\x05\x00", b"\x02"]


BAD_PARAMETERS = [b"", b"\x01", b"\x03\x02\x05\x00", b"\x04\x01\x02ab", b"\xff\xff", b"\xff\xff\x00\x01", b"\xff\xff\x00\x05\x01\x00\x02ab", b"\x02\x02\x00\x00"]


def parameters(rnd):
    """Optional parameters of OPEN with several errors: the first of them is reported."""
    is_extended = rnd.random() < 0.4
    size = lambda n: struct.pack("!H", n) if is_extended else bytes([n])
    wrong = lambda n: max(0, n + (rnd.choice([1, -1, 9]) if rnd.random() < 0.1 else 0))
    data = b""
    for _ in range(rnd.choice([1, 2, 2, 3])):
        # The long-lived restart is left out, as its order does not matter here.
        caps = [c for c in CAPS if c[0] != 71 and len(c) < 9] + BAD_CAPS[-4:]
        caps = [*([MP4, AS4] if rnd.random() < 0.8 else []), *rnd.sample(caps, rnd.choice([0, 0, 1, 2]))]
        kind = rnd.choice([2] * 8 + [0, 1, 3, 255])
        value = b"".join(caps) if kind == 2 else rnd.randbytes(rnd.choice([0, 1, 5]))
        data += bytes([kind]) + size(wrong(len(value))) + value
    if rnd.random() < 0.1:
        data = data[: rnd.randrange(len(data))]
    start = bytes([rnd.choice([255, 255, 1, 0, 7]), 255]) if is_extended else b""
    return start + size(wrong(len(data))) + data


def with_regular_restart(caps):
    """Families of the long-lived restart are in the capability for the regular one, too. For the
    others, the original waits for the regular restart time, which should be zero (RFC 9494 4.2)."""
    families = [c[i : i + 3] for c in caps if c[0] == 71 and len(c) > 2 for i in range(2, len(c), 7)]
    out = []
    for c in caps:
        if c[0] == 64 and len(c) >= 4:
            listed = [c[i : i + 3] for i in range(4, len(c), 4)]
            body = c[2:] + b"".join(f + b"\x80" for f in dict.fromkeys(families) if f not in listed)
            c = bytes([64, len(body)]) + body
        out.append(c)
    return out


def open_body(rnd, usual):
    """Body of an OPEN message; a usual one is accepted by most of configurations."""
    asn, hold, ident = 65002, rnd.choice([120, 240, 65535]), "0a010002"
    caps = with_regular_restart([MP4, *([MP6] if rnd.random() < 0.8 else []), AS4, *rnd.sample(CAPS, rnd.choice([1, 3, 5, 8]))])
    version = 4
    if not usual:
        what = rnd.randrange(12)
        if what == 0:
            version = rnd.choice([0, 3, 5])
        elif what == 1:
            asn = rnd.choice([0, 23456, 65003, 65001])
        elif what == 2:
            hold = rnd.choice([0, 1, 2, 99])
        elif what == 3:
            ident = rnd.choice(["00000000", "0a010001", "ffffffff"])
        elif what == 4:
            caps = []
        elif what == 5:
            caps.insert(rnd.randint(0, len(caps)), rnd.choice(BAD_CAPS))
        elif what == 6:
            caps = [MP6, AS4]
        elif what == 7:
            caps = caps + caps
        elif what == 8:
            caps = [c for c in caps if c != AS4]
        elif what == 9:
            asn = 23456
    head = bytes([version]) + struct.pack("!HH", asn, hold) + bytes.fromhex(ident)
    how = rnd.randrange(6) if not usual or rnd.random() < 0.3 else 0
    data = b"".join(caps)
    if how == 1:
        # One parameter for each of them. The original ignores the long-lived restart when
        # it comes before the regular one.
        caps.sort(key=lambda c: c[0] == 71)
        params = b"".join(bytes([2, len(c)]) + c for c in caps)
        return head + bytes([len(params)]) + params if len(params) < 255 else head + b"\0"
    if how == 2:
        # Extended length, RFC 9072
        params = b"\x02" + struct.pack("!H", len(data)) + data
        return head + bytes([rnd.choice([255, 255, 1]), 255]) + struct.pack("!H", len(params)) + params
    if how == 3 and not usual:
        return head + (rnd.choice(BAD_PARAMETERS) if rnd.random() < 0.2 else parameters(rnd))
    params = bytes([2, len(data)]) + data if data else b""
    return head + bytes([len(params)]) + params


def message(ty, body=b""):
    return b"\xff" * 16 + struct.pack("!HB", 19 + len(body), ty) + body


ATTRS = "400101004002060201" + "0000fdea" + "4003040a010002"
ATTRS2 = "4001010040020402" + "01fdea" + "4003040a010002"


def update(nets, attrs):
    attrs = bytes.fromhex(attrs)
    return message(UPDATE, b"\0\0" + struct.pack("!H", len(attrs)) + attrs + bytes.fromhex(nets))


EOR4 = message(UPDATE, bytes(4))
EOR6 = message(UPDATE, bytes.fromhex("0000" + "0006" + "800f03000201"))
UPDATES = [
    update("100a14", ATTRS),
    update("100a14" + "100a15", ATTRS),
    update("100a16", ATTRS2),
    update("00000005" + "100a17", ATTRS),
    message(UPDATE, bytes.fromhex("0003100a14" + "0000")),
    EOR4,
    EOR4,
    EOR4 + EOR6,
    EOR6,
]
NOTIFICATIONS = ["0600", "0601", "0602", "06020568656c6c6f", "06040262790a", "0603", "0605", "0606", "0607", "0608", "060b", "0400", "0204", "0207", "02020000fdeb", "0300", "020603", "0500", "0800", "0990", "06"]
REFRESHES = ["00010001", "00010101", "00010201", "00010301", "00020001", "00020101", "00020201", "00190046", "0001", "0001000100"]
COMMANDS = ["disable b1", 'disable b1 "a reason"', "enable b1", "restart b1", 'restart b1 "again"', "reload b1", "reload in b1", "reload out b1", "reload filters b1", "enable b1", "disable s4", "enable s4"]


class Conn:
    def __init__(self, sock):
        self.sock, self.data, self.end = sock, b"", None
        self.got = []
        self.sent = set()
        self.sent_open = None
        sock.setblocking(False)

    def pump(self):
        while self.end is None:
            try:
                d = self.sock.recv(65536)
            except BlockingIOError:
                break
            except OSError as e:
                self.end = "reset" if isinstance(e, ConnectionResetError) else str(e)
                break
            if not d:
                self.end = "closed"
            self.data += d
        while len(self.data) >= 19:
            size = struct.unpack("!H", self.data[16:18])[0]
            if size < 19 or len(self.data) < size:
                break
            self.got.append((self.data[18], self.data[19:size]))
            self.data = self.data[size:]

    def summary(self, impl):
        """What has come: announced routes, and other messages in their order."""
        routes, others = {}, []
        received_open = add_path = None
        for ty, body in self.got:
            if ty == OPEN:
                received_open = body
                if impl == "ref":
                    body = reference_open(body)
            if ty == NOTIFICATION:
                # Data which the original does not send: missing capabilities (RFC 5492 5) and the
                # type of an unexpected message (RFC 6608 4). It does not tell the reason either
                # when it closes a connection at once (RFC 4486 4).
                if body == b"\x06\x05":
                    continue
                body = body[:2] if body[:2] == b"\x02\x07" or body[0] == 5 else body
            if ty == KEEPALIVE:
                if (ty, "") not in others:
                    others.append((ty, ""))
            elif ty != UPDATE or body == EOR4[19:] or body == EOR6[19:]:
                others.append((ty, body.hex()))
            else:
                if add_path is None:
                    add_path = negotiated_paths(self.sent_open, received_open)
                for fam, data, attrs in changes(body):
                    af = family(fam)
                    for path, net in nlris(data, *af, add_path=af in add_path):
                        name = net.hex() if fam == msgs.IP4 else f"{fam} {net.hex()}"
                        if attrs is None:
                            routes.pop((name, path), None)
                        else:
                            routes[name, path] = attrs
        # Path IDs are local to a connection. Discard them only after all
        # withdrawals, retaining the multiplicity of equal paths.
        return others, sorted((name, attrs) for (name, _), attrs in routes.items()), bool(self.end)

    def send(self, data):
        if self.sent_open is None and len(data) >= 19 and data[18] == OPEN:
            self.sent_open = data[19:int.from_bytes(data[16:18], "big")]
        try:
            self.sock.setblocking(True)
            self.sock.sendall(data)
        except OSError:
            pass
        finally:
            self.sock.setblocking(False)

    def close(self, reset=False):
        if self.sock.fileno() < 0:
            return
        if reset:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        self.sock.close()
        self.end = self.end or "by us"


def reference_open(body):
    """The original always advertises F after a planned restart.
    Normalize only its recovery OPEN and compare the candidate verbatim."""
    body, pos, has_restarted = bytearray(body), 12, False
    while pos + 1 < len(body):
        code, size = body[pos], body[pos + 1]
        start, end = pos + 2, pos + 2 + size
        if code == 64:
            has_restarted = body[start] & 0x80
        first, step = {64: (start + 5, 4), 71: (start + 3, 7)}.get(code, (end, 1))
        for i in range(first, end, step):
            if has_restarted:
                check(body[i] & 0x80, f"expected F on reference recovery: {body.hex()}")
                body[i] &= 0x7F
        pos = end
    return bytes(body)


def negotiated_paths(sent, received):
    """Decode only sessions which reached UPDATE. Other OPENs may be rejected."""
    check(sent and received, "UPDATE before OPEN")
    # Our RFC 9072 samples include a noncanonical nonzero short length.
    if sent[10:11] == b"\xff":
        sent = sent[:9] + b"\xff" + sent[10:]
    local, remote = capabilities(sent)[3], capabilities(received)[3]
    return {af for af in local if local[af] & 1 and remote.get(af, 0) & 2}


class Side:
    """A daemon and its neighbor."""

    def __init__(self, lab, impl, i):
        self.lab, self.impl = lab, impl
        self.dut, self.node = lab.node(f"n{i}"), lab.node(f"p{i}")
        no_generated_address(self.dut)
        lab.link(self.dut, self.node, (f"{DUT}/24", f"{PEER}/24"), ("fe80::1/64", "fe80::2/64"), names=("eth0", "eth0"))
        self.dut.ip("addr", "add", "2001:db8::1/64", "dev", "eth0")
        self.conns, self.listener = {}, None
        self.introduce()

    def introduce(self):
        """Set hardware addresses. The table of them is common for all namespaces, so it
        may be full because of others."""
        for n, other, addr in ((self.dut, self.node, PEER), (self.node, self.dut, DUT)):
            mac = other.run("cat", "/sys/class/net/eth0/address").strip()
            n.ip("neigh", "replace", addr, "lladdr", mac, "dev", "eth0", "nud", "permanent")

    def disconnect(self):
        """End of connections, which is noticed before other changes."""
        for c in self.conns.values():
            c.close(True)
        self.conns = {}
        time.sleep(0.4)

    def begin(self, conf):
        self.listen(False)
        self.conns = {}
        self.restart(conf, signal.SIGKILL)

    def restart(self, conf, sig, *opts):
        """Stop the daemon by a signal, or by the command `graceful restart`."""
        for c in self.conns.values():
            c.pump()
            c.close()
        self.conns = {}
        if sig:
            self.dut.stop(sig)
        else:
            self.command("graceful restart")
            self.dut.expect_exit(timeout=20)
        for f in ("ctl", "bird.log"):
            if os.path.exists(self.dut.path(f)):
                os.unlink(self.dut.path(f))
        self.dut.start(self.impl, msgs.as_original(self.impl, conf), *opts)
        # The socket exists before the configuration is read.
        self.lab.wait(lambda: "up and running" in str(self.dut.cli("show status")), 10, "the daemon")

    def command(self, cmd):
        try:
            return re.sub(r"\S+Shutdown\S+", "", str(self.dut.cli(cmd)))
        except OSError:
            return "the end"

    def configure(self, conf):
        """The reply without the name of the file."""
        return re.sub(r"/\S*/", "", str(self.dut.reconfigure(msgs.as_original(self.impl, conf))[1:]))

    def listen(self, on):
        if self.listener:
            self.listener.close()
            self.listener = None
        if on:
            with inside(self.node):
                s = self.listener = socket.socket()
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind((PEER, 179))
            s.listen()
            s.setblocking(False)

    def pump(self):
        if self.listener:
            try:
                s = self.listener.accept()[0]
                old = self.conns.pop("out", None)
                if old:
                    old.close()
                self.conns["out"] = Conn(s)
            except BlockingIOError:
                pass
        for c in self.conns.values():
            if c.end is None:
                c.pump()

    def connect(self, name):
        with inside(self.node):
            s = socket.socket()
        s.settimeout(3)
        s.bind((PEER, 0))
        try:
            # A protocol may be just restarting.
            self.lab.wait(lambda: s.connect_ex((DUT, 179)) == 0, 1.5, "a connection")
        except Failure:
            return "refused"
        self.conns[name] = Conn(s)
        return None

    def wait_delay(self):
        """Delays after errors are random in the original."""
        cond = lambda s: "Error wait" not in s and not re.search(r"  (stop|flush)  ", s)
        self.lab.wait(lambda: cond(self.dut.show("show protocols all b1")), 12, "end of the delay")

    def state(self):
        self.pump()
        try:
            protocols = shown(self.dut.show("show protocols all b1"), self.impl)
            routes = re.sub(r" \d\d:\d\d:\d\d\.\d+", "", self.dut.show("show route all protocol b1"))
        except (Failure, OSError) as e:
            protocols = routes = f"{e} {self.dut.proc.poll()}"
        # The daemon may have tried to connect once more, instead of an old connection too.
        is_repeated = lambda c: not c.sent or (c.end and self.listener)
        used = {n: c.summary(self.impl) for n, c in self.conns.items() if n != "out" or not is_repeated(c)}
        return protocols, routes, used, self.events()

    def add_neighbors(self, count):
        """Addresses of many neighbors in the node of the first one."""
        self.dut.ip("addr", "del", f"{DUT}/24", "dev", "eth0")
        self.dut.ip("addr", "add", f"{DUT}/16", "dev", "eth0")
        self.introduce()
        mac = self.node.run("cat", "/sys/class/net/eth0/address").strip()
        for n, line in ((self.node, "addr add {}/16 dev eth0\n"), (self.dut, "neigh replace {} lladdr %s dev eth0 nud permanent\n" % mac)):
            n.write("batch", "".join(line.format(neighbor(i)) for i in range(count)))
            n.ip("-batch", n.path("batch"))

    def connect_all(self, messages):
        """Connect as all neighbors and send a message from each, unless there is a
        connection already."""
        self.lab.wait(lambda: not re.search(r"  (stop|flush)  ", self.dut.show("show protocols")), 12, "end of restarts")
        self.lab.wait(lambda: "Error wait" not in self.dut.show("show protocols all"), 8, "end of delays")
        for i, data in enumerate(messages):
            old = self.conns.get(i)
            if old:
                old.pump()
                if old.end is None:
                    continue
                old.close()
            with inside(self.node):
                s = socket.socket()
            s.settimeout(3)
            s.bind((neighbor(i), 0))
            err = s.connect_ex((DUT, 179))
            c = self.conns[i] = Conn(s)
            if err:
                c.close()
                c.end = "refused"
            else:
                c.send(data)
        time.sleep(1)

    @staticmethod
    def handshake():
        """A known-good IPv4 OPEN and the same two routes for every peer."""
        caps = [MP4, AS4, cap(2), cap(70), cap(64, "0064" + "00010180"), cap(71, "00010180000064"), cap(69, "00010103"), cap(73, "0468657265" + "00"), cap(5, "000100010002")]
        body = b"\x04" + struct.pack("!HH", 65002, 240) + bytes.fromhex("0a010002")
        data = b"".join(caps)
        body += bytes([len(data) + 2, 2, len(data)]) + data
        routes = update("100a14" + "101415", ATTRS)
        return message(OPEN, body) + message(KEEPALIVE) + routes + EOR4

    def establish_all(self, count):
        self.connect_all([self.handshake()] * count)

    def check_session(self):
        self.begin(Config().text())
        check(self.connect("in") is None, f"{self.impl}: refused control connection")
        c = self.conns["in"]
        c.send(self.handshake())
        self.lab.wait_up(self.dut, "b1", "Established")

        def exchanged():
            c.pump()
            _, routes, closed = c.summary(self.impl)
            return not closed and [n for n, _ in routes] == ["100a0a", "100a0b"]

        self.lab.wait(exchanged, 5, f"{self.impl}: static IPv4 announcements")

    def all_states(self, count, compare=None):
        """Output and messages of each protocol."""
        for c in self.conns.values():
            if c.end is None:
                c.pump()
        out = {}
        for part in re.split(r"\n(?=o\d+ )", self.dut.show("show protocols all")):
            if m := re.match(r"o(\d+) ", part):
                out[int(m[1])] = shown(part, self.impl).splitlines()
        logs = {}
        for x in self.dut.log().splitlines():
            if (m := re.search(r"> o(\d+)(?:\.\w+)?: (.*)", x)) and not re.search(PERIODIC, x):
                logs.setdefault(int(m[1]), []).append(comparable(m[2]))
        for i in range(count):
            c = self.conns.get(i)
            summary = c and c.summary(self.impl)
            if compare and summary:
                summary = compare(i, self.impl, summary)
            out.setdefault(i, []).extend([str(summary), *map(str, sorted(Counter(logs.get(i, [])).items()))])
        return out

    @staticmethod
    def is_defective(protocols, _routes, _conns, events):
        """Known defects of the original: a channel which was not negotiated after
        a graceful restart is never flushed, and `disable after cease` just remembers that
        the protocol is disabled when there was no session."""
        is_down = "BGP state:          Down" in protocols
        return ("  flush  " in protocols and "State:          START" in protocols) or (
            not is_down and any("Disabled after Cease" in x for x in events)
        )

    def events(self):
        """Lines of the log except for those which repeat."""
        lines = [comparable(re.sub(r"^\S+ \S+ ", "", x)) for x in self.dut.log().splitlines()]
        return Counter(x for x in lines if not re.search(PERIODIC, x))


PERIODIC = r"Connect delayed|Connecting to|Connection (lost|closed)|Connected|Started$|Startup delayed|Reconfigur|Reloading|Shutting|KEEPALIVE|Keepalive time should|CRITICAL|Error on|scan|state changed to|Listening|Next hop|bird"


def comparable(line):
    """A message without ports, and without data which the original does not know."""
    line = re.sub(r"\(port \d+\)", "", line)
    return re.sub(r"(Error: Required capability missing|Error: Unexpected message in \w+ state)[: ].*", r"\1", line)


def shown(text, impl):
    text = re.sub(r"\d\d:\d\d:\d\d\.\d{3}", "TIME", text)
    text = re.sub(r" +(Socket: Connection refused|Error: Link down|Error: Neighbor lost)", "", text)
    text = re.sub(r"\n +Last error:\n", "\n", text)
    text = re.sub(r"\d+\.\d{3}/(\d+|-)", r"N/\1", text)
    text = re.sub(r"\n +(Export|Import) (updates|withdraws): .*", "", text)
    text = re.sub(r"\n +(Connect delay|Error wait):.*", "", text)
    # Only the new daemon reports completeness of the retained input.
    text = re.sub(r"\n +Import table: +(Retired|Filling|Complete|Incomplete( \(receive limit\))?)(?=\n|$)", "", text)
    # See `reference_open`.
    local = text.split("Local capabilities")[-1].split("Neighbor capabilities")[0]
    if impl == "ref" and "Restart recovery" in local:
        text = text.replace(local, re.sub(r"(AF preserved:).*", r"\1", local))
    # The original still shows a restart which is over.
    if "BGP state:          Down" in text:
        text = re.sub(r"\n +Neighbor (graceful restart active|GR: .*)", "", text)
    # Attempts to connect are repeated, and their results replace other errors.
    text, count = re.subn(r"(start  TIME  )(Active|Connect|Idle)\b.*", r"\1Waiting", text)
    if count:
        text = re.sub(r"(BGP state: +)\w+", r"\1Waiting", text)
        text = re.sub(r"\n +Last error: .*", "", text)
    return "\n".join(x.rstrip() for x in text.splitlines())


def step(rnd, conf, sides):
    """Choose an action, returns its description and a function for each side."""
    conns = sides[0].conns
    alive = [n for n, c in conns.items() if c.end is None and all(n in s.conns and s.conns[n].end is None for s in sides)]
    ready = [n for n in alive if OPEN in conns[n].sent and KEEPALIVE in conns[n].sent]
    fresh = [n for n in alive if OPEN not in conns[n].sent]
    what = rnd.choices(
        ["establish", "connect", "listen", "open", "keepalive", "update", "notification", "refresh", "garbage", "close", "command", "configure", "link", "address", "wait", "restart"],
        [14 if not ready else 1, 2, 2, 3 if fresh else 0, 2 if alive else 0, 8 if ready else 1, 3 if alive else 0, 4 if ready else 0, 1 if alive else 0, 3 if alive else 0, 5, 5, 1, 1, 2, 1.5],
    )[0]
    if what in ("update", "refresh") and not alive:
        what = "wait"

    def send(name, data, ty):
        def f(s):
            s.conns[name].send(data)
            s.conns[name].sent.add(ty)

        return f

    if what in ("establish", "connect") and not fresh:
        name = "in" if "in" not in alive else "in2"
        if name in alive:
            return step(rnd, conf, sides)
        body = open_body(rnd, True)

        def f(s):
            err = s.connect(name)
            if err:
                return err
            if what == "establish":
                send(name, message(OPEN, body) + message(KEEPALIVE), OPEN)(s)
                s.conns[name].sent.add(KEEPALIVE)

        return f"{what} {name} {body.hex() if what == 'establish' else ''}", f
    if what == "listen":
        on = sides[0].listener is None
        return f"listen {on}", lambda s: s.listen(on)
    if what in ("open", "establish", "connect"):
        name = rnd.choice(fresh)
        body = open_body(rnd, rnd.random() < 0.5)
        data = message(OPEN, body)
        both = rnd.random() < 0.6

        def f(s):
            send(name, data + (message(KEEPALIVE) if both else b""), OPEN)(s)
            if both:
                s.conns[name].sent.add(KEEPALIVE)

        return f"open {name} {body.hex()} {'keepalive' if both else ''}", f
    if what in ("keepalive", "update", "notification", "refresh", "garbage", "close"):
        name = rnd.choice(ready if ready and rnd.random() < 0.8 else alive)
        if what == "close":
            reset = rnd.random() < 0.3
            return f"close {name} {reset}", lambda s: s.conns[name].close(reset)
        ty, data = {
            "keepalive": lambda: (KEEPALIVE, message(KEEPALIVE)),
            "update": lambda: (UPDATE, rnd.choice(UPDATES)),
            "notification": lambda: (NOTIFICATION, message(NOTIFICATION, bytes.fromhex(rnd.choice(NOTIFICATIONS)))),
            "refresh": lambda: (REFRESH, message(REFRESH, bytes.fromhex(rnd.choice(REFRESHES)))),
            "garbage": lambda: (0, rnd.choice([b"\0" * 19, b"\xff" * 18, message(9), message(OPEN), message(OPEN, open_body(rnd, True)), message(UPDATE), message(REFRESH)])),
        }[what]()
        return f"{what} {name} {data[16:].hex()}", send(name, data, ty)
    if what == "command":
        cmd = rnd.choice(COMMANDS)
        return cmd, lambda s: s.command(cmd)
    if what == "configure":
        conf.change(rnd, rnd.randint(1, 2))
        text = conf.text()
        return "configure " + text, lambda s: s.configure(text)
    if what == "restart":
        text, sig = conf.text(), rnd.choice([signal.SIGKILL, signal.SIGKILL, None])
        return f"restart {sig}", lambda s: s.restart(text, sig, "-R")
    if what == "address":

        def f(s):
            s.disconnect()
            s.dut.ip("addr", "del", f"{DUT}/24", "dev", "eth0")
            s.lab.wait(lambda: s.dut.proto_state("b1")[0] in ("start", "down"), 12, "end of the session")
            time.sleep(0.3)
            s.dut.ip("addr", "add", f"{DUT}/24", "dev", "eth0")
            s.introduce()

        return "address", f
    if what == "link":

        def f(s):
            s.disconnect()
            s.node.ip("link", "set", "eth0", "down")
            s.lab.wait(lambda: "NO-CARRIER" in s.dut.ip("link", "show", "dev", "eth0"), 5, "loss of the link")
            time.sleep(0.2)
            s.node.ip("link", "set", "eth0", "up")
            wait_ready(s.lab, s.dut, "eth0")
            s.introduce()

        return "link", f
    t = rnd.choice([1, 3, 5])
    return f"wait {t}", lambda s: time.sleep(t / len(sides))


def test_random_sessions(lab, a, b):
    """Both implementations do the same in all states. For a longer test, there are the
    variables BGP_ROUNDS and BGP_SEED."""
    iterations, seed = seeded_rounds("BGP", 4)
    sides = [Side(lab, impl, i) for i, impl in enumerate((a, b), 1)]
    # Some valid seeds never open a session (for instance, if disabled).
    # Check a known-good exchange independently of the random steps.
    for side in sides:
        side.check_session()
    failures, steps, observed = [], 0, False
    for r in range(iterations):
        rnd = random.Random(seed * 1000 + r)
        conf = Config()
        for s in sides:
            s.begin(conf.text())
        conf.change(rnd, 5, 0)
        text = conf.text()
        replies = [s.configure(text) for s in sides]
        history = [text]
        check(replies[0] == replies[1], f"replies {replies} to\n{text}")
        for _ in range(12):
            for s in sides:
                s.wait_delay()
            what, action = step(rnd, conf, sides)
            history.append(what)
            steps += 1
            replies = [action(s) for s in sides]
            found = []

            def same():
                found[:] = [s.state() for s in sides]
                return found[0] == found[1]

            time.sleep(0.4)
            try:
                check(replies[0] == replies[1], f"replies {replies}")
                lab.wait(same, 6, "the same state")
            except Failure as e:
                if found and any(s.impl == "ref" and s.is_defective(*f) for s, f in zip(sides, found)):
                    break
                failures.append(f"round {r}, {what}: {different(*found) if found else e}")
                sides[0].dut.write(f"different-{r}", "\n".join([*history, failures[-1]]))
                break
            observed = True
    check(not failures, f"{len(failures)} differences in {steps} steps:\n" + "\n".join(failures))
    check(observed, "no random session state was compared")


def different(x, y):
    out = []
    for a, b in zip(x[:2], y[:2]):
        a, b = a.splitlines(), b.splitlines()
        out += [f"-{i}" for i in b if i not in a] + [f"+{i}" for i in a if i not in b]
    if x[2] != y[2]:
        out.append(f"messages\n  {x[2]}\n  {y[2]}")
    out += [f"log -{i}" for i in (y[3] - x[3]).elements()] + [f"log +{i}" for i in (x[3] - y[3]).elements()]
    return "\n".join(out)


test_random_sessions.weight = 5


MORE_SESSION = """connect delay time 2;|connect retry time 7;|error wait time 3, 9;|error forget time 9;|start delay time 3;
|source address 10.1.0.1;|local role provider;|setkey no;|allow local as 5;|default bgp_local_pref 5;
|keepalive time 70;|startup hold time 9;|min hold time 5;|min keepalive time 5;|send hold time 1000;
|max graceful restart time 500;|min graceful restart time 5;|graceful restart time 7;
|long lived stale time 77;|min long lived stale time 77;|max long lived stale time 7777;|long lived graceful restart;
|graceful restart aware;|graceful restart;|check link yes;|rr cluster id 7.7.7.7;|description "text";|debug all;|debug { routes };
|disable after error; description "x";|disable after cease { cease };|require roles no;|router id 9.9.9.9;|router id 10.1.0.1;
|hostname "other";|advertise hostname no;|vrf "nothing";|vrf default;|interface "eth0";|mrtdump { states };|local port 180;|neighbor port 180;
|require graceful restart no;|enable route refresh on;|bfd { min rx interval 50 ms; };|bfd { multiplier 4; };""".replace("\n", "").split("|")
MORE_CHANNEL = """debug all;|table other4;|preference 100;|receive limit 10;|import limit 10;|export limit 10;
|receive limit 1 action block;|receive limit 1 action restart;|import limit 1;|import limit 1 action block;|import keep filtered;|import limit 1 action disable;|export limit 1 action block;|export limit 1 action warn;|export limit 1 action restart;
|import filter { reject; };|import filter { accept; };|export filter { bgp_med = 9; accept; };|export filter { accept; };|export all;
|import where net = 10.20.0.0/16;|next hop self ebgp;|next hop self ibgp;|next hop keep ibgp;|next hop prefer global;|link local next hop format single;
|extended next hop;|extended next hop; require extended next hop;|igp table other4; gateway recursive;|igp table other4;|aigp originate;|cost 1;|ignore otc;
|long lived graceful restart;|long lived stale time 8;|max long lived stale time 8;|min long lived stale time 0;
|rpki reload off;|import keep filtered; import none;|require add paths;|add paths tx;|import table; import where net != 10.20.0.0/16;|export table; export none;""".replace("\n", "").split("|")


def options():
    """All changes of the configuration to be tried, as options of a session and of its
    channel. Some of them do not change anything."""
    session = [x for alt in SESSION for x in alt[1:]] + MORE_SESSION
    channel = [x for alt in CHANNEL for x in alt[1:]] + MORE_CHANNEL
    return [(x, "") for x in session if x] + [("", x) for x in channel if x]


BASES = [("", ""), ("graceful restart; long lived graceful restart;", ""), ("", "import table; export table;")]


def many(base, changes):
    conf = f"""router id 10.1.0.1;
protocol device {{ scan time 1; }}
ipv4 table other4;
protocol static s4 {{ ipv4; route 10.10.0.0/16 blackhole; route 10.11.0.0/16 blackhole {{ bgp_med = 5; }}; }}
template bgp common {{
  debug {{ states, events }};
  local {DUT} as 65001; passive;
  capabilities on; error wait time 2, 3; /* as original */
  {base[0]}
  ipv4 {{ import all; export where source = RTS_STATIC; {base[1]} }};
}}
"""
    for i, (opts, channel) in enumerate(changes):
        conf += f"protocol bgp o{i} from common {{ neighbor {neighbor(i)} as 65002; {opts} {f'ipv4 {{ {channel} }};' if channel else ''} }}\n"
    return conf


def neighbor(i):
    return f"10.1.{1 + i // 200}.{1 + i % 200}"


def test_changed_options(lab, a, b):
    """Every option is changed during a session, and then changed back. There are more
    kinds of sessions; BGP_SEED chooses the first one and BGP_ROUNDS how many are tried."""
    iterations, seed = seeded_rounds("BGP", 1)
    opts = options()
    sides = [Side(lab, impl, i) for i, impl in enumerate((a, b), 1)]
    for s in sides:
        s.add_neighbors(len(opts))
    initial = [("", "")] * len(opts)
    is_up = lambda lines: any("BGP state:          Established" in line for line in lines)
    for r in range(min(iterations, len(BASES))):
        base = BASES[(seed + r) % len(BASES)]
        for s in sides:
            s.restart(many(base, initial), signal.SIGKILL)
        for what in (opts, initial):
            applying = what is opts
            for s in sides:
                s.establish_all(len(opts))
                if applying:
                    lab.wait(lambda: all(map(is_up, s.all_states(len(opts)).values())), 10, "initial sessions")
            replies = [s.configure(many(base, what)) for s in sides]
            check(replies[0] == replies[1] and "Reconfigur" in replies[0], f"replies {replies}")

            def wire(i, impl, summary):
                messages, routes, closed = summary
                session, channel = opts[i]
                if not applying and session == "rs client;":
                    # Only C omits the local AS for these two local routes.
                    path = "" if impl == "ref" else "02010000fde9"
                    attrs = ["40 1 00", f"40 2 {path}", "40 3 0a010001"]
                    expected = [("100a0a", attrs), ("100a0b", [*attrs, "80 4 00000005"])]
                    check(routes == expected, f"{impl} {session}: {routes}")
                    routes = "static routes"
                if not base[1] and channel == "import keep filtered;" and impl == "new":
                    # Only the candidate asks the peer to replay the input on each change.
                    count = 1 if applying else 2
                    check(messages[-count:] == [(REFRESH, "00010001")] * count, f"{channel}: {messages}")
                    messages = messages[:-count]
                if base[1] and applying and channel == "export filter { bgp_med = 9; accept; };":
                    # C can lose MED in the export table. Compare everything else.
                    med = "80 4 00000009"
                    if impl == "new":
                        check(len(routes) == 4 and all(med in a for _, a in routes), f"{channel}: {routes}")
                    routes = [(n, a[:-1] if a and a[-1] == med else a) for n, a in routes]
                if channel.endswith("limit 1 action restart;"):
                    code = "0604" if channel.startswith("export") else "0601"
                    check(closed and (NOTIFICATION, code) in messages, f"{impl} {channel}: {messages}")
                return messages, routes, closed

            def same():
                left, right = [s.all_states(len(opts), wire) for s in sides]
                for i, o in enumerate(opts):
                    x, y = left[i], right[i]
                    if o[1].endswith("limit 1 action restart;"):
                        # Both can still be in the backoff period after sending Cease.
                        check("Passive" in x[0] and "Route limit exceeded" in x[0], f"{o}: {x[0]}")
                    if not base[0] and o == ("", "long lived graceful restart off;"):
                        # C ignores this family override on an aware session.
                        states = {s.impl: is_up(state) for s, state in zip(sides, (x, y))}
                        sent = {s.impl: s.conns[i].summary(s.impl) for s in sides}
                        messages, routes, closed = sent["ref"]
                        check(states == {"new": False, "ref": True} and not closed, f"{o}: {states}")
                        check(sent["new"] == (messages + [(NOTIFICATION, "0606")], routes, True), f"{o}: {sent}")
                    elif x != y:
                        diff = [f"-{l}" for l in y if l not in x] + [f"+{l}" for l in x if l not in y]
                        raise Failure(f"{base} {'to' if applying else 'from'} {o}:\n" + "\n".join(diff))
                return True

            lab.wait(same, 15, "the expected option changes")


test_changed_options.weight = 3


# Options which decide about OPEN messages.
REQUIREMENTS = [
    "",
    "hold time 200; keepalive time 100; min hold time 100;",
    "hold time 0;",
    "min keepalive time 35; send hold time 1000;",
    "enable as4 off;",
    "require as4; require route refresh;",
    "require enhanced route refresh; require graceful restart;",
    "require long lived graceful restart; min long lived stale time 7;",
    "enable extended messages; require extended messages;",
    "enable extended messages; advertise hostname; require hostname;",
    "local role customer;",
    "local role peer; require roles;",
    "local role rs_client;",
    "graceful restart; long lived graceful restart;",
    "graceful restart off; long lived graceful restart off;",
    "capabilities off;",
    "enable route refresh off;",
]
CHANNELS = [
    "ipv4 { import all; export none; };",
    "ipv4 { import all; export none; mandatory; add paths; }; ipv6 { import all; export none; };",
    "ipv6 { import all; export none; mandatory; }; ipv4 { import all; export none; add paths rx; require add paths; extended next hop; };",
    "ipv4 { import all; export none; extended next hop; require extended next hop; }; vpn4 mpls { import all; export none; }; flow4 { import all; export none; };",
]


def opening(count):
    conf = f"router id 10.1.0.1;\nprotocol device {{ scan time 1; }}\nvpn4 table vt; flow4 table ft;\ntemplate bgp common {{ local {DUT} as 65001; passive; error wait time 0, 0; /* as original */ }}\n"
    for i in range(count):
        kind = "external" if i % 5 == 0 else "as 65001" if i % 7 == 1 and "role" not in REQUIREMENTS[i % len(REQUIREMENTS)] else "as 65002"
        conf += f"protocol bgp o{i} from common {{ neighbor {neighbor(i)} {kind}; {REQUIREMENTS[i % len(REQUIREMENTS)]} {CHANNELS[i % len(CHANNELS)]} }}\n"
    return conf


def test_random_opens(lab, a, b):
    """Both implementations accept and refuse the same OPEN messages, with the same
    results. The variables BGP_ROUNDS and BGP_SEED change the length."""
    iterations, seed = seeded_rounds("BGP", 3)
    count, rnd = 150, random.Random(seed)
    sides = [Side(lab, impl, i) for i, impl in enumerate((a, b), 1)]
    for s in sides:
        s.add_neighbors(count)
        s.restart(opening(count), signal.SIGKILL)
    different, accepted = [], 0
    for r in range(iterations):
        bodies = []
        for i in range(count):
            body = open_body(rnd, rnd.random() < 0.6)
            if rnd.random() < 0.5:
                body = msgs.change(rnd, body)
            bodies.append(body)
        for s in sides:
            s.disconnect()
        for s in sides:
            s.connect_all([message(OPEN, x) for x in bodies])
        found = []

        def same():
            found[:] = [s.all_states(count) for s in sides]
            return found[0] == found[1]

        try:
            lab.wait(same, 4, "the same state")
        except Failure:
            for i, body in enumerate(bodies):
                x, y = found[0][i], found[1][i]
                if x != y:
                    different.append(f"{body.hex()} to {i % len(REQUIREMENTS)} {i % len(CHANNELS)}:\n" + "\n".join([f"-{l}" for l in y if l not in x] + [f"+{l}" for l in x if l not in y]))
            break
        accepted += sum("OpenConfirm" in "".join(x) for x in found[0].values())
    check(not different, f"{len(different)} differences:\n" + "\n".join(different))
    check(accepted > iterations * count // 10, f"only {accepted} accepted")
    return f"{iterations * count} messages, {accepted} accepted"


test_random_opens.weight = 2


test_random_sessions.differential = test_changed_options.differential = test_random_opens.differential = True
