"""Minimal RPKI cache (RFC 8210, with ASPA of version 2) for tests.

Serves a text file and offers incremental updates when the file changes.
Lines: `4|6 PREFIX MAXLEN ASN` or `aspa CUSTOMER PROVIDER...`.

Without the file, the cache has no data. Options: `--password` for TCP-MD5 (only
with clients from 192.0.2.0/24), `--version` is the highest one supported, `--tls
DIR` for TLS with files server.pem, server.key and ca.pem, which is also required
from clients.
"""

import argparse
import ipaddress
import os
import select
import socket
import ssl
import struct
import sys

SESSION = 77


def load(path):
    out = set()
    for line in open(path):
        w = line.split()
        if w and w[0] == "aspa":
            out.add(("aspa", int(w[1]), tuple(map(int, w[2:]))))
        elif w:
            out.add((w[0], w[1], int(w[2]), int(w[3])))
    return out


def pdu(ver, typ, field, body=b""):
    return struct.pack("!BBHI", ver, typ, field, 8 + len(body)) + body


def record(ver, r, announce):
    if r[0] == "aspa":
        if ver < 2:
            return b""
        providers = r[2] if announce else ()
        return pdu(ver, 11, int(announce) << 8, struct.pack("!I", r[1]) + b"".join(struct.pack("!I", x) for x in providers))
    net = ipaddress.ip_network(r[1])
    body = struct.pack("!BBBB", int(announce), net.prefixlen, r[2], 0) + net.network_address.packed + struct.pack("!I", r[3])
    return pdu(ver, 4 if r[0] == "4" else 6, 0, body)


def end(ver, serial):
    timers = struct.pack("!III", 3600, 600, 7200) if ver >= 1 else b""
    return pdu(ver, 7, SESSION, struct.pack("!I", serial) + timers)


def set_password(sock, password, net="192.0.2.0"):
    """`struct tcp_md5sig` with `TCP_MD5SIG_EXT` for the whole network."""
    addr = struct.pack("=HH4s", socket.AF_INET, 0, socket.inet_aton(net)).ljust(128, b"\0")
    key = password.encode()
    data = addr + struct.pack("=BBHi", 1, 24, len(key), 0) + key.ljust(80, b"\0")
    sock.setsockopt(socket.IPPROTO_TCP, 32, data)


def read(sock, n):
    """All octets, or less at the end, also when the client has reset the connection. TLS
    does not know MSG_WAITALL."""
    data = b""
    while len(data) < n:
        try:
            x = sock.recv(n - len(data))
        except OSError:
            break
        if not x:
            break
        data += x
    return data


def send(sock, data):
    """The end of a connection is noticed by reading."""
    try:
        sock.sendall(data)
    except OSError:
        pass


def main(path, password, max_version, tls):
    history, mtime = [], None
    srv = socket.create_server(("", 3323))
    if password:
        set_password(srv, password)
    context = None
    if tls:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(os.path.join(tls, "server.pem"), os.path.join(tls, "server.key"))
        context.load_verify_locations(os.path.join(tls, "ca.pem"))
        context.verify_mode = ssl.CERT_REQUIRED
    clients = {}
    while True:
        try:
            m = os.stat(path).st_mtime_ns
            if m != mtime:
                mtime, data = m, load(path)
                if not history or data != history[-1]:
                    history.append(data)
                    for c, ver in clients.items():
                        if ver is not None:
                            send(c, pdu(ver, 0, SESSION, struct.pack("!I", len(history))))
        except FileNotFoundError:
            pass
        for s in select.select([srv, *clients], [], [], 0.2)[0]:
            if s is srv:
                c = srv.accept()[0]
                try:
                    clients[context.wrap_socket(c, server_side=True) if context else c] = None
                except OSError as e:
                    print("TLS:", e, file=sys.stderr, flush=True)
                continue
            head = read(s, 8)
            if len(head) < 8:
                clients.pop(s)
                s.close()
                continue
            ver, typ, field, length = struct.unpack("!BBHI", head)
            body = read(s, length - 8)
            if ver > max_version:
                send(s, pdu(max_version, 10, 4, struct.pack("!II", 0, 0)))
                clients.pop(s)
                s.close()
                continue
            clients[s] = ver
            serial = len(history)
            if typ in (1, 2) and not history:
                send(s, pdu(ver, 10, 2, struct.pack("!II", 0, 0)))
            elif typ == 2:
                send(s, pdu(ver, 3, SESSION) + b"".join(record(ver, r, True) for r in sorted(history[-1], key=str)) + end(ver, serial))
            elif typ == 1:
                old = struct.unpack("!I", body)[0]
                if field != SESSION or not 1 <= old <= serial:
                    send(s, pdu(ver, 8, 0))
                    continue
                was, now = history[old - 1], history[-1]
                gone = {r for r in was - now if not (r[0] == "aspa" and any(x[:2] == r[:2] for x in now))}
                diff = [record(ver, r, False) for r in sorted(gone, key=str)] + [record(ver, r, True) for r in sorted(now - was, key=str)]
                send(s, pdu(ver, 3, SESSION) + b"".join(diff) + end(ver, serial))
            elif typ == 10:
                print("error report", field, body, file=sys.stderr, flush=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("path")
    ap.add_argument("--password")
    ap.add_argument("--version", type=int, default=2)
    ap.add_argument("--tls")
    args = ap.parse_args()
    main(args.path, args.password, args.version, args.tls)
