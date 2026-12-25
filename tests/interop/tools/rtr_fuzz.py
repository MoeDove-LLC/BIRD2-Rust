"""RPKI cache which sends damaged data, until a file with the seed appears beside the
data: then it is an ordinary one, see `rtr_cache.py`.

A connection gets valid answers with some octets changed, messages left out, repeated,
in another order or cut, at random times."""

import os
import random
import socket
import struct
import sys
import threading
import time

import rtr_cache
from rtr_cache import end, load, pdu, read, record

# Not that of the ordinary cache. Otherwise a router with damaged data could have by
# chance the serial number of that cache, which would tell it that nothing has changed.
ORDINARY, SESSION = rtr_cache.SESSION, 1077


def answer(rnd, ver, records, serial):
    list = [pdu(ver, 3, SESSION)] + [record(ver, r, rnd.random() < 0.8) for r in rnd.sample(records, rnd.randint(0, len(records)))]
    list = [x for x in list if x] + [end(ver, serial)]
    for _ in range(rnd.choice([0, 0, 1, 1, 2, 5])):
        i = rnd.randrange(len(list))
        what = rnd.randrange(8)
        if what == 0:
            del list[i]
        elif what == 1:
            list.insert(i, list[rnd.randrange(len(list))])
        elif what == 2:
            rnd.shuffle(list)
        elif what == 3:
            other = [pdu(ver, 0, SESSION, struct.pack("!I", serial + 1)), pdu(ver, 0, SESSION + 1, bytes(4)), pdu(ver, 8, 0), pdu(ver, 10, rnd.randrange(12), bytes(8)), pdu(ver, rnd.randrange(14), rnd.randrange(65536), rnd.randbytes(rnd.randrange(40)))]
            list.insert(i, rnd.choice(other))
        elif what == 4:
            list[i] = list[i][:4] + struct.pack("!I", rnd.choice([0, 7, 8, 9, 20, 65536, 65537, 0xFFFFFFFF])) + list[i][8:]
        else:
            b = bytearray(list[i])
            b[rnd.randrange(len(b))] = rnd.choice([0, 1, 2, 9, 32, 33, 128, 129, 255])
            list[i] = bytes(b)
        if not list:
            return b""
    return b"".join(list)


def serve(c, rnd, path):
    c.settimeout(20)
    records = sorted(load(path), key=str)
    serial = 1
    try:
        if rnd.random() < 0.1:
            c.sendall(rnd.randbytes(rnd.randrange(200)))
        while not os.path.exists(path + ".seed"):
            head = read(c, 8)
            if len(head) < 8:
                break
            ver, typ, _, length = struct.unpack("!BBHI", head)
            read(c, length - 8)
            if typ == 10:
                break
            if ver == 2 and rnd.random() < 0.1:
                ver = rnd.randrange(3)
            data = answer(rnd, ver, records, serial)
            if rnd.random() < 0.15:
                data = data[: rnd.randrange(len(data) + 1)]
                c.sendall(data)
                break
            c.sendall(data)
            serial += rnd.choice([0, 1, 1, 2**31])
            serial &= 0xFFFFFFFF
            if rnd.random() < 0.5:
                time.sleep(rnd.random() / 5)
                c.sendall(pdu(ver, 0, SESSION, struct.pack("!I", serial)))
    except OSError:
        pass
    c.close()


def main(path, seed):
    rnd = random.Random(int(seed))
    rtr_cache.SESSION = SESSION
    srv = socket.create_server(("", 3323), backlog=200)
    srv.settimeout(0.2)
    while not os.path.exists(path + ".seed"):
        try:
            c = srv.accept()[0]
        except TimeoutError:
            continue
        threading.Thread(target=serve, args=(c, random.Random(rnd.random()), path), daemon=True).start()
    srv.close()
    rtr_cache.SESSION = ORDINARY
    rtr_cache.main(path, None, 2, None)


main(*sys.argv[1:])
