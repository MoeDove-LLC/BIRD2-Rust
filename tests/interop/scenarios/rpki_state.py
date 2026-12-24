"""RPKI: versions, passwords and failures of caches."""

import os
import re
import time

from netlab import check
from scenarios.services import tool

CONF = """
roa4 table r4;
roa6 table r6;
aspa table at;
protocol device {}
protocol rpki r {
  roa4 { table r4; }; roa6 { table r6; }; aspa { table at; };
  remote 192.0.2.2 port 3323;
  retry keep 1; refresh keep 100; expire keep 600;
  %s
}
"""
DATA = "4 10.1.0.0/16 24 65001\n4 10.2.0.0/16 16 65009\n6 2001:db8::/32 48 65001\naspa 65001 65010 65020\n"


def router(lab, i=0):
    """A router and a server for caches."""
    n, srv = lab.node(f"n{i}"), lab.node(f"s{i}")
    lab.link(n, srv, ("192.0.2.1/24", "192.0.2.2/24"))
    return n, srv


def cache(srv, *args):
    return tool(srv, "rtr_cache.py", srv.path("data"), *args)


def stop(proc):
    proc.terminate()
    proc.wait(5)


def tables(n):
    return [sorted(n.routes(f"table {t}")) for t in ("r4", "r6", "at")]


def has(n, *counts):
    return lambda: [len(t) for t in tables(n)] == list(counts)


def both(lab, a, b, run):
    """Run the same with both implementations and compare the results."""
    results = []
    for i, impl in enumerate((a, b)):
        n, srv = router(lab, i)
        results.append(run(impl, n, srv))
    check(results[0] == results[1], f"different results: {results}")


def test_versions(lab, a, b):
    """Caches which know only an older version."""

    def run(impl, n, srv):
        srv.write("data", DATA)
        out = []
        for version, aspa in ((1, 0), (0, 0), (2, 1)):
            c = cache(srv, "--version", version)
            n.start(impl, CONF % "")
            lab.wait_up(n, "r", "Established")
            lab.wait(has(n, 2, 1, aspa), 10, f"data in version {version}")
            check(f"Protocol version: {version}" in n.show("show protocols all r"), "wrong version")
            out.append(tables(n))
            n.stop()
            stop(c)
        return out

    both(lab, a, b, run)


def test_password(lab, a, b):
    """TCP-MD5, first with a wrong password."""
    options = 'transport tcp { authentication md5; password "%s"; };'

    def run(impl, n, srv):
        srv.write("data", DATA)
        cache(srv, "--password", "secret")
        n.start(impl, CONF % options % "wrong")
        lab.wait(lambda: n.proto_state("r")[0] == "start", 10, "start")
        n.reconfigure(CONF % options % "secret")
        lab.wait_up(n, "r", "Established")
        lab.wait(has(n, 2, 1, 1), 10, "data")
        return tables(n)

    both(lab, a, b, run)


def test_lost_cache(lab, a, b):
    """Data are kept without a cache and replaced when it returns."""

    def run(impl, n, srv):
        srv.write("data", DATA)
        c = cache(srv)
        n.start(impl, CONF % "")
        lab.wait_up(n, "r", "Established")
        lab.wait(has(n, 2, 1, 1), 10, "data")
        stop(c)
        lab.wait(lambda: n.proto_state("r")[0] == "start", 10, "loss of the cache")
        check(has(n, 2, 1, 1)(), "data were lost with the cache")
        srv.write("data", "4 10.1.0.0/16 24 65001\naspa 65001 65010\n")
        cache(srv)
        lab.wait_up(n, "r", "Established")
        lab.wait(has(n, 1, 0, 1), 10, "removal of old data")
        return tables(n)

    both(lab, a, b, run)


def test_cache_without_data(lab, a, b):
    """The cache starts first and gets its data later."""

    def run(impl, n, srv):
        cache(srv)
        n.start(impl, CONF % "")
        lab.wait(lambda: "No-Data" in n.proto_state("r")[1], 10, "answer without data")
        srv.write("data", DATA)
        lab.wait_up(n, "r", "Established")
        lab.wait(has(n, 2, 1, 1), 10, "data")
        return tables(n)

    both(lab, a, b, run)


def test_backup(lab, a, b):
    """Backup servers, reload and reconfiguration without a loss of routes."""
    n, srv = router(lab)
    srv.ip("addr", "add", "192.0.2.3/24", "dev", srv.ip("-br", "link").split("\n")[1].split("@")[0])
    srv.write("data", DATA)
    c = cache(srv)
    n.start(a, CONF.replace("192.0.2.2", "192.0.2.9") % "backup remote 192.0.2.2 port 3; backup remote 192.0.2.3 port 3323;")
    lab.wait_up(n, "r", "Established")
    lab.wait(has(n, 2, 1, 1), 10, "data")
    check("192.0.2.3" in n.show("show protocols all r"), "the backup server is not shown")
    # A record of the log shows whether a route was withdrawn meanwhile.
    n.reconfigure("debug channels all;\n" + CONF % "")
    lab.wait_up(n, "r", "Established")
    lab.wait(lambda: "192.0.2.2" in n.show("show protocols all r"), 10, "the other server")
    n.cli("reload in r")
    lab.wait_up(n, "r", "Established")
    check(has(n, 2, 1, 1)(), "wrong data after reload")
    check("removed" not in n.log(), "routes were lost during reconfiguration")
    stop(c)


test_backup.new_only = True


def certificates(node):
    """An authority, and certificates of a server and a router issued by it."""
    ssl = lambda *args: node.run("openssl", *args)
    key = ("-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes")
    f = node.path
    ssl("req", "-x509", *key, "-keyout", f("ca.key"), "-out", f("ca.pem"), "-subj", "/CN=authority", "-days", "30")
    for name in ("server", "router"):
        node.write(name + ".ext", f"subjectAltName=DNS:{name}.example.org\n")
        ssl("req", *key, "-keyout", f(name + ".key"), "-out", f(name + ".csr"), "-subj", f"/CN={name}")
        issuer = ("-CA", f("ca.pem"), "-CAkey", f("ca.key"), "-CAcreateserial")
        ssl("x509", "-req", "-in", f(name + ".csr"), *issuer, "-extfile", f(name + ".ext"), "-out", f(name + ".pem"), "-days", "30")


def test_tls(lab, a, b):
    """TLS with certificates of both sides, after a wrong name of the server."""
    n, srv = router(lab)
    certificates(srv)
    srv.write("data", DATA)
    cache(srv, "--tls", srv.path(""))
    options = f"""transport tls {{ ca certificate "{srv.path('ca.pem')}"; server name "%s.example.org";
        certificate "{srv.path('router.pem')}"; private key "{srv.path('router.key')}"; }};"""
    n.start(a, CONF % options % "other")
    lab.wait(lambda: "certificate not valid" in n.show("show protocols all r"), 10, "refusal of the server")
    check(tables(n) == [[], [], []], "data from a wrong server")
    n.reconfigure(CONF % options % "server")
    lab.wait_up(n, "r", "Established")
    lab.wait(has(n, 2, 1, 1), 10, "data")
    srv.write("data", "4 10.1.0.0/16 24 65001\naspa 65001 65010\n")
    lab.wait(has(n, 1, 0, 1), 10, "changes")


test_tls.new_only = True


def test_damaged_data(lab, a, b):
    """Whatever a cache sends, the tables are right after it is in order again, and
    memory is not lost."""
    count, seed, duration = (int(os.environ.get(n, d)) for n, d in (("RPKI_COUNT", 30), ("RPKI_SEED", 1), ("RPKI_TIME", 12)))
    n, srv = router(lab)
    srv.write("data", DATA + "".join(f"4 11.{i}.0.0/16 {16 + i % 9} {65100 + i}\naspa {66000 + i} {i + 1} {i + 7}\n" for i in range(20)))
    tool(srv, "rtr_fuzz.py", srv.path("data"), seed)
    conf = "protocol device {}\n"
    for i in range(count):
        conf += f"roa4 table f{i}; roa6 table s{i}; aspa table p{i};\n"
        opts = ("ignore max length;", "min version 1;", "", "")[i % 4]
        conf += f"protocol rpki r{i} {{ roa4 {{ table f{i}; }}; roa6 {{ table s{i}; }}; aspa {{ table p{i}; }}; remote 192.0.2.2 port 3323; retry keep 1; refresh keep 1; expire keep 600; {opts} }}\n"
    n.start(a, conf)
    memory = lambda: int(re.search(r"VmRSS:\s+(\d+)", open(f"/proc/{n.proc.pid}/status").read())[1])
    time.sleep(duration / 2)
    used = memory()
    time.sleep(duration / 2)
    check(n.proc.poll() is None, f"the daemon has died with {n.proc.poll()}")
    grown = memory() - used
    srv.write("data.seed", "")
    wanted = None
    for i in range(count):
        for t in "fsp":
            size = {"f": 22, "s": 1, "p": 21}[t]
            lab.wait(lambda: len(n.routes(f"table {t}{i}")) == size, 30, f"table {t}{i}")
    for i in range(count):
        found = [sorted(n.routes(f"table {t}{i}")) for t in "fsp"]
        if i % 4 == 0:
            check(all("-32 " in x for x in found[0]) and "-128 " in found[1][0], f"maximum lengths {found}")
            continue
        wanted = wanted or found
        check(found == wanted, f"instance {i}: {found} instead of {wanted}")
    states = n.log().count("Fatal-Protocol-Error")
    check(grown < 2000, f"memory has grown by {grown} kB")
    return f"memory +{grown} kB"


test_damaged_data.new_only = True
