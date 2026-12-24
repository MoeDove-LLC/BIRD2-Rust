import os, time
from netlab import check
from scenarios import _bgp_messages as msgs
from scenarios.bgp_update import Speaker
CONF='''router id 10.1.0.1;
protocol device {}
ipv4 table t2; ipv4 table t3;
function show(string s) { print s, " ", net, " path ", defined(bgp_path), " len ", bgp_path.len, " comm ", defined(bgp_community), " ext ", defined(bgp_ext_community), " large ", defined(bgp_large_community); }
protocol static s1 { ipv4 { import filter { show("s1-begin"); bgp_path = +empty+; bgp_community = -empty-; show("s1-set"); accept; }; }; route 10.0.0.0/8 blackhole; }
protocol static s2 { ipv4 { import filter { bgp_path = +empty+; bgp_path.prepend(5); bgp_path.delete(5); bgp_community.add((1,2)); bgp_community.delete((1,2)); show("s2-deleted"); bgp_path.empty; show("s2-empty"); unset(bgp_community); show("s2-unset"); accept; }; }; route 11.0.0.0/8 blackhole; }
protocol pipe p2 { table master4; peer table t2; export filter { show("pipe"); accept; }; import none; }
protocol pipe p3 { table t2; peer table t3; export filter { show("pipe2"); if bgp_path ~ [= =] then print "matches"; bgp_path = bgp_path; show("pipe2-same"); accept; }; import none; }
protocol bgp b { local 10.1.0.1 as 65000; neighbor 10.1.1.1 as 65000; passive; direct; ipv4 { import filter { show("bgp"); accept; }; export filter { show("bgp-out"); accept; }; }; }
'''
def test_a(lab, a, b):
    out = []
    for name, impl in (("n1", a), ("n2", b)):
        n, p = lab.node(name), lab.node("p" + name[1:])
        lab.link(n, p, ("10.1.0.1/16", "10.1.1.1/16"), names=("eth0", "eth0"))
        n.start(impl, CONF)
        s = Speaker(p)
        s.do("open", "s", "10.1.1.1", "10.1.0.1", 65000, [msgs.IP4], [])
        attrs = [msgs.ORIGIN, (0x40, 2, ""), (0x40, 5, "00000064"), (0x40, 3, "0a010009")]
        s.do("send", "s", [msgs.Message(attrs=attrs, nets="180b0101").hex(), msgs.Message(attrs=[*attrs, (0xC0, 8, "")], nets="180b0102").hex(), msgs.Message(attrs=[*attrs, (0xC0, 16, ""), (0xc0,32,"")], nets="180b0103").hex()])
        time.sleep(0.5)
        out.append(sorted(l.split("> ", 1)[1] for l in n.log().splitlines() if "<INFO> " in l and ("path" in l or "match" in l)))
    x, y = out
    print("\n".join(("  " if l in x and l in y else "N " if l in x else "R ") + l for l in sorted(set(x) | set(y))))
