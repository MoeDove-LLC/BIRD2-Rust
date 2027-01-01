# Label switched paths

The branch `bird5` has protocols which BIRD 2.20 does not have. This document is for users of

- LDP, which gives labels to all routes of the IGP, in the first chapters,
- [`gateway indirect`](#many-routes-over-one-path-gateway-indirect), which makes the convergence of many routes quick,
- [RSVP-TE](#rsvp-te-tunnels-over-a-chosen-way), tunnels over a way which you choose,
- [segment routing](#segment-routing) (SR-MPLS), labels by OSPF alone.

The design, and what is planned besides them, is in [LABELS.md](LABELS.md).

## What LDP does

LDP (RFC 5036) distributes labels for the routes of an IGP such as OSPF. Every router gives each other
router a path through the network: packets get a label at the first router, routers on the way look at
nothing but the label, and the last but one takes it off. So these routers need no routes of customers. The
usual reason to have LDP are VPNs (`l3vpn`, RFC 4364), whose packets have a second label below that of LDP.

Protocol `ldp` puts its results in two tables:

- **A table of paths**, an IPv4 table for this purpose. It has one route for each router, with the label of
  the next router. BGP finds next hops of VPN routes there when its channel has the option `igp table`.
- **The MPLS table**, which protocol `kernel` installs. It says what to do with packets which have a label
  of ours.

A path is there only when the next router has announced a label for it. An intermediate router needs
the transport label to forward a VPN packet. A directly connected VPN endpoint can accept the VPN label alone.
For example, a PE can use its loopback address for BGP and a different address on the link. An LDP
mapping of implicit null for that loopback tells BIRD to send the VPN label alone. If the mapping
goes away, an ordinary IP route through the same gateway does not give that assurance.

## Example: a VPN over three routers

    customer --- eth1 [pe1] eth0 --- eth0 [p] eth1 --- eth0 [pe2] eth1 --- customer
               192.0.2.1                192.0.2.9               192.0.2.2

These are complete configurations. The network between the routers uses OSPF and LDP, the customers are in the
VRF `red`. The router `p` knows nothing about them.

Router `pe1`:

```bird complete
router id 192.0.2.1;                            # also the address on lo

ipv4 table lsp4;                                # paths to other routers
ipv4 table red4;                                # routes of the customer
vpn4 table vpntab;                              # routes of all VPNs
mpls domain core;
mpls table labels;

protocol device { }
protocol kernel { ipv4 { export all; }; }
protocol kernel { mpls { table labels; export all; }; }
protocol kernel { vrf "red"; kernel table 100; ipv4 { table red4; export where source != RTS_DEVICE; }; }

protocol ospf v2 {
        ipv4 { import all; };
        area 0 {
                interface "lo" { stub; };       # others need the way to our address
                interface "eth0" { type ptp; };
        };
}
protocol ldp {
        ipv4 { table lsp4; };
        mpls { table labels; };
        interface "eth0";
}

protocol direct { vrf "red"; ipv4 { table red4; }; interface "eth1"; }
protocol l3vpn red {
        vrf "red";
        ipv4 { table red4; };
        vpn4 { table vpntab; };
        mpls { table labels; label policy vrf; };
        rd 65000:1;
        route target (rt, 65000, 1);
}
protocol bgp pe2 {
        local 192.0.2.1 as 65000;
        neighbor 192.0.2.2 as 65000;
        vpn4 mpls { table vpntab; igp table lsp4; import all; export all; };
        mpls { table labels; };
}
```

Router `p`:

```bird complete
router id 192.0.2.9;

ipv4 table lsp4;
mpls domain core;
mpls table labels;

protocol device { }
protocol kernel { ipv4 { export all; }; }
protocol kernel { mpls { table labels; export all; }; }

protocol ospf v2 {
        ipv4 { import all; };
        area 0 {
                interface "lo" { stub; };
                interface "eth*" { type ptp; };
        };
}
protocol ldp {
        ipv4 { table lsp4; };
        mpls { table labels; };
        interface "eth*";
}
```

Router `pe2` is like `pe1`:

```bird complete
router id 192.0.2.2;

ipv4 table lsp4;
ipv4 table red4;
vpn4 table vpntab;
mpls domain core;
mpls table labels;

protocol device { }
protocol kernel { ipv4 { export all; }; }
protocol kernel { mpls { table labels; export all; }; }
protocol kernel { vrf "red"; kernel table 100; ipv4 { table red4; export where source != RTS_DEVICE; }; }

protocol ospf v2 {
        ipv4 { import all; };
        area 0 {
                interface "lo" { stub; };
                interface "eth0" { type ptp; };
        };
}
protocol ldp {
        ipv4 { table lsp4; };
        mpls { table labels; };
        interface "eth0";
}

protocol direct { vrf "red"; ipv4 { table red4; }; interface "eth1"; }
protocol l3vpn red {
        vrf "red";
        ipv4 { table red4; };
        vpn4 { table vpntab; };
        mpls { table labels; label policy vrf; };
        rd 65000:2;
        route target (rt, 65000, 1);
}
protocol bgp pe1 {
        local 192.0.2.2 as 65000;
        neighbor 192.0.2.1 as 65000;
        vpn4 mpls { table vpntab; igp table lsp4; import all; export all; };
        mpls { table labels; };
}
```

## What the kernel needs

Linux 6.12 and 6.18 are tested. The VRF of the example is made by `ip link add red type vrf table 100`,
`ip link set red up` and `ip link set eth1 master red`. These settings are always yours:

    modprobe -a mpls_router mpls_iptunnel
    sysctl -w net.ipv4.ip_forward=1
    sysctl -w net.mpls.conf.eth0.input=1            # for each interface of protocol ldp

The kernel accepts no labels before it is told how many there are. BIRD does that when it may, see
[OPTIONS.md](OPTIONS.md#mpls):

```bird
protocol kernel {
        mpls { table labels; export all; };
        mpls setup on;                          # sets net.mpls.platform_labels, and input for lo only
}
```

Without the option, BIRD changes nothing, and you need these commands. The log of protocol `kernel` has the first one with the
right number:

    sysctl -w net.mpls.platform_labels=10000        # zero by default: no labels at all
    sysctl -w net.mpls.conf.lo.input=1              # in addition, with `explicit null` of protocol ldp

After correcting the settings, wait for the next scan of protocol `kernel` or request a retry with
`birdc reload kernel2`, using the name of that protocol.

`show mpls kernel` shows what the kernel can do and which interfaces accept labels.

- Switch on `input` just for interfaces between your own routers. Whoever can send labelled packets can send
  them to any VPN.
- Every label needs 4 octets, so the MTU between the routers should be at least 8 octets larger than that of customers. The first
  router tells the sender when a packet is too long for its link, but those on the way drop it silently.
- A strict `rp_filter` drops packets whose way back is another one.

## Options

```bird
ipv4 table lsp4;

protocol ldp {
        ipv4 {
                table lsp4;                     # paths go there; there is no default
                igp table master4;              # routes to follow; default: the main table
                import all;                     # filter of paths
                export where net.len = 32 && source ~ [ RTS_OSPF, RTS_OSPF_IA ];   # networks with labels
                preference 160;                 # of paths
        };
        mpls { table labels; };                 # `label range` chooses where our labels come from

        transport address 192.0.2.1;            # our end of sessions; default: the router ID
        keepalive time 180;
        explicit null;                          # keep the label up to the last router
        loop detection; path vector limit 32;   # all routers have to do it, see RFC 5036 2.8
        hop count limit 254;
        graceful restart aware;                 # help neighbors which restart, this is the default
        reconnect time 120; recovery time 120;  # how long: without a session, and after it is back
        password required;                      # ignore neighbors without a password

        interface "eth*" { hello 5; hold 15; bfd; };
        neighbor 192.0.2.9 { password "secret"; ttl security off; };
        neighbor 192.0.2.8 {
                authentication ao;
                keys { key { id 1; secret "secret"; algorithm hmac sha1; }; };
        };
        targeted 192.0.2.77 { hello 15; hold 45; password "secret"; };
        accept targeted 192.0.2.0/24;
}
```

| Option | Default | Meaning |
|---|---|---|
| `ipv4 { table <name>; ... }` | required | Table of paths. It can be the main table, see below |
| `igp table <name>` | main table | Routes for which labels are distributed. Those of BGP and those with labels of others are never followed |
| `export <filter>` | all hosts | Networks with labels. VPNs need just the addresses of routers, which are networks with a length of 32 bits. Addresses of our own loopbacks always have a label |
| `transport address <ip>` | router ID | It has to be an address of this router, and others need a route to it. The protocol waits until it is there |
| `keepalive time <time>` | 180 s | A session without any message for this time ends. The lower value of both routers counts |
| `control independent` | | Labels are announced without waiting for those of the next router. There is no other mode yet |
| `explicit null <switch>` | off | Ask neighbors to send packets for us with the label 0 instead of none |
| `loop detection <switch>` | off | Path vectors (RFC 5036 2.8), with their longest length `path vector limit <number>` (32) |
| `hop count limit <number>` | 254 | Labels with more hops are taken for a loop |
| `graceful restart aware`, `off` | `aware` | Keep labels of a neighbor which restarts, and packets flow on (RFC 3478). `reconnect time` and `recovery time` are upper limits for what it asks for |
| `password required <switch>` | off | Neighbors without a password in the blocks below are ignored |
| `interface <patterns> { ... }` | | Look for neighbors there. `hello <time>` (5 s) is the time between Hellos, `hold <time>` (15 s) says for how long one counts, `bfd <switch>` (off) uses protocol `bfd` to find failures sooner |
| `neighbor <router ID> { ... }` | | Options of one neighbor. `password <text>` is TCP-MD5; `authentication` and `keys` are as in BGP. `ttl security <switch>` (on) refuses packets from other networks, when the neighbor supports it (RFC 6720) |
| `targeted <ip> { ... }` | | A neighbor which need not be on a common link: `hello` (15 s), `hold` (45 s), and a password |
| `accept targeted <prefix>[, ...]` | none | Routers which may ask us for such a session |

A second block for the same neighbor changes just the options which it has, so a protocol can add some to those of its
template.

Protocol `ldp` is for IPv4 and works outside of VRFs only; interfaces in a VRF are left out. Loss of its
sessions is avoided where a change of the configuration allows it. A new `transport address`, `keepalive time`,
`explicit null`, `loop detection` or `hop count limit`, and `graceful restart` switched on or off, end all sessions, another
password or `ttl security` just that of this neighbor. When some of the keys of TCP-AO stay, the session does, too.

### Not there yet

- LDP does not recover its own bindings across a restart, even with `birdc graceful restart` and `-R`.
  Neighbors withdraw paths through this router until OSPF and the sessions are up again.
  [Protection of old kernel labels](OPTIONS.md#mpls) does not keep the sessions or paths up.
- OSPF uses a new link before LDP is ready there (no synchronization, RFC 5443). VPNs have no path for that time.
- Ordered control, IPv6 and VRFs.

### Traffic to the routers themselves

With a table of its own, paths are used by VPNs, and by routes whose protocol names the table: `igp table lsp4, master4;` in a
channel `ipv4` of BGP uses a path as long as there is one, and the plain route of OSPF otherwise. A VPN should name
the table of paths only. With the main table, `ipv4 { table master4; }`, everything
which goes to an address of another router uses them. Then:

- Routes to these addresses come from LDP and not from OSPF. A filter with `source = RTS_OSPF` does not match
  them any more.
- A plain OSPF route via an intermediate router cannot carry the VPN label alone. To keep a separate
  table of paths, `protocol pipe { table lsp4; peer table master4; export all; import none; }` copies the paths, and
  `igp table lsp4;` still means only paths. `import none` is important, as routes of OSPF are no paths.

OSPF, RIP and Babel never announce paths to others, whatever their export filter says.

## Commands

| Command | Shows |
|---|---|
| `show ldp neighbors [<protocol>]` | sessions, and why there is none |
| `show ldp interfaces [<protocol>]` | where Hellos are exchanged, and with whom |
| `show ldp bindings [<prefix>] [<protocol>]` | labels of a network: ours, those of neighbors, and those which are used |
| `show mpls path <ip> [table <table>[, <table>]]` | every step from a next hop to the gateway and its labels, or why there is no way |
| `show mpls labels [<label>]` | what a label of ours is for, and where it leads |
| `show mpls kernel` | what the kernel can do with labels, and which interfaces accept them |
| `show route table lsp4` | paths |

```
bird> show ldp neighbors
ldp1:
Router ID       Address         State            Time  Labels  Details
192.0.2.1       192.0.2.1       Up            0:12:07      12
192.0.2.2       192.0.2.2       Idle          0:00:03       0  no route to 192.0.2.2, next attempt in 1 s
bird> show ldp bindings 192.0.2.1
ldp1: 14 networks
192.0.2.1/32: label 1004
        from 192.0.2.1: implicit null
        from 192.0.2.2: label 1007
        via 10.0.1.1 on eth0: implicit null of 192.0.2.1
```

`debug { events, packets };` in the protocol logs all messages with their labels.

## Problems

**There is no neighbor.** `show ldp interfaces` lists the interfaces which are used. They need an IPv4 address and
a carrier. Hellos are UDP packets to 224.0.0.2, port 646, which a firewall may drop.

**The session does not come up.** `show ldp neighbors` has the reason, which is also in the log, once:

| Reason | What to do |
|---|---|
| `no route to ...` | OSPF has to announce the address on the loopback of the neighbor: `interface "lo" { stub; };` there |
| `no answer from TCP port 646` | The passwords are not the same, a firewall drops the packets, the neighbor has no route back, or TTL security refuses them, see below |
| `Connection refused` | Nobody listens on this port of the neighbor |
| `waiting for its connection` | The router with the higher address connects. Look at its side |
| `Session rejected, no Hello` | The neighbor does not get our Hellos, or it has another address for us |
| `Hold timer expired` | Hellos are lost. The interface may be too busy, or `hold` too short |
| `TCP_AO_ADD_KEY: No such file or directory` | The kernel does not have this algorithm |

TTL security refuses packets which have passed two or more other routers. That happens when the way of OSPF to a neighbor is another
one than the common link, because of its cost. `ttl security off` for this neighbor allows it; one of the two routers
is enough.

When `show protocols` says `Waiting for address`, the transport address is missing on this router.

**A path is missing.** `show ldp bindings <address>` names the next hop and what is wrong with it:

| Text | Meaning |
|---|---|
| `has not announced a label` | The neighbor has a filter, or no route to this address itself |
| `session with ... is ...` | See above |
| `is not an interface of ldp1`, `no Hellos from this router` | The way of OSPF leads over a link without LDP |
| `no route in master4` | The address is not known as a network of its own (`/32`) |
| `the export filter refuses its routes in master4` | Our own option `export` |

**A VPN route is unreachable.** `show route table vpntab all` has the next hop of BGP, and says in which tables it was looked for.
`show mpls path <next hop> table lsp4` shows how far the way goes. Check the table given by `igp table` for a
labelled path or a direct hop to the VPN endpoint.

**Everything looks right, but packets are lost.** Compare `ip -f mpls route` with `show route table labels`,
and look at the settings of the kernel above: `net.mpls.conf.IFACE.input` is forgotten most often. `ping -M do -s
1472` between customers finds links with a short MTU.

**`No free labels`** or **`labels are used`** in the log. Check `show mpls ranges` and `show mpls labels <label>`.
Include space for [old bindings after a restart](OPTIONS.md#mpls). The predefined range has 9000 labels.
`mpls domain core { label range dynamic { start 1000; length 100000; }; }` makes it longer.

## Many routes over one path: `gateway indirect`

A router with half a million routes of BGP has just a few next hops for them: the other routers at the edge of the
network. When the path to one of these moves, each of its routes has to be changed in the kernel, one after another, and packets
go the old way meanwhile. With `gateway indirect` they get a label of the other router instead, and only one route for this
label knows the path:

    198.51.100.0/24  labels 1007      dev lo                route of BGP
    203.0.113.0/24   labels 1007/300  dev lo                route of a VPN with its label 300
    1007 -> 16009    via 10.0.1.2     dev eth1              route of the label

The kernel sends a packet with the label through `lo` to itself, where it finds the route of the label. The other routers
notice nothing of that: the label never leaves this router.

| 500000 routes over 100 routers, the path to one of them moves (5000 routes) | Changes in the kernel | Until the last one | CPU of the daemon |
|---|---|---|---|
| BIRD 2.20.1 | 5000 | 2100 ms | 890 ms |
| `gateway recursive` | 5000 | 1450 ms | 90 ms |
| `gateway indirect` | 1 | 0.3 ms | below 10 ms |

This was measured by `tests/perf/indirect.py` in a test kernel, which runs as a program and is much slower than a real one, on a
computer which did other work, too. The usual kernel of the same computer (Linux 6.18) has no MPLS, so only the first two could be
measured there, with plain routes:

| 500000 routes, usual kernel | 5000 of them move | 62500 of them move |
|---|---|---|
| BIRD 2.20.1 | 125 ms | 550 ms |
| `gateway recursive` | 50 ms | 210 ms |

When the new path has another metric, the daemon tells that to its 5000 routes afterwards, which takes 70 ms of CPU in the test
kernel and changes nothing in the routes there. The daemon needs the same memory, 257 instead of 256 octets for each route.

### When to use it

- **Many routes over few routers, and paths which move.** It works over LDP and all other tables of paths, and over plain routes
  of OSPF as well, for IPv4, IPv6 and VPNs, and for transit of labelled BGP.
- **VPNs with a label for each network.** Linux needs the longer for such a route the more there are, as it finds all of
  them in one list: 50000 took 41 s in the test kernel. With `gateway indirect` it was 9 s, and 119 s for 500000.
- **IPv6 over an IPv4 network with labels** (6PE, `extended next hop`). Linux refuses IPv6 routes with labels and an IPv4 next
  hop, but not such a route for a label.
- It does not help when the other router itself dies. Then all of its routes move to other next hops, one by one.
- With a few thousand routes for each router, the usual way is quick enough, as the second table shows. **It is off by default, as
  every packet pays for it**, see below.
- It has not been tried with much traffic on real network cards. Do that before you rely on it. `tests/perf/indirect.py --here`
  repeats the measurements with the kernel of your computer, and with `--packets 1000000` those of the second pass.

### Example

```bird
ipv4 table lsp4;                                # paths of ldp

protocol kernel { ipv4 { export all; }; }
protocol kernel { mpls { table labels; export all; }; mpls setup on; }

protocol indirect {
        mpls { table labels; };                 # one label for each egress router
        mtu 1500;                               # the smallest MTU of links to other routers
}
protocol bgp pe9 {
        local 192.0.2.1 as 65000;
        neighbor 192.0.2.9 as 65000;
        ipv4 { igp table lsp4, master4; gateway indirect; import all; export none; };
        vpn4 mpls { table vpntab; igp table lsp4; gateway indirect; import all; export none; };
        mpls { table labels; };
}
```

- The option belongs to channels of BGP and to protocol `static`, whose `recursive` routes use it then.
- The protocol `kernel` for labels has to export the routes of protocol `indirect`, and labels have to be accepted from `lo`:
  `mpls setup on;` cares for that, otherwise the log has the command. The module `mpls_iptunnel` is needed, too.
- A next hop gets one label for each list of tables where it is looked for. The labels come from the range `dynamic`, or that of the
  option `label range` of the channel.
- Changes between `recursive` and `indirect` lose no packets. BGP asks its neighbor for all routes again.
- The option `persist` belongs to all protocols `kernel` or to none: routes which stay need the routes of their labels.

**Without labels, the option is the same as `gateway recursive`:** when there is no protocol `indirect`, when the kernel cannot do what
is needed, when no label is free, or when the kernel has refused the route of a label for 10 to 20 s. The log says why, once, and `show
protocols` shows it. Labels are used as soon as that is possible.

### What it costs

| | |
|---|---|
| Each packet goes through the kernel twice | In the test kernels, the second pass took 0.2 to 0.5 us, about as long as to hand a packet over to the next link (0.4 us). From the sender to the receiver, that was 12 to 28 % more for each packet, and it is more for the router alone. Nobody has measured it on a real computer yet. `lo` has a queue of its own for each processor (`net.core.netdev_max_backlog`), which can overflow |
| Large transfers | The kernel joins packets of a TCP connection when they come and hands them over as one, which saves most of its work. It has to divide them before `lo`, as this cannot be done with labels there, and each of them goes through the kernel alone from then on. In the test kernels, one connection over virtual links had 220 to 590 MB/s instead of 450 to 1690 MB/s with a label for the next router, and 170 to 550 instead of 300 to 930 MB/s without one |
| TTL | Packets lose one more step of TTL in this router. `traceroute` shows it once, and a line without an answer after it |
| MTU | The label needs 4 octets of the option `mtu`, so packets of customers can have 1496 of 1500 octets, or 1492 with the label of a VPN. The router says so to their senders, as with any other narrow link. A path with more labels than one needs 4 octets more for each of them, and the option has to be lower by that. It must not be larger than the links allow: packets which do not fit are dropped **silently** behind `lo`. The log warns when a link of a path is too narrow |
| Strict `rp_filter` | Packets which come back as plain IP are dropped, as their way out leads to `lo`. Set `net.ipv4.conf.*.rp_filter` to 0 or 2 on interfaces to other routers |
| Firewall, NAT | The output interface of packets is `lo` for the rules of nftables and iptables, and rules for `eth1` do not match. The second pass has no such rules at all |
| Filters | Such routes have no gateway: `gw` is `::` and `ifname` is `lo`. `bgp_next_hop` is as before |
| Labels | `net.mpls.conf.lo.input=1`: programs of this computer which may send any packets can use all labels. Neighbors decide how many next hops their routes have, and each of these needs a label. When it is not sure that these are few, a `label range` for this protocol alone leaves the others to LDP and VPNs |
| Memory | One next hop object for each stack of labels. When each network of a VPN has a label of its own, that is one for each route: 360 octets more in the kernel and 50 in the daemon. `label policy vrf` or `aggregate` on the other router avoids that |

`krt_mtu` in the export filter of protocol `kernel` is stronger than the option `mtu`. Another value of the option gets to routes in the kernel
with the next scan.

### What the kernel has

```
bird> show indirect
indirect1: 2 routers
Router                     Label     Metric    Routes  Looked for in
192.0.2.9                   1007         20    412306  lsp4, master4
        via 10.0.1.2 on eth1 mpls 16009
192.0.2.8                    ---        ---        17  lsp4
        unreachable
```

`Routes` counts those of all tables which have this next hop themselves; copies in a VRF are not counted. `show mpls labels 1007`
and `show mpls path 192.0.2.9` show the same from the other side. In the kernel, look at `ip route`, `ip -f mpls route` and `ip nexthop`:

    198.51.100.0/24 nhid 1107296256  encap mpls  1007 dev lo proto bird metric 32 mtu 1500
    1007 as to 16009 via inet 10.0.1.2 dev eth1 proto bird
    id 1107296256  encap mpls  1007 dev lo scope host proto bird

The objects have numbers from 1107296256. BIRD removes those which no route uses after its next scans of the kernel tables (`scan time`),
and all of them when it ends. Never remove one by hand: the kernel removes all routes with it.

### Problems

| `show protocols` or log | What to do |
|---|---|
| `Kernel has no MPLS` | See the messages of protocol `kernel` in the log |
| `No protocol kernel has the channel mpls` | Nobody would install the routes of labels |
| `No protocol kernel has the table ... for labels` | The channels `mpls` of protocol `indirect` and of protocol `kernel` need the same table |
| `Kernel drops packets with labels from lo` | `mpls setup on;`, or set `net.mpls.conf.lo.input` to 1 |
| `Kernel refuses next hop objects with labels` | `modprobe mpls_iptunnel` |
| `Route of label ... is not in the kernel` | Another program has this label, or the export filter of protocol `kernel` refuses the route. `show mpls labels` and `show route table labels` show it |
| `No label is free` | A longer `label range` in the MPLS domain |
| `Packets of ... octets do not fit into ...` | A lower `mtu` in protocol `indirect`, or a larger one of the interface |

Large transfers stop while `ping` works: the option `mtu` is too large for some link behind the next router, which BIRD cannot see.

## RSVP-TE: tunnels over a chosen way

LDP follows the IGP. With RSVP-TE (RFC 3209), the first router decides which way packets take: a **tunnel** has a list
of paths, each of which is the way of the IGP or leads over given routers. The first one which works is used. The usual
reasons are traffic which should keep away from some links, two tunnels over different sides of a ring, and another path
which is known in advance.

The first router sends a message (Path) along the way to the last one, which answers (Resv) with labels from hop to hop.
Routers on the way need just protocol `rsvp` with their interfaces, tunnels are configured only where they begin. A tunnel
has one direction, so traffic in both directions needs one from each side.

Protocol `rsvp` puts its results into the same two tables as LDP, so a VPN does not see a difference. With both protocols
and one table of paths, tunnels win: their preference is 180, that of LDP 160.

What it cannot do yet is refused with a message: reservations of bandwidth, computed paths, bypass tunnels (fast
reroute), authentication and restarts without loss.

Tried with another implementation: freeRtr of 2026-12-31 as first, middle and last router. Packets
were sent through it as the middle router only. See [below](#problems-with-tunnels) for what it needs.

### Example: the VPN over a tunnel

The same network as above, with `rsvp` instead of `ldp`. The way of `pe1` to `pe2` is given router by router, and the
way back follows OSPF.

    customer --- eth1 [pe1] eth0 --- eth0 [p] eth1 --- eth0 [pe2] eth1 --- customer
               192.0.2.1                192.0.2.9               192.0.2.2
                       10.0.1.1   10.0.1.9    10.0.2.9   10.0.2.2

Router `pe1`:

```bird complete rsvp
router id 192.0.2.1;                            # also the address on lo

ipv4 table lsp4;                                # tunnels to other routers
ipv4 table red4;                                # routes of the customer
vpn4 table vpntab;                              # routes of all VPNs
mpls domain labels;
mpls table labels_table;

protocol device { }
protocol kernel { ipv4 { export all; }; }
protocol kernel { mpls { table labels_table; export all; }; }
protocol kernel { vrf "red"; kernel table 100; ipv4 { table red4; export where source != RTS_DEVICE; }; }

protocol ospf v2 {
        ipv4 { import all; };
        area 0 {
                interface "lo" { stub; };       # others need the way to our address
                interface "eth0" { type ptp; };
        };
}
protocol rsvp {
        ipv4 { table lsp4; };
        mpls { table labels_table; };
        interface "eth0";
        tunnel "to pe2" {
                to 192.0.2.2;
                path { 10.0.1.9; 10.0.2.2; };   # through p; addresses where packets come in
                path igp;                       # when this is not possible
        };
}

protocol direct { vrf "red"; ipv4 { table red4; }; interface "eth1"; }
protocol l3vpn red {
        vrf "red";
        ipv4 { table red4; };
        vpn4 { table vpntab; };
        mpls { table labels_table; label policy vrf; };
        rd 65000:1;
        route target (rt, 65000, 1);
}
protocol bgp pe2 {
        local 192.0.2.1 as 65000;
        neighbor 192.0.2.2 as 65000;
        vpn4 mpls { table vpntab; igp table lsp4; import all; export all; };
        mpls { table labels_table; };
}
```

Router `p`:

```bird complete rsvp
router id 192.0.2.9;

ipv4 table lsp4;
mpls domain labels;
mpls table labels_table;

protocol device { }
protocol kernel { ipv4 { export all; }; }
protocol kernel { mpls { table labels_table; export all; }; }

protocol ospf v2 {
        ipv4 { import all; };
        area 0 {
                interface "lo" { stub; };
                interface "eth*" { type ptp; };
        };
}
protocol rsvp {
        ipv4 { table lsp4; };
        mpls { table labels_table; };
        interface "eth*";
}
```

Router `pe2` is like `pe1`:

```bird complete rsvp
router id 192.0.2.2;

ipv4 table lsp4;
ipv4 table red4;
vpn4 table vpntab;
mpls domain labels;
mpls table labels_table;

protocol device { }
protocol kernel { ipv4 { export all; }; }
protocol kernel { mpls { table labels_table; export all; }; }
protocol kernel { vrf "red"; kernel table 100; ipv4 { table red4; export where source != RTS_DEVICE; }; }

protocol ospf v2 {
        ipv4 { import all; };
        area 0 {
                interface "lo" { stub; };
                interface "eth0" { type ptp; };
        };
}
protocol rsvp {
        ipv4 { table lsp4; };
        mpls { table labels_table; };
        interface "eth0";
        tunnel "to pe1" { to 192.0.2.1; };      # without a path: the way of OSPF
}

protocol direct { vrf "red"; ipv4 { table red4; }; interface "eth1"; }
protocol l3vpn red {
        vrf "red";
        ipv4 { table red4; };
        vpn4 { table vpntab; };
        mpls { table labels_table; label policy vrf; };
        rd 65000:2;
        route target (rt, 65000, 1);
}
protocol bgp pe1 {
        local 192.0.2.2 as 65000;
        neighbor 192.0.2.1 as 65000;
        vpn4 mpls { table vpntab; igp table lsp4; import all; export all; };
        mpls { table labels_table; };
}
```

**Route reflectors.** A router has paths only to the ends of its own tunnels. A route reflector has none, so it would find no way to
the next hops of VPN routes and would not send them on. It does not forward packets of the VPNs, so plain routes are good enough:
`vpn4 mpls { table vpntab; igp table lsp4, master4; ... };` there, or `igp table master4` without protocol `rsvp`.

### What the kernel needs for RSVP-TE

The same settings as for LDP, see [above](#what-the-kernel-needs), or `mpls setup on;` in protocol `kernel`. Routers on the
way need two more things, as Path is addressed to the last router and Linux gives it to BIRD only when it would forward it:

- `net.ipv4.ip_forward` has to be 1, and `rp_filter` of the interfaces 0 or 2. The value 1 (strict) drops Path messages
  whose sender is reached another way.
- The kernel needs a route to the last router: `protocol kernel { ipv4 { export all; }; }`. Without it, Linux drops the
  message, and nobody hears about that.

BIRD looks at the settings, and whether there is such a protocol `kernel`. It logs what is missing, with the exact command, and `show
rsvp interfaces` has it, too.

A firewall has to accept IP protocol 46 between the routers. On interfaces to others it should drop it: BIRD does not listen there, but
Linux would send the messages on to the next router, which takes them for those of a neighbor. Drop it in the chain `prerouting`. On an
interface with RSVP, Linux gives Path to BIRD before `forward`, and `input` never sees it.

Routers on the way tell the MTU of their links. When one is smaller than that of the first link, the path in the table has
the attribute `krt_mtu`, and Linux divides packets to the last router itself. Routes of a VPN over the tunnel do not get it,
so the links between routers still need space for the packets of customers with two labels.

### Options of RSVP-TE

```bird
ipv4 table lsp4;
protocol ospf v2 ospf1 { ipv4; area 0 { interface "eth*"; }; }

protocol rsvp {
        igp ospf1;                              # follow routes of this protocol only
        ipv4 { table lsp4; };                   # paths go there; `igp table`, `import`, `preference` as with ldp
        mpls { table labels; };                 # `label range` chooses where our labels come from

        router address 192.0.2.1;               # sender of our tunnels; default: the router ID
        explicit null;                          # tunnels which end here keep a label up to us
        limit 20000;                            # LSPs of others

        interface "eth*" { refresh 30 s; hello 9 s; bfd; };

        tunnel "to pe9" {
                to 192.0.2.9;
                path { 10.0.1.2; loose 192.0.2.7; };
                path igp;
                priority 7 7;
                switch delay 5 s;
                record route; record label;
        };
}
```

| Option | Default | Meaning |
|---|---|---|
| `ipv4 { table <name>; ... }` | required | Table of paths. `export` chooses the routes which are followed, as with LDP |
| `igp <protocol>` | all routes | Follow only routes of this protocol, which is defined above. Those of BGP and those with labels are never followed |
| `router address <ip>` | router ID | The protocol waits until it is an address of this router. Another one ends all LSPs |
| `explicit null <switch>` | off | Tunnels which end here have the label 0 instead of none. It needs `net.mpls.conf.lo.input=1`, otherwise all packets of VPNs are dropped |
| `limit <number>` | 10000 | LSPs of others which begin before us. More are refused |
| `interface <patterns> { ... }` | | RSVP is spoken there, and nowhere else |
| `refresh <time>` | 30 s | Time between messages about each LSP. Without any for about five times as long, it ends |
| `hello <time>`, `hello off` | 9 s | Ask neighbors with common LSPs whether they live. After 3.5 times as long without an answer they are lost. Neighbors which have never answered do not have this part of the protocol, and are not watched |
| `bfd <switch>` | off | Use protocol `bfd` to find failures sooner: a router which stands still is lost after half a second instead of 31 s. Add `protocol bfd { }`, and do the same at the neighbors. It watches at most 32 of them on each interface |
| `tunnel "<name>" { ... }` | | A tunnel which begins here. Another block for the same name changes just the options which it has, so tunnels can come from a template. With a new name it is another tunnel, so some packets are lost |
| `to <ip>` | required | The last router, by an address of its loopback. This is the address of the path in the table |
| `path { <hops>; }`, `path igp` | `path igp` | Paths in the order of preference. A hop is an address of a router or a network. It has to be the very next router, or with `loose` one behind others |
| `priority <setup> [<hold>]` | 7 7 | 0 to 7, the lower number wins. It matters to other routers which reserve bandwidth |
| `switch delay <time>` | 5 s | A new LSP gets the traffic so long after it is complete, as routers on the way may still install it |
| `record route <switch>`, `record label <switch>` | on, off | Ask routers on the way for their addresses, and for their labels, for `show rsvp tunnels` |

There is one protocol `rsvp` for all interfaces and tunnels, and it is for IPv4 outside of VRFs. A changed configuration
ends no LSP which it does not concern. A tunnel with other options gets a new LSP, and the old one works until then. Another
`router address`, `explicit null` or label range ends all of them.

**Several tunnels to one router** share its traffic: they are one route with several next hops. The kernel divides packets by
their addresses.

**Failures.** When a path fails, the next one of the list is tried at once, and the first one again after 1 s, then after longer
times up to a minute. A path without any answer has failed after 20 s, or after 5 s when no other one is in use and there is a next one
to try. A tunnel without a path does not wait any longer than until its next router or the link to it is back, or until 2 s after a
change of the route to its end. A better path gets the traffic back without a loss. Tunnels with `path igp` or loose hops follow changes
of OSPF with a new LSP beside the old one. When all paths have failed, the VPN routes over the tunnel are unreachable;
`protocol ldp` in the same table of paths can stand in for it.

**Maintenance.** `disable rsvp1` on a router in the middle ends its LSPs, and tunnels with another path use it at once. After that, the
daemon or the router can be stopped without a loss. When a daemon starts again, start it with `-R`: LSPs do not
survive that, but the kernel forwards their packets until the neighbors have noticed it, see [OPTIONS.md](OPTIONS.md#mpls).

### Commands of RSVP-TE

| Command | Shows |
|---|---|
| `show rsvp tunnels` | tunnels which begin here, their first hop, or the last error and the next attempt |
| `show rsvp tunnels "<name>"` | everything about one of them, also the recorded way |
| `show rsvp sessions [<protocol>]` | all LSPs of this router: where they come from and go to, with labels |
| `show rsvp neighbors [<protocol>]` | routers with common LSPs, whether they answer Hellos, and the state of BFD |
| `show rsvp interfaces [<protocol>]` | where RSVP is spoken, and settings of the kernel which are missing |
| `show mpls path <ip> table lsp4` | why there is a path to an address, or none. On a router in the middle, why it has no way there for LSPs of others |

```
bird> show rsvp tunnels
rsvp1:
Tunnel              To              State       Time  Path  Details
to pe2              192.0.2.2       Up       0:12:07     1  via 10.0.1.9 on eth0
to pe3              192.0.2.3       Down     0:00:48        No answer, next attempt in 14 s
bird> show rsvp tunnels "to pe2"
"to pe2" to 192.0.2.2: up for 0:12:07, path 1
        tunnel 1, priority 7 7, switch delay 5.0 s
        path 1: 10.0.1.9, 10.0.2.2
        path 2: as the IGP says
        in use: LSP 23747 on path 1 via 10.0.1.9 on eth0, label 1003
                way: 10.0.1.9, 10.0.2.2
```

In a shell, a name in quotes needs quotes around the command: `birdc 'show rsvp tunnels "to pe2"'`.

`debug { events, packets };` in the protocol logs all messages in short.

### Problems with tunnels

**A tunnel is down.** `show rsvp tunnels` has the reason with the address of the router which has found it. When that is this one
(`from 192.0.2.1`), it also says what is wrong there:

    to pe2   192.0.2.2   Down   0:00:12   No route to the destination (from 192.0.2.1: no route in master4), next attempt in 3 s

When it is another router, `show mpls path 192.0.2.2 table lsp4` there has the rest. The log has each reason once.

| Reason | What to do |
|---|---|
| `No route to the destination` | The router in brackets has no way to the last router |
| ... `no route in master4` | OSPF has to announce the loopback: `interface "lo" { stub; };` at the last router |
| ... `no route of ospf1 in`, `the export filter refuses its routes in`, `only routes of BGP or with labels of others are in` | The options `igp`, `export` or `igp table` of this protocol |
| ... `the way leads over eth2, which is not an interface of rsvp1` | The option `interface` |
| `No answer` | Path or its answer got lost, and nobody has said why. A next router which is `Silent` in `show rsvp neighbors` has never said anything: RSVP is missing on its interface, or a firewall drops IP protocol 46. Otherwise look at `show rsvp sessions` from router to router. Behind the last one which knows the tunnel, it is one of these, or Linux has dropped the message, see [above](#what-the-kernel-needs-for-rsvp-te) |
| `Bad strict node in the explicit route` | The router in brackets has no way to the next hop of the list, or that router is down |
| `The explicit route does not begin with this router` | The router in brackets stands before the next hop of the list, or it does not have the address which is meant for it. Add its own address, or use `loose`. It also comes from a router which is not in the list when the link to the hop is down, as the one before has tried another way |
| `Bad loose node in the explicit route` | It has no route to the hop |
| `Next router was lost` | Its Hellos or BFD have stopped, or the link is down |
| `No free label` | The label range of the router in brackets is full |
| `More LSPs than a router allows` | Its option `limit` |
| `Reservation was withdrawn` | The next router has ended the LSP. Its log says why |

**`show protocols`, and all commands of RSVP, say** `Kernel has no MPLS`: protocol `kernel` has logged the command which is
missing, and looks again after a minute, or after `reload` with its name. `Waiting for address`: the router ID, or `router
address`, is not an address of this router. Put it on `lo`.

**A tunnel is up, but there is no VPN route.** `show mpls path 192.0.2.2 table lsp4` tells whether the next hop of BGP has a path. The
tunnel needs this address in its option `to`, not one of a link. `but the import filter keeps its path out of table lsp4` means the
option `import`. On a route reflector, see [above](#example-the-vpn-over-a-tunnel).

**A tunnel is up, but packets are lost.** `show route table red4` has two labels for the route, that of the tunnel first. With one of
them, `igp table lsp4` is missing in the channel of BGP, unless the last router is the next one. Otherwise, the labels on the way are in
`show rsvp sessions`; compare them with `ip -f mpls route` on each router. `net.mpls.conf.IFACE.input` is forgotten most often, and that of `lo` with `explicit null`:
the log and `show mpls kernel` have both.

**A neighbor is `Down`** in `show rsvp neighbors`: it does not answer Hellos any more, or BFD has failed. It gets no new LSPs until
it answers again, or for ten minutes. When another router is in its place which knows no Hellos or no BFD, use `hello off` or
remove `bfd`; then it is used at once. The column `BFD` is `Down` as long as the neighbor has not begun with BFD, which does no harm,
and `AdminDown` when this router has no protocol `bfd`.

**The first path is not used.** `show rsvp tunnels "<name>"` has the last failure and the time of the next attempt.

**Neighbors with freeRtr.** The last router needs `mpls rsvp4` on the loopback with the address of the tunnel as well. It
accepts only tunnels with hops, so use `path { loose <address of the last router>; };` instead of `path igp`. It does not
answer Hellos, so use BFD, or a short `refresh` on both sides: with `refresh 5`, a router which stands still is lost after about 25 s. It
begins a BFD session only with neighbors of OSPF, so its interfaces need `ipv4 bfd 300 300 3` and `router ospf4 1 bfd`.

## Segment routing

### What it does

Segment routing (SR-MPLS, RFC 8402 and RFC 8660) gives each router a number in the whole network, the index of its SID.
OSPF announces it together with the address of the router, so no other protocol for labels is needed: no sessions, and
nothing which has to be in step with the routes. Every router has a *global block* of labels, by default 16000 to 23999, and
its label for index 9 is 16009. When all routers have the same block, a path has the same label on its whole way.

Protocol `sr` reads what OSPFv2 knows, follows the routes of the IGP, and puts its results into the same two tables as LDP: a
table of paths for BGP, and the MPLS table. Links to neighbors have labels, too, which say "over this link" (adjacency SIDs).

This version works in one area of OSPFv2, for IPv4. Several areas, OSPFv3, SIDs for routers without segment routing
(`mapping`), policies and repair paths are not written yet; their options are refused with a message.

### Example: a VPN over segment routing

    customer --- eth1 [pe1] eth0 --- eth0 [p] eth1 --- eth0 [pe2] eth1 --- customer
               192.0.2.1                192.0.2.9               192.0.2.2

These are complete configurations for the same network as that for LDP above.

Router `pe1`:

```bird complete
router id 192.0.2.1;                            # also the address on lo

ipv4 table lsp4;                                # paths to other routers
ipv4 table red4;                                # routes of the customer
vpn4 table vpntab;                              # routes of all VPNs
mpls domain labels;
mpls table labels_table;

protocol device { }
protocol kernel { ipv4 { export all; }; }
protocol kernel { mpls { table labels_table; export all; }; mpls setup on; }
protocol kernel { vrf "red"; kernel table 100; ipv4 { table red4; export where source != RTS_DEVICE; }; }

protocol ospf v2 {
        ipv4 { import all; };
        area 0 {
                interface "lo" { stub; };       # others need the way to our address
                interface "eth0" { type ptp; };
        };
}
protocol sr {
        ipv4 { table lsp4; };
        mpls { table labels_table; };
        prefix sid 192.0.2.1/32 index 1;          # each router has another index
}

protocol direct { vrf "red"; ipv4 { table red4; }; interface "eth1"; }
protocol l3vpn red {
        vrf "red";
        ipv4 { table red4; };
        vpn4 { table vpntab; };
        mpls { table labels_table; label policy vrf; };
        rd 65000:1;
        route target (rt, 65000, 1);
}
protocol bgp pe2 {
        local 192.0.2.1 as 65000;
        neighbor 192.0.2.2 as 65000;
        vpn4 mpls { table vpntab; igp table lsp4; import all; export all; };
        mpls { table labels_table; };
}
```

Router `p`:

```bird complete
router id 192.0.2.9;

ipv4 table lsp4;
mpls domain labels;
mpls table labels_table;

protocol device { }
protocol kernel { ipv4 { export all; }; }
protocol kernel { mpls { table labels_table; export all; }; mpls setup on; }

protocol ospf v2 {
        ipv4 { import all; };
        area 0 {
                interface "lo" { stub; };
                interface "eth*" { type ptp; };
        };
}
protocol sr {
        ipv4 { table lsp4; };
        mpls { table labels_table; };
        prefix sid 192.0.2.9/32 index 9;
}
```

Router `pe2` is like `pe1`:

```bird complete
router id 192.0.2.2;

ipv4 table lsp4;
ipv4 table red4;
vpn4 table vpntab;
mpls domain labels;
mpls table labels_table;

protocol device { }
protocol kernel { ipv4 { export all; }; }
protocol kernel { mpls { table labels_table; export all; }; mpls setup on; }
protocol kernel { vrf "red"; kernel table 100; ipv4 { table red4; export where source != RTS_DEVICE; }; }

protocol ospf v2 {
        ipv4 { import all; };
        area 0 {
                interface "lo" { stub; };
                interface "eth0" { type ptp; };
        };
}
protocol sr {
        ipv4 { table lsp4; };
        mpls { table labels_table; };
        prefix sid 192.0.2.2/32 index 2;
}

protocol direct { vrf "red"; ipv4 { table red4; }; interface "eth1"; }
protocol l3vpn red {
        vrf "red";
        ipv4 { table red4; };
        vpn4 { table vpntab; };
        mpls { table labels_table; label policy vrf; };
        rd 65000:2;
        route target (rt, 65000, 1);
}
protocol bgp pe1 {
        local 192.0.2.2 as 65000;
        neighbor 192.0.2.1 as 65000;
        vpn4 mpls { table vpntab; igp table lsp4; import all; export all; };
        mpls { table labels_table; };
}
```

Load the modules by `modprobe -a mpls_router mpls_iptunnel`, and set `net.ipv4.ip_forward=1`. The rest is done by
`mpls setup on;` in the protocol `kernel` which has the channel `mpls`: the number of labels which the kernel accepts, and from
which interfaces. Labels are accepted from interfaces with neighbors of OSPF only, for some seconds longer than the
neighbor is there. Without this option, the log has a command for each missing setting, and the protocol waits as long as the kernel
takes no labels. [OPTIONS.md](OPTIONS.md#mpls) has the details. What is said about the MTU for LDP holds here, too.

A route reflector of BGP forwards no packets of customers, so it needs neither `sr` nor a table of paths, just OSPF. Where there are
several ways of the same cost, `merge paths on;` in the protocols `kernel` with routes for IPv4 lets packets use all of them.

### Options of protocol sr

```bird
ipv4 table lsp4;

protocol ospf v2 ospf1 { ipv4 { import all; }; area 0 { interface "lo" { stub; }; interface "eth*" { type ptp; }; }; }
protocol kernel { mpls { table labels; export all; }; }

protocol sr {
        igp ospf1;                              # whose link states are read; may be left out when there is one
        ipv4 {
                table lsp4;                     # paths go there; there is no default
                igp table master4;              # routes to follow; default: the main table
                import all;                     # filter of paths
                export all;                     # networks whose SIDs are used
                preference 155;                 # of paths, that of LDP is 160
        };
        mpls { table labels; };                 # `label range` is for adjacencies without a configured label

        prefix sid 192.0.2.1/32 index 1;                        # the address on our loopback
        prefix sid 192.0.2.100/32 index 100 { anycast; };       # several routers have it
        interface "eth1" { adjacency sid 15001; };              # others get any free label
}
```

| Option | Default | Meaning |
|---|---|---|
| `igp <name>` | the only one | Protocol `ospf v2` whose link states are read. Its router ID is ours |
| `ipv4 { table <name>; ... }` | required | Table of paths. It can be the main table, as with LDP |
| `igp table <name>` | main table | Routes which are followed. It has to be that of the IGP |
| `export <filter>` | all | Networks whose SIDs are used. Routes of BGP and those with labels of others never are |
| `prefix sid <prefix> index <n>` | none | SID of an address or network of this router, which OSPF has to announce, too. The index is not used by any other router. It counts from 0 and has to be in the global block |
| `{ php off; }` | on | The router before us leaves our label on the packet, so packets can be counted by it |
| `{ explicit null; }` | off | The router before us puts the label 0 in place of ours, which keeps the traffic class |
| `{ anycast; }` | off | Other routers have the same address with the same index |
| `interface <patterns> { adjacency sid <label>; }` | dynamic | Label for the way over this link, which stays the same after a restart. It has to be in the local block. Several links to one router may have the same one |
| `global block <range>` | `srgb` | Label range for indexes |
| `local block <range>` | `srlb` | Label range for configured adjacencies |

SIDs of a template can be replaced: another `prefix sid` for the same prefix has the new index and flags.

#### Blocks of labels

The ranges `srgb` (16000 to 23999) and `srlb` (15000 to 15999) are there without being defined. Other routers usually have the
same ones by default. For others, define the ranges in the MPLS domain:

```bird
mpls domain backbone {
        label range srgb { start 400000; length 20000; };       # 20000 routers and networks
        label range srlb { start 390000; length 1000; };
}
```

Nobody else may use labels of a block, so it is an error when another range overlaps with it. A long range `dynamic` has to end
below 15000 or begin above 23999 unless the blocks are moved.

The blocks and all other options can be changed while the protocol runs. After a change of the global block, old labels are
accepted for 30 s beside the new ones, until all neighbors know them, and no packet is lost. When a label would get another meaning,
such as after a move by a few labels, there is no block for 30 s, with a message in the log: neighbors have no paths
through this router for that time, and packets which routers farther away send this way are lost. Choose a block which does not
overlap with the old one to avoid it. The old blocks stay as long as the kernel does not accept labels as high as those of the new
ones, or somebody else still has some of them. The log says so, and `show protocols all` has a line `New blocks`.

Do not move a block to other places of the same labels together with an upgrade of the daemon (`birdc graceful restart` and `-R`):
the new daemon does not know what labels of the old one were for, so packets may get to wrong routers until all neighbors know the
new block. Change it before or after the upgrade.

#### Traffic to the routers themselves

The same as with LDP: with a table of their own, paths are used by VPNs and other labelled routes. With
`ipv4 { table master4; };`, everything that goes to an address of another router uses them.

#### What changes cost while packets flow

Measured with packets of a VPN over equal paths of four routers, and plain IP beside them.

| Change | Packets |
|---|---|
| Flags of a prefix SID, labels of adjacencies, `preference`, metrics in OSPF, a block which does not overlap with the old one | None is lost. ospfd of FRR on the way takes 10 to 20 ms to replace an entry when flags change |
| Another index for a prefix | Up to 0.1 s for this prefix, as others hear of it one after the other |
| A block which overlaps with the old one | 30 s for paths through this router, see above |
| `restart sr1`, or another table | Paths through this router are interrupted for less than 0.1 s |
| `disable sr1`, or protocol `sr` removed | Paths through this router are lost until it is back, also those of routers which have another way of the same cost: only neighbors see that this one does no segment routing any more. With `stub router;` in OSPF before that, everybody goes around it and none is lost |
| A link or a router fails, a new address on a link | As long as OSPF needs, the same as for plain IP |
| An upgrade of the daemon | None, see below |

#### An upgrade of the daemon

`birdc graceful restart` ends the daemon, and `bird -R` starts the new one, while the kernel goes on with the old entries. No packet
is lost with `graceful restart;` in these protocols of the router:

- `ospf`. Its neighbors help by default. ospfd of FRR does so with `graceful-restart helper enable` in `router ospf`;
- `bgp`, on routers with customers;
- each `kernel` with routes for IPv4, also that of a VRF. Label routes stay without the option.

Entries are not changed before OSPF has recovered. After a crash, neighbors were not told of the restart, so this costs as much as for plain
IP, usually some tenths of a second to a second.

### Beside LDP

Both protocols may run together, with the same table of paths and the same MPLS table. For each router, the path with the higher
preference is used: that of LDP (160) by default, and that of segment routing after `preference 165;` in its channel `ipv4`. So
a network moves from LDP to segment routing without a moment without paths:

1. Add protocol `sr` with an index to all routers, one after the other. If the range `dynamic` for labels of LDP is longer than
   by default, move it away from the [blocks](#blocks-of-labels) before that. Nothing changes for packets. `show sr nodes` lists
   the routers which are ready, `show route table lsp4 all` shows both paths.
2. Look at `show sr conflicts` on any router: two routers with one index are found there.
3. Set `preference 165;` on the routers where packets get their first label, one after the other. It is their choice alone.
4. When LDP has no use any more, remove it.

While only some routers do segment routing, a packet with a SID which comes to a router whose next hop does not know SIDs gets
the label of LDP for the same network, if that router speaks LDP with the next hop and both protocols have the same table of
paths. For its own packets it has the path of LDP. The opposite way, from LDP to segment routing, needs LDP on both sides of each
link, and routers without a SID of their own are reached by LDP only. A router with neither of them breaks all paths through it:
its neighbors have none, but routers farther away do not know that, and their packets are lost there.

### Commands of protocol sr

| Command | Shows |
|---|---|
| `show sr nodes [<protocol>]` | routers of the area with their blocks, and which of them are neighbors |
| `show sr sids [<prefix>] [<protocol>]` | SIDs of networks, our labels for them, and next hops with their labels; labels of adjacencies |
| `show sr conflicts [<protocol>]` | SIDs which are not used, and why |
| `show mpls labels [<label>]` | what a label of ours is for, and where it leads |
| `show mpls path <ip>` | how a next hop of BGP is resolved, and why there is no path |
| `show mpls kernel` | what the kernel can do, and which interfaces accept labels |

```
bird> show sr nodes
sr1:
Router ID       Global block  Local block    SIDs  Details
192.0.2.1       16000-23999   15000-15999       1  this router
192.0.2.2       16000-23999   15000-15999       1  stack limit 16
192.0.2.9       16000-23999   15000-15999       1  neighbor on eth0, stack limit 16
bird> show sr sids
sr1: 3 networks
192.0.2.1/32: label 16001
        index 1 from 192.0.2.1
        ends at this router
192.0.2.2/32: label 16002
        index 2 from 192.0.2.2
        via 10.0.1.9 on eth0: label 16002 of 192.0.2.9
192.0.2.9/32: label 16009
        index 9 from 192.0.2.9
        via 10.0.1.9 on eth0: implicit null of 192.0.2.9
adjacency to 192.0.2.9 via 10.0.1.9 on eth0: label 1001
bird> show sr conflicts
sr1:
index 2: 192.0.2.2/32 has it, not 192.0.2.7/32
        the shorter prefix counts, then the lower address (RFC 8660 2.5.1)
```

`implicit null` means that packets get there without the label.

#### Routers and links of the area

While protocol `sr` runs, the database of link states can be shown as well. `show te topology [<protocol>]` lists all routers with
their blocks and SIDs, and their links with metrics, SIDs and, with `traffic engineering;` in OSPF, groups and bandwidth.

`show te path from <ip> to <ip>` computes a path without using it, with constraints if you like: `metric (igp|te|delay)`,
`include (any|all) group 1, 2`, `exclude group 3`, `exclude srlg 100`, `exclude router 192.0.2.5`, `hop limit 20`, and
`bandwidth 500 mbit` with `priority 5`, for which only links with bandwidth in OSPF count. It ends with the shortest list
of SIDs which makes packets follow the path, or says which constraint leaves none.

```
bird> show te path from 192.0.2.1 to 192.0.2.2
ospf1, area 0.0.0.0: metric 20, hops 2
        router 192.0.2.9 via 10.0.1.9
        router 192.0.2.2 via 10.0.2.2
        segments: node 192.0.2.2 index 2
bird> show te path from 192.0.2.1 to 192.0.2.2 exclude router 192.0.2.9
ospf1, area 0.0.0.0: no way without excluded routers and links
```

### Problems with segment routing

**The protocol does not start.** `show protocols` has the reason:

| Text | What to do |
|---|---|
| `Kernel has no MPLS` | The module `mpls_router` is not loaded, or the kernel accepts no labels: use `mpls setup on;` or the command in the log |
| `Kernel accepts only labels below ...` | The same for the labels of our blocks. The command is in the log |
| `Label ... is still used by ...`, `was used just now` | Another protocol had labels of the block, or the block has moved while this one was started again. The start follows by itself, at the latest after 30 s when the other one has returned them |
| `Waiting for ...` | The IGP does not run |

A warning about a protocol `kernel` at `configure` means that labels do not get to the kernel: it has no channel `mpls`, one with another
table, or one without `export all`.

**A router is missing in `show sr nodes`, or has `no segment routing`.** OSPF does not know it, or it does not announce a block.
Everything has to be in one area.

**A path is missing.** `show sr sids <address>` or `show mpls path <address> table lsp4` say why:

| Text | Meaning |
|---|---|
| `no router announces a SID` | `prefix sid` is missing at the other end, or its prefix is not the one which OSPF announces |
| `not announced: the network is not in the area` | That is said on the router itself: OSPF has no interface with this address, such as `interface "lo" { stub; };` |
| `the network is not on this router` | The address is on no interface, or the one in the option has a typing error |
| `the router is unreachable` | OSPF still knows what it has announced, but no way to it |
| `index ... belongs to ...` | Two networks have the same index. The shorter prefix has it, then the lower address |
| `... announces index ... for the prefix` | Two routers announce the same address with other indexes. The lowest router ID counts. Is the address used twice? |
| `is outside of our global block` | Our block is smaller than the index. Make it longer |
| `has no label for the index` | The same for the block of the next router |
| `does not do segment routing` | The next router needs `protocol sr`, or LDP with us |
| `not a neighbor in the IGP` | The route leads to somebody else, as a static route does |
| `no route in master4` | OSPF has no way there, or puts its routes into another table (`igp table`) |
| `the export filter refuses its routes in master4` | Our own option `export` in the channel `ipv4` |
| `only routes of BGP or with labels of others are in master4` | Those are not followed. The address has to come from OSPF |
| `the import filter refuses the path` | Our own option `import` in the channel `ipv4` |
| `not started yet, ...` | See the table above |

**Some SID is not used** is in the log once for each change, with `show sr conflicts` for all of them. A SID of this router which others
never hear of is there 15 s after the change of the configuration: `SID of 192.0.2.22/32 is not announced: the network is not on this
router`.

**A VPN route has just one label**, that of the VPN, although other routers are in between: `igp table lsp4;` was forgotten in the
channel of BGP, and `configure` has warned about it.

`debug { events };` in the protocol logs what is announced, and `debug { routes };` all paths and entries.

**`Packets with label ... are lost, as no loopback is up`** in the log: the label is for this router itself, and the kernel needs an
interface for that. A new network namespace has its `lo` down: `ip link set lo up`.

**`Label ... has a route of ... too`** in the log: a label route of the configuration has a label of ours. Take another one.

**Everything looks right, but packets are lost.** Go from router to router on their way, in both directions. `show sr sids
<address of the last router>` has to have a label for each next hop on all of them. A router without segment routing in the middle
is seen by its neighbors only. `show mpls kernel` tells whether the interfaces accept labels. Compare
`ip -f mpls route` with `show route table labels_table`. For a look at packets, use `tcpdump -n mpls` on the router before the last
one: with `php off` at the end, it shows the label of the last router.
