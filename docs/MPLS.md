# Label switched paths

The branch `bird5` has protocols which BIRD 2.20 does not have. This document is for users of LDP. The design,
and what is planned besides it, is in [LABELS.md](LABELS.md).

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

A path is there only when the next router has announced a label for it. Without a path a VPN route is
unreachable, which is right: without a label its packets would come to a router which does not know the VPN.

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
protocol ldp {
        ipv4 { table lsp4; };
        mpls { table labels_table; };
        interface "eth0";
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
protocol kernel { mpls { table labels_table; export all; }; }

protocol ospf v2 {
        ipv4 { import all; };
        area 0 {
                interface "lo" { stub; };
                interface "eth*" { type ptp; };
        };
}
protocol ldp {
        ipv4 { table lsp4; };
        mpls { table labels_table; };
        interface "eth*";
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
protocol kernel { mpls { table labels_table; export all; }; }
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
        mpls { table labels_table; };
        interface "eth0";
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

### More than two routers with customers

With a route reflector, `pe1` and `pe2` have a session with it instead of each other, and nothing else changes for them.
The reflector does not forward packets of customers, so it needs neither LDP nor a table of paths, only OSPF:

```bird complete
router id 192.0.2.99;

vpn4 table vpntab;
mpls domain labels;
mpls table labels_table;

protocol device { }
protocol kernel { ipv4 { export all; }; }
protocol ospf v2 {
        ipv4 { import all; };
        area 0 {
                interface "lo" { stub; };
                interface "eth*" { type ptp; };
        };
}
template bgp pes {
        local 192.0.2.99 as 65000;
        rr client;
        vpn4 mpls { table vpntab; import all; export all; next hop keep; };     # packets do not come here
        mpls { table labels_table; };
}
protocol bgp pe1 from pes { neighbor 192.0.2.1 as 65000; }
protocol bgp pe2 from pes { neighbor 192.0.2.2 as 65000; }
```

Where the network has several ways of the same cost, `ecmp on;` in OSPF and `merge paths on;` in the protocols `kernel`
which install routes let packets use all of them, and a failure of one is hardly noticed.

## What the kernel needs

Linux 6.12 and 6.18 are tested. The VRF of the example is made by `ip link add red type vrf table 100`,
`ip link set red up` and `ip link set eth1 master red`. BIRD does not change settings of the kernel:

    modprobe -a mpls_router mpls_iptunnel
    sysctl -w net.ipv4.ip_forward=1
    sysctl -w net.mpls.platform_labels=1048575      # zero by default: no labels at all
    sysctl -w net.mpls.conf.eth0.input=1            # for each interface of protocol ldp
    sysctl -w net.mpls.conf.lo.input=1              # with `explicit null` only

- Switch on `input` just for interfaces between your own routers. Whoever can send labelled packets can send
  them to any VPN.
- Every label needs 4 octets. Packets which are too long for a link are dropped silently, so the MTU between
  the routers should be at least 8 octets larger than that of customers.
- A strict `rp_filter` drops packets whose way back is another one.
- What the kernel has refused is tried again by the next scan of protocol `kernel`, that is within a minute.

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
| `interface <patterns> { ... }` | | Look for neighbors there. `hello <time>` (5 s) is the time between Hellos, `hold <time>` (15 s) says for how long one counts, `bfd <switch>` (off) finds failures sooner, which needs `protocol bfd { }` on both sides |
| `neighbor <router ID> { ... }` | | Options of one neighbor. `password <text>` is TCP-MD5; `authentication` and `keys` are as in BGP. `ttl security <switch>` (on) refuses packets from other networks, when the neighbor supports it (RFC 6720) |
| `targeted <ip> { ... }` | | A neighbor which need not be on a common link: `hello` (15 s), `hold` (45 s), and a password. The session alone gives no path: packets have to pass routers which know the label |
| `accept targeted <prefix>[, ...]` | none | Routers which may ask us for such a session |

A second block for the same neighbor changes just the options which it has, so a protocol can add some to those of its
template.

Protocol `ldp` is for IPv4 and works outside of VRFs only; interfaces in a VRF are left out. Loss of its
sessions is avoided where a change of the configuration allows it. A new `transport address`, `keepalive time`,
`explicit null`, `loop detection` or `hop count limit`, another table, `graceful restart off` and a label range which has not
all present labels end all sessions, another password or `ttl security` just that of this neighbor. When some of the keys of TCP-AO stay, the session does, too.

### What changes cost while packets flow

| Change | Packets |
|---|---|
| Other metrics in OSPF, times of Hellos, `export`, `import`, new interfaces | None is lost: labels of all neighbors are known already |
| `restart ldp1`, or an option which ends all sessions | Paths through this router are gone until its neighbors are back: less than 0.2 s, with ldpd of FRR as a neighbor up to 5 s, as that waits for the time of its next Hello. Where there is another way of the same cost, neighbors use it at once |
| An interface has no carrier or no address for a moment | Paths are there again as soon as OSPF is |
| A link comes up, or a router starts | OSPF uses it before the session is up, which takes less than a second. Until then VPNs have no path |
| A link or a router fails | As long as OSPF needs. A failure without loss of the carrier is found by `bfd` in OSPF and LDP |

### Traffic to the routers themselves

With a table of its own, paths are used by VPNs only. With the main table, `ipv4 { table master4; }`, everything
which goes to an address of another router uses them. Then:

- Routes to these addresses come from LDP and not from OSPF. A filter with `source = RTS_OSPF` does not match
  them any more.
- A VPN route without a path is resolved by the plain route of OSPF and its packets are lost. A pipe leaves the
  choice: `protocol pipe { table lsp4; peer table master4; export all; import none; }` copies the paths, and
  `igp table lsp4;` still means only paths. `import none` is important, as routes of OSPF are no paths.

Do not announce paths as external routes of OSPF, RIP or Babel: `export where source !~ [ RTS_LDP ];`.

## Commands

| Command | Shows |
|---|---|
| `show ldp neighbors [<protocol>]` | sessions, and why there is none |
| `show ldp interfaces [<protocol>]` | where Hellos are exchanged, and with whom |
| `show ldp bindings [<prefix>] [<protocol>]` | labels of a network: ours, those of neighbors, and those which are used |
| `show mpls labels [<label>]` | what a label of ours is for, and where it leads |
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

`debug { events, packets };` in the protocol logs all messages with their labels. `receiving labels` behind a session
means that the neighbor has not said yet that these were all. ldpd of FRR never does, so it stands there for a minute.

## Problems

**There is no neighbor.** `show ldp interfaces` lists the interfaces which are used. They need an IPv4 address and
a carrier. Hellos are UDP packets to 224.0.0.2, port 646, which a firewall may drop. `Ignored Hellos` at the end of
the list are those which came, with the reason why there is no neighbor nevertheless: `password required` without a password
for it, a router ID or a transport address which is ours, or a targeted Hello which no option allows.

**The session does not come up.** `show ldp neighbors` has the reason, which is also in the log, once:

| Reason | What to do |
|---|---|
| `no route to ...` | OSPF has to announce the address on the loopback of the neighbor: `interface "lo" { stub; };` there |
| `no answer from TCP port 646` | The passwords are not the same, a firewall drops the packets, the neighbor has no route back, nobody listens there, or TTL security refuses them, see below |
| `Connection refused` | Nobody listens there: LDP was stopped, or waits for its address. With TTL security, there is no answer instead |
| `waiting for its connection` | The router with the higher address connects. Look at its side |
| `its interface is down or not used any more` | Ours |
| `no answer to what we have sent` | The neighbor does not know the session any more, as it was restarted without telling us |
| `Session rejected, no Hello` | The neighbor does not get our Hellos, or it has another address for us |
| `Hold timer expired` | Hellos are lost. The interface may be too busy, or `hold` too short |
| `TCP_AO_ADD_KEY: No such file or directory` | The kernel does not have this algorithm |

Nobody answers to a connection without the right password. The kernel of the router with the lower address knows why, and
`nstat -az 'TcpExtTCPMD5*'` shows it: `NotFound` counts segments without a password where we have one, `Unexpected` those with one
where we have none, `Failure` those with another one. For TCP-AO, it is `TcpExtTCPAO*`.

TTL security refuses packets which have passed two or more other routers. That happens for good when the way of OSPF to a
neighbor is another one than the common link, because of its cost. `ttl security off` for this neighbor allows it.

When `show protocols` says `Waiting for address`, the transport address is missing on this router.

**A path is missing.** `show ldp bindings <address>` names the next hop and what is wrong with it:

| Text | Meaning |
|---|---|
| `has not announced a label` | The neighbor has a filter, or no route to this address itself |
| `session with ... is ...` | See above |
| `is not an interface of ldp1`, `no Hellos from this router` | The way of OSPF leads over a link without LDP, see below |
| `no route in master4` | The address is not known as a network of its own (`/32`) |
| `the export filter refuses its routes in master4` | Our own option `export` |
| `only routes of BGP or with labels of others are in master4` | LDP does not follow these. The address has to come from the IGP |
| `there is no free one` | See the end of this document |

**A VPN route is unreachable.** `show route table vpntab all` has the next hop of BGP. There has to be a path to
it in the table given by `igp table`. A route of OSPF is not enough.

**Everything looks right, but packets are lost.** Go from router to router on the way of the packets, in one direction and then
in the other one:

1. On the first one, `show route table vpntab` has two labels after `mpls`, that of LDP and that of the VPN, or just that of
   the VPN when the last router is the next one. When one is missing although there are routers in between, the option
   `igp table lsp4;` was forgotten in the channel of BGP, and the route was resolved by that of OSPF.
2. On each of the others, `show ldp bindings <address of the last router>` has a label for each next hop, and `implicit null` just
   before the last one. A router in the middle announces its labels without waiting for others (independent control), so the
   first one does not notice when the path is interrupted: a link without LDP takes the label off too early. Then the next
   router gets packets with the label of the VPN, which may mean something else there.
3. `show mpls labels` says `not in the kernel` when the kernel has refused an entry, and the log has the reason:
   `Label >= configured maximum in platform_labels`, or `Operation not supported` without the module `mpls_router`.
   When `ip -f mpls route` has less than `show route table labels_table` without any message, the protocol `kernel` with
   `mpls { table labels_table; export all; };` is missing.
4. `net.mpls.conf.IFACE.input` is forgotten most often: the kernel drops packets with labels silently.
   `ping -M do -s 1472` between customers finds links with a short MTU.

**`No free labels`** or `labels are used` in the log: every network needs one. The predefined range has 9000 of
them; `mpls domain labels { label range dynamic { start 1000; length 100000; }; }` makes it longer.
