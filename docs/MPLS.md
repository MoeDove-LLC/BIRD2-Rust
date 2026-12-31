# Label switched paths

The branch `bird5` has protocols which BIRD 2.20 does not have. This document is for users of LDP and, in its second
part, of [segment routing](#segment-routing). The design, and what is planned besides it, is in [LABELS.md](LABELS.md).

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
`explicit null`, `loop detection` or `hop count limit` ends all sessions, another password or `ttl security`
just that of this neighbor. When some of the keys of TCP-AO stay, the session does, too.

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

`debug { events, packets };` in the protocol logs all messages with their labels.

## Problems

**There is no neighbor.** `show ldp interfaces` lists the interfaces which are used. They need an IPv4 address and
a carrier. Hellos are UDP packets to 224.0.0.2, port 646, which a firewall may drop.

**The session does not come up.** `show ldp neighbors` has the reason, which is also in the log, once:

| Reason | What to do |
|---|---|
| `no route to ...` | OSPF has to announce the address on the loopback of the neighbor: `interface "lo" { stub; };` there |
| `Connection refused`, `Connection timed out` | A firewall for TCP port 646, or passwords which are not the same |
| `waiting for its connection` | The router with the higher address connects. Look at its side |
| `KeepAlive timer expired` before the first session | The way of OSPF to the neighbor leads through another router, although both are on one link. TTL security refuses that: `ttl security off` for this neighbor |
| `Session rejected, no Hello` | The neighbor does not get our Hellos, or it has another address for us |
| `Hold timer expired` | Hellos are lost. The interface may be too busy, or `hold` too short |
| `TCP_AO_ADD_KEY: No such file or directory` | The kernel does not have this algorithm |

When `show protocols` says `Waiting for address`, the transport address is missing on this router.

**A path is missing.** `show ldp bindings <address>` names the next hop and what is wrong with it:

| Text | Meaning |
|---|---|
| `has not announced a label` | The neighbor has a filter, or no route to this address itself |
| `session with ... is ...` | See above |
| `is not an interface of ldp1`, `no Hellos from this router` | The way of OSPF leads over a link without LDP |
| `no route in master4` | The address is not known as a network of its own (`/32`) |
| `the export filter refuses its routes in master4` | Our own option `export` |

**A VPN route is unreachable.** `show route table vpntab all` has the next hop of BGP. There has to be a path to
it in the table given by `igp table`. A route of OSPF is not enough.

**Everything looks right, but packets are lost.** Compare `ip -f mpls route` with `show route table labels_table`,
and look at the settings of the kernel above: `net.mpls.conf.IFACE.input` is forgotten most often. `ping -M do -s
1472` between customers finds links with a short MTU.

**`No free labels`** or `labels are used` in the log: every network needs one. The predefined range has 9000 of
them; `mpls domain labels { label range dynamic { start 1000; length 100000; }; }` makes it longer.

# Segment routing

## What it does

Segment routing (SR-MPLS, RFC 8402 and RFC 8660) gives each router a number in the whole network, the index of its SID.
OSPF announces it together with the address of the router, so no other protocol for labels is needed: no sessions, and
nothing which has to be in step with the routes. Every router has a *global block* of labels, by default 16000 to 23999, and
its label for index 9 is 16009. When all routers have the same block, a path has the same label on its whole way.

Protocol `sr` reads what OSPFv2 knows, follows the routes of the IGP, and puts its results into the same two tables as LDP: a
table of paths for BGP, and the MPLS table. Links to neighbors have labels, too, which say "over this link" (adjacency SIDs).

This version works in one area of OSPFv2, for IPv4. Several areas, OSPFv3, SIDs for routers without segment routing
(`mapping`), policies and repair paths are not written yet; their options are refused with a message.

## Example: a VPN over segment routing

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

## Options of protocol sr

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

### Blocks of labels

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

### Traffic to the routers themselves

The same as with LDP: with a table of their own, paths are used by VPNs and other labelled routes. With
`ipv4 { table master4; };`, everything that goes to an address of another router uses them.

### What changes cost while packets flow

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

### An upgrade of the daemon

`birdc graceful restart` ends the daemon, and `bird -R` starts the new one, while the kernel goes on with the old entries. No packet
is lost with `graceful restart;` in these protocols of the router:

- `ospf`. Its neighbors help by default. ospfd of FRR does so with `graceful-restart helper enable` in `router ospf`;
- `bgp`, on routers with customers;
- each `kernel` with routes for IPv4, also that of a VRF. Label routes stay without the option.

Entries are not changed before OSPF has recovered. After a crash, neighbors were not told of the restart, so this costs as much as for plain
IP, usually some tenths of a second to a second.

## Beside LDP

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

## Commands of protocol sr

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

### Routers and links of the area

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

## Problems with segment routing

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
