# Label switched paths

The branch `bird5` has protocols which BIRD 2.20 does not have. This document is for users of

- [LDP](#ldp), which gives labels to all routes of the IGP,
- [RSVP-TE](#rsvp-te-tunnels-over-a-chosen-way), tunnels over a way which you choose,
- [segment routing](#segment-routing) (SR-MPLS), labels by OSPF alone,
- [`gateway indirect`](#many-routes-over-one-path-gateway-indirect), which makes the convergence of many routes quick.

Each of the first three gives a path to every router, which VPNs need. One is enough to begin with, and the chapter about LDP has a
complete example. What is the same for all of them comes first: how they work [together](#several-of-them-together), and
[what the kernel needs](#what-the-kernel-needs).

The design, and what is planned besides them, is in [LABELS.md](LABELS.md).

## Several of them together

### Who wins

Protocols `ldp`, `rsvp` and `sr` put their results in two tables:

- **A table of paths**, an IPv4 table for this purpose. It has one route for each router, with the label of
  the next router. BGP finds next hops of VPN routes there when its channel has the option `igp table`.
- **The MPLS table**, which protocol `kernel` installs. It says what to do with packets which have a label
  of ours.

Give all of them the same two tables. The path with the highest preference is used. When it is gone, the next one stands in, without
a change of the configuration:

| Protocol | `preference` | Labels from the range |
|---|---|---|
| `rsvp` | 180 | `dynamic` |
| `ldp` | 160 | `dynamic` |
| `sr` | 155 | `srgb` (16000 to 23999) for routers, `srlb` (15000 to 15999) for configured links, `dynamic` for other links |
| `indirect`, BGP, `l3vpn` | | `dynamic` |

`preference` in the channel `ipv4` changes the order. Packets are not divided between two protocols. `show route table lsp4` has the paths
of all, and `show mpls path <address>` says what each protocol knows about an address.

**`igp table` means two things.** In `ldp`, `rsvp` and `sr`, it is the one table whose routes are followed, usually the main table. Never
name the table of paths there. In BGP and `static`, it is the list of tables where next hops are looked for: `igp table lsp4;` takes
paths of all protocols and nothing else, `igp table lsp4, master4;` plain routes where there is no path.

### Ranges of labels

`show mpls ranges` shows them, and how many labels are in use. The predefined range `dynamic` has 9000 labels, 1000 to 9999. All protocols
take labels from it, and each network of LDP and each route of a VPN with a label of its own needs one. For a restart without loss, it
should have twice as many as are used. Choose it before the network is in use, as labels from 15000 to 23999 belong to
[segment routing](#blocks-of-labels):

```bird
mpls domain backbone { label range dynamic { start 24000; length 100000; }; }   # or: start 1000; length 14000;
```

- A longer range loses no packets. One without the present labels ends all sessions of LDP and those of BGP with labels, and all LSPs of
  RSVP-TE, so VPNs are interrupted for some seconds.
- For a range of its own, a protocol has `label range <name>;` in its channel `mpls`. It has to lie outside of `dynamic`, whose labels are
  for everybody, and must not have the name of a protocol, such as `ldp`.
- Labels which were used go round, so an old label does not belong to another VPN for a long time. That is so as soon as `ldp`, `rsvp`,
  `sr` or `indirect` takes labels from the range. On a router with BGP and `l3vpn` alone, the lowest free label is used again at once, as in
  BIRD 2.20: when `label policy` or the range changes, packets on the way may come to another VPN for a moment. `protocol indirect { mpls
  { table <name>; }; }` avoids that, also when no channel uses it.

### From one to another

Add the new protocol to all routers first. RSVP-TE takes the traffic as soon as a tunnel is up, and the others when their
preference is the higher one. Remove the old protocol when no router prefers its paths any more. In our tests, each step lost at most one
packet of 4700. [Beside LDP](#beside-ldp) has the steps from LDP to segment routing.

### IPv6 in a VPN

Paths are for IPv4, and IPv6 in a VPN uses them, too. That needs [`gateway indirect`](#many-routes-over-one-path-gateway-indirect), as Linux
has no IPv6 routes with labels and an IPv4 next hop. Without it, the log says `Netlink: IPv6 does not support RTA_VIA attribute`, and
IPv6 packets are lost while IPv4 works. Forwarding of IPv6 has to be on:

    sysctl -w net.ipv6.conf.all.forwarding=1

These parts join the [example](#example-a-vpn-over-three-routers) on router `pe1`, or take the place of those with the same name. `pe2` gets
the same with its own addresses:

```bird with pe1
ipv6 table red6;                                # IPv6 routes of the customer
vpn6 table vpntab6;

protocol indirect { mpls { table labels_table; }; }
protocol kernel { vrf "red"; kernel table 100; ipv6 { table red6; export where source != RTS_DEVICE; }; }
protocol direct { vrf "red"; ipv4 { table red4; }; ipv6 { table red6; }; interface "eth1"; }
protocol l3vpn red {
        vrf "red";
        ipv4 { table red4; };
        ipv6 { table red6; };
        vpn4 { table vpntab; };
        vpn6 { table vpntab6; };
        mpls { table labels_table; label policy vrf; };
        rd 65000:1;
        route target (rt, 65000, 1);
}
protocol bgp pe2 {
        local 192.0.2.1 as 65000;
        neighbor 192.0.2.2 as 65000;
        vpn4 mpls { table vpntab; igp table lsp4; import all; export all; };
        vpn6 mpls { table vpntab6; igp table lsp4; gateway indirect; import all; export all; };
        mpls { table labels_table; };
}
```

**Without a VPN**, IPv6 routes of BGP use paths in the same way: `ipv6 { extended next hop; igp table lsp4; gateway indirect; ... };`. Their packets
have only the label of the path. When the last router asks for `explicit null`, this is the label 0, which is that of IPv4 (RFC 3032 2.1), and
**Linux drops IPv6 packets with it**. Leave that option out there, or give these routes labels of their own (6PE, RFC 4798): `ipv6 mpls`
instead of `ipv6` in BGP on all routers, and the channel `mpls` in the protocol which makes them.

### Route reflectors

They forward no packets of customers, so they need only OSPF, and no table of paths. `pe1` and `pe2` have a session with the reflector instead of
each other, and nothing else changes for them:

```bird complete reflector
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

When the reflector is a router of the network and has one of the protocols nevertheless, give its channels for VPNs
`igp table lsp4, master4;`, otherwise `configure` warns. With RSVP-TE that is necessary: it has paths only to the ends of its own
tunnels, and does not pass routes on whose next hop it cannot find.

### Traffic without a VPN

With a table of its own, paths are used by VPNs only. Networks which BGP announces without a label may use them, too:

```bird
ipv4 table lsp4;

protocol bgp pe2 {
        local 192.0.2.1 as 65000;
        neighbor 192.0.2.2 as 65000;
        ipv4 { igp table lsp4, master4; import all; export all; };              # by a path, otherwise as plain IP
        vpn4 mpls { table vpntab; igp table lsp4; import all; export all; };    # only by a path
        mpls { table labels; };
}
```

The next hop is looked for in the first table, and in the next one only when that has no way to it. With a path, routers in
between need not know these networks. If they do not, leave `master4` out, as plain packets would be lost there. Never name the main
table for a VPN: without the label of a path, its packets would come to a router which does not know the VPN. When the table of paths
is missing in a channel with labels, there is a warning.

With paths in the main table, `ipv4 { table master4; }`, everything which goes to an address of another router uses them. Then:

- Routes to these addresses come from the protocol of paths and not from OSPF. A filter with `source = RTS_OSPF` does not match
  them any more.
- A VPN route without a path is resolved by the plain route of OSPF and its packets are lost. A pipe leaves the
  choice: `protocol pipe { table lsp4; peer table master4; export all; import none; }` copies the paths, and
  `igp table lsp4;` still means only paths. `import none` is important, as routes of OSPF are no paths.

OSPF, RIP and Babel never announce paths as their own routes, also with `export all`.

## What the kernel needs

Linux 6.12 and 6.18 are tested, each with the usual module and with mpls-router-enhanced. The VRF of the example is made by
`ip link add red type vrf table 100`, `ip link set red up` and `ip link set eth1 master red`. These two are always up to you:

    modprobe -a mpls_router mpls_iptunnel
    sysctl -w net.ipv4.ip_forward=1

Linux accepts no labels before it is told how many there are, and from which interfaces they may come. With the option
`mpls setup on;` in the protocol `kernel` which has the channel `mpls`, BIRD sees to that. [OPTIONS.md](OPTIONS.md#mpls) says which settings
it changes, and when the old values come back. Without the option, BIRD changes nothing, and the log has the exact command for each
missing setting:

    kernel2: Kernel accepts no labels, run: sysctl -w net.mpls.platform_labels=10000
    kernel2: Kernel drops packets with labels from eth0, run: sysctl -w net.mpls.conf.eth0.input=1

The same commands are in the log when BIRD may not change settings, as in a container whose `/proc/sys` is read-only: enter them
outside of it.

A router which cannot forward by labels must not announce any. So `ldp`, `rsvp` and `sr` stay in the state `start` with the message
`Kernel has no MPLS` until the kernel accepts labels, and return to it when it does not any more. When the kernel accepts just
the lower labels of the range `dynamic`, networks get these, and the others none. Protocol `sr` needs all labels of its blocks. BIRD looks at
the settings with every scan of protocol `kernel`, that is within a minute, or at once after `reload kernel2`.

`Kernel does not accept our labels` in the log, from `ldp`, `rsvp` or `sr`: `net.mpls.platform_labels` has become lower than labels which
neighbors have from us. The protocol ends its sessions or LSPs and begins again at once, `ldp` and `rsvp` with lower labels. `sr` waits until
the kernel accepts all labels of its blocks. Enter the command which protocol `kernel` has logged.

`Packets with our labels are dropped, as no protocol kernel has the channel 'mpls'` in the log: the protocol works, but nobody tells
the kernel about labels. Add `protocol kernel { mpls { table labels_table; export all; }; }`.

`show mpls kernel` shows what the kernel can do, and which interfaces accept labels for whom:

```
bird> show mpls kernel
Protocol:        kernel2
Module:          mpls_router
Labels:          below 10000
Weights:         by repeated next hops, 16 at most
MTU of routes:   no
Settings by:     BIRD
Interface        Labels     Used by
lo               accepted   ---
eth0             accepted   ldp1
```

- Whoever can send packets with labels can send them to any VPN, so only interfaces between your own routers may accept
  them. One with `---` does although no protocol wants it. Except for `lo`, look why.
- BGP does not name interfaces. For a session with labels to a neighbor on the same link, such as one between two providers,
  set `input` of the interface by hand.
- Every label needs 4 octets, so the MTU between the routers should be at least 8 octets larger than that of customers. The first
  router tells the sender when a packet is too long for its link, but those on the way drop it silently. With mpls-router-enhanced, a label route can have an MTU
  of its own, which includes the labels: `export filter { krt_mtu = 9000; accept; };` in the channel `mpls` of protocol `kernel`.
- A strict `rp_filter` drops packets whose way back is another one.

## LDP

### What LDP does

LDP (RFC 5036) distributes labels for the routes of an IGP such as OSPF. Every router gives each other
router a path through the network: packets get a label at the first router, routers on the way look at
nothing but the label, and the last but one takes it off. So these routers need no routes of customers. The
usual reason to have LDP are VPNs (`l3vpn`, RFC 4364), whose packets have a second label below that of LDP.

A path is there only when the next router has announced a label for it. Without a path a VPN route is
unreachable, which is right: without a label its packets would come to a router which does not know the VPN.

### Example: a VPN over three routers

    customer --- eth1 [pe1] eth0 --- eth0 [p] eth1 --- eth0 [pe2] eth1 --- customer
               192.0.2.1                192.0.2.9               192.0.2.2

These are complete configurations. The network between the routers uses OSPF and LDP, the customers are in the
VRF `red`. The router `p` knows nothing about them.

Router `pe1`:

```bird complete pe1
router id 192.0.2.1;                            # also the address on lo

ipv4 table lsp4;                                # paths to other routers
ipv4 table red4;                                # routes of the customer
vpn4 table vpntab;                              # routes of all VPNs
mpls domain labels;
mpls table labels_table;

protocol device { }
protocol kernel { ipv4 { export all; }; }
protocol kernel { mpls { table labels_table; export all; }; mpls setup on; }    # tell the kernel to accept labels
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

```bird complete p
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
protocol ldp {
        ipv4 { table lsp4; };
        mpls { table labels_table; };
        interface "eth*";
}
```

Router `pe2` is like `pe1`:

```bird complete pe2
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

More routers with customers have a session with each other, or with a [route reflector](#route-reflectors).


Where the network has several ways of the same cost, `ecmp on;` in OSPF and `merge paths on;` in the protocols `kernel`
which install routes let packets use all of them, and a failure of one is hardly noticed. The kernel chooses a way by the labels
and addresses of a packet, not by its ports, so all TCP connections between two hosts take the same one. When next hops have
weights (`ecmp weight` of an interface in OSPF), packets are divided by them: in up to 16 parts with the usual module of
Linux, exactly with [mpls-router-enhanced](https://github.com/pppwaw/mpls-router-enhanced).

### Options of LDP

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
| `igp table <name>` | main table | Routes for which labels are distributed. Those of BGP, those with a recursive next hop and those with labels of others are never followed |
| `export <filter>` | all hosts | Networks with labels. VPNs need just the addresses of routers, which are networks with a length of 32 bits. Addresses of our own loopbacks always have a label |
| `transport address <ip>` | router ID | It has to be an address of this router, and others need a route to it. The protocol waits until it is there |
| `keepalive time <time>` | 180 s | A session without any message for this time ends. The lower value of both routers counts |
| `control independent` | | Labels are announced without waiting for those of the next router. There is no other mode yet |
| `explicit null <switch>` | off | Ask neighbors to send packets for us with the label 0 instead of none. [IPv6](#ipv6-in-a-vpn) without a label of its own is lost then |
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

Protocol `ldp` is for IPv4 and works outside of VRFs only; interfaces in a VRF are left out. Loss of its sessions is avoided
where a change of the configuration allows it. A new `transport address`, `keepalive time`, `explicit null`, `loop detection`
or `hop count limit`, another table, `graceful restart off` and a label range which has not all present labels end all
sessions, another password or `ttl security` just that of this neighbor. When some of the keys of TCP-AO stay, the session
does, too.

### What changes cost while packets flow

| Change | Packets |
|---|---|
| Other metrics in OSPF, times of Hellos, `export`, `import`, new interfaces | None is lost: labels of all neighbors are known already |
| `restart ldp1`, or an option which ends all sessions | Paths through this router are gone until its neighbors are back: less than 0.2 s, with ldpd of FRR as a neighbor up to 5 s, as that waits for the time of its next Hello. The old labels rest for 5 s, so it takes up to 10 s when the range has less than twice as many labels as are used. Where there is another way of the same cost, neighbors use it at once |
| An interface has no carrier or no address for a moment | Paths are there again as soon as OSPF is |
| A link comes up, or a router starts | OSPF uses it before the session is up, which takes less than a second. Until then VPNs have no path. Over a next router without LDP, the first time takes as long as `hold`, at most 15 s, since its Hello could be missing |
| A link or a router fails | As long as OSPF needs. A failure without loss of the carrier is found by `bfd` in OSPF and LDP |

### Restart of the daemon

Protocol `ldp` cannot keep its own paths while the daemon restarts yet. Neighbors forget its labels as soon as they hear of
the end, and have paths through this router again when OSPF and LDP are back. In our tests, that took 2 s after a crash of the
daemon, and 5 s after `birdc graceful restart`, 2 s of which `graceful restart` of OSPF needs to say goodbye. Neighbors use
another way meanwhile if there is one. When the daemon is not back within `dead` of OSPF, it takes some seconds more.

Start the new daemon with `-R` nevertheless, and use `graceful restart` in OSPF, BGP and the protocols `kernel`:

- Routes of VPNs stay in the kernel until there are new paths, so packets which begin at this router go on.
- Paths are there again as soon as OSPF has found the neighbors on them. Until all are back, or its grace period is over, OSPF has no
  routes around a missing one: they could lead packets in circles. After a start of the computer, nothing is left in the kernel, so
  OSPF waits for the dead interval only.
- Labels of the previous daemon stay in the kernel until 60 s after the recovery, and nobody else gets them before. So a
  packet with an old label never comes to a wrong VPN. For this, a range should have twice as many labels as are used.
- Settings of the kernel stay, too, and are not taken back later.

When segment routing runs on the neighbors as well, no packet is lost, see [Beside LDP](#beside-ldp).

### Commands of LDP

| Command | Shows |
|---|---|
| `show ldp neighbors [<protocol>]` | sessions, and why there is none |
| `show ldp interfaces [<protocol>]` | where Hellos are exchanged, and with whom |
| `show ldp bindings [<prefix>] [<protocol>]` | labels of a network: ours, those of neighbors, and those which are used |
| `show mpls path <address> [table <table>, ...]` | how a next hop of BGP is resolved, step by step, or why there is no path |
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

`debug { events, packets };` in the protocol logs all messages with their labels. `receiving labels` behind a session
means that the neighbor has not said yet that these were all. ldpd of FRR never does, so it stands there for a minute.

### Problems with LDP

**A VPN does not work.** Begin with `show mpls path` and the address of the other router on the one where packets of the
customer come in, then on that at the other end:

```
bird> show mpls path 192.0.2.2
192.0.2.2 for routes in vpntab, labels_table: path in table lsp4
  lsp4: 192.0.2.2/32 [ldp1], metric 20
        via 10.0.1.9 on eth0 mpls 1001
  ldp1: 192.0.2.2/32: via 10.0.1.9 on eth0: label 1001 of 192.0.2.9
```

This path is all right as far as this router can know. `no path` comes with the reason in the line of `ldp1`, which is
explained [below](#a-path-is-missing). `path without labels in table master4` for routes of a VPN means that `igp table lsp4;`
is missing in the channel of BGP. When nobody uses the address, there is no `for routes in ...`: `show route table vpntab all`
has the next hops of BGP.

**Protocol `ldp` does not start.** `show protocols` says why:

| Text | What to do |
|---|---|
| `Kernel has no MPLS` | The module is not loaded, or the kernel accepts no labels. The log has the command, or use `mpls setup on;`, see [above](#what-the-kernel-needs) |
| `Waiting for address ...` | The transport address, which is the router ID by default, is not an address of this router |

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

#### A path is missing

`show mpls path <address>` and `show ldp bindings <address>` name the next hop and what is wrong with it:

| Text | Meaning |
|---|---|
| `has not announced a label` | The neighbor has a filter, or no route to this address itself |
| `session with ... is ...` | See above |
| `is not an interface of ldp1`, `no Hellos from this router` | The way of OSPF leads over a link without LDP, see below |
| `no Hellos from this router yet` | LDP has begun on this link less than `hold` ago, at most 15 s. Packets wait for the first Hello, as it is not clear yet whether the router has LDP |
| `label ... of segment routing, for packets with labels` | The next hop has no label of LDP. Packets from others get the SID, and our own take the path of `sr` |
| `no route in master4` | The address is not known as a network of its own (`/32`) |
| `the export filter refuses its routes in master4` | Our own option `export` |
| `only routes of BGP, with a recursive next hop or with labels of others are in master4` | LDP does not follow these. The address has to come from the IGP |
| `there is no free one` | See `No free labels` at the end of this chapter |

#### Packets are lost although everything looks right

Go from router to router on the way of the packets, in one direction and then in the other one:

1. On the first one, `show route table vpntab` has two labels in the line with `via`, that of LDP and that of the VPN, or just
   that of the VPN when the last router is the next one.
2. On each of the others, `show mpls path <address of the last router> table lsp4` has a label for each next hop, and none
   just before the last one. A router in the middle announces its labels without waiting for others (independent control), so
   the first one does not notice when the path is interrupted. Before a link without LDP, the label is taken off too early, unless
   [segment routing](#beside-ldp) has one for it. Then the next router gets packets with the label of the VPN, which may belong **to
   another customer** there. So LDP belongs on all links between your routers.
3. `show mpls kernel` has `accepted` for each interface where packets with labels come in. Otherwise the kernel drops them
   silently.
4. `show mpls labels` says `not in the kernel` when an entry is missing there, and the log has the reason, such as `File
   exists` when another program has a route for the label, or `Kernel accepts only labels below 5000` with the command which
   helps, for a label of BGP or of a VPN.
5. `ping -M do -s 1472` between customers finds links with a short MTU.

**`No free labels`** or `labels are used` in the log: every network needs one, see [Ranges of labels](#ranges-of-labels). With `Kernel accepts only
labels below ..., some networks have none`, the range is long enough: enter the command which protocol `kernel` has logged.

**`Labels of range dynamic still belong to the block of sr1`**: the range has got the place of a [block](#blocks-of-labels) of segment routing by
a change of the configuration. Neighbors may use the old labels for 30 s more, so LDP and VPNs get none of them meanwhile, and a minute
long when the block takes the former place of the range at the same time. Define the range at a place which was not used before, then
nobody waits.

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
- **IPv6 over paths of LDP, RSVP-TE or segment routing**, [in VPNs](#ipv6-in-a-vpn) and without them (6PE, `extended next hop`). Linux refuses
  IPv6 routes with labels and an IPv4 next hop, but not such a route for a label.
- It does not help when the other router itself dies. Then all of its routes move to other next hops, one by one.
- With a few thousand routes for each router, the usual way is quick enough, as the second table shows. **It is off by default, as
  every packet pays for it**, see below.
- It has not been tried with much traffic on real network cards. Do that before you rely on it. `tests/perf/indirect.py --here`
  repeats the measurements with the kernel of your computer, and with `--packets 1000000` those of the second pass.

### Example with `gateway indirect`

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
protocols` shows it. Labels are used as soon as that is possible. When the kernel accepts fewer labels than before, routers get lower ones
with the next scan of protocol `kernel`, as far as there are any.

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

### Problems with `gateway indirect`

| `show protocols` or log | What to do |
|---|---|
| `Kernel has no MPLS` | See the messages of protocol `kernel` in the log |
| `No protocol kernel has the channel mpls` | Nobody would install the routes of labels |
| `No protocol kernel has the table ... for labels` | The channels `mpls` of protocol `indirect` and of protocol `kernel` need the same table |
| `Kernel drops packets with labels from lo` | `mpls setup on;`, or set `net.mpls.conf.lo.input` to 1 |
| `Kernel refuses next hop objects with labels` | `modprobe mpls_iptunnel` |
| `Route of label ... is not in the kernel` | Another program has this label, or the export filter of protocol `kernel` refuses the route. `show mpls labels` and `show route table labels` show it |
| `No label is free` | A longer `label range` in the MPLS domain |
| `Kernel accepts only labels below ...` | The range is long enough: enter the command which protocol `kernel` has logged |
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

Protocol `rsvp` puts its results into the same [two tables](#who-wins) as LDP, so a VPN does not see a difference.

What it cannot do yet is refused with a message: reservations of bandwidth, computed paths, bypass tunnels (fast
reroute), authentication and restarts without loss.

Tried with another implementation: freeRtr of 2026-12-31 as first, middle and last router. Packets
were sent through it as the middle router only. See [below](#problems-with-tunnels) for what it needs.

### Example: the VPN over a tunnel

The same as the [example](#example-a-vpn-over-three-routers) for LDP, with these blocks in place of protocol `ldp`. The way of `pe1` to `pe2` is
given router by router, and the way back follows OSPF.

    customer --- eth1 [pe1] eth0 --- eth0 [p] eth1 --- eth0 [pe2] eth1 --- customer
               192.0.2.1                192.0.2.9               192.0.2.2
                       10.0.1.1   10.0.1.9    10.0.2.9   10.0.2.2

Router `pe1`:

```bird instead pe1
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
```

Router `p`:

```bird instead p
protocol rsvp {
        ipv4 { table lsp4; };
        mpls { table labels_table; };
        interface "eth*";
}
```

Router `pe2` is like `pe1`:

```bird instead pe2
protocol rsvp {
        ipv4 { table lsp4; };
        mpls { table labels_table; };
        interface "eth0";
        tunnel "to pe1" { to 192.0.2.1; };      # without a path: the way of OSPF
}
```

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
| `igp <protocol>` | all routes | Follow only routes of this protocol, which is defined above. Those of BGP, those with a recursive next hop and those with labels are never followed |
| `router address <ip>` | router ID | The protocol waits until it is an address of this router. Another one ends all LSPs |
| `explicit null <switch>` | off | Tunnels which end here have the label 0 instead of none. It needs `net.mpls.conf.lo.input=1`, otherwise all packets of VPNs are dropped. [IPv6](#ipv6-in-a-vpn) without a label of its own is lost |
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
daemon or the router can be stopped without a loss.

**An upgrade of the daemon**, `birdc graceful restart` and then `bird -R`: LSPs do not survive that, but the kernel forwards their
packets, and neighbors hear nothing until the new daemon answers their Hellos. Then all LSPs of this router are made again. In our
tests, VPNs over its tunnels were interrupted for 0.5 to 3 s. They need `graceful restart;` in OSPF, BGP and the protocols `kernel`,
see [OPTIONS.md](OPTIONS.md#mpls). When the new daemon takes longer than neighbors wait for Hellos (31 s), they end the LSPs themselves.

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
| ... `no route of ospf1 in`, `the export filter refuses its routes in`, `only routes of BGP, with a recursive next hop or with labels of others are in` | The options `igp`, `export` or `igp table` of this protocol |
| ... `the way leads over eth2, which is not an interface of rsvp1` | The option `interface` |
| `No answer` | Path or its answer got lost, and nobody has said why. A next router which is `Silent` in `show rsvp neighbors` has never said anything: RSVP is missing on its interface, or a firewall drops IP protocol 46. Otherwise look at `show rsvp sessions` from router to router. Behind the last one which knows the tunnel, it is one of these, or Linux has dropped the message, see [above](#what-the-kernel-needs-for-rsvp-te) |
| `Bad strict node in the explicit route` | The router in brackets has no way to the next hop of the list, or that router is down |
| `The explicit route does not begin with this router` | The router in brackets stands before the next hop of the list, or it does not have the address which is meant for it. Add its own address, or use `loose`. It also comes from a router which is not in the list when the link to the hop is down, as the one before has tried another way |
| `Bad loose node in the explicit route` | It has no route to the hop |
| `Next router was lost` | Its Hellos or BFD have stopped, or the link is down |
| `No free label` | The label range of the router in brackets is full, or its kernel accepts too few labels. Its log says which |
| `More LSPs than a router allows` | Its option `limit` |
| `Reservation was withdrawn` | The next router has ended the LSP. Its log says why |

**`show protocols`, and all commands of RSVP, say** `Kernel has no MPLS`: protocol `kernel` has logged the command which is
missing, and looks again after a minute, or after `reload` with its name. `Waiting for address`: the router ID, or `router
address`, is not an address of this router. Put it on `lo`. `Packets with our labels are dropped, as no protocol kernel has the channel
'mpls'` in the log: nobody tells the kernel about labels, see [above](#what-the-kernel-needs).

**A tunnel is up, but there is no VPN route.** `show mpls path 192.0.2.2 table lsp4` tells whether the next hop of BGP has a path. The
tunnel needs this address in its option `to`, not one of a link. `but the import filter keeps its path out of table lsp4` means the
option `import`. On a route reflector, see [above](#route-reflectors).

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

Protocol `sr` reads what OSPFv2 knows, follows the routes of the IGP, and puts its results into the same [two tables](#who-wins) as
LDP. Links to neighbors have labels, too, which say "over this link" (adjacency SIDs).

This version works in one area of OSPFv2, for IPv4. Several areas, OSPFv3, SIDs for routers without segment routing
(`mapping`), policies and repair paths are not written yet; their options are refused with a message.

### Example: a VPN over segment routing

    customer --- eth1 [pe1] eth0 --- eth0 [p] eth1 --- eth0 [pe2] eth1 --- customer
               192.0.2.1                192.0.2.9               192.0.2.2

The same as the [example](#example-a-vpn-over-three-routers) for LDP, with these blocks in place of protocol `ldp`.

Router `pe1`:

```bird instead pe1
protocol sr {
        ipv4 { table lsp4; };
        mpls { table labels_table; };
        prefix sid 192.0.2.1/32 index 1;          # each router has another index
}
```

Router `p`:

```bird instead p
protocol sr {
        ipv4 { table lsp4; };
        mpls { table labels_table; };
        prefix sid 192.0.2.9/32 index 9;
}
```

Router `pe2` is like `pe1`:

```bird instead pe2
protocol sr {
        ipv4 { table lsp4; };
        mpls { table labels_table; };
        prefix sid 192.0.2.2/32 index 2;
}
```

The [settings of the kernel](#what-the-kernel-needs) are the same as for LDP. Labels are accepted from interfaces with neighbors of OSPF only,
and for 30 s after the last one was lost. What is said about the MTU for LDP holds here, too.

### Options of segment routing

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
| `export <filter>` | all | Networks whose SIDs are used. Routes of BGP, those with a recursive next hop and those with labels of others never are |
| `prefix sid <prefix> index <n>` | none | SID of an address or network of this router, which OSPF has to announce, too. The index is not used by any other router. It counts from 0 and has to be in the global block |
| `{ php off; }` | on | The router before us leaves our label on the packet, so packets can be counted by it |
| `{ explicit null; }` | off | The router before us puts the label 0 in place of ours, which keeps the traffic class. [IPv6](#ipv6-in-a-vpn) without a label of its own is lost then |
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

The same as with LDP, see [Traffic without a VPN](#traffic-without-a-vpn).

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

While OSPF recovers, no entry gets another way than before. After a crash, neighbors were not told of the restart, so this costs as much as for plain
IP, usually some tenths of a second to a second.

LDP beside it loses its own labels during an upgrade, but not the packets: when the neighbors have both protocols, they put SIDs on
packets which come with labels of LDP meanwhile.

### Beside LDP

Both protocols may run together, with the same table of paths and the same MPLS table. For each router, the path with the higher
preference is used: that of LDP (160) by default, and that of segment routing after `preference 165;` in its channel `ipv4`. So
a network moves from LDP to segment routing without a moment without paths:

1. Add protocol `sr` with an index to all routers, one after the other. If the range `dynamic` for labels of LDP is longer than
   by default, move it away from the [blocks](#blocks-of-labels) before that. Nothing changes for packets. `show sr nodes` lists
   the routers which are ready, `show route table lsp4 all` shows both paths.
2. Look at `show sr conflicts` on any router: two routers with one index are found there.
3. Set `preference 165;` on the routers where packets get their first label, one after the other. It is their choice alone.
4. When `show route table lsp4` has the path of `sr` as the best one (`*`) to every router, on all of them, LDP has no use any more.
   Remove it from one router after the other.

When LDP is missing on some router earlier, others may still prefer its paths and do not notice that. Nothing is lost as long as
both protocols run on the router before the one without LDP: it puts SIDs on their packets, see below. That also holds while the daemon
of a router is upgraded.

While only some routers do segment routing, a packet with a SID which comes to a router whose next hop does not know SIDs gets
the label of LDP for the same network, if that router speaks LDP with the next hop and both protocols have the same table of
paths. For its own packets it has the path of LDP. The other way round, a packet with a label of LDP gets the SID for the same network
when the next hop has no LDP, or no session yet. Routers without a SID of their own are reached by LDP only. A router with neither of
them breaks all paths through it: its neighbors have none, but routers farther away do not know that. Their packets with SIDs are
lost there. Those with labels of LDP lose their label before that router, so those of a VPN may come **to another customer**.

### Commands of segment routing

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
| `Kernel accepts only labels below ...` | The same for the labels of our blocks. Protocol `kernel` has logged the command |
| `Label ... is still used by ...`, `was used just now` | Another protocol had labels of the block, or the block has moved while this one was started again. The start follows by itself, at the latest after 30 s when the other one has returned them |
| `Label range ... is used by ...` | Another instance of `sr` has the block. It gives it back when it has got another one. When that one `waits for one of ours`, both have exchanged their blocks: restart one of them |
| `Waiting for ...` | The IGP does not run |

`Kernel accepts only labels below ..., some adjacencies have none` in the log of a protocol which runs: the blocks are all right, and
only labels for adjacencies are missing, which come from the range `dynamic`. The same command helps.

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
| `only routes of BGP, with a recursive next hop or with labels of others are in master4` | Those are not followed. The address has to come from OSPF |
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
