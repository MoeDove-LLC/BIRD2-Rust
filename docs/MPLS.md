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
which install routes let packets use all of them, and a failure of one is hardly noticed. The kernel chooses a way by the labels
and addresses of a packet, not by its ports, so all TCP connections between two hosts take the same one. When next hops have
weights (`ecmp weight` of an interface in OSPF), packets are divided by them: in up to 16 parts with the usual module of
Linux, exactly with [mpls-router-enhanced](https://github.com/pppwaw/mpls-router-enhanced).

## What the kernel needs

Linux 6.12 and 6.18 are tested, each with the usual module and with mpls-router-enhanced. The VRF of the example is made by
`ip link add red type vrf table 100`, `ip link set red up` and `ip link set eth1 master red`. These two are always up to you:

    modprobe -a mpls_router mpls_iptunnel
    sysctl -w net.ipv4.ip_forward=1

Linux accepts no labels before it is told how many there are, and from which interfaces they may come. With the option
`mpls setup on;` in the protocol `kernel` which has the channel `mpls`, BIRD sees to that:

- `net.mpls.platform_labels` is raised to the end of the ranges of labels in use.
- `net.mpls.conf.IFACE.input` is set for the interfaces of protocol `ldp`, and for `lo`.
- The old values come back when the daemon ends. They do not with `persist`, nor after a graceful restart or a crash.

Without the option, BIRD changes nothing, and the log has the exact command for each missing setting:

    kernel2: Kernel accepts no labels, run: sysctl -w net.mpls.platform_labels=10000
    kernel2: Kernel drops packets with labels from eth0, run: sysctl -w net.mpls.conf.eth0.input=1

The same commands are in the log when BIRD may not change settings, as in a container whose `/proc/sys` is read-only: enter them
outside of it.

A router which cannot forward by labels must not announce any. So protocol `ldp` stays in the state `start` with the message
`Kernel has no MPLS` until the kernel accepts labels, and returns to it when it does not any more. When the kernel accepts just
the lower labels of the range, networks get these, and the others none. BIRD looks at the settings with
every scan of protocol `kernel`, that is within a minute, or at once after `reload kernel2`.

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
- Every label needs 4 octets. Packets which are too long for a link are dropped silently, so the MTU between
  the routers should be at least 8 octets larger than that of customers. With mpls-router-enhanced, a label route can have an MTU
  of its own, which includes the labels: `export filter { krt_mtu = 9000; accept; };` in the channel `mpls` of protocol `kernel`.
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
| `restart ldp1`, or an option which ends all sessions | Paths through this router are gone until its neighbors are back: less than 0.2 s, with ldpd of FRR as a neighbor up to 5 s, as that waits for the time of its next Hello. Where there is another way of the same cost, neighbors use it at once |
| An interface has no carrier or no address for a moment | Paths are there again as soon as OSPF is |
| A link comes up, or a router starts | OSPF uses it before the session is up, which takes less than a second. Until then VPNs have no path |
| A link or a router fails | As long as OSPF needs. A failure without loss of the carrier is found by `bfd` in OSPF and LDP |

### Restart of the daemon

Protocol `ldp` cannot keep its own paths while the daemon restarts yet. Neighbors forget its labels as soon as they hear of
the end, and have paths through this router again when OSPF and LDP are back. In our tests, that took 2 s after a crash of the
daemon, and 5 s after `birdc graceful restart`, 2 s of which `graceful restart` of OSPF needs to say goodbye. Neighbors use
another way meanwhile if there is one. When the daemon is not back within `dead` of OSPF, it takes some seconds more.

Start the new daemon with `-R` nevertheless, and use `graceful restart` in OSPF, BGP and the protocols `kernel`:

- Routes of VPNs stay in the kernel, so packets which begin at this router go on. A pause of up to half a second is possible
  when BGP has recovered before LDP.
- Labels of the previous daemon stay in the kernel until 60 s after the recovery, and nobody else gets them before. So a
  packet with an old label never comes to a wrong VPN. For this, a range should have twice as many labels as are used.
- Settings of the kernel stay, too, and are not taken back later.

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
table for a VPN: without the label of LDP, its packets would come to a router which does not know the VPN. When the table of paths
is missing in a channel with labels, there is a warning.

With paths in the main table, `ipv4 { table master4; }`, everything which goes to an address of another router uses them. Then:

- Routes to these addresses come from LDP and not from OSPF. A filter with `source = RTS_OSPF` does not match
  them any more.
- A VPN route without a path is resolved by the plain route of OSPF and its packets are lost. A pipe leaves the
  choice: `protocol pipe { table lsp4; peer table master4; export all; import none; }` copies the paths, and
  `igp table lsp4;` still means only paths. `import none` is important, as routes of OSPF are no paths.

OSPF, RIP and Babel never announce paths as their own routes, also with `export all`.

## Commands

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

## Problems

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

`Packets with our labels are dropped, as no protocol kernel has the channel 'mpls'` in the log: LDP works, but nobody tells
the kernel about labels. Add `protocol kernel { mpls { table labels_table; export all; }; }`.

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

### A path is missing

`show mpls path <address>` and `show ldp bindings <address>` name the next hop and what is wrong with it:

| Text | Meaning |
|---|---|
| `has not announced a label` | The neighbor has a filter, or no route to this address itself |
| `session with ... is ...` | See above |
| `is not an interface of ldp1`, `no Hellos from this router` | The way of OSPF leads over a link without LDP, see below |
| `no route in master4` | The address is not known as a network of its own (`/32`) |
| `the export filter refuses its routes in master4` | Our own option `export` |
| `only routes of BGP or with labels of others are in master4` | LDP does not follow these. The address has to come from the IGP |
| `there is no free one` | See the end of this document |

### Packets are lost although everything looks right

Go from router to router on the way of the packets, in one direction and then in the other one:

1. On the first one, `show route table vpntab` has two labels in the line with `via`, that of LDP and that of the VPN, or just
   that of the VPN when the last router is the next one.
2. On each of the others, `show mpls path <address of the last router> table lsp4` has a label for each next hop, and none
   just before the last one. A router in the middle announces its labels without waiting for others (independent control), so
   the first one does not notice when the path is interrupted: a link without LDP takes the label off too early. Then the next
   router gets packets with the label of the VPN, which may mean something else there.
3. `show mpls kernel` has `accepted` for each interface where packets with labels come in. Otherwise the kernel drops them
   silently.
4. `show mpls labels` says `not in the kernel` when an entry is missing there, and the log has the reason, such as `File
   exists` when another program has a route for the label, or `Kernel accepts only labels below 5000` with the command which
   helps, for a label of BGP or of a VPN.
5. `ping -M do -s 1472` between customers finds links with a short MTU.

**`No free labels`** or `labels are used` in the log: every network needs one. The predefined range has 9000 of
them; `mpls domain labels { label range dynamic { start 1000; length 100000; }; }` makes it longer. With `Kernel accepts only labels
below ..., some networks have none`, the range is long enough: enter the command which protocol `kernel` has logged.
