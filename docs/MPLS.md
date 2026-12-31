# Label switched paths

The branch `bird5` has protocols which BIRD 2.20 does not have. This document is for users of LDP and of
[RSVP-TE](#rsvp-te-tunnels-over-a-chosen-way), which has its own chapter at the end. The design, and what is planned besides
them, is in [LABELS.md](LABELS.md).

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
