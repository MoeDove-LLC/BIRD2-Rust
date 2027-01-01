# From BIRD 2 or main to bird5

中文：[MIGRATION.zh-CN.md](MIGRATION.zh-CN.md)

`bird5` (BIRD Rust 5.0) follows the RFC where BIRD 2 and `main` (BIRD Rust 2.20) do not. Most of its changes are repairs
which nobody notices. This document has those which can take away routes or sessions, or send packets another way, in a
network which worked before. [RFC.md](RFC.md) describes all of them, and the [table](#all-changes) at the end lists them.

There is no release of `bird5` yet. [README.md](../README.md) tells how to build it.

## What stays

- **Configuration.** Files which BIRD 2.20.1 or `main` accept are accepted: the tests compare about 1500 configurations with
  the original. Refused are only two mistakes with which BIRD 2 crashes (`aggregator` without `merge by`, `perf` without a channel) and
  VLANs of EVPN which collide at the tag 4294967295. Some files get new warnings.
- **Programs and paths.** `bird`, `birdc` and `birdcl` have the same options. The package replaces these programs of
  `bird2` and nothing else: service, user and `/etc/bird` stay ([INSTALL.md](INSTALL.md)).
- **Commands.** All commands of BIRD 2 are there. Some answers have more lines, such as `not used: ...` below a route, and the
  version is `5.0.0`, in case a script looks at it.
- **Neighbors** may go on with BIRD 2, `main` or other programs. Numbers 1 to 19 below were tried with neighbors which run
  BIRD 2.20.1.

Who comes from BIRD 2 also gets the repairs of `main`, see [DIFFERENCES.md](DIFFERENCES.md).

## Before you change over

What concerns the most networks comes first. **Find** works while BIRD 2 is still running. **Back** is the option for the old
behaviour; the [next section](#everything-as-before) shows where it belongs.

**1. Static and direct routes need a link.** A route of protocol `static` or `direct` over an interface without a carrier is
withdrawn, also from BGP: the cable is unplugged, or no port of a bridge has a link. Before, it stayed until the interface was set
down.\
Find: `birdc show interfaces`, those with `AdminUp LinkDown`. Back: `check link off;`

**2. BGP routes without a reachable next hop are not used.** Before, they were `unreachable` in the kernel and announced to
neighbors. Now neighbors do not get them, and packets take a less specific route when there is one. Look at

- route reflectors and collectors without an IGP, which do not know the way to next hops: they would announce none of these routes;
- **black holes whose next hop has a static route `unreachable`: they stop working**, see below;
- routes whose `gw` or `ifname` is set by a filter: they are not used while that interface is missing or has no link.

Find: `birdc 'show route where source = RTS_BGP && dest = RTD_UNREACHABLE'`. Back: `allow unresolved next hop;`, but not for the last
of these cases. There, `check link off;` in the protocol ignores the link, and nothing ignores a missing interface.

**Black holes against attacks need a change before you change over**, when they are made like this: a router announces the attacked
address with a next hop such as 192.0.2.254, for which all others have `route 192.0.2.254/32 unreachable;` in a protocol
`static`. In BIRD 2, they drop the packets. In `bird5`, this route is no way to a next hop, so the black hole is not used, and
packets go on to the attacked address by a less specific route. No error is logged. Only `show route` says why the route is
not used, and `show protocols all` counts such routes. Write `blackhole` instead:

```bird
protocol static {
        ipv4;
        route 192.0.2.254/32 blackhole;         # was: unreachable
}
```

BIRD 2 and `main` drop the packets then, too, so this can be done on one router after the other in advance. Senders get no ICMP
message any more; with `prohibit`, which works as well, they get one.\
Find: the command above shows only black holes which are active at the moment. This one shows all static routes `unreachable` in the
main table, so look whether one of them is the next hop of black holes. Repeat it with `table NAME` for each `igp table` of BGP:

    birdc 'show route where source = RTS_STATIC && dest = RTD_UNREACHABLE'

**3. BGP does not announce routes which the kernel has refused**, for example because `krt_prefsrc` is no address of this router.
A route which another program has installed already (`File exists` in the log) does not count as refused.\
Find: `birdc show route | grep ' ! '`. Back: `allow uninstalled routes;`

**4. MED may choose another route.** `deterministic med` is on by default. It matters for networks with several routes from one
neighboring AS with different MED, and others from another AS. All routers of an AS should have the same setting.\
Find: `birdc 'show route where defined(bgp_med)'`, or try `deterministic med on;` in BIRD 2. Back: `deterministic med off;`

**5. A session which the neighbor has shut down comes back later.** The time between our attempts to connect grows from 5 s to
5 minutes, and after about three days there are none. A neighbor which connects itself is back at once, but one which is
`passive` or behind a firewall may need `birdc restart NAME` here. When one side requires a capability which the other one does not
have, we do not try again at all.\
Find: neighbors which never connect. Back: `refusal damping off;`

**6. Routes of a dead neighbor go sooner.** Neighbors with long-lived graceful restart ask us to keep their routes for a long time
after the end of a session. This is done only where it is configured, and elsewhere internal neighbors do not send us the routes which
they keep in this way. Besides, old routes of a neighbor which is back are removed after 3 to 6 minutes, even when it has not said
that it has sent everything.\
Find: `birdc show protocols all | grep 'LL stale time'`. Back: `long lived graceful restart aware; hold timer graceful; graceful
restart stale time 0;`

**7. Changes of RPKI data apply at once**, so routes which become invalid disappear without a reload. For this, a channel with
`roa_check` or `aspa_check` in its import filter keeps all received routes: 15 MB for 200 thousand of them.\
Find: these words in the configuration. Back: `import table off;`

**8. Route servers pass on routes with NO_EXPORT and NO_ADVERTISE** from one `rs client` to the others.\
Find: `birdc 'show route where (65535, 65281) ~ bgp_community || (65535, 65282) ~ bgp_community'`. Back: `interpret communities;`

**9. OSPFv2 is compatible with RFC 1583 by default**, unlike BIRD 2 and `main`. In a network with several areas, the cost alone
decides about the way to a router with external routes, not the area. All routers need the same setting, otherwise packets can loop.\
Find: `birdc show ospf`, the line `RFC1583 compatibility`. Back: `rfc1583compat no;`

**10. OSPF border routers drop packets to unused parts of an address range.** Each range of `networks` or `external` is an unreachable
route in the kernel. This hurts when a part of the range is somewhere else and was reached by a default route. A route to the very
range from a protocol with a lower preference, such as BGP or RIP, loses against it and is not announced any more.\
Find: `networks` and `external` in the configuration. Back: `discard routes no;`

**11. An NSSA gets more routes:** networks of other areas, exported routes with a next hop inside, and a default route of type 7
instead of a summary. While another border router still runs BIRD 2, routers inside use only the default route of that one. Where
`summary` was on, a border router does not use the default route of a router inside any more: **when the way to the Internet is in
the NSSA, the whole network loses its default route.** With another metric it stays, when it is better than that of the border
router: type 1, cost 1000.\
Find: `nssa` in the configuration. Back: `summary no; import external no;`, or `default nssa no;` where `summary` was on

**12. OSPF border routers ignore external routes whose next hop is in a stub area or an NSSA of theirs.** That happens when two border
routers share such a network and one of them, still with BIRD 2, exports a route with a gateway there. With `bird5` on that router,
too, the route is back.\
Find: `birdc show ospf state all | grep 'external.* via '`. Back: none. Change both routers at the same time.

**13. A router whose area 0 is down is no border router any more.** Its stub areas and NSSAs do not get a default route from it, nor
routes of other areas. Before, it attracted packets which it could not forward. An interface of area 0 which is up is enough, it needs
no neighbor.\
Find: border routers with a single link to area 0, or with an `area 0` without interfaces. Back: `count inactive areas;`

**14. OSPF announces the other end of a tunnel** whose address has a `peer`, even while the neighbor there is dead. When this is
also the loopback address of the neighbor, packets to it may go into the dead tunnel.\
Find: `birdc show interfaces | grep -E '/(32|128) .*opposite'`. Back: `ptp peer no;`

**15. Route reflectors with the same cluster ID ignore routes from each other's clients.** So every client needs a session with
each of them.\
Find: `birdc 'show route where 192.0.2.1 ~ bgp_cluster_list'` with the own cluster ID. Back: `allow local cluster id;`

**16. Flow specifications of external neighbors are validated.** A rule counts only when the same neighbor announces the best route
to its destination. Others are `unreachable` and are not passed on.\
Find: `flow4` and `flow6` in external sessions. Back: `validate off;`

**17. Babel does not send a route back to the link from which it came**, when the type of the interface is `wired` (the default),
or on a point-to-point tunnel. Neighbors of a hub which do not hear each other lose their routes to each other. Besides, a wired link
fails when two of the last three hellos are lost, and a route which was lost or worse a moment ago waits for 10 to 40 s.\
Find: hubs, and links with losses. Back: `split horizon no;`, `limit 12;`, `metric smoothing 0;`

**18. RIP: BIRD 2 and `main` refuse our packets when a key of HMAC is longer than its hash**, 20 octets for SHA-1, 32 for SHA-256, 64
for SHA-512. We accept theirs.\
Find: such passwords. Back: `authentication long keys whole;`

**19. VPNs.** A route with NO_EXPORT or NO_ADVERTISE from a customer is not announced to customers in other VRFs. VPN routes are sent
with our own address, as with `next hop self`. Networks with several labels are not sent to BIRD 2, which cannot tell that it
accepts them. VPN routes with a SID of SRv6 are neither accepted from another AS nor sent there.\
Find: `birdc 'show route table VPNTAB where (65535, 65281) ~ bgp_community'`. Back: `interpret communities off;` in sessions
with customers; `next hop keep;`, `multiple labels always;` and `prefix sid on;` in the VPN channel

**20. Wrong data are refused:** BGP routes with AS 0 in the path, RIP routes with the metric 0, and an UPDATE before the first
KEEPALIVE, which some old devices send.\
Find: `birdc 'show route where bgp_path ~ [= * 0 * =]'`. Back: only for the last one, `allow missing keepalive;`

## Everything as before

For those who change the program first and its behaviour later, one thing at a time. This configuration has all options for the old
behaviour. Copy the lines into your own protocols or templates, those of channels and interfaces into each of them. `# new`
marks options which BIRD 2 does not know.

```bird complete
router id 192.0.2.1;

ipv4 table sums;
flow4 table flows;
vpn4 table vpntab;
mpls domain labels;
mpls table labels_table;

protocol device { }
protocol direct { ipv4; check link off; }
protocol static { ipv4; check link off; }

protocol bgp neighbor1 {
        local as 65001;
        neighbor 192.0.2.2 as 65002;
        deterministic med off;
        interpret communities;                  # changes something for route servers only
        long lived graceful restart aware;
        hold timer graceful;                    # new
        graceful restart stale time 0;          # new
        send hold time double;                  # new
        refusal damping off;                    # new
        allow missing keepalive;                # new
        allow local cluster id;                 # new
        ipv4 {
                import all; export all;
                import table off;
                allow unresolved next hop;      # new
                allow uninstalled routes;       # new
                prefix sid on;                  # new
        };
        flow4 { table flows; import all; export all; validate off; };
        vpn4 mpls {
                table vpntab; import all; export all;
                next hop keep;                  # not when `next hop self` is there
                multiple labels always;         # new
                allow unresolved next hop;      # new
                prefix sid on;                  # new
        };
        mpls { table labels_table; };
}

protocol ospf v2 {
        rfc1583compat no;                       # OSPFv2 only
        discard routes no;                      # new
        count inactive areas;                   # new
        area 0 {
                interface "eth*" {
                        dead 20; wait 40;       # where `dead` is given: 4 times `hello`
                        ptp peer no;            # new
                };
        };
        area 1 {
                nssa;
                summary no;                     # or, when it is on: default nssa no;
                import external no;             # new
                aggregate equal networks;       # new
                interface "wg*" { ptp peer no; };       # new
        };
}

protocol babel {
        ipv4;
        metric smoothing 0;                     # new
        interface "*" {
                limit 12;
                split horizon no;               # new
        };
}

protocol rip {
        ipv4;
        interface "*" {
                authentication length auto;             # new
                authentication long keys whole;         # new
                authentication fail secure;             # new
        };
}

protocol aggregator {                           # only with `aggregate to`, which BIRD 2 does not have
        table master4; peer table sums; export all;
        aggregate to length 16;
        aggregate on net;
        merge by { unset(bgp_atomic_aggr); bgp_origin = ORIGIN_IGP; accept; };
}
```

With these options, a transit router, a route server, an OSPF border router with an NSSA and a router in a Babel mesh had the same
routes as with BIRD 2.20.1: in their tables, in the kernel and at their neighbors.

Then take out one line after another with `birdc configure timeout 300`, compare as described below, and say `birdc configure
confirm`. These options restart the session: `deterministic med`, `interpret communities`, `long lived graceful restart`, `send
hold time`, `refusal damping`, `allow local cluster id`, `import table`. `rfc1583compat` restarts OSPF, `check link` protocol `direct`.

**There is no way back** for changes without an option in the [table](#all-changes). These can be noticed in a network:

- BGP: AS 0 and other wrong data (20). Routes with OTC are never sent to providers and peers, also when they come from `l3vpn`.
  For communities of routes from `l3vpn` there is only `interpret communities off`, which ignores all of them.
- Next hops: a filter has set an interface which is missing, or a route comes back through pipes and is the way to its own next hop.
  Such routes are not used.
- RPKI: records are used when the cache has sent all of them, and removed when it begins another session.
- RIP: a neighbor on a `demand circuit` which does not answer is lost after `timeout time`. A high value comes close to the old
  behaviour.
- OSPF: external routes whose next hop is in a stub area (12). A forwarding address is announced only when others can reach it,
  otherwise packets come to this router. Of several border routers which translate the same route of an NSSA, one announces it.
- BFD and Babel: times and contents of packets.

## Step by step

**1. Save the state** of the running router with this script. As root, call it by `sh state.sh before`:

```sh
ip route show table all proto bird | sort > $1.kernel4
ip -6 route show table all proto bird | sort > $1.kernel6
birdc show protocols | awk 'NR > 2 {print $1, $4, $6}' > $1.protocols
for p in $(birdc show protocols | awk '$2 == "BGP" {print $1}'); do
        birdc show route export $p | awk '/^[0-9a-f]/ {sub(/( mpls [0-9]+)? +[a-z]* *\[.*/, ""); print}' | sort > $1.export.$p
done
```

**2. Check the configuration** with the new program, which need not be installed: `./bird -p -c /etc/bird/bird.conf`. Read its
warnings, go through the list above and decide. Many of the new defaults can be tried in BIRD 2 already: `check link on;`,
`deterministic med on;`, `import table on;`, `long lived graceful restart off;`, `rfc1583compat yes;`, and `summary; default
nssa;` in an NSSA.

**3. Choose the order** of several routers. Begin with one which the network can do without, and wait for a day.

- OSPF with several areas: write `rfc1583compat no;` before the first router is changed. When all are, remove it everywhere at the
  same time.
- NSSA: keep `summary no;` until all border routers of the area are changed.
- Two border routers with a common network in a stub area or an NSSA: change both at the same time.
- BGP in one AS: give `deterministic med` the same value on all routers.
- Route reflectors: first give each client a session with all reflectors of its cluster, or each reflector its own cluster ID.
- RIP with long keys: `authentication long keys whole;` until the last router is changed.
- Babel: any order.

**4. Change the program.** Sessions go down once. Packets flow on with `graceful restart;` in BGP and in protocol `kernel` of this
router, when its neighbors help, as BIRD does by default: run `birdc graceful restart`, which ends the old daemon, and start the new
one with the additional option `-R`. This was tried from BIRD 2.20.1 to `bird5` and back.

With the package, `bird2-rust on` refuses a configuration which one of the two programs does not accept. So add options marked `# new`
after the change by `birdc configure`, or use `bird2-rust on --force`, which neither checks nor goes back by itself.

**5. Compare** when all sessions are up:

```sh
sh state.sh after
for f in before.*; do diff $f after.${f#before.}; done
```

Why a route is missing:

- `birdc show route for 10.9.0.0/16 all` says `not used: next hop 10.0.0.9 is not reachable in table master4`. `birdc show
  protocols all` counts such routes: `Not used: 2 without a reachable next hop`.
- The mark `!` in `show route` means that the kernel has refused the route, `100-` that another route of the same AS has a better MED.
- The log is silent about routes which are not used, unless `debug { routes };` is set in the protocol: `b2.ipv4 > not used [next hop]
  10.9.0.0/16`. Refusals of the kernel are `Netlink: ...`, those of number 5 above end with `Not connecting any more, waiting for
  the neighbor`, and RIP says `uses long keys in another way`.

**6. The way back** is the old program with the old configuration. Keep that file, because BIRD 2 does not start with an option
which it does not know. With the package: `sudo bird2-rust off`.

## All changes

One line for each change, with the RFC and its section. The first line of each group leads to the descriptions in RFC.md. A change
without an option has no way back, mostly because the old behaviour was a defect. The files and tests of each change are in
[bird5.toml](../upstream/bird5.toml), from which this table is written.

<!-- Written by `tools/bird5.py doc`: -->

134 changes, 37 of them with an option.

| Change | RFC | Option |
|---|---|---|
| **[MPLS](RFC.md#mpls)**, 7 | | |
| Stacks of 16 labels | 3031 3.9, no limit of depth |  |
| Labels after a restart | 4781 5, 3478 3.2 |  |
| Weights and MTU of label routes |  |  |
| Settings of the kernel for labels | 8402 8.1 |  |
| Label routes which lead nowhere |  |  |
| Label routes of other programs |  |  |
| One local label for each egress router |  |  |
| **[Protocol rip](RFC.md#protocol-rip)**, 9 | | |
| Dead neighbors on demand circuits | 2091 6.3, 3.1 | `timeout time` |
| RIPv2 entries without a mask | 2453 4.3 |  |
| Metric zero and network zero in RIP | 2453 3.9.2, 2080 2.4.2 |  |
| Next hops on demand circuits | 2091 5.3 |  |
| Length of RIP authentication data | 4822 2.1, 2082 3.1 | `authentication length auto` |
| Long keys of HMAC in RIP | 4822 2.5 | `authentication long keys whole` |
| Random time between triggered updates of RIP | 2453 3.10.1, 2080 2.5.1 |  |
| Tags of RIP routes with several next hops | 2453 4.2, 2080 2.1 |  |
| The last key of RIP has expired | 4822 5.1 | `authentication fail secure` |
| **[Protocol l3vpn](RFC.md#protocol-l3vpn)**, 2 | | |
| VPN routes with an unreachable next hop | 4271 9.1.2 |  |
| Stale routes in L3VPN and EVPN | 9494 4.4 |  |
| **[BGP: messages and routes](RFC.md#bgp-messages-and-routes)**, 18 | | |
| Communities and OTC of converted routes | 1997, 9234 5, 9494 4.3 | `interpret communities off` |
| Unknown attributes of converted routes | 4271 5 |  |
| Invalid EVPN IP prefix routes | 9136 3.1, 3.2 |  |
| Routes whose next hop is not resolvable are not used | 4271 9.1.2, 9.1.2.1 | `allow unresolved next hop on` |
| Routes refused by the kernel are not announced | 4271 9.1.3 | `allow uninstalled routes on` |
| The right route with deterministic MED after a loss of several next hops | 4271 9.1.2.2 c |  |
| AS 0 in AS_PATH and AGGREGATOR | 7607 2, 7606 7.2 and 7.7, 6793 6 |  |
| Capability for multiple labels | 8277 2 | `multiple labels always` |
| Own cluster ID in routes from neighbors which are not clients | 4456 8 | `allow local cluster id` |
| prefer older inside a confederation | 5004 3 |  |
| Repeated large communities | 8092 3 |  |
| Deterministic comparison of MED | 4271 9.1.2.2 c | `deterministic med off` |
| Validation of flow specifications from external neighbors | 8955 6, 8956 5, 9117 1 and 4 | `validate off` |
| Communities on a route server | 7947 2.2, 2.2.4, 8097 2 | `interpret communities on` |
| The attribute Prefix-SID stays inside of the network | 8669 4, 5.1, 6 and 8, 9252 7 | `prefix sid on` |
| VPN routes with an SRv6 SID have no label | 9252 3.2.1, 5, 6 and 7 |  |
| Routes over labelled paths are announced with our own address and label | 8277 3.2.2, 4271 5.1.3 |  |
| Messages about routes without a next hop name the tables | 4271 9.1.2 |  |
| **[Protocol evpn](RFC.md#protocol-evpn)**, 2 | | |
| Alert about a static address learned here | 7432 15.2 |  |
| Numbers of moves which go round | 7432 15 |  |
| **[BGP: next hops](RFC.md#bgp-next-hops)**, 2 | | |
| Next hop and label of routes from a VRF | 4364 4.3.2 | `next hop keep` |
| IPv4 next hops of IPv6 VPNs | 4659 3.2.1.2 |  |
| **[Protocol aggregator](RFC.md#protocol-aggregator)**, 2 | | |
| ATOMIC_AGGREGATE and AGGREGATOR of aggregates | 4271 5.1.6, 5.1.7, 9.1.4, 9.2.2.2 | `unset(bgp_atomic_aggr);` |
| Origin of aggregates | 4271 9.2.2.2 |  |
| **[BGP: sessions](RFC.md#bgp-sessions)**, 18 | | |
| Unspecified neighbor addresses in BGP |  |  |
| BGP defaults in derived protocols | 8212 3, 7311 3.3, 8669 5.1 and 8 |  |
| A restart needs separate evidence of preserved forwarding | 4724 3, 4.2, 8538 4, 9494 4.2 |  |
| Dynamic neighbors wait for the end of a planned restart | 4724 4.1 |  |
| Stale routes stay when the neighbor restarts again | 9494 4.2, 8538 4.1 |  |
| Address families with the long-lived restart only | 9494 4.2 |  |
| Missing capabilities are named and end attempts to connect | 5492 3, 5 | `refusal damping off` |
| Long-lived graceful restarts are off by default | 9494 5 | `long lived graceful restart aware` |
| Limit for End-of-RIB of a restarted neighbor | 8538 4.1, 9 | `graceful restart stale time 0` |
| Send hold time of at least 8 minutes | 9687 6 | `send hold time double` |
| Send hold time is greater than the hold time | 9687 4.4 |  |
| Attempts to connect after a Cease | 4486 4, 4271 8.1.1 | `refusal damping off` |
| Unwanted connections are answered | 4486 4 |  |
| UPDATE before the first KEEPALIVE is an error | 6608 4 | `allow missing keepalive` |
| Type of an unexpected message in the notification | 6608 4 |  |
| Long messages from a neighbor without the capability | 8654 4, 5, 6 |  |
| Notification for a silent neighbor with long-lived restarts | 4271 6.5, 4724 4, 8538 4 | `hold timer graceful` |
| Changes of RPKI data are applied to received routes | 6811 4, 9324 4 and 5 |  |
| **[BFD: sessions](RFC.md#bfd-sessions)**, 11 | | |
| First packets on point-to-point links | 5881 6 |  |
| Neighbor which has started again | 5881 3 |  |
| Idle interval of at least one second | 5880 6.8.3 |  |
| Held back intervals when a session goes down | 5880 6.8.3 |  |
| Answers to BFD polls are not mixed up | 5880 6.8.3 |  |
| Demand mode uses periodic packets for polls | 5880 6.5 and 6.8.4 |  |
| Changes in demand mode are confirmed | 5880 6.6 |  |
| BFD tells changes at once | 5880 6.8.7 and 6.7.3 |  |
| Source port of a BFD session | 5881 4 |  |
| TTL of packets of direct BFD sessions | 5881 5 |  |
| End of a BFD session is repeated until the neighbor reacts | 5880 6.8.16 |  |
| **[Protocol rpki](RFC.md#protocol-rpki)**, 5 | | |
| Another session of the RPKI cache | 6810 5.1, 8210 5.1, draft-ietf-sidrops-8210bis-32 5.1 |  |
| Records which do not fit to known ones | 8210 5.6 and 12, draft-ietf-sidrops-8210bis-32 5.12 and 13 |  |
| RPKI records are used at the end of a synchronisation | 8210 6, draft-ietf-sidrops-8210bis-32 6 and 12 |  |
| Cache Reset of a backup server | 8210 8.3 |  |
| Retry times during cache failover | 8210 6, draft-ietf-sidrops-8210bis-32 6 and 9.1 |  |
| **[Core: reconfiguration](RFC.md#core-reconfiguration)**, 1 | | |
| Confirmation and undo of a configuration |  |  |
| **[Core: next hops](RFC.md#core-next-hops)**, 4 | | |
| A route which comes through pipes does not resolve its own next hop | 4271 9.1.2.1 |  |
| Next hops set by filters are lost with their interface | 1812 5.3.12.3 | `check link off` |
| Next hops looked for in several tables | 4364 5 |  |
| Next hops of routes copied by pipes do not change forever | 4271 9.1.2.1 |  |
| **[Filters](RFC.md#filters)**, 4 | | |
| ASPA validation on the receiving session |  |  |
| Our own AS is the origin of routes whose path does not leave it | 6811 2, 8481 4, 8893 3, 4 |  |
| Warning about constants which no route can have |  |  |
| ATOMIC_AGGREGATE can be set | 4271 5.1.6, 9.1.4 |  |
| **[Protocols static and direct](RFC.md#protocols-static-and-direct)**, 1 | | |
| Static and direct routes need a link by default | 1812 5.3.12.3 | `check link off` |
| **[Protocol ospf: database and routes](RFC.md#protocol-ospf-database-and-routes)**, 18 | | |
| Addresses of the other ends of point-to-point links are announced | 2328 12.4.1.1 | `ptp peer no` |
| Forwarding addresses are only those which others can reach | 2328 16.4, 3101 2.5 (3) |  |
| External LSAs with a forwarding address in a stub area or an NSSA | 3101 2.5 (3) |  |
| Border router without its backbone | 2328 12.4.1, 16.2 | `count inactive areas yes` |
| Discard routes for address ranges | 2328 11.1 | `discard routes no` |
| RFC 1583 compatibility defaults to on in OSPFv2 and is disabled in OSPFv3 | 2328 C.1, 5340 4.8.5 | `rfc1583compat no` |
| Default route of an NSSA with summaries | 3101 2.4, 2.7 | `default nssa no` |
| Default route from inside of an NSSA | 3101 2.5 (3) | `default nssa no` |
| Summaries are imported into an NSSA | 3101 2.7 | `summary no` |
| P-bit of routes exported to an NSSA | 3101 2.3, 2.4, appendix D |  |
| NSSA-LSAs of border routers for exported routes | 3101 2.4 | `import external no` |
| Translation of NSSA-LSAs | 3101 3.1, 3.2 | `aggregate equal networks` |
| Range of external routes after an exported route | 3101 3.2 (3) |  |
| LSAs of an old router ID are flushed | 2328 5, C.1, 5340 C.1 |  |
| Routes return after a short failure of a link |  |  |
| LSAs of extended prefixes and links with a broken structure | 7684 5 |  |
| Opaque LSAs in words | 3630, 7684, 7770, 8665 |  |
| Options in the header of router information LSAs | 2328 12.1.2 |  |
| **[Protocol ospf: configuration, interfaces and neighbors](RFC.md#protocol-ospf-configuration-interfaces-and-neighbors)**, 1 | | |
| Wait time follows the dead interval | 2328 9 | `wait <seconds>` |
| **[Protocol babel](RFC.md#protocol-babel)**, 24 | | |
| Cost of a link is never zero | 8966 3.4.3 |  |
| A refused TLV does not affect others in the packet | 8966 4.3, 4.6 |  |
| State established by ignored updates | 8966 4.5, 4.6.9 |  |
| Router IDs of zeros or ones | 8966 4.1.3, 4.6.7, 4.6.11 |  |
| Timestamps which are short or in a wrong TLV | 9616 6.1, 6.2; 8966 4.4 |  |
| Requests for link-local prefixes are answered | 8966 3.8.1.1, 4.1.4 |  |
| Sequence number in requests for lost routes | 8966 3.8.2.1 |  |
| Requests when neighbors have unfeasible routes only | 8966 3.8.2.1, B |  |
| Requests for a newer route go to a router which can answer | 8966 3.8.1.2 |  |
| Hysteresis of the route selection | 8966 3.6, A.3 | `metric smoothing 0` |
| Split horizon | 8966 3.7.4, 3.8.1; 9229 5 | `split horizon no` |
| Distances of hidden routes are remembered | 8966 2.4, 3.7.3, 3.8.2.3 |  |
| Random delays and gaps between packets | 8966 3.1 |  |
| Urgent updates in 200 ms | 8966 3.1, 3.7.2, 3.8.1.2 |  |
| Wired links need 2 of the last 3 hellos | 8966 A.2.1, B | `limit 12` |
| Unreachable routes end with acknowledgments | 8966 3.5.4 |  |
| Retractions do not change feasibility distances | 8966 3.7.3 |  |
| One hello in a packet | 8966 4.6.5; 9616 3.2 |  |
| IHU with each hello after losses or a longer interval | 8966 3.4.2, B |  |
| Lengths of packets and the MTU | 8966 4 |  |
| Longest update interval | 8966 4.6.9 |  |
| New sequence number of our own networks | 8966 3.7.2, 3.8.1.2 |  |
| Encoding of link-local next hops | 8966 4.6.8, 4.1.4 |  |
| Requests on interfaces without a next hop | 8966 3.8.1.1 |  |
| **[OSPF and RIP: exported routes](RFC.md#ospf-and-rip-exported-routes)**, 1 | | |
| Gateways which get labels are not announced by OSPF and RIP | 2328 A.4.5, 2453 4.4 |  |
| **[Protocol radv](RFC.md#protocol-radv)**, 1 | | |
| Multicast router advertisements with many options | 4861 6.2.4–6.2.6, 4191 4 |  |
| **[Protocol bridge](RFC.md#protocol-bridge)**, 1 | | |
| Withdrawal of an external bridge address |  |  |
| **[Protocol mrt](RFC.md#protocol-mrt)**, 1 | | |
| RIB record boundaries and incomplete appends |  |  |
| **[Configuration: local time](RFC.md#configuration-local-time)**, 1 | | |
| Repeated local times |  |  |

<!-- End of the table -->
