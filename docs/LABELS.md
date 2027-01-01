# Label switched paths: LDP, RSVP-TE and segment routing

Design of the branch `bird5` for protocols which the original does not have: LDP, RSVP-TE,
SR-MPLS, SR policies and SRv6. It says what is decided and why, which interfaces the parts
have, and in which order they are written. `docs/MPLS.md` is the document for users.

Lines of files are those of commit 5b2fc8b. *Measured* means: tried with Linux 6.18.67 in the test
kernels, with the usual module `mpls_router` and with mpls-router-enhanced 0.2.0. These run in user
mode, so their times are good only for comparison with each other. Sizes of pieces are estimates.

Examples are not marked as `bird` yet, because `examples_in_documents` would read them. The piece which
writes an option moves its example to `docs/MPLS.md` or `docs/OPTIONS.md` and marks it there. LDP, `gateway indirect`, the first
version of RSVP-TE, and SR-MPLS in one area are written, and their options are described there.

## Goals and limits

- VPN and plain BGP traffic over paths of LDP, RSVP-TE, SR-MPLS or SRv6; transit for others.
- Everything works with the usual kernel module. What only the enhanced one can do (weights, MTU of
  label routes) is found out and used, never required.
- Without these protocols nothing changes: no cost for a route, no larger `Rte`, `Net`, `Rta` or
  `Nexthop`, the same packets and the same requests to the kernel.
- `main` is merged here again and again. New protocols are crates of their own, and all pieces
  together change about 1500 lines of existing files.
- Data of neighbors never cause a panic and never an unlimited amount of memory or work.

Not planned: ATM and frame relay labels, downstream on demand as our own mode, conservative
retention, the style WF of RSVP, GMPLS, detours (RFC 4090 one-to-one), PCEP. mLDP and pseudowires
need support of the kernel, which has to be looked at first. EVPN over SRv6 is impossible with
Linux: only End.DX2 exists for bridges, no End.DT2U and End.DT2M.

## The design in short

    OSPF routes ---- igp table ---> ldp, rsvp, sr ---> table of paths (lsp4) ---> BGP, l3vpn, static
    OSPF link state - core::linkstate -^     |
                                             +---> mpls table ---> kernel

1. A path to an egress router is an ordinary IP route with labels in its next hops, in a table which
   the user defines for paths. `preference` chooses between LDP, RSVP-TE and SR.
2. BGP and static use it by the option `igp table`, which becomes a list: `igp table lsp4, master4;`.
3. Transit entries are routes in the MPLS table, made by the protocols themselves. Labels come from
   the domains and ranges which exist already.
4. One protocol for each job: `ldp`, `rsvp`, `sr`, `srv6`, `indirect`. OSPF floods and publishes, it does
   not compute labels.
5. `core::linkstate` is the database for SR and traffic engineering. The algorithms are in a library
   crate, `bird-te`.
6. A backup path is kept by the protocol which computed it. After a failure the protocol replaces its
   routes. The tables always show what the kernel does.
7. Colors of SR policies are in a small registry, as a table has just one best route for an address.

## 1. Paths and who uses them

### Tables of paths

A route in a table of paths is a promise: a packet sent this way, with anything below the labels,
arrives at the router whose address is the network. Therefore:

- It is a host route (/32 or /128). A label for a longer network ends at some router which routes by
  IP again, where the label of a VPN would be exposed. Protocols put other networks just to the
  MPLS table, for transit.
- Next hops without a label from their neighbor are left out. If none remains, there is no route. An
  empty stack always means implicit null, never "no label known".
- It has only labels which its protocol has learned itself (see "Loops").
- `igp_metric` (`EA_GEN_IGP_METRIC`) is the metric of the IGP route below, so BGP compares as before.
- `mpls_label` (`EA_MPLS_LABEL`) is our own label for the path, which BGP announces when it exports the route
  as labelled unicast with next hop self.
- Its protocol gives it the next hops themselves, never a recursive one. Only copies made by pipes are recursive
  (option C below), and the way is followed through them.

The table has to be named; there is no default. **Choice:** a table made silently by the first
protocol was considered. It saves two lines, but an existing VPN would be resolved in another way as
soon as somebody adds `protocol ldp`, and BIRD does not create tables anywhere else.

### Users

| Traffic | Configuration of the channel | Without a path |
|---|---|---|
| VPN, labelled unicast, 6PE | `igp table lsp4;` | unreachable |
| plain IP by BGP | `igp table lsp4, master4;` | as plain IP |
| BGP with colors | the same and `color steering;` | next color, then the tables |
| VPN over SRv6 | `igp table master6;` | unreachable without a route to the locator |
| static | `route N recursive E;` with `igp table` | by the list |
| l3vpn | nothing, it copies resolved next hops (`l3vpn/src/lib.rs:145`) | |
| VPN over labelled BGP over LDP (option C) | a pipe from the table of labelled unicast to `lsp4` | unreachable |
| VPN with a next hop on the same link (option B) | `protocol direct { ipv4 { table lsp4; }; }` | |

- The pipe for option C needs no code: it copies resolved next hops. It keeps the entry which resolved them, so a
  route which leads to its own next hop is found.
- A VPN route resolved by a plain IGP route is sent with just the VPN label. That is right only when
  the next hop of BGP is the next router (RFC 4364 5). We cannot see that: the gateway of an adjacent router is its
  address on the link and the next hop its loopback. So the behaviour stays, and `configure` warns
  when a path protocol exists and a labelled family does not name its table (`conf/igp.rs`).
- Traffic to the egress router itself uses labels only when its paths are in the main table:
  `ipv4 { table master4; }` in `ldp`, `sr` or `rsvp`. That works too, see "Loops", but then filters
  with `source = RTS_OSPF` do not match these networks any more, and a VPN route without a path falls
  back to the IGP route. A route of another protocol which is hidden by a path is not exported to an IGP either.

### Preference, metric, equal cost paths

| Source | Constant | Preference |
|---|---|---|
| RSVP-TE | `RTS_RSVP` | 180 |
| SR policy without a color | `RTS_SR` | 170 |
| LDP | `RTS_LDP` | 160 |
| SR-MPLS | `RTS_SR` | 155 |

All are above OSPF (150) and below static (200), so they are right in the main table as well. LDP goes
before SR as RFC 8661 6.1 says it SHOULD; `preference 165;` in the channel of `sr` is the other order,
which it says MUST be possible.

All next hops of the IGP route which have a label are in one route. There is no sharing of load
between LDP, SR and RSVP, as `mergable` works within one class. Several tunnels of RSVP to one router
are one route with weights by their bandwidth.

### How next hops are resolved

`rt_get_hostentry_via` takes a list of places. Each place is an entry in the cache of its own
table and points to the next one. Applying an entry uses the first of the chain which has a
way. The key of an entry in its cache has the address of the next one, so chains with the same end share it. The
places of colors will be entries, too, in the cache of the registry instead of a table.

    colors, the highest first -> first table -> second table -> unreachable

- A walk through dependent routes looks only at those whose entry has changed since the last one (`Core::rt_note_way`). A moved
  next hop of 1 % of 300000 routes takes 18 ms instead of 73 ms before and 31 ms in the original.
- A change in a table of the list walks through the dependent routes by the present code, unless tables before
  it have a way: a new metric of the IGP route does not matter while there is a path. A chain
  of one entry is what we have today and costs one branch for each use.
- `mpls/fec.rs` resolves the same host again for the MPLS table by `rt_copy_hostentry`.
- Changing the list restarts the session.
- An address of our own ends the search: a later table may have a default route.
- A route is no way to its own next hop, also when it gets back through pipes. For this, all tables of a chain count,
  also those behind the one which is used now. Otherwise two hosts could begin to depend on each other in the
  second table at the moment when both lose their ways in the first one.

**Also considered:** a pipe from `master4` to `lsp4` with a low preference works without any change, but
VPN routes would use it too, and it copies the IGP routes. An option `lsp table` beside `igp table`
says the same in more words.

### Loops

| Trap | What prevents it |
|---|---|
| A path hides the IGP route on which it depends, is withdrawn because of that, and so on (`announce.rs:373`) | Protocols follow the IGP by a channel of the mode `Any`, refuse sources for which `Rts::is_path` is true, and take the best of the routes exported to them, not the best of the table |
| LDP follows a route of SR and SR one of LDP, and both stay when the IGP route is gone | The same rule. It also works when a pipe brings paths back, as pipes keep the source |
| A path follows a static route to the same router, whose next hop is found by this path. Both would stay, whatever the IGP says | Routes with a recursive next hop are refused as well (`path_preexport`) |
| LDP takes a label from SR which SR took from LDP | Labels of others are used in the MPLS table only (`path_label_of`) |
| `export all` of an IGP announces /32 with labels as external routes | OSPF, RIP and Babel refuse `is_path` in `preexport` (`PreExport::of_igp`) |
| Path messages of RSVP go through their own tunnel | Next hops for messages come from the explicit route or by the same rule from the IGP |
| BGP sends the label of LDP with the gateway of the IGP to an interior neighbor | `gateway()` in `bgp/src/nexthop.rs` gives none for sources of paths and for routes whose gateway needs labels which the neighbor would not get, so our own address and label are sent (RFC 8277 3.2.2). A path, a route of a VPN or one with a label itself, for which we have none, is not sent in labelled channels: implicit null would say that the path ends here |
| An IGP announces a route over a path with the first router of the path as its next hop, and others send plain packets there | OSPF (forwarding address, RFC 2328 A.4.5) and RIP (RFC 2453 4.4) announce no gateway which gets labels from us |

### Colors

A policy is known by color and endpoint (RFC 9256 2.1), and the choice between its candidate paths
has its own rules (2.9), which are not those of tables. So protocol `sr` chooses, and gives the
result to a registry in the core. An entry of the chain asks it.

- `color steering;` in a BGP channel reads the extended community once for each UPDATE. The bits CO
  (8.8.1) and several colors (8.4.1) are respected.
- The import filter runs later, so a color set there has no effect. `color 100;` in the channel gives
  one color to all of its routes.
- Both are off by default: nobody should pay for a search in communities or be surprised by it.

**Also considered:** a `vpn4` table with the color in the place of the route distinguisher. It needs no
new code, but a table which looks like a VPN and must never be exported as one is a trap.

### Many routes over one path: `gateway indirect`

Without it, a moved path means one request to the kernel for each VPN route. With it, each egress router
gets one local label:

    VPN route:    198.51.100.0/24  labels 100007/300  dev lo
    label route:  100007 -> 16009 via 10.0.1.2 dev eth1

The kernel sends the packet through `lo` to the label route. A failure or a better path changes the
label route only. This works for paths of all protocols and for plain IGP routes, in VRFs and for BGP
multipath (measured).

- `protocol indirect` owns the MPLS channel for these labels. BGP channels ask for it by
  `gateway indirect;`, a third value beside `direct` and `recursive`. Without the protocol, or
  without free labels, it is like `recursive`.
- Such an entry has fixed attributes, the next hop `lo` with one label. The metric has to be compared
  apart from them, as a new metric changes the choice of BGP.
- It is in front of the usual entries of an address, in a cache of its own (`core::egress`), and has a way when these have
  one and there is a label. The label belongs to the address with its list of tables, so routes of several tables share it. Its route
  is an ordinary recursive one in the MPLS table.
- The label route is announced before routes which use it. At the end it stays until no table waits for new next hops: a
  route can have the label from another recursive one. The channel of the protocol is not flushed before that
  (`egress_keeps`), so nothing is lost when the protocol ends.
- When a label route is not in the kernel for two looks of 10 s, because of a filter or another program, its router is without a
  label until it is there. One failure is no reason, as the kernel refuses routes for a moment when a link fails. A label route which a
  filter of the channel refuses is not used at once.
- Protocol `kernel` installs these routes by next hop objects on `lo`, one for each stack. IPv6 needs
  that, as Linux makes a reject route of `dev lo`. For IPv4 it is quicker: the kernel keeps all
  next hops through one interface in one chain, so with 5000 stacks a route takes about 100 us, by an
  object 4 us (measured).
- Objects on other interfaces are never used. The kernel removes them with all their routes when the
  link loses its carrier, and replacing one walks through the whole table (measured).
- Routes with several egress routers have a group of objects. The numbers of objects begin with 0x42000000. The kernel
  removes the routes of an object with it, so one is removed when scans of all tables have not seen it. Those of a previous daemon
  are known by the range of their labels, or by routes which had them.
- Linux refuses IPv6 routes with labels and an IPv4 next hop (6PE). With the label route, they work.
- The price: a second pass through the stack for each packet (0.2 to 0.5 us in the test kernels, about as long as to hand it
  over to the next link), one more step of TTL, `net.mpls.conf.lo.input=1`, the MTU has to be given to the route, rules of firewalls see `lo`,
  and strict `rp_filter` drops plain IP packets which come back. `lo` takes no joined packets (GSO) with labels, so the kernel
  divides those of TCP before it: 220 to 590 MB/s for one connection in the test kernels instead of 450 to 1690. So it is an option.
- With 500000 routes over 100 routers, a moved path was one change after 0.3 ms, instead of 5000 changes within 1450 ms with
  `recursive` and 2100 ms with the original (`tests/perf/indirect.py`, test kernel on a busy computer). With a usual kernel, 5000
  changes take 50 ms with `recursive` and 125 ms with the original, and 62500 changes 210 and 550 ms (`--here`).

It does not help when an egress router dies: its routes move one by one.

**Also considered:** the same trick inside each path protocol, with the label it has anyway. It saves
5000 labels, but it is there three times, does not cover plain IGP routes, and a change from LDP to
RSVP still touches all routes.

## 2. Labels

### Leases

`FecMap` stays for BGP, l3vpn and static. LDP, RSVP and SR do not use it: it switches off common
processing of routes in all channels of a protocol (`table/batch.rs:150`), its label is lost when the
IP route is refused, and given labels must be in the range `static`. They take labels directly and
import MPLS routes by `rte_update_later`.

- The bitmap of the domain stays the only truth, so a label has one meaning (RFC 8660 2.2). Only label
  routes written in the configuration of `static` are outside of it, as in the original.
- New labels go round the range: first those never used, then the one which has been free for the
  longest time (RFC 3478 3.3, RFC 4781 6). Where nobody leases, `FecMap` always takes the lowest free
  one, so present configurations get the same labels. Where LDP leases from the range of BGP, labels of
  both go round. Otherwise LDP would get a label which BGP has withdrawn just now.
- A returned label waits in every range which has it. Ranges of users are often inside of `dynamic`,
  without a warning, and LDP uses each label of `dynamic` once in a while.
- A returned label can have a time of rest: 30 s for RSVP and adjacencies. LDP returns a label when all
  neighbors have released it (RFC 5036 A.1.14), or when it ends. It rests for 5 s, as neighbors may hear of the end of a session
  later, or for the largest sum of FT Reconnect Timeout and Recovery Time of neighbors with graceful restart (RFC 3478 3.3).
- Leases belong to a channel and end with its cleanup, when its routes are gone. The cleanup knows no
  rest: who needs one returns the labels in the hook `shutdown`.
- A protocol asks for its ranges again in `reconfigure`. Another `RangeId` than before means that
  labels in use do not fit into the new bounds; then it restarts.

### Ranges

`sr` takes the ranges `srgb` and `srlb` of its domain. When they are not defined, it adds them with the
usual values, 16000-23999 and 15000-15999, which FRR has too. `global block` and `local block` name
others. Overlap of these two with any other range is an error, not a warning, and so is another protocol which takes
labels from them (`conf/blocks.rs`). A changed global block does not restart the protocol: old labels
stay beside the new ones for 30 s, and when a label would get another meaning, no global block is announced for these
30 s, with a message. Configured labels of adjacencies stay. A restart would have to wait as long, without any labels.

Both blocks are reserved as a whole (`mpls_range_reserve`), but only labels with an entry are leased and shown. Nobody gets any other
label of a block by another range, such as `dynamic` after a change of the configuration, as long as `sr` has not given the block
back. Whoever was refused one is asked for its routes again then (`mpls_ask_again`), as after a change of the bounds. Unused labels of a
former block could be given sooner, but a neighbor which has not heard of the new block may compute any of them. As long as somebody else has a label of a new block, or has returned one less than its time of rest ago, `sr` keeps its old block or waits
in the state `start`, and tries again each second. The same holds while the kernel does not accept all labels of it. A block
which begins at another label is another range for the domain, so a new instance of `sr` does not take labels which had another
meaning for the last one. That holds within one daemon: after a restart with `-R`, nobody knows what the labels of the
last daemon were for, so the block should not move at the same time.

The range `dynamic` has 9000 labels. `ldp`, `rsvp` and `indirect` warn when 90 % of their range are
used (`LabelShortage`). Labels which will be free within 10 s do not count, such as those of LDP from before its restart.

### Restart

The kernel does not store what a label is for, so old entries cannot be recognized. We use RFC 3478
3.2: with `-R`, protocol `kernel` reports labels of MPLS routes found in the kernel in its hook `init`,
which runs before any protocol starts, and nobody gets them while `mpls_recovers`, except who
asks for this very label, as SR does.
Meanwhile protocol `kernel` installs new MPLS routes at once (no `gr_wait`) and keeps unknown ones.
This also repairs labelled BGP and l3vpn, which today may announce a label that still leads
elsewhere (RFC 4781 5). A file with labels was rejected: it could be wrong after a crash.

- `mpls_recovers` ends 60 s after the recovery of routes. BGP has waited for it with its own
  announcements, so neighbors use the old labels until then (RFC 4781 5: until End-of-RIB was sent).
  At its end, protocol `kernel` removes unknown routes before anybody can get their labels.
- Who asks for an old label gets its route replaced at once. Only routes with the origin `bird` are old
  ones, not those of other programs.
- When a range has no other labels, the old ones are used again, with a warning. Refused routes would
  not be tried again after the recovery.
- While OSPF recovers, some neighbors are missing. Others still count on the old link states of this router, so a way around such a
  neighbor could lead to routers which send the packets back (RFC 3623 2.1). Therefore OSPF leaves out routes which are not as before
  the restart (`Via::Missing`), and its other routes can be followed from the first one on. So nothing waits for a neighbor which
  does not come back but the paths over it, whose old entries stay. It was wrong to let `ldp` and `sr` wait for the end of the recovery
  instead: they have to know which IGP their routes are from, also behind a pipe, and OSPF may wait for minutes. After a start of the
  computer there are no old entries (`graceful_restart_has_kept`), and OSPF gives up a neighbor after the dead interval.
- `ldp` and `sr` keep the daemon in its recovery until a second after that of the IGP (`PathRecovery`): services look for their paths
  meanwhile, and protocol `kernel` would remove their routes.
- LDP has to tell neighbors how long old labels will be kept (Recovery Time, RFC 3478 3.2). L2 adds
  a function for that: at least 60 s before the end of the recovery, then what is left of them.

### The kernel

| | Usual module | mpls-router-enhanced |
|---|---|---|
| Weights | equal next hops are repeated, at most 16 in sum (accepted by both, measured) | `rtnh_hops` |
| MTU of a label route | not sent | `RTAX_MTU` from `krt_mtu` |

The enhanced module is there when `/sys/module/mpls_router/version` exists. The first route with weights or
an MTU is a test: when the module refuses it, but not the same one for the usual module, there is one warning
and all others are made for the usual module. Weights are divided by numbers with the smallest error, so
1 : 256 becomes 1 : 15, and more than 16 next hops are not repeated.

Settings of the kernel: protocol `kernel` with an MPLS channel looks at `net.mpls.platform_labels` and
at `net.mpls.conf.IF.input` of interfaces used by `ldp`, `rsvp` and `sr`, and says which command is missing.
With `mpls setup on;` it sets them itself, only for these interfaces and for `lo`, and takes back what
it has set. Labels must never be accepted from other interfaces (RFC 8402 8.1). **Choice:** checking is
the default, as BIRD never changes settings of the system.

- The limit of labels is that of ranges in use, or above a label route out of all ranges. It is not the
  highest possible one, as the kernel looks at all numbers below it for each list of routes and each failed link.
- What was set is taken back when the routes are removed: not with `persist` or before a graceful restart, whose
  successor does not know the old values. A successor in the next configuration gets the list of
  changes. A change belongs to the number of the interface, as this may get another name. When the option is switched off, the settings stay, as packets would be lost.
- A label route above the limit, or without a module, is not sent and counts as refused by the kernel. The
  protocol looks at the settings at each scan.
- A label may have a route of another program, which a request to delete or to replace it would hit too, as the kernel
  does not look at the origin. So only a route which the kernel has accepted is deleted, and at the end those which a list shows
  to be ours.

When protocol `kernel` has an MPLS channel and the kernel cannot do MPLS, `ldp`, `sr` and `rsvp` wait in the
state `start` with the message `Kernel has no MPLS`: there is no module, or `platform_labels` is zero, as at the
beginning, and nobody raises it. A router which cannot forward must not announce
labels. `sr` waits for all labels of its blocks, as others compute them without asking us. Without such a protocol
`kernel` there is only a warning, so tests need no MPLS. While `sr` waits, it has no range, so it says which labels it needs
(`mpls_need_labels`): protocol `kernel` has to know that for the limit, and for its command, of which there is just one for all.

- All three ask `mpls_obstacle` with the end of their labels, before they begin and whenever the kernel has changed
  (`PathTables::kernel_changed`). When the limit becomes zero later, they go down, which tells their neighbors at once, and wait.
  The same happens when some of their labels are not accepted any more. `ldp` and `rsvp` take others then. Labels of adjacencies
  are replaced by lower ones without that, as neighbors do not compute them.
- With a low limit, `mpls_label_new` gives the labels below it. Other networks, LSPs, adjacencies and egress routers have none
  then, and the log has the command (`mpls_why_no_label`). They get one when the kernel accepts more.
- With `mpls setup`, protocol `kernel` raises the limit when somebody asks for a range (`mpls_range`, `mpls_range_reserve`,
  `MplsNotice::Range`). It answers at once, so it is known before the first label whether that was refused, and neighbors hear of none
  then. `sr` keeps its old blocks when it cannot have the new ones.
- `ldp` and `rsvp` name the interfaces of their options (`path_use_ifaces`), already while they wait, so the log has all missing
  commands at once. One which has lost its carrier or address is still named, as neighbors keep our labels meanwhile. One which is
  taken out of the options is not.
- `sr` names those with a neighbor in the IGP, and for 30 s after that, as its neighbors may not have heard of the failure.
- With explicit null, Linux takes the label off and looks at the next one as if the packet had come from `lo`, so all three name
  that as well, also when it is there later.
- When protocol `kernel` restarts or gets another name, there is none for a moment. Its last answer counts until the next one
  comes (`mpls_kernel`), so nobody begins, ends or warns because of that. When no other one will come, all hear that.
- When the daemon ends, `ldp` ends before protocol `kernel`, and its wishes with it. Protocol `kernel` ignores that: before a
  graceful restart, interfaces have to accept labels as long as the routes stay.

A stack has at most 16 labels instead of 8: repair, policy and service together need more than 8. The limit is
`MAX_LABEL_STACK` in `bird-lib`.

## 3. LDP

**Mode:** downstream unsolicited, liberal retention, independent control, implicit null at the
egress, one label space. FRR has the same.

**Which networks get labels:** by default all host routes of the IGP table, except those of BGP, and our own
addresses on loopbacks. The filter `export` changes that. Routes of BGP never get labels of LDP, so
`export all` with a full table is harmless. **Choice:** FRR and Cisco label every IGP network, Juniper
just loopbacks. VPNs need the loopbacks only, and 9000 labels are not many. For other
networks we are the end of a path which others may have, and forward by IP from there.

Our own class is always the host address, also when the loopback has a shorter prefix, because OSPF
announces the host.

| Labels of the next hops | Table of paths | MPLS table |
|---|---|---|
| some have one | route with these | swap or pop to these |
| none, and no next hop is an LDP neighbor | none | we are the egress: pop |
| none, but a next hop is a neighbor, or may be one | none | none, packets are dropped (RFC 3031 3.22) |
| one has none of LDP, but a SID | as without it | swap to the SID (RFC 8661 3.1.1) |

A neighbor counts as the next hop only on links where it sends Hellos: it does not switch labels on
others (RFC 5036 2.5.5). There, and while its session is not up, it is a neighbor without a label. When we have just begun to
listen on a link, a next hop without a Hello may be a neighbor as well, whose first one was lost. So it counts as one for the
hold time, at most 15 s: packets of a service without our label could come to another customer. A next hop which was silent for that
time once, and has never sent a Hello, is a router without LDP at once when its link or the protocol comes back (`Acquaintances`).

**Data:** classes have numbers. A neighbor has an array of labels by these numbers and bitmaps of what was
sent, what waits for a release and what has to be sent. Messages are made when the socket can
be written, so a route which changes ten times is sent once and a slow neighbor costs no memory. The
next hops of all routes are in one list, and each of them knows its neighbor. The end of a session
walks through one array. A new next hop needs no message, as all labels are kept.

**Labels of ours** stay with a class while there is a route or a neighbor has them. Networks of ours have
a null label; when their route gets a gateway, they get a real one, and never the other way.

**Loops:** a label with too many hops or our ID in its path vector goes back to the neighbor, which may not
announce it again by itself (RFC 5036 A.1.4). So we request it when it is needed, after 1 s, 2 s and up
to 60 s. The same is done for labels which come when there are 262144 classes already. Only our own routes
make more of them.

**Order:** the entry is in the kernel (`krt_flush`) before the label is sent.

**Return of sessions:** VPN packets are lost while OSPF uses a neighbor without a session, so nothing waits for a timer when an
event says more. A changed route to a neighbor, its Hello while we connect, and a new number of its configuration, which it
has after a restart, begin a new attempt at once. The passive side sends a Hello with a new number at such times. Attempts without an answer last
0.25 s at first and 2 s at most, as TCP repeats its segments later and later. When an interface loses
its address or carrier, its adjacencies remain for 15 s: the end of the session could not be told to the neighbor, and when that
one connects, it would do nothing for minutes. Only the active side ends sessions when the carrier is lost, as its neighbor
may have done the same (ldpd does) and waits for a connection. A neighbor which was restarted without being able to tell us
does not know our session: after a new route to it, and with a new number of its configuration, it gets a KeepAlive. When TCP has
to repeat something four times, we try another connection. If the neighbor answers to that one, but still not to the old one, the
session ends, 5 to 20 s after the first attempt. Otherwise the way is broken in one direction, and the session waits for the IGP:
the labels may be in use on other links. A neighbor which connects itself needs nothing of this, as its new session replaces the old
one.

**Last words:** often, the failure which ends a session also takes the route to the neighbor, which would keep the session then
and refuse another one. So the connection stays open in its direction for up to a minute, until it has heard the end, and
gets it as soon as there is a route.

**Hellos on a link** are heard by all of its routers, so none is sent for an attempt which fails, or many routers without routes to
each other would cause thousands of them in a second. A neighbor which has accepted our connection, but does not answer, gets one
each second: ldpd does not hear them at once after its start, and refuses a stranger after 5 s, which costs 15 s more.

**Strangers:** everybody on a link can invent routers, each of which may cost a connection. So 256 are accepted on a link,
1024 by targeted Hellos and 4096 in all.

**Measured** by `tests/perf/ldp_labels.py --ldpd` with 20000 networks, 2 next hops each, and 20 neighbors which have labels for
all of them. That is the whole daemon with its routes, and ldpd of FRR 10.3 without zebra:

| | CPU | ldpd | Memory | ldpd |
|---|---|---|---|---|
| routes | 0.05 s | 0.53 s | 18 MB | 30 MB |
| all sessions | 0.27 s | 2.3 s | 29 MB | 232 MB |
| one session ends | 0.01 s | 0.06 s | | |
| all next hops change | 0.11 s | 1.2 s | 32 MB | 225 MB |

**Synchronization with the IGP** (RFC 5443) is an option of the interface in OSPF, `ldp sync;`. The cost is
0xffff until LDP is ready. It is off by default, otherwise the first router with LDP would move traffic
away from itself. **Choice:** it is in OSPF, as with other routers, so that the cost is also raised when
LDP does not run at all. LDP reports through `core::linkstate`: the adjacency on this link, its session
and all labels are there. FRR never sends End-of-LIB, so 10 s after the start of the session count as
"all labels". On broadcast links the link is left out of the LSA unless it cuts the network
(RFC 6138 4).

**Ordered control** is an option. Longest match (RFC 5283) requires it, as the failure of a far router would not be
signalled otherwise.

## 4. Link state, SR and RSVP

### The database

`core::linkstate` has one record for each router and area with everything it says, `Rc<LsNode>`, replaced
as a whole. OSPF publishes only while somebody reads. It calls `ls_begin_area` at its start and when a hook
says that readers have changed, and publishes the whole area when that returns true. `ls_put` stores nothing in an
area which has not begun, and areas are dropped with the last reader.

- Readers and wishes name the IGP by the name of the protocol. A changed configuration may replace
  its instance, and the new one has another `ProtoId`. `LsArea` belongs to an instance.
- A changed LSA marks its router. Marked routers are published after the calculation of routes, or
  after 50 ms when no calculation is needed. OSPFv3 publishes nothing before O1.
- A record is made of LSAs only, also that of our own router, so all routers have the same ones. Virtual links are
  not in it, as no packet can be sent through one: `reachable` may be true for a router to which the graph has
  no path. The metric of a stub router is 65535 like in its LSA. For links without addresses of their own, the numbers
  of interfaces come from the router-LSA or the LSA for traffic engineering. An LSA which calls such a link by an
  address which is not in the router-LSA belongs to the next one to the same neighbor.
- Only prefixes with a SID are in the record.
- LSAs for the whole network belong to the record of their router in every area which is not a stub. When it is
  elsewhere, it has a record without links there, reachable when there is a route to it as a boundary router.
- Records say whether the router is reachable, since opaque LSAs of others must not be used
  (RFC 5250 5).
- Neighbors are published too: interface and address to router ID. SR needs it, and OSPFv3 has just
  link-local next hops. One which was fully adjacent and does not know us in its next Hello stays until routes are calculated
  without it: after a restart it is often back before that.
- The other direction are wishes: what `sr` wants to announce, bandwidth from `rsvp`, the state of LDP.
  They are structures, not octets, so both versions of OSPF encode them. A wish of a protocol which starts again at once
  stays for up to a second, until the new instance says something: an LSA which was withdrawn cannot come back for some seconds.

**Also considered:** a new type of tables for link state, from which OSPF imports and exports. Filters and
`show route` would work with it, but it needs a dozen new attributes with own encodings, one more
table and channel in every configuration, and changes of every `match` over network types. BGP-LS can
read the registry when it comes.

### What OSPF does

- New LSA types: traffic engineering (opaque type 1, RFC 3630, inside 0xA00A as in RFC 5329),
  extended prefix and link (types 7 and 8, RFC 7684, OSPFv2 only, inside 0xBFF7 and 0xBFF8).
- One router information LSA, instance 0, area scope, with everything of SR in it. FRR forgets
  a router whose other router information LSA has no block of labels. It begins with the capabilities, also without the
  option `router information` (RFC 7770 2.1).
- Identifiers of opaque LSAs are given to a network or link once and stay with it, until an hour after its last LSA.
  Links between the same routers without addresses of their own have the order of the router-LSA, as nothing else
  tells others which one is meant. After a graceful restart, identifiers are given anew.
- Border routers pass SIDs on together with their summaries (RFC 8665 7.2).
- LSAs without influence on routes do not start the calculation of routes (`affects_routes` in `lsa.rs`). Otherwise each change of
  bandwidth would cause a full one.
- Metric, groups and SRLG of links are options in OSPF, bandwidth in RSVP, which has the reservations. Changes of the free
  bandwidth by less than a tenth are announced after 30 s, others at once (RFC 3630 3).
- `prefix sid` for a network which the router does not announce in an area is ignored there. Area border routers
  announce those of other areas from S2 on.

There is no option `segment routing` in OSPF: it announces what the protocol `sr` with `igp ospf1;` asks
for. `traffic engineering;` switches on LSAs about links, also without RSVP.

### Library bird-te

`crates/proto/te` is a library like `bird-vpn`. It has the graph, trees of shortest paths in both directions,
paths with constraints (CSPF), lists of segments for a path and repair paths. No sockets and no
timers.

- Ties are always broken in the same way, so tests repeat: fewer hops, then at each router from the end
  the lower router ID and the lower address of the router before. Nothing depends on the order of LSAs.
- A link is used when both routers are reachable and the other one has any link back (RFC 2328 16.1).
  Which two directions belong together is found by addresses and matters when a link has to be avoided.
- A metric of zero counts as one, otherwise equal paths could go round in circles. A link without a metric for
  traffic engineering has that of the IGP, one without a delay cannot be used for paths by delay.
- Reservations, also those of zero, are possible only on links which are announced for traffic engineering, as
  routers which do not know it are missing pieces of its topology (RFC 3630 4). Lists of segments use all links.
- An address means a reachable router if there is one: after a new router ID the old records stay for an hour.
- A path must not depend on numbers of nodes for longer than the graph stays the same: RSVP keeps
  addresses, SR segments.

Commands of a library belong to no class. They are in `LIBRARIES` (`crates/bird/src/libraries.rs`).

Measured by `cargo test --release -p bird-te bench -- --ignored --nocapture` on a Core i7-11800H which did other
work, too, so times vary by a factor of two or three:

| | 500 routers, 2000 links | 5000 routers, 20000 links |
|---|---|---|
| one tree, reverse tree | 0.06 to 0.09 ms, 0.06 to 0.1 ms | 0.7 to 2 ms, 1 to 3 ms |
| path with constraints, reason why there is none | 0.05 to 0.07 ms, 0.05 to 0.08 ms | 0.5 to 2 ms, 0.6 to 3 ms |
| path with a limit of hops: 5, or 255 where more hops are always cheaper | 0.08 ms, 11 ms | 0.7 ms, 180 ms |
| another bandwidth of one link, a failed link | below 1 us, 3 to 6 us | below 1 us, 3 to 6 us |
| new graph from the database | 0.6 to 1.5 ms | 10 to 30 ms |
| memory: records, graph of each reader | 1.3 MB, 1.5 MB | 8 MB, 8 MB |

### SR-MPLS

A protocol of its own, `sr`, beside LDP and not a part of OSPF. **Choice:** inside of OSPF it would be
written for both versions, make each OSPF route larger or slower, and change the crate which gets most
repairs from `main`. The price is one more pass through a table for each network with a SID.

For a network P with the index I and the next hop router N (RFC 8665 5, RFC 8660 2.10.1):

1. N has announced P itself: without the flag NP nothing is pushed; with NP and E, explicit null.
2. The SID is from a mapping server and P belongs to N: nothing is pushed.
3. N has no valid block, not the algorithm, or I is outside of its block: in the MPLS table the label
   which LDP has for this next hop, otherwise the next hop is left out. It is in the path of LDP, so both protocols need the
   same table of paths: `sr` hears about paths with the source `RTS_LDP` there, whether they are the best ones or not. It
   does not listen to this table when there is no `ldp`.
4. Otherwise the label I of the block of N.

Conflicts of SIDs are decided by one function over all candidates in the order of RFC 8660 2.5.1, so
the order of arrival does not matter. The loser stays plain IP. `show sr conflicts` lists them.

- The RFCs do not say what happens when routers announce different SIDs for one prefix. The lowest router ID wins, as
  this is the same for all routers. The nearest router would not be: the next router would drop our label.
- P belongs to N in rule 2 when the route of the IGP says so: OSPF gives each route the attribute `ospf_router_id`.
  Records have only prefixes with SIDs, and a router ID need not be an address of its router.
- SIDs for algorithms which we do not have take part in conflicts, since they do so at our neighbors. SIDs without a
  route do, too.
- Our own SIDs count and are announced when their networks are on this router, as only then there is an entry.
- Each adjacency has one SID. It is dynamic, or configured from the local block. The label of an interface with
  several neighbors goes to one of them by RFC 8660 2.5.1.
- A SID outside of our block, a contradiction or a lost index are in the log once for all networks which
  changed together. Those of our own which OSPF does not announce follow 15 s after a change of the configuration.
- The first announcement comes when all routes and records which exist are known, otherwise neighbors send labels without an entry.
  After a graceful restart of the daemon, the previous announcement is repeated already in the hook `start`, since the kernel still
  has its entries. All configured SIDs stay in it until the end, as OSPF tells which networks are ours only when it has
  recovered.
- Labels are accepted from interfaces with neighbors in the IGP, and for 30 s after the last one was lost.

Measured by `cargo run --release -p bird-proto-sr --example sr_load` with 5000 routers, 20000 SIDs and 4 equal next hops, on
the same computer as above:

| | Time | Changed entries and paths |
|---|---|---|
| first calculation | 13 to 26 ms | 40000 |
| one next hop of a quarter of the networks is lost, comes back | 1 to 3 ms | 10000 |
| another block of this neighbor | 1 to 2 ms | 10000 |
| another SID of a router | 1 to 14 us | 3 |
| another attribute of a router | 1 to 3 us | 0 |
| 65536 SIDs with one index from an evil router | 35 to 65 ms | 0 |

They take 11 MB besides the records of the database, which are 550 octets for each SID.

Measured by `tests/perf/sr_area.py --ospfd` with the same numbers of routers, SIDs and next hops. That is the whole daemon with
its database of 30000 LSAs, routes and both tables, OSPF of it alone, and ospfd of FRR 10.3 without zebra:

| | CPU | OSPF alone | ospfd | Memory | OSPF alone | ospfd |
|---|---|---|---|---|---|---|
| the area is learned | 0.5 s | 0.2 s | 1.7 s | 49 MB | 20 MB | 94 MB |
| one next hop of all routes is lost | 0.12 s | 0.02 s | 0.36 s | | | |
| another block of a neighbor | 0.07 s | | 0.13 s | | | |
| another SID of a router | below 0.01 s | | 0.01 s | | | |
| our own block moves | 0.09 s, then 0.04 s | | 0.19 s | 57 MB | | 101 MB |

### SR policies

A part of `sr`. Candidate paths come from the configuration, later from BGP (SAFI 73). The best valid one
goes to the registry of colors, and with a binding SID to the MPLS table. `in table;` also puts it into
the table of paths, for those who want no colors. An invalid policy means the usual way, or a drop
with the option `drop when invalid`. `show sr policy` says why a path is not used (RFC 9256 7).

### RSVP-TE

- State is kept by session, sender **and previous hop** from the beginning, as merge points of fast
  reroute need it (RFC 4090 7).
- One timer for each neighbor with an ordered queue, not one for each LSP.
- One raw socket for each interface, which receives and sends. Path messages carry the address of the ingress as their
  source and the router alert option, and go to a next hop which we choose, so we write the IP header ourselves. With one
  socket for all of them, neighbors which do not answer the kernel fill it and stop the messages for others (measured), and
  messages of customers for routers behind us would not be forwarded.
- The route is in the kernel before Resv is sent. Then a change over to a new path loses nothing.
- A router on the path follows a changed IGP route after 2 s, but keeps the old way until the new one has a label, and
  returns to it when that fails. When the next router fails, it does not search for another way: the ingress does.
- Bandwidth is accounting only, nothing polices traffic. The document for users says so at the option.
- Messages are accepted only on configured interfaces, and there is a limit of LSPs.
- At the start and with each new interface it checks `net.ipv4.ip_forward=1` and that `rp_filter` is not strict, as Path
  messages disappear silently otherwise. The kernel also needs a route to the egress. This cannot be seen in
  time, so the ingress says `No answer`.
- A hop of an explicit route may be any address of the next router, which only the IGP could tell. A strict hop which is on
  no link of ours goes to the next router on the way there, and that one refuses it when it is not meant.
- When the first path of a tunnel fails, the next one is tried at once and the first one after a second. A tunnel whose next
  router was lost is tried as soon as that router, or the link to it, is back.
- A tunnel without a path is also tried 2 s after a change of the route to its end, wherever its last failure was: other
  routers see the same change. Among equal ways, each attempt takes the one behind that which has failed, as a router without
  RSVP may stand on one of them. A path without an answer gets 20 s, but 5 s when nothing carries the traffic and there is a next
  path. Only failures after short lives make the pause between attempts longer, not those before the first life, when the IGP
  was not ready.
- The first message to a neighbor is a Hello. A router which has begun a new life would lose the LSPs which it has told before
  its new number.
- A number in Hellos belongs to common states. With the first one, the number of the neighbor is found out anew: two
  routers which have lost each other and ask at the same moment would otherwise lose each other again and again (found by
  random networks, once in 1000).
- A neighbor is silent only when this router has asked it in time. Otherwise a daemon which stood still for a while, with
  its messages waiting, would end LSPs which work.
- A neighbor which is lost gets no LSPs until it answers again. What Hellos or BFD have said counts only as long as they are in
  use: another router may be in its place, which has neither.
- A router which starts again gives the same labels to other LSPs. A neighbor which has never got a Hello of it does not
  know that and uses the old ones until they expire, so packets may come to a wrong router meanwhile. This needs lost messages
  just before. Random first labels would help, but labels which are easy to read are worth more.
- One instance has all interfaces, as LSPs go from any of them to any other one. A second one is refused.

## 5. Fast reroute

Linux has no backup next hop, and label routes refuse next hop objects. So a backup is computed before
the failure and kept by its protocol. When a neighbor is lost, the protocol replaces its label routes
and paths by `rte_update_later`; requests go to the kernel together at the end of the iteration.

- `core::adjacency` is the one place which knows whether a neighbor can be used. It watches the
  interface and a BFD session, which OSPF and others share. It tells its watchers before other hooks run.
- With `gateway indirect`, services follow by one label route for each egress router. Without it, or
  with paths in the main table, each route is replaced.

**Also considered:** backups as an attribute of routes and switching by protocol `kernel`, or prepared
requests. Both save a pass through the tables, which costs less than the request itself. But tables would
not show what the kernel does, scans would have to know about it, and `kernel.rs` would change most of
all. If measurements show that the budget is missed, this is the next step.

| Step | Goal |
|---|---|
| loss of carrier, or BFD 3 x 10 ms | 1 ms, 30 ms |
| 5000 labels of egress routers | 10 ms |
| 20000 transit labels | 50 ms |

A scan of a kernel table with a million routes is one long hook today (`kernel.rs:510`). It must be divided
or interrupted by failures; otherwise it is the largest delay.

| Backup | Computed by |
|---|---|
| SR-MPLS: TI-LFA (RFC 9855) | `sr` with bird-te, in slices after all main routes |
| LDP: a neighbor without a loop, whose label we have already | `ldp` with bird-te |
| RSVP: bypass tunnel (RFC 4090 3.2) | `rsvp`; configured first, automatic later |

Plain IP routes which are not in a table of paths have no backup, unless they use `gateway indirect`.

## 6. SRv6

- `srv6` owns locators and local SIDs, which are ordinary IPv6 routes with the attribute `seg6_local`. Other
  protocols ask `core::srv6` for a SID, as for labels.
- A route into SRv6 has the attribute `seg6` with the list of SIDs and the next hop `sr0`, a dummy interface.
  The kernel routes the outer packet by itself. So a change in the core of the network
  touches no service route, and no `indirect` is needed (measured for IPv4 and IPv6 in a VRF with
  End.DT46). **Choice:** lists in `Nexthop` would allow a list for each next hop, but cost 8 octets for
  everybody. This is decided again when policies with several weighted lists over SRv6 are written.
- The device is created by the administrator. The protocol says the command when it is missing.
- Offered, as Linux does it: End, End with PSP, End.X, End.DT4, DT6 and DT46, End.DX4 and DX6,
  End.B6.Encaps, later NEXT-CSID. Everything else is an error with a clear text.
- Services (RFC 9252): `srv6 locator main;` in `l3vpn` takes a SID for the VRF instead of a label. BGP sends and
  receives it in the attribute Prefix-SID, with a part of it in the label field. A received route is
  resolved by the address of its SID with a zero function, one entry for each router.
- A VPN route with a service SID is not an MPLS route: the label field has bits of the SID. BGP gives it
  neither the labels nor one of ours, and `l3vpn` and `evpn` refuse it, until they can use the SID. It is
  reflected as it was received. A route without a valid SID is treated as withdrawn: RFC 9252 7 says that it must
  not be selected, which is the same for others.
- The function begins at the highest bit of the label field (RFC 9252 3.2.1 with erratum 7652).
- Whether a channel accepts and sends the attribute is its option `prefix sid`, on for interior neighbors and
  those in the confederation. Without the attribute, VPN routes with a SID are not sent either. With another
  next hop they need a SID of ours, so they are refused then.
- Plain IPv4 and IPv6 routes with a SID (RFC 9252 5.3, 5.4) are used without it until V1.

## 7. Interfaces

New files in the core. Signatures may change in details; who changes them changes this document.

```rust
// crates/lib: the only limit of label stacks
pub const MAX_LABEL_STACK: usize = 16;

// crates/core/src/proto.rs and attrs.rs. Numbers from 64 leave room for the original;
// attribute codes have the class in 7 bits.
// ProtoClassId and Rts: Ldp = 64, Rsvp = 65, Sr = 66, Srv6 = 67, Indirect = 68
// Attributes of the core: EA_SEG6 = 64, EA_SEG6_LOCAL = 65
impl Rts { pub fn is_path(self) -> bool }                 // Ldp, Rsvp, Sr
impl ProtoClassId { pub fn makes_paths(self) -> bool }    // the same

// Hooks of `trait Proto`, with empty defaults
fn label_describe(&self, core: &Core, label: u32) -> Option<String> { None }
/// One line for `show mpls path`: what this protocol knows about the address.
fn path_describe(&self, core: &Core, a: IpAddr) -> Option<String> { None }
```

```rust
// crates/core/src/mpls/lease.rs
impl Core {
    /// Range of the domain of an MPLS channel, that of the channel without a name. It stays
    /// until the cleanup of the channel, which has to be started (not `Down`).
    pub fn mpls_range(&mut self, ch: ChannelId, name: Option<&str>) -> Option<RangeId>;
    /// The free label which was not used for the longest time. When the range of the channel is
    /// full and gets other bounds later, `reload_routes` is called for the channel. Never one which the kernel
    /// does not accept.
    pub fn mpls_label_new(&mut self, ch: ChannelId, range: RangeId) -> Option<u32>;
    /// The given label, also when it rests or was found in the kernel after a restart.
    pub fn mpls_label_take(&mut self, ch: ChannelId, range: RangeId, label: u32) -> Result<(), LabelTaken>;
    /// Why there is none, for the log: the range is full, or the kernel accepts no more.
    pub fn mpls_why_no_label(&self, ch: ChannelId, range: RangeId, consequence: &str) -> String;
    /// Return a label. Nobody gets it before the time of rest has passed. Its route has to be
    /// withdrawn before that.
    pub fn mpls_label_free(&mut self, ch: ChannelId, label: u32, rest: Btime);
    /// A whole range for this channel alone, whose labels it gets by `mpls_label_take`. An error while others have some
    /// of them or have returned them just now. `mpls_range_return` ends that when the last label is returned.
    pub fn mpls_range_reserve(&mut self, ch: ChannelId, name: &str) -> Result<RangeId, RangeTaken>;
    pub fn mpls_range_return(&mut self, ch: ChannelId, range: RangeId) -> bool;
    pub fn mpls_has_label(&self, ch: ChannelId, label: u32) -> bool;
    /// Behind the highest label of the channel.
    pub fn mpls_labels_end(&self, ch: ChannelId) -> u32;
    /// Labels which nobody can get now, with those which rest, and the size of the range.
    pub fn mpls_range_usage(&self, ch: ChannelId, range: RangeId) -> Option<(u32, u32)>;
    /// Labels of the previous daemon are still in the kernel and neighbors use them.
    pub fn mpls_recovers(&self) -> bool;
    /// For protocol `kernel`: the previous daemon has left a route for this label.
    pub fn mpls_label_found(&mut self, label: u32);
}
/// Nobody has a label which is reserved or out of the range.
pub struct LabelTaken { pub by: Option<ProtoId> }
/// Without a label, somebody else has reserved the range.
pub struct RangeTaken { pub label: Option<u32>, pub by: Option<ProtoId> }
// The domain is `channels[ch].mpls`, and `mpls_domains[domain].range(id)` has `lo`, `hi` (behind the
// last label) and `label_count`.
```

```rust
// crates/core/src/hostcache.rs
/// Where an address is looked for.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default)]
pub struct Via {
    pub tables: SmallVec<[TableId; 2]>, pub indirect: bool,
    pub colors: SmallVec<[Color; 1]>,                                       // later, by P1
}
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Color { pub value: u32, pub co: u8 }
/// The same for next hops of both families: `of(address)`, and all `tables()`, which a protocol has to lock.
pub struct Vias { pub ip4: Via, pub ip6: Via }
impl Core {
    /// `None` when there is no table.
    pub fn rt_get_hostentry_via(&mut self, via: &Via, a: IpAddr, ll: IpAddr, dep: TableId) -> Option<Rc<HostEntry>>;
    /// The same way for routes of another table.
    pub fn rt_copy_hostentry(&mut self, he: &HostEntry, dep: TableId) -> Rc<HostEntry>;
}
impl HostEntry {
    /// The first entry of the chain which has a way, or the last one.
    pub fn resolved(&self) -> &HostEntry;
    pub fn chain(&self) -> impl Iterator<Item = &HostEntry>;
    pub fn via(&self) -> Via;
}

// crates/core/src/conf/igp.rs: the option `igp table`
pub struct IgpTables { pub ip4: Vec<Rc<TableConfig>>, pub ip6: Vec<Rc<TableConfig>> }
impl IgpTables {
    pub fn parse(&mut self, p: &mut Parser<'_>, mismatch: &str) -> CfResult;
    pub fn vias(&self, indirect: bool) -> Vias;
}
impl Parser<'_> {
    /// Warn when a protocol makes paths and none of these tables has them.
    pub fn channel_needs_paths(&mut self, channel: String, tables: &IgpTables);
}
/// The option `igp`: a protocol with link states, by default the only one in the same VRF. `find` is for the end of the
/// configuration, `get` for the running protocol. OSPFv2 fills in `ProtoConfig::ls_areas`.
pub struct IgpName { .. }

// crates/core/src/conf/parser.rs and blocks.rs
impl Parser<'_> {
    /// Checks which need protocols defined later. Their messages are about the present place.
    pub fn check_at_end(&mut self, check: impl FnOnce(&mut Parser<'_>) -> CfResult + 'static);
    /// A range of a domain which is there without a definition.
    pub fn usual_mpls_range(&self, d: &MplsDomainConfig, name: &str, start: u32, length: u32) -> Rc<MplsRangeConfig>;
    /// An error when another range overlaps with it or another protocol takes labels from it.
    pub fn check_own_mpls_range(&self, user: &ProtoConfig, own: &MplsRangeConfig) -> CfResult;
}

// crates/core/src/paths.rs: common to ldp, rsvp and sr
/// Channel of a path protocol: `table`, `igp table`, `import`, `export`, `preference`. Makes two
/// channels of the mode `Any`: `ipv4`, which imports paths, and `ipv4-igp`, which follows the IGP. Without the
/// option `export`, the filter of the latter is `FilterRef::Undef`, and `preexport` of the protocol decides.
pub fn path_channel(p: &mut Parser<'_>, cf: &mut ProtoConfig, ty: NetType) -> CfResult<bool>;
/// First in the hook `postconfig`: both channels are there, and no VRF. `false` for a template.
pub fn path_postconfig(p: &mut Parser<'_>, cf: &ProtoConfig) -> CfResult<bool>;
pub fn path_address(p: &mut Parser<'_>, what: &str) -> CfResult<Ip4>;       // of one router
/// Refuse paths, routes with labels, with a recursive next hop, and routes of BGP.
pub fn path_preexport(r: &Rte) -> PreExport;
pub struct PathChannels { pub paths: ChannelId, pub igp: ChannelId }
// For the hook `is_unwanted` of a protocol whose partner has labels: PathChannels::is_unwanted
impl Core {
    /// Labels of the partner, `sr` for `ldp` and the other way round, for next hops without one of our own
    pub fn path_follow_labels(&mut self, channels: PathChannels, partner: ProtoClassId) -> bool;
    pub fn path_label_of(&self, channels: PathChannels, partner: Rts, n: &NetAddr, to: &RouteHop) -> Option<u32>;
    /// In the hook `init`, done by `PathTables::new`, and in `reconfigure`, also for the MPLS channel.
    pub fn path_channels_add(&mut self, pid: ProtoId, cf: &ProtoConfig, ty: NetType) -> Option<PathChannels>;
    pub fn path_channels_configure(&mut self, inst: &mut dyn Proto, c: PathChannels, cf: &ProtoConfig, ty: NetType) -> bool;
    /// The best route of the network among those exported to the channel.
    pub fn rt_best_exported(&self, ch: ChannelId, n: &NetAddr) -> Option<&Rte>;
    /// The same for the longest network which contains this one and has such a route.
    pub fn rt_way_exported(&self, ch: ChannelId, to: &NetAddr) -> Option<(&NetAddr, &Rte)>;
    /// The first one with what is on this router: `Way::Local` or `Way::Via(route)`.
    pub fn path_way(&self, igp: ChannelId, own: &OwnAddresses, n: &NetAddr) -> Option<Way<'_>>;
    /// Why there is none, for commands: no route, only those of others, or our own filter.
    pub fn rt_why_not_exported(&self, ch: ChannelId, n: &NetAddr) -> String;
    pub fn rt_why_no_way(&self, ch: ChannelId, to: &NetAddr, igp: Option<&str>) -> String;   // for the longest one
    // Not written yet: P1
    /// The active path of a policy; dependent routes are updated.
    pub fn policy_path_set(&mut self, pid: ProtoId, color: u32, endpoint: IpAddr, path: Option<Rc<Rta>>);
}

// crates/core/src/paths/hop.rs: next hops as state machines know them, which are the same types for ldp and sr
pub struct RouteHop { pub gateway: IpAddr, pub iface: u32, pub weight: u8, pub onlink: bool }
pub struct PathHop { pub to: RouteHop, pub label: Option<u32> }             // without a label, ours is removed
pub enum PathEntry { Local, Forward(Vec<PathHop>) }                         // for packets with a label of ours

// crates/core/src/paths/gateways.rs and numbers.rs: for state machines. The next hops of all routes are in one list, and who is
// behind each of them is found once. Objects by numbers and by keys, and numbers of those which have to be looked at
pub struct Gateways<W> { .. }                                               // hop, leave, drop_unused, get, route_hop, resolve
pub struct Slab<T> { .. }  pub struct KeyIndex { .. }  pub struct WorkList { .. }

// crates/core/src/paths/recovery.rs: the end of the recovery after a start with -R
pub struct PathRecovery { .. }                                              // begin, proceed, next_time, is_over

// crates/core/src/paths/tables.rs: tables and labels while the protocol is up
pub struct PathTables { pub channels: PathChannels, pub mpls: ChannelId, .. }
// new (makes the channels), begin, reconfigure, new_label, why_no_label, free_label, label_usage, check_labels
impl PathTables {
    /// While the protocol is up. It goes down when the kernel does not accept all labels below `end` any more, usually `labels_end`.
    pub fn kernel_changed(&self, core: &mut Core, end: u32) -> bool;
    pub fn forward(&self, core: &Core, hops: impl IntoIterator<Item = PathHop>) -> Option<Rta>;
    pub fn local(&self, core: &Core) -> Option<Rta>;                        // packets whose path ends here
    pub fn entry(&self, core: &Core, entry: PathEntry) -> Option<Rta>;      // one of both
    pub fn put_path(&mut self, core: &mut Core, net: NetAddr, attrs: Option<Rta>);
    pub fn put_entry(&mut self, core: &mut Core, label: u32, attrs: Option<Rta>);
    /// Everything is in the kernel. Before neighbors hear about labels
    pub fn finish(&mut self, core: &mut Core);
}
/// Metric of the IGP and our label for a path, in its attributes.
pub fn path_attributes(a: Rta, metric: u32, label: Option<u32>) -> Rta;
// crates/core/src/paths/own.rs: addresses of this router outside of VRFs, and those of its loopbacks;
// `has_stable_address`, `path_loopback`, `path_use_ifaces` (who may send us labels), `path_links` (interfaces for such
// protocols), `path_obstacle` (why ldp and rsvp wait), `is_in_vrf`. crates/core/src/paths/show.rs: `label_text`, `time_since`
pub struct OwnAddresses { pub all: BTreeSet<Ip4>, pub loopback: BTreeSet<Ip4> }

// crates/core/src/egress.rs: labels of `gateway indirect`
impl Core {
    // Protocol `indirect`. `false` while another one is not finished. Repeated when the range or the MTU changes.
    pub fn egress_open(&mut self, pid: ProtoId, ch: ChannelId, range: RangeId, mtu: u32) -> bool;
    /// Routes get their usual next hops, and labels stay.
    pub fn egress_suspend(&mut self, pid: ProtoId);
    /// In the hook `shutdown`. The channel is flushed when nobody uses its label routes any more.
    pub fn egress_close(&mut self, pid: ProtoId);
    pub fn egress_announce(&mut self, pid: ProtoId);
    /// Every few seconds: unused labels, label routes which are missing in the kernel, new attempts.
    pub fn egress_tend(&mut self, pid: ProtoId);
    pub fn egress_routers(&self) -> Vec<EgressView>;
    // Protocol `kernel`
    pub fn egress_is_used(&self) -> bool;
    pub fn egress_leads_to(&self, nh: &Nexthop) -> bool;
    pub fn egress_mtu(&self) -> Option<u32>;
}

// crates/core/src/krt/objects.rs: next hop objects on `lo`
impl Core {
    pub fn krt_try_objects(&mut self) -> Result<(), NlError>;
    /// The object for next hops with labels, requested when there is none.
    pub fn krt_object(&mut self, family: Family, hops: &[RouteNexthop]) -> Option<u32>;
    pub fn krt_find_object(&self, family: Family, hops: &[RouteNexthop]) -> Option<u32>;
    // Protocol `kernel` tells which tables it looks after, and what their scans have seen.
    pub fn krt_objects_join(&mut self, table: KernelTable);
    pub fn krt_objects_leave(&mut self, table: KernelTable, has_removed_routes: bool);
    pub fn krt_objects_scan(&mut self, table: KernelTable);
    pub fn krt_object_seen(&mut self, id: u32, is_ours: bool);
    pub fn krt_objects_scanned(&mut self, table: KernelTable);
}
```

```rust
// crates/core/src/mpls/setup.rs: filled by protocol `kernel`
/// `limit` is the first label which is too large, or would be so after `mpls setup` has done what it can. Wait while
/// it is zero. `loopback` says that labels are accepted from `lo`, `is_ready` that label routes are installed at once.
pub struct MplsKernel { pub present: bool, pub limit: u32, pub weights: bool, pub mtu: bool, pub loopback: bool, pub is_ready: bool }
impl Core {
    /// `None` when no protocol `kernel` has an MPLS channel. Known before any protocol starts. The last answer while it restarts.
    pub fn mpls_kernel(&self) -> Option<MplsKernel>;
    /// Why labels below `end` must not be announced now, for the status of a protocol. None when nobody tells the kernel.
    pub fn mpls_obstacle(&self, end: u32) -> Option<String>;
    /// The protocol cannot begin without all labels below `end`. Protocol `kernel` raises the limit, or has a command for that.
    pub fn mpls_need_labels(&mut self, pid: ProtoId, end: u32);
    /// The hook is called when that has changed, until the protocol goes down.
    pub fn mpls_watch_kernel(&mut self, pid: ProtoId, hook: Hook);
    /// A protocol needs labels to be accepted on an interface, or does not need it any more. Its wishes end
    /// with the protocol. When the interface is deleted, one stays for another interface of the same name.
    pub fn mpls_use_iface(&mut self, pid: ProtoId, i: &Rc<Iface>, on: bool);
    pub fn mpls_used_ifaces(&self) -> impl Iterator<Item = (&Rc<Iface>, &[ProtoId])>;
}

// Not written yet: A1. crates/core/src/adjacency.rs
pub type AdjHook = Rc<dyn Fn(&mut Core, &Rc<Iface>, IpAddr, bool)>;
impl Core {
    pub fn adj_watch(&mut self, pid: ProtoId, i: &Rc<Iface>, gw: IpAddr, bfd: Option<&BfdOptions>, hook: AdjHook) -> AdjId;
    pub fn adj_unwatch(&mut self, id: AdjId);
    pub fn adj_is_usable(&self, i: &Rc<Iface>, gw: IpAddr) -> bool;
}

// SkFlags::{ROUTER_ALERT = 0x2000, HDRINCL = 0x4000} in bird-sys. With the latter, `sk_send_to` takes a packet with its own IP
// header and the next hop as the address. The socket has an interface.

// crates/sys/src/sysctl.rs
/// Why sockets do not get packets with router alert for others from this interface: reason and command.
pub fn router_alert_obstacles(iface: &str) -> Vec<(&'static str, String)>;
```

```rust
// crates/core/src/linkstate.rs
pub struct LsArea { pub proto: ProtoId, pub area: u32 }
pub enum LsKey { Router(u32), Network { dr: u32, id: u32 } }
/// Addresses which are not known are `IpAddr::NONE`, numbers of interfaces 0.
pub struct LsNode {
    pub key: LsKey, pub reachable: bool, pub te_addr: IpAddr,
    pub links: Vec<LsLink>, pub prefixes: Vec<LsPrefix>, pub sr: Option<Box<SrCaps>>,
}
pub struct LsLink {
    pub to: LsKey, pub local: IpAddr, pub remote: IpAddr, pub local_id: u32, pub remote_id: u32,
    pub metric: u32, pub te: Option<Box<TeAttrs>>, pub sids: SmallVec<[AdjSid; 1]>,
    pub max_depth: Option<u8>,                                              // before that of `SrCaps` (RFC 8476 4)
}
pub struct TeAttrs {
    pub metric: Option<u32>, pub groups: Groups, pub srlg: Vec<u32>, pub bandwidth: Bandwidth, pub delay: Option<u32>,
}
/// Bandwidth is in octets per second, as in LSAs.
pub struct Bandwidth { pub maximum: f32, pub reservable: f32, pub unreserved: [f32; 8] }
/// Sets with `from_words` and `words` (RFC 7308), `insert`, `intersects`, `contains`, `iter`.
pub struct Groups(..);
pub struct SrCaps {
    pub algorithms: SmallVec<[u8; 4]>, pub global: LabelBlocks, pub local: LabelBlocks,
    pub max_depth: Option<u8>, pub server_preference: Option<u8>,
}
/// `new` returns no blocks when any of them breaks RFC 8660 2.3, `label` follows 2.4.
pub struct LabelBlocks(..);
pub struct LabelBlock { pub start: u32, pub length: u32 }
pub struct LsPrefix { pub net: NetAddr, pub flags: PrefixFlags, pub sids: SmallVec<[PrefixSid; 1]> }
/// ATTACHED, NODE, ANYCAST, ENTROPY, INTER_AREA; MAPPED: from a mapping server.
pub struct PrefixFlags(u8);
pub struct PrefixSid { pub algorithm: u8, pub flags: SidFlags, pub sid: SidValue, pub count: u32 }
pub enum SidValue { Index(u32), Label(u32) }
pub struct AdjSid { pub neighbor: u32, pub flags: SidFlags, pub weight: u8, pub label: u32 }
/// NO_PHP, EXPLICIT_NULL of prefixes; PROTECTED, GROUP, PERSISTENT of links.
pub struct SidFlags(u8);
/// What `sr` wants the IGP to announce about this router.
pub struct SrWish {
    pub caps: SrCaps, pub prefixes: Vec<LsPrefix>,
    pub adjacencies: Vec<(Rc<Iface>, IpAddr, AdjSid)>, pub mappings: Vec<LsPrefix>,
}
pub struct IfaceState { pub ldp_ready: bool, pub bandwidth: Option<Bandwidth> }
/// Records which have changed or are gone.
pub struct LsChanges { pub area: LsArea, pub nodes: Vec<LsKey>, pub neighbors: bool }

impl Core {
    // The IGP
    pub fn ls_is_wanted(&self, igp: ProtoId) -> bool;
    /// Called when an answer of `ls_is_wanted`, `ls_wish` or `ls_iface` may have changed.
    pub fn ls_watch_wishes(&mut self, igp: ProtoId, hook: Hook);
    /// True when the whole area has to be published now.
    pub fn ls_begin_area(&mut self, a: LsArea) -> bool;
    pub fn ls_put(&mut self, a: LsArea, key: LsKey, node: Option<Rc<LsNode>>);
    pub fn ls_put_neighbor(&mut self, a: LsArea, i: &Rc<Iface>, addr: IpAddr, router: Option<u32>);
    /// Tell readers what has changed since the last call.
    pub fn ls_done(&mut self, a: LsArea);
    pub fn ls_remove_area(&mut self, a: LsArea);
    pub fn ls_wish(&self, igp: ProtoId) -> Option<&Rc<SrWish>>;
    pub fn ls_iface(&self, i: &Rc<Iface>) -> IfaceState;
    // Readers. Everything of a protocol is withdrawn when it goes down.
    pub fn ls_subscribe(&mut self, pid: ProtoId, igp: &Rc<str>, hook: Rc<dyn Fn(&mut Core, &LsChanges)>);
    pub fn ls_area(&self, a: LsArea) -> Option<&LsTopology>;                  // node(key), nodes(), neighbors()
    pub fn ls_areas(&self) -> impl Iterator<Item = (LsArea, &LsTopology)>;
    pub fn ls_areas_of(&self, igp: &str) -> impl Iterator<Item = (LsArea, &LsTopology)>;
    pub fn ls_neighbor(&self, igp: &str, i: &Rc<Iface>, addr: IpAddr) -> Option<u32>;
    pub fn ls_set_wish(&mut self, pid: ProtoId, igp: &Rc<str>, w: Option<Rc<SrWish>>);
    pub fn ls_set_iface(&mut self, pid: ProtoId, i: &Rc<Iface>, s: IfaceState);
}
```

```rust
// crates/proto/te (bird-te)
impl Graph {
    pub fn new(t: &LsTopology) -> Graph;
    /// `area` is the result of `ls_area`. Returns `Nothing`, `Values` or `Topology`.
    pub fn update(&mut self, area: Option<&LsTopology>, changes: &LsChanges) -> Effect;
    /// Numbers of nodes and links are valid until an update returns `Topology`.
    pub fn find(&self, key: LsKey) -> Option<NodeIx>;
    pub fn find_router(&self, a: IpAddr) -> Option<NodeIx>;
    pub fn record(&self, n: NodeIx) -> Option<&Rc<LsNode>>;                       // also key, link, end, twin, links
    pub fn tree(&self, root: NodeIx, m: Metric, without: &Avoid) -> Tree;         // all equal paths
    pub fn reverse_tree(&self, root: NodeIx, m: Metric, without: &Avoid) -> Tree;
    pub fn path(&self, d: &Demand<'_>) -> Result<Path, NoPath>;
    /// Routers with incoming addresses, for an explicit route.
    pub fn hops(&self, p: &Path) -> impl Iterator<Item = Hop>;
    /// Shortest list of SIDs which makes packets follow the path.
    pub fn segments(&self, p: &Path, max: usize) -> Option<Vec<Segment>>;
    pub fn node_sid(&self, n: NodeIx) -> Option<(IpAddr, u32)>;                   // address and index
    pub fn adjacency_sid(&self, l: LinkIx, to: NodeIx) -> Option<&AdjSid>;
    /// Repair paths to all routers for the loss of a link, or of the router behind it (A2).
    pub fn repairs(&self, own: &Tree, broken: Broken) -> Vec<Option<Repair>>;
}
pub enum Metric { Igp, Te, Delay }
/// Links in both directions, nodes, and shared risk link groups.
pub struct Avoid { pub links: Vec<LinkIx>, pub nodes: Vec<NodeIx>, pub srlg: Vec<u32> }
pub struct Demand<'a> {
    pub from: NodeIx, pub to: NodeIx, pub metric: Metric,
    /// `None` when nothing is reserved. `Some(0.0)` needs links which take reservations, too.
    pub bandwidth: Option<f64>, pub priority: u8,
    pub groups: &'a GroupRules, pub avoid: &'a Avoid, pub held: &'a dyn Fn(LinkIx) -> f64, pub max_hops: u8,
}
/// The first rule in this order which leaves no way, for messages.
pub enum NoPath { UnknownRouter, Unreachable, Metric, Excluded, Srlg, Groups, Reservations, Bandwidth, Hops }
pub enum Segment { Node(NodeIx), Adjacency(LinkIx, NodeIx) }
/// `metric te; include any group 1; exclude group 3; exclude srlg 100; hop limit 20;` in
/// configurations of `rsvp` and `sr` and in `show te path`.
pub struct PathOptions { pub metric: Metric, pub groups: GroupRules, pub srlg: Vec<u32>, pub max_hops: u8 }
pub fn parse_rate(p: &mut Parser<'_>) -> CfResult<f64>;                           // `500 mbit`
pub fn parse_groups(p: &mut Parser<'_>, groups: &mut Groups) -> CfResult;          // `1, 40`
/// Texts for commands, also `describe_blocks`, `describe_te` and `describe_bandwidth`.
pub fn describe_prefix(p: &LsPrefix) -> String;
```

```rust
// Not written yet: V1. crates/core/src/srv6.rs
pub enum SidBehavior {
    End { psp: bool }, EndX { iface: Rc<Iface>, gw: Ip6 },
    Dt4 { vrf: Rc<Iface> }, Dt6 { vrf: Rc<Iface> }, Dt46 { vrf: Rc<Iface> },
    Dx4 { gw: Ip4 }, Dx6 { gw: Ip6 }, B6Encaps { sids: Vec<Ip6> },
}
/// Lengths of the parts are in bits.
pub struct Sid { pub addr: Ip6, pub block: u8, pub node: u8, pub function: u8, pub argument: u8 }
impl Core {
    pub fn srv6_sid_new(&mut self, pid: ProtoId, locator: &str, b: SidBehavior) -> Option<Sid>;
    pub fn srv6_sid_free(&mut self, pid: ProtoId, sid: &Sid);
    /// Called when locators appear, change or go away.
    pub fn srv6_watch(&mut self, pid: ProtoId, hook: Rc<dyn Fn(&mut Core)>);
}
```

Protocols are divided in the same way: packets (pure functions with bounds-checked readers), state
machines which return actions, one file which touches sockets, `config.rs`, `show.rs`, `simulation.rs`. So
state machines are tested without sockets.

## 8. Configuration

New words are not reserved. `<rate>` is a number with `kbit`, `mbit` or `gbit`, `<time>` as elsewhere.

### LDP

```
ipv4 table lsp4;
mpls table labels;

protocol kernel { mpls { table labels; export all; }; mpls setup on; }

protocol ldp {
        ipv4 {
                table lsp4;                     # paths go there; must be given
                igp table master4;              # routes to follow; default: the main table
                import all;                     # paths
                export where net.len = 32 && source ~ [ RTS_OSPF, RTS_OSPF_IA ];   # networks with labels
        };
        mpls { table labels; };
        interface "eth*" { bfd; };
}

protocol bgp pe2 {
        local 192.0.2.1 as 65000;  neighbor 192.0.2.2 as 65000;
        ipv4 { igp table lsp4, master4; import all; export all; };      # labels, else plain IP
        vpn4 mpls { table vpntab; igp table lsp4; import all; export all; };    # only with labels
}
```

Options of `protocol ldp`:

| Option | Default |
|---|---|
| `transport address <ip>` | router ID |
| `keepalive time <time>` | 180 s |
| `control independent \| ordered` | `independent` |
| `longest match <switch>` (needs `ordered`) | off |
| `explicit null <switch>` | off |
| `loop detection <switch>`, `path vector limit`, `hop count limit <number>` | off, 32, 254 |
| `password required <switch>`: ignore neighbors without one | off |
| `graceful restart <switch> \| aware`, `reconnect time`, `recovery time <time>` | `aware`: help others only |
| `accept targeted <prefix>[, ...]` | none |
| `interface <patterns> { hello <time>; hold <time>; bfd <switch>; }` | 5 s, 15 s, off |
| `neighbor <router id> { password <text>; authentication ...; ttl security <switch>; }` | TTL security on |
| `targeted <ip> { hello; hold; password; ... }` | 15 s, 45 s |

### Segment routing

The options of S1 are in [MPLS.md](MPLS.md#options-of-segment-routing). These come later, and are refused with a message until then:

```
protocol sr {
        mapping 10.9.0.0/24 index 200 size 50 length 32;        # S2: for routers without SR
        interface "eth*" { protect; };                          # A2: repair paths
        micro loop delay 1 s;                                   # A2
        policy "gold" {                                         # P1
                color 100;  endpoint 192.0.2.9;  binding sid 15100;
                path { preference 200;
                        segments { node 192.0.2.7; adjacency 10.0.7.9; } weight 3;
                        segments { label 16004; label 16009; } weight 1; };
                path { preference 100; dynamic { metric te; exclude group 3; }; };
                in table;  drop when invalid;
        };
}

protocol bgp pe9 {
        local 192.0.2.1 as 65000;  neighbor 192.0.2.9 as 65000;
        vpn4 mpls { table vpntab; igp table lsp4; color steering; import all; export all; };
}
```

### RSVP-TE

```
protocol rsvp {
        igp ospf1;
        ipv4 { table lsp4; };
        mpls { table labels; };
        interface "eth*" {
                bandwidth 10 gbit;  reservable 80;              # per cent; R2
                refresh 30 s;  hello 9 s;  bfd;                 # the defaults, but bfd
                authentication cryptographic;  password "secret" { id 1; };     # R3
        };
        tunnel "pe9" {
                to 192.0.2.9;  bandwidth 500 mbit;  priority 5 3;       # setup, hold
                path { 10.0.1.2; loose 192.0.2.7; };                    # tried in this order
                path igp;                                               # the only one by default
                path dynamic { metric te; include any group 1; exclude group 3; };      # R2
                switch delay 5 s;  record route;  record label;
                reoptimize 3600 s;  protection node;                    # R2, R4
        };
        bypass "eth1" { to 192.0.2.3; path dynamic; };          # R4
        router address 192.0.2.1;                               # the router ID
        explicit null off;
        limit 10000;                                            # LSPs of others
}
```

Options of later pieces are refused with a text which says so.

### SRv6 and indirect

```
protocol srv6 {
        ipv6;
        locator main { prefix 2001:db8:1::/48; block 32; node 16; function 16; };
        encapsulation source 2001:db8::1;
}
protocol l3vpn red {
        vrf "red";  ipv4 { table red4; };  vpn4 { table vpntab; };
        srv6 locator main;                                      # instead of the channel mpls
        rd auto;  route target (rt, 65000, 1);
}

protocol indirect { mpls { table labels; }; mtu 9000; }
protocol bgp pe3 {
        local 192.0.2.1 as 65000;  neighbor 192.0.2.3 as 65000;
        ipv4 { igp table lsp4, master4; gateway indirect; import all; export none; };
}
```

Errors say what to do: a setup priority better than the hold priority, a path protocol without a table, a path protocol in a
VRF (not supported at first).

## 9. Commands

| Command | Shows |
|---|---|
| `show mpls path <ip> [color <n>] [table <t>[, <t>]]` | every step of the resolution of a next hop with its result or the reason why there is none. The first tool when a VPN does not work |
| `show mpls labels [<label>]` | owner, meaning, next hops, whether the kernel accepted it |
| `show mpls kernel` | module, limit of labels, weights, MTU, interfaces which accept labels and who wants it |
| `show ldp neighbors`, `interfaces`, `bindings [<prefix>]` | sessions with the reason when they are down; own labels and those of neighbors, and which are used |
| `show rsvp neighbors`, `interfaces`, `sessions`, `tunnels [<name>]` | reservations by priority; way, state, last error in words, next attempt |
| `reoptimize rsvp <tunnel>` (R2) | |
| `show sr nodes`, `sids`, `conflicts`, `policy [<name>]` (P1), `repairs` (A2) | |
| `show te topology [<protocol>]`, `show te path from <a> to <b> [bandwidth ...] [exclude ...]` | the database; the calculation of a path without signalling |
| `show srv6 locators`, `sids` (V1) | |
| `show indirect` | egress routers, labels, users |

`color <n>` of `show mpls path` comes with P1. Without `table` it takes the tables of routes which have this next hop.

```
bird> show mpls path 192.0.2.9 table lsp4
192.0.2.9: no path
  lsp4: no route
  ldp1: 192.0.2.9/32: via 10.0.1.2 on eth1: 192.0.2.5 has not announced a label (session up 0:01:12)
```

The constraints of `show te path` are written as in configurations: `metric (igp|te|delay)`, `bandwidth 500 mbit`,
`priority 5`, `include (any|all) group 1, 2`, `exclude group 3`, `exclude srlg 100`, `exclude router 192.0.2.5`,
`hop limit 20`. With `bandwidth`, also of `0 kbit`, the path is one for RSVP-TE, only over links which are announced
for traffic engineering. Without a path, the first rule which leaves no way is the reason. The database exists while
some protocol reads it.

```
bird> show te path from 192.0.2.1 to 192.0.2.4 exclude group 2 bandwidth 100 mbit
ospf1, area 0.0.0.0: metric 25, hops 2
        router 192.0.2.3 via 10.0.19.3
        router 192.0.2.4 via 10.0.69.4
        segments: node 192.0.2.3 index 3, node 192.0.2.4 index 4
bird> show te path from 192.0.2.1 to 192.0.2.4 bandwidth 1 gbit
ospf1, area 0.0.0.0: not enough bandwidth
```

Those which are written are in the client's table with `.added()`. Pieces in brackets are to come. Sessions
going up and down and changed tunnels are logged with their reason. Single classes and LSPs are not, except by `debug`.

## 10. Tests

1. **Units.** Octets written from the figures of the RFCs; what is encoded is decoded to the same;
   every message shortened and damaged without a panic; tables of events and states; labels with rest
   and restart.
2. **Models.** Paths and repairs against an exhaustive search in random graphs; reservations against
   a simple sum; conflicts of SIDs in all orders; chains of host entries against a plain lookup.
3. **Networks in one process.** `testkit::net::Net`: several `Lab`s with the movable clock, links which pass
   datagrams and streams with loss, delay and another order. Daemons use their real sockets, which ask a
   trait of `bird_sys::test_net` instead of the system. New kinds of sockets (router alert, an own IP header) need
   a hook there and a few lines in `testkit/src/net/sockets.rs`. BFD, passwords of TCP and VRFs are not simulated.
   A node has the tables `master4`, `master6` and those of MPLS for its kernel. After every
   event at rest, a walker follows the labels from each ingress through the tables of all nodes: it must end at the right
   router, without a loop and without a label left. Random failures of links and restarts.
4. **Nothing without the feature.** Sizes of `Rte`, `Net`, `Eattr` and `Nexthop` at compile time; the same LSAs as before;
   `tools/original.py verify BIRD load`.
5. **Namespaces with scripted neighbors** for LDP and RSVP in Python, `new_only`. They have lists of mistakes
   with the right answers (`MISTAKES`), for one test which sends all of them to the daemon. They need no MPLS in the
   kernel, so they run in CI and cover most rules, also those which FRR breaks. That for LDP has sessions over IPv4
   only until L3, that for RSVP no MESSAGE_ID, Bundle and INTEGRITY until R3.
6. **FRR** in `scenarios/others.py` (`OTHERS`): ldpd, ospfd with SR, bgpd with VPN over SRv6. ldpd
   distributes labels without MPLS in the kernel, too.
7. **Forwarding.** `tests/mpls/run.py` starts scenarios (`tests/mpls/cases`) in all test kernels: chains with implicit null,
   explicit null and a real label, equal paths, weights by counting packets, VPN over LDP, SR, RSVP and
   SRv6, restart with `-R` under traffic, loss when a link is cut by carrier, by `down` and by BFD only.
   With the usual module, no weight and no MTU may be sent. `tools/testkernel` builds the kernels, Linux 6.18 and
   6.12 with both modules.
8. **Load,** against ldpd and ospfd of FRR where possible: 20000 classes with 20 neighbors, 10000 LSPs, 500 routers
   with SR, a million VPN routes over 5000 egress routers with one link cut. Time, memory, number of
   requests and of messages, lost packets.

Traps which get a test each: a pipe from `lsp4` back to `master4`; paths in the main table; `export all` in
OSPF; `export all` in LDP with a table of BGP; an interface removed from LDP stops accepting labels.

Every change of present behaviour gets an entry in `upstream/bird5.toml`: labels after a restart, VPN
routes with an SRv6 SID, the attribute Prefix-SID from exterior neighbors, 16 labels, the predefined
ranges of `sr`, and what else is found.

## 11. Work plan

Each piece ends with green `tools/ci.sh`, its options in `docs/OPTIONS.md` or `docs/MPLS.md`, a case in
`crates/bird/tests/config/rfc_*.txt`, its commands in `crates/client/src/table.rs` and its entries in
`upstream/bird5.toml`. A writer changes only the files named in the piece. These lists get their lines at
the end of a piece.

### Overview

| Stage | At the same time | For users |
|---|---|---|
| 0 | M1, M2 in `main`; then N0 alone; then N1, N2, N3, N4 | fallback of next hops, safe labels after a restart, weights |
| 1 | L1, T1, T2, R1, G1; V0 after N2 | **VPN over LDP: the first release** |
| 2 | S1, L2, R2, V1 | SR-MPLS, synchronization, tunnels with bandwidth, VPN over SRv6 |
| 3 | S2, P1, R3, L3, B1 | migration from LDP to SR, steering by color, thousands of LSPs, IPv6 |
| 4 | A1, then A2, R4 | repair of failures before the IGP converges |
| 5 | O1, then O2; P2 | OSPFv3, policies by BGP |

If time is short, the last stages can wait: O2, P2, R4, S2 (mapping server).

### Stage 0

**M1. Requests to the kernel (in `main`).** 150 lines. Written.
- Files: `proto/kernel/src/kernel.rs`.
- Content: MPLS routes which are not unicast are not sent, as the kernel refuses them after every scan; a label
  route without a gateway is replaced and not removed and added (`may_replace`, 962); no
  request when a changed route is the same for the kernel, for example only its `igp_metric` is new.
- Tests: a unit test for each; a scenario which counts requests after a change of the metric.

**M2. LSAs without influence on routes (in `main`).** 80 lines. Written.
- Files: `proto/ospf/src/topology.rs`, `lsa.rs`.
- Content: opaque and unknown LSAs do not start the calculation of routes.
- Tests: 1000 changed opaque LSAs and no calculation; the databases of `ospf_database` as before.

**N0. Names.** 250 lines. Alone and first, so that nobody else has to touch common lists. Written.
- Files: `core/src/{proto,attrs}.rs`, `core/src/filter/mod.rs`, `bird/src/classes.rs`, `Cargo.toml`, `upstream/map.toml`;
  empty crates `ldp`, `rsvp`, `sr`, `srv6`, `indirect`, `te`; the constant `MAX_LABEL_STACK` in six places;
  hooks `label_describe` and `path_describe`.
- Tests: the present ones; a route with 16 labels from a file of configuration to the request for the kernel.

**N1. Leases of labels.** 700 lines. Needs N0. Written.
- Files: new `core/src/mpls/lease.rs`; `mpls/domain.rs`, `mpls/fec.rs`, `mpls/show.rs`, `mpls.rs`, `proto/recovery.rs`.
- Content: interface above, `show mpls labels`, marks of labels found in the kernel with `-R`.
- Fulfils: RFC 3478 3.3 (order of reuse), 3.2; RFC 5036 A.1.14 note 1; RFC 8660 2.2; RFC 4781 5, 6.
- Tests: rest, round, taking of a resting label; two protocols ask for one label; restart with old labels.

**N2. Resolution through several tables.** 900 lines. Needs N0. Written.
- Files: `core/src/hostcache.rs`, new `core/src/{conf/igp,mpls/path}.rs` and `core/src/paths.rs`, `mpls/fec.rs`;
  `bgp/src/{config,config/parse,nexthop,proto,reconf,session,show}.rs`; `static/src/{config,lib}.rs`; one condition each in
  `preexport` of `ospf`, `rip` and `babel`; `testkit/src/path.rs`, a protocol of paths for tests of those who use them.
- Content: chains, `igp table A, B`, `show mpls path`, rules against loops, channel of path protocols, the
  warning for VPN families.
- For users: VPN over static label routes in a table of their own, plain IP with fallback.
- Fulfils: RFC 4364 5.
- Tests: random chains against a plain lookup; a second table which changes while the first has a route; every row
  of the table of loops with a route of the source `RTS_LDP` made by a test protocol.

**N3. The kernel.** 900 lines. Needs N0; uses `mpls_recovers` and `mpls_label_found` of N1. Written.
- Files: `sys/src/netlink/route.rs` (249, 433, 655), new `sys/src/mpls.rs`; `kernel/src/{kernel,convert}.rs`, new
  `kernel/src/{mpls,show}.rs`; new `core/src/mpls/setup.rs`.
- Content: detection of the module, weights, MTU, `mpls setup`, `show mpls kernel`, behaviour during a recovery.
- Fulfils: RFC 3478 3.2; RFC 8402 8.1 (labels only from named interfaces).
- Tests: in both test kernels: weights by counting, no refused request, scans which change nothing, labelled BGP over a
  restart with `-R` without loss.

**N4. Tools for tests.** 1500 lines. Needs N0. Written.
- Files: `testkit`, `sys/src/{test_net,sock}.rs`, `tests/mpls/`, `tests/interop/scenarios/_ldp_speaker.py`, `_rsvp_speaker.py`,
  `_speaker.py`, `tests/interop/test_speakers.py`, `tools/testkernel/`.
- Content: `testkit::Net` with the walker, scripted neighbors, scenarios in test kernels, a step `mpls` in `tools/ci.sh`
  which is skipped without a test kernel.
- Tests: the walker finds a loop and a wrong egress made on purpose.

### LDP

**L1. LDP for IPv4.** 7000 lines. Needs N1, N2; N3 for forwarding. Written.
- Files: crate `ldp`; `docs/MPLS.md`.
- Content: discovery on links and to configured addresses, sessions, all messages, classes, MD5 and TCP-AO, TTL security,
  capabilities, wildcards, End-of-LIB, help for neighbors which restart, several next hops, commands.
- Fulfils: RFC 5036 2.4 to 2.7, 2.9, 3.1 to 3.5, 3.10, A.1.1 to A.1.14 for downstream unsolicited, and the limit of
  the hop count (3.4.4), which holds without loop detection too; answers to label requests are a part of this
  mode (3.5.8). RFC 5561, 5918, 5919, 6720; RFC 3478 2 and 3.3. Where the text of RFC 5036 and its appendix A differ, the appendix
  is right (line 1711).
- Tests: one line for every status code with the answer and whether the session survives; the scripted neighbor for
  roles, back-off, withdraw without release, labels before addresses; FRR both ways; VPN over a chain of 4 in both kernels.

**L2. Synchronization, ordered control, own restart.** 1500 lines. Needs L1, T1.
- Files: `ldp`; in OSPF `config/grammar.rs`, `topology/own.rs:93`.
- Fulfils: RFC 5443 2; RFC 6138 4; RFC 10041 3.4; RFC 5036 2.6.1.2, 2.8, A.2; RFC 5283 5; RFC 3478 3.2; RFC 7473.
- Tests: the cost of a new link with and without End-of-LIB; the only link of a router stays usable; the three events of
  RFC 5283; restart under traffic.
- Known from `ldp.restart` in the test kernels, without L2: paths through a router are gone from the end of its daemon until
  its sessions are back. Packets which begin there go on by old routes of the VRF until the recovery of the daemon ends, which waits a
  second longer than that of the IGP for LDP. That is enough in the tests, but nobody looks whether all neighbors have told their labels.

**L3. LDP for IPv6.** 1200 lines. Needs L1. Fulfils RFC 7552. Tests: preference and missing Dual-Stack element, neighbors with the
same link-local address, FRR with IPv4 only gets nothing for IPv6.

### Link state and segment routing

**T1. Link state and OSPFv2.** 2800 lines. Needs N0, M2. Written.
- Files: `core/src/linkstate.rs`; in OSPF `ls.rs` and `ls/{publish,own,te,sr,tlv,show}.rs`; for tests the protocol
  `segments` in `testkit/src/segments.rs`, which reads link states and asks for segments, and the daemon with it,
  `testkit/examples/segments.rs`.
- Fulfils: RFC 3630 2 and 3; RFC 4203 1 and 3; RFC 7308; RFC 7471 4.1 (only read); RFC 5250 3.1 and 5; RFC 7684 2, 3 and 5;
  RFC 7770 2 and 3; RFC 8665 2 to 7.1, 7.4, 9; RFC 8476 2 to 4. Not RFC 4203 2 (no bandwidth after a restart until the
  reservations are known), which belongs to the restart of RSVP.
- Tests: octets; damaged LSAs in `ospf_database`; stable identifiers over a reconfiguration; FRR accepts our LSAs; no new LSA
  and no published record without a reader; networks with random failures, where all routers have the same records
  as somebody who begins to read just then.

**T2. Library bird-te.** 1600 lines. Needs only the types of T1. Written.
- Files: crate `te`; commands `show te`. Repair paths belong to A2.
- Fulfils: RFC 3209 4.7.4 (rules for groups); RFC 7308 2.3.2; RFC 8660 2.3 and 2.4.
- Tests: exhaustive search in random graphs; the reason of a missing path; 500 routers in a given time.

**S1. SR-MPLS in one area.** 2500 lines. Needs N1, N2, T1.
- Files: crate `sr`, `core/src/paths/`, `core/src/conf/{igp,blocks}.rs`, reservation of ranges in `core/src/mpls/lease.rs`.
- Written. For S2: `check_all` in `sr/src/config.rs` refuses several areas, `Sr::area` in `igp.rs` takes the first one, and
  `update_route` in `routes.rs` gives the origin of routes inside of the area only.
- Fulfils: RFC 8402 3.1, 3.3, 3.4, 5, 9; RFC 8660 2.3 to 2.6, 2.10, 2.11; RFC 8665 5 and 6; RFC 8661 6.1.
- Tests: the examples of RFC 8660 2.4; all orders of a conflict; routers with different blocks; FRR as neighbor;
  chain and equal paths in both kernels.

**S2. Areas, external networks, LDP.** 1500 lines. Needs S1, L1.
- Files: `sr`, `ldp`, `ospf/src/ls/sr.rs`.
- Fulfils: RFC 8665 4, 7.2, 7.3; RFC 8661 3 and 6.1; RFC 8660 2.5.2.
- Written already: labels of each protocol for next hops without one of the other, where both run (RFC 8661 3.1.1, 3.1.2).
- Tests: two areas; SR - LDP - SR and LDP - SR - LDP in both kernels; the mapping server loses against the router itself.

**P1. Policies and colors.** 1800 lines. Needs S1, T2.
- Files: `sr/src/policy.rs`, `core/src/paths.rs`, `hostcache.rs`, options of BGP channels.
- Fulfils: RFC 9256 2, 4.1, 5, 6, 7, 8.1 to 8.4, 8.8; RFC 9830 3 (community).
- Tests: the choice by all rules of 2.9; six reasons of invalidity; colors with all values of CO; a binding SID in both kernels.

**P2. Policies by BGP.** 1500 lines. Needs P1.
- Files: new type of networks for SAFI 73 in `lib/src/net.rs` (behind a pointer, number 24) and its places in the core; `bgp`.
- Fulfils: RFC 9830 2, 4, 5; RFC 9831 for segments of the types which the database can resolve.
- Tests: a scripted neighbor, as FRR does not have it; a route reflector passes unknown parts on.

**B1. Prefix-SID of BGP.** 600 lines. Needs V0, S1. Labels from the index (RFC 8669 3 to 6). Tests: conflicts return to a dynamic label and back.

**O1. OSPFv3.** 2000 lines. Needs S1. Extended LSAs beside the usual ones (RFC 8362 4 to 6, sparse mode), SR for OSPFv3 (RFC 8666). `sr` does
not change. Tests: a router without extended LSAs in the network; explicit null for IPv6.

**O2. SRv6 in OSPFv3.** 1000 lines. Needs O1, V1. RFC 9513.

### RSVP-TE

**R1. Signalling.** 5500 lines. Needs N1, N2; the codec and states need nothing.
- Files: crate `rsvp`; `sys/src/sock.rs`, `core/src/sock.rs`.
- Written. Tried with freeRtr of 2026-12-31 as ingress, transit and egress. Packets were sent through it as
  transit only (`tests/mpls/cases/rsvp.py`).
- Content: Path, Resv, tears and errors, refresh and timeout, explicit routes and routes by the IGP, labels, record route, answers to
  Hello, limits.
- For users: tunnels with given hops, transit for others.
- Fulfils: RFC 2205 3.1, 3.3 to 3.8, 3.10; RFC 3209 2.2 to 2.4, 3, 4.1 to 4.4, 4.6, 4.7, 5.3; RFC 2210 3; RFC 2113.
- Tests: unknown classes of all three kinds through a transit router; loss and reordering; the table of explicit routes with
  interface addresses, loopbacks and both ends of links; a chain in both kernels.

**R2. Traffic engineering.** 3000 lines. Needs R1, T1, T2.
- Files: `rsvp`; `ospf/src/ls/te.rs` for bandwidth.
- Content: computed paths, reservations, priorities, make-before-break, new attempts, reoptimization. The MTU of a path
  (RFC 3209 2.6) is known already, as our own Path messages have an ADSPEC (RFC 2210 2.3.2), which freeRtr needs, too.
- Fulfils: RFC 3209 2.5, 4.6.4, 4.7.3, 4.7.4; RFC 3630 2.5 and 3; RFC 5710 2; RFC 5711 2; RFC 3473 4.4.
- Tests: a larger tunnel on a full link; preemption; a change of the path under traffic without loss.

**R3. Scale and security.** 2500 lines. Needs R1.
- Fulfils: RFC 2961 2 to 6; RFC 3209 5; RFC 4558; RFC 8370 2.1; RFC 2747; RFC 3097.
- Tests: 30 % loss; a neighbor which restarts or does not know identifiers; 10000 LSPs.

**R4. Bypass tunnels.** 2000 lines. Needs R2, R3, A1.
- Fulfils: RFC 4090 3.2, 4.1, 4.3, 4.4, 5, 6 (facility backup), 7.1.1, 7.2; RFC 4561 3 and 4.
- Tests: lost packets when a link and when a router fails; the state of the merge point without its upstream link.

### Convergence

**G1. `gateway indirect`.** Written, except for the last test.
- Files: new `core/src/{egress.rs, krt/objects.rs}`; `hostcache.rs`, crate `indirect`, `kernel/src/{kernel,indirect,mpls}.rs`,
  `sys/src/netlink/{route,sock}.rs`, `bgp/src/config*`, protocol `static`.
- For users: convergence which does not depend on the number of routes, also with plain OSPF.
- Tests: 5000 paths change and no service route does; objects without users are removed; both values of
  `nexthop_compat_mode`; IPv4, IPv6 and VRF in all kernels; random changes against recursive next hops
  (`indirect/tests/ways.rs`). To do: packets per second through `lo` against a direct next hop on a real computer
  (`tests/perf/indirect.py --here --packets 1000000`, needs the modules for MPLS).

**A1. Loss of neighbors.** 600 lines. Needs S1 or L1.
- Files: new `core/src/adjacency.rs`; `kernel.rs` (a scan which lets failures through).
- Content: also the next hop of LDP without a loop, when it can be used.
- Tests: the order of calls; time from the failure to the last request during a scan of a large table.

**A2. TI-LFA.** 1500 lines. Needs A1, S1, T2.
- Files: `sr/src/repair.rs`, `te/src/repair.rs`.
- Fulfils: RFC 9855 4 to 7; RFC 7490 3, 5.2, 5.4; RFC 8333 5.
- Tests: the figure of RFC 9855; random networks: with the link removed, the walker reaches every router over the repair;
  lost packets in a ring of 5.

### SRv6

**V0. The attribute Prefix-SID.** Written.
- Files: new `bgp/src/prefix_sid.rs`; `bgp/src/{attrs,update,export}.rs`; one condition in `l3vpn` and `evpn`.
- Content: VPN routes with a service SID are not used as MPLS; the attribute from an exterior neighbor is discarded unless an
  option allows it.
- Fulfils: RFC 9252 2 without SIDs of ours, 3, 7; RFC 8669 3, 4 without 4.1, 5, 6, 8.
- For V1: `service_sid(net, attributes, Service::Ip)` is the whole SID of a route, `ServiceSid::locator` what it is resolved by,
  and `encode` makes the attribute and the label field. BGP sends an own route with a SID, but `update_next_hop` still writes
  implicit null to its label field, so V1 has to keep the field there. For B1: `label_index`, `set_label_index`, `originator_srgb`.
- Tests: every malformed form; the attribute is passed on unchanged between interior neighbors; bgpd as both ends of a VPN.

**V1. Locators and VPN.** 2800 lines. Needs V0, N3.
- Files: new `core/src/srv6.rs`, crate `srv6`, new `sys/src/netlink/seg6.rs`; `sys/src/netlink/{route,link}.rs`, `kernel/src/convert.rs`,
  `l3vpn`, `bgp`.
- Fulfils: RFC 8986 3.1, 4.1 to 4.8, 4.13, 5; RFC 8754 4 and 5; RFC 9252 2 to 5, 7.
- Tests: FRR both ways; scans which change nothing; the outer way moves and no service route changes.

### Who must not work at the same time

| File | Pieces |
|---|---|
| `hostcache.rs` | N2, then G1, then P1 |
| `kernel.rs`, `netlink/route.rs` | N3, then G1, then V1; A1 after them |
| `bgp` | N2, then V0, then G1, then V1, then P1, B1, P2 |
| `ospf` | T1, then L2 and R2 (different files), then S2, then O1 |

In stage 1 one writer therefore does V0 and then the part of BGP in G1.

Later, without an order: TE for OSPFv3 (RFC 5329), soft preemption and maintenance (RFC 5712, 5817), LSP ping (RFC 8029), entropy
labels with the enhanced module, NEXT-CSID (RFC 9800), policies over SRv6 with several lists, Flex-Algo (RFC 9350), BGP-LS, IGP
shortcuts (RFC 3906), a backup for a dead egress router.

## 12. Facts for the writers

### Linux

- Label routes: main table and unicast only; no metrics, priority or next hop objects; any other attribute is an error. No blackhole:
  an unknown label is dropped. Labels below 16 cannot be installed; 0 and 2 are there by themselves. Label 3 is refused in stacks, it means "no
  label".
- `platform_labels` is 0 at the beginning. Raising it keeps installed routes (measured), lowering it removes those
  above. A request to delete a label route does not look at its origin, so it removes also one of another program.
- The next hop of a label route is chosen by labels, addresses and the protocol, not by ports.
- Without a module for MPLS, a request to list label routes gets the tables of all other families.
- Pop to ourselves is `dev lo`. When more labels follow, `net.mpls.conf.lo.input=1` is needed.
- Next hops with a dead link are left out of a route with several ones by the kernel itself (measured).
- The traffic class is lost by a swap with the usual module, and packets which are too large are dropped silently.
- Router alert: the socket gets Path messages for other destinations only with `ip_forward=1`, a route to the destination
  and without strict `rp_filter` (measured). TTL 1 is delivered.
- Sending with an own header (`IP_HDRINCL`): the address given to `sendto` is the next hop and may differ from the destination in
  the header; a packet above the MTU fails, so we divide it (measured). The interface is that of the socket.
- A message through a bypass tunnel: a packet socket on `lo`, protocol 0x8847, with our local label of the bypass (measured).
- `IP_MINTTL` works for TCP only. For Hellos of LDP the code compares the TTL.
- SRv6: PSP only for End; USP and USD are refused; End without a routing header drops the packet. End.DT4 and DT46 need
  `net.vrf.strict_mode=1` and `VRFTABLE`, the number of the table of the VRF, which `sys/src/netlink/link.rs` does not read yet. End.X with a link-local
  next hop needs the interface, which older kernels ignore silently (6.12 and 6.16 do), so read the route back. The device of a
  local SID must not be `lo`.
- `net.ipv6.seg6_flowlabel=1` is needed for sharing of load; the default is against RFC 8754 5.5. The source address is set by the generic
  netlink family `SEG6`.

### The daemon

- Protocol `kernel` ignores all changes of routes once the daemon is told to end, and removes what it finds in the tables in
  its own hook `shutdown`. So a protocol must not withdraw its routes in `shutdown` then (`Config::shutdown`).
- `protos_commit` ends protocol `kernel` after all others at that time. Sessions of `ldp`, `rsvp` and BGP go over routes of OSPF
  which it removes. Neighbors would not hear about the end otherwise, and use our labels until their hold time is over. So what has to
  be sent goes out in the hook `shutdown`. Before a graceful restart, `rsvp` tells nobody: the kernel goes on with
  entries of LSPs and with routes of services over its tunnels, which would lose all packets as soon as the next router forgets
  the LSP.
- Channels which only import call `channel_disable_export`. Otherwise each change of the table of paths asks `preexport`.

### FRR 10.5, from its sources

- ldpd drops the rest of a PDU after an advisory error: never put different types or families into one PDU. It never sends End-of-LIB, refuses a
  KeepAlive with any TLV, wants the label TLV directly behind the class, and closes connections in the wrong direction. It ignores hop counts and
  path vectors. It refuses a connection after 5 s when it has not heard a Hello of the router, which costs 15 s, so a Hello is sent before.
  As the active side, it connects again when it hears a Hello, so it gets one soon after the end of a session.
- ldpd 10.3 was tried with the state machines of crate `ldp` behind simple sockets, in namespaces without MPLS: both roles, targeted Hellos,
  a connection before the Hello, withdrawals, null and real labels, requests, 3000 labels, restarts of both. It needs zebra, `--ctl_socket` with an
  existing directory and libraries of the packages libyang3, liblua5.3-0, libunwind8, libprotobuf-c1.
- ospfd sends its stack limit with the type 0 instead of 1 (RFC 8476 2, RFC 8491 5), so it is not known here. It sends two SIDs for
  each adjacency, one of them protected, and two in a network with a designated router, all for the router itself.
- ospfd calls an unnumbered link by the address of the router in LSAs for traffic engineering and extended links, but by
  the number of the interface in its router-LSA. It keeps just one of several such links with the same address.
- mgmtd gives the options of interfaces to zebra (`link-params`), only by its socket and `/run/frr`.
- ospfd uses just the first prefix of an extended prefix LSA. So each prefix has an LSA of its own, as here.
- ospfd removes a router when any of its router information LSAs has no block, uses the last of several blocks, reads their start as
  3 octets, accepts an index one too large (leave a gap behind the block), and drops a prefix with an algorithm other than 0.
- bgpd puts the function of a SID left-aligned into the label field, as RFC 9252 wants (erratum 7652). A second SID sub-TLV is an error for it.
- bgpd 10.3 announces VPN over SRv6 also when the kernel has no SRv6 (`CONFIG_IPV6_SEG6_LWTUNNEL`), so
  `others.frr_srv6_vpn` runs in the usual namespaces. It sends an IPv6 next hop for IPv4 only with `capability extended-nexthop`.
  A session which begins before bgpd knows its interfaces from zebra withdraws all routes with link-local next hops, so start our side later.

### freeRtr of 2026-12-31, from its sources and a trial

- It finds an LSP by the address of the sender and the LSP ID, without the tunnel ID. So our tunnels count LSP IDs together.
- Its parser needs an explicit route, SESSION_ATTRIBUTE and ADSPEC in Path, SENDER_TSPEC and ADSPEC in PathTear and PathErr, and
  FLOWSPEC in ResvTear. A tunnel to it needs `path { loose <egress>; }`.
- Its own Path begins with an empty recorded route, which RFC 3209 4.4.1 calls illegal and we accept. It drops messages whose
  recorded route has labels, so `record label` is off by default.
- An address is an end of tunnels only when its interface has `mpls rsvp4`, also a loopback.
- It does not answer Hellos, and repeats messages after about 60 s.
- `shutdown` of a tunnel interface sends no PathTear, `no tunnel mode p2pte` does.

### Texts which contradict each other

- RFC 9252 3.2.1: the sum of the parts of a SID may be equal to the end of the transposed bits (erratum 7817).
- RFC 5918: the length in the typed wildcard has one octet (erratum 2474). RFC 5036: labels are right-aligned in 4 octets.
- RFC 3209 and RFC 4090 have the masks of groups in different orders.
- RFC 7684 5 refuses a malformed LSA, RFC 8665 9 only ignores it: a broken structure is refused, a wrong length inside of a TLV ignored for SR.
  A refused one is not requested again, as an adjacency would stay in the state Loading otherwise.
- SID/Label is sub-TLV 1 in OSPFv2 and 7 in extended LSAs of OSPFv3. The SID structure is 10 in locator LSAs and 30 in extended LSAs.

## 13. Risks

1. **`gateway indirect` is not measured with many packets** or on a real network card, only in test kernels, where the second pass takes
   0.2 to 0.5 us. It is not recommended in examples before.
2. **Time of a repair** is known from user mode kernels only. A1 measures it first; section 5 says what comes next.
3. **LDP and SR listen to the IGP table in the mode `Any`.** With a full table of BGP there, each change costs one refused `preexport`.
   With LDP, the import of 300000 routes takes 17 % more instructions, with SR 13 %. A separate table for the IGP avoids it.
4. **A change of a way which is used walks through all routes of the table,** as before, but just reads the entry of those whose way is the
   same. Paths change more often than IGP routes.
5. **Repeated next hops as weights** are accepted by 6.18.67 and 6.12.124; older kernels have to be tried.

## Decided by the owner of the project

On 2026-12-31:

1. The daemon does not change settings of the kernel unless `mpls setup on;` is set. Without it, a message
   has the exact command.
2. RSVP-TE is tried with freeRtr during R1, as FRR does not have it. It is not called compatible before it
   has worked with another implementation.
3. Linux 6.12 and 6.18 are supported and tested, as by the enhanced module. Older kernels may work
   without SRv6.
4. After LDP and SR-MPLS comes SRv6 with VPN (V1), before traffic engineering with RSVP (R2).
