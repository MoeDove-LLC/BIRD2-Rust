# New options

All additions to the configuration language of BIRD 2.20.1 in one place, with an example of
each. Their names are not reserved. For changed defaults and checks on existing configurations,
see [MIGRATION.md](MIGRATION.md). What the options are for and where the original
differs is in [DIFFERENCES.md](DIFFERENCES.md). Details of route flap damping are in
[DAMPING.md](DAMPING.md), those of `l3vpn`, `evpn`, `bridge`, `aggregator` and `perf` in
[VPN.md](VPN.md), those of `ldp`, `rsvp` and `sr` in [MPLS.md](MPLS.md).

The test `examples_in_documents` reads the examples of all these documents.

## Channels

Options of any channel which imports routes:

```bird channel
import damping;                         # or a block with parameters, see DAMPING.md
```

Options of BGP channels:

```bird
protocol bgp uplink {
        local 192.0.2.1 as 65001;
        neighbor 192.0.2.2 as 65002;
        ipv4 {
                import where roa_check(rpki4, net, bgp_path.last) != ROA_INVALID;
                export none;
                rpki reload interval 60;        # at most one automatic reload in 60 s
                advertisement interval 5;       # pause between rounds of announcements, in s
        };
}
```

An import filter using `roa_check` or `aspa_check`, even through a function, requires an import table.
The channel enables it automatically. Remove an explicit `import table off;` from the channel or its parent.
If the session has no saved input yet, use `configure` without `soft` to add validation. The first fill
requires a route refresh or a session restart.

For IPv4 and IPv6 unicast, `configure soft timeout 60` also checks whether undo can recover the inputs
needed by the current validation policy. For example, moving a channel to another routing table while
removing its last import check restarts the session without the automatic import table. Dropping the
last check from a dynamic range also leaves new neighbors without that table, even when existing
sessions keep theirs. In either case, keep `import table on;` in the temporary configuration
or use `configure timeout 60`. A tighter `receive limit` can lose input even with an import table.
A regular reload may refresh routes or restart the session.

## BGP

With `from`, a child inherits explicit settings. Defaults such as gateway mode and IGP tables are
determined for each session. For an external neighbor outside the confederation, give each address family
both an import and an export policy, directly or by inheritance.

```bird
protocol bgp downstream {
        local 192.0.2.1 as 65001;
        neighbor 192.0.2.3 as 65003;
        graceful restart;
        graceful restart stale time 600;        # wait for End-of-RIB or End-of-RIB-Refresh
        graceful restart notification;          # RFC 8538
        disable after cease { hard reset, bfd down };
        send hold time standard;                # RFC 9687, at least 8 minutes
        advertise hostname;
        advertise domain "example.net";
        ipv4 { import all; export none; };
}

protocol bgp clients {
        local 192.0.2.1 as 65001;
        neighbor range 192.0.2.128/25 as 65001;
        dynamic name "client";
        dynamic limit 100;                      # spawned protocols
        dynamic idle time 300;                  # removal of those without a session
        dynamic release;                        # follow withdrawals of the neighbor channel
        ipv4 { import all; export all; };
}
```

With ordinary graceful restart, the default time to keep stale routes runs from the first disconnect.
It is 180 seconds, or 360 if the neighbor reports a restart when it returns. The neighbor's Restart Time
also limits the wait for reconnection. The explicit stale time above runs from session establishment
or the first Begin-of-RIB-Refresh. See [RFC.md](RFC.md) for long-lived recovery.

`show bgp statistics [<name>]` shows numbers of messages, of octets and of established sessions.

## MPLS

```bird
protocol kernel {
        mpls {
                table labels;
                export filter { krt_mtu = 9000; accept; };      # MTU of label routes, see below
        };
        mpls setup on;                          # change settings of the kernel, off by default
}
```

**Settings of the kernel.** Linux accepts no labels before it is told to. Protocol `kernel` with a channel
`mpls` logs a missing module or an insufficient label limit and suggests a command.

    kernel2: Kernel has no MPLS, run: modprobe mpls_router
    kernel2: Kernel accepts no labels, run: sysctl -w net.mpls.platform_labels=10000

It looks again at every scan (`scan time`) and after `reload kernel2`, and installs waiting routes then. With
`mpls setup on;` it changes settings itself, but does not load the module:

- `platform_labels` is raised to the end of each range of labels in use, and above labels of static
  routes.
- `input` is set for `lo` and interfaces registered by `rsvp` and `sr`.
  Enable it manually on interfaces used for LDP and directly connected
  labelled BGP sessions, for example with `sysctl -w net.mpls.conf.eth0.input=1`. Neither protocol
  registers those interfaces yet, so a missing setting there produces no warning.
  Never do it for interfaces of customers, who could send packets to any VPN then.
- Old values come back when the protocol ends and removes its routes. They do not with `persist`, nor after a
  graceful restart or a crash, since the new daemon does not know them, nor when the option is switched
  off, as packets would be lost. The limit stays when other programs have label routes above the old one.
- An interface which gets another name keeps the setting only as long as a protocol uses it under the new one.

**Weights and MTU.** With the usual module `mpls_router`, next hops of a label route are repeated to respect
their `weight`, up to 16 in sum, so 1 : 256 becomes 1 : 15. The module
[mpls-router-enhanced](https://github.com/pppwaw/mpls-router-enhanced) has weights and an MTU for label
routes. It is recognized by its version, gets weights as they are, and the MTU from the attribute
`krt_mtu`, which the usual module does not know. Labels are a part of this MTU. The kernel chooses the next hop by labels and
addresses, by ports only with `multipath_hash_policy` of the enhanced module.

**Other programs.** Use one BIRD writer for the MPLS table in each network namespace. Assign disjoint
label ranges to other programs. A label occupied by a different routing protocol stays unavailable
until a complete scan confirms that its route is gone.

**Restart.** A new daemon leaves pre-existing `proto bird` label routes untouched. Their labels stay
reserved for the life of this process, even if a route disappears. Allow room for new bindings and
expand the range if it fills up. Before cleaning up old bindings and restarting to reclaim their numbers,
verify that no router still uses them. `graceful restart` of protocol `kernel` does not delay label routes.

Keeping old labels alone does not guarantee forwarding. During recovery with `-R`, BGP sets the Restart State bit
in its Graceful Restart capability but leaves the Forwarding State bit clear. Peers can withdraw routes
until they are announced again.

`show mpls kernel` shows what the kernel can do, and the interfaces from which it accepts labels, with
the protocols which want that. `---` means that nobody does. The reply code is 1039.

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
eth0             accepted   ---
```

The option `igp table` of BGP channels and of protocol `static` can be a list. A next hop is looked for in
the first table, and in the next one only when that has no way to it. With a table of label switched
paths, traffic uses paths as long as there are some:

```bird
ipv4 table lsp4;                        # labels which lead to other routers

protocol static {
        ipv4 { table lsp4; };
        route 192.0.2.9/32 via 10.0.1.2 mpls 100005;
}
protocol bgp pe9 {
        local 192.0.2.1 as 65000;
        neighbor 192.0.2.9 as 65000;
        ipv4 { igp table lsp4, master4; import all; export none; };    # with labels, otherwise as plain IP
        vpn4 mpls { table vpntab; igp table lsp4; import all; export none; };          # only with labels
        mpls { table labels; };
}
protocol static services {
        ipv4;
        igp table lsp4, master4;
        route 198.51.100.0/24 recursive 192.0.2.9;
}
```

- Tables for IPv4 and IPv6 can be in one list, and each next hop is looked for in those of its family. A second `igp
  table` replaces only the tables of the families which it names.
- A static `unreachable` route lets the lookup continue in the next table. In the last table it is an
  explicit discard. A `blackhole` or `prohibit` route ends the lookup immediately.
- A VPN needs a labelled path unless the next router is itself the endpoint that understands the VPN label
  (RFC 4364 5). When a protocol makes paths (`ldp`, `rsvp`, `sr`) and the channel of a labelled family does
  not name its table, there is a warning.
- Another list restarts the session or the protocol.

`show mpls path <ip> [table <t>[, <t>]]` shows how a next hop is resolved, with the result of each table. It is the first
thing to look at when a VPN does not work. When the way leads over another next hop, this one follows further
to the right, also when it has no way and is the reason. Protocols which make paths say what they know about the address.
Without `table`, the address is looked for in the same way as for routes which have this next hop now. The reply code is 1031.

```
bird> show mpls path 192.0.2.9
192.0.2.9 for routes in vpntab, labels: path in table lsp4
  lsp4: 192.0.2.9/32 [pe5], next hop 192.0.2.5, metric 20
        via 10.0.1.2 on eth1 mpls 100005/300
    192.0.2.5: path in table lsp4
      lsp4: 192.0.2.5/32 [ldp1], metric 20
        via 10.0.1.2 on eth1 mpls 100005
bird> show mpls path 192.0.2.7 table lsp4, master4
192.0.2.7: path without labels in table master4
  lsp4: no route
  master4: 192.0.2.7/32 [ospf1], metric 10
        via 10.0.1.7 on eth1
```

`show mpls labels [<label>]` shows labels in use: their protocol, what they are for, and the next
hops of their routes in the MPLS table. `no route` means that packets with the label are dropped,
`not in the kernel` that a protocol `kernel` could not install the route. Ask for a particular
label to see whether it is free or why it is reserved. A static MPLS route reserves its label
across domains. Use `show route table labels` to see the routes in the example's MPLS table.
The reply codes are 2030 for the heading and 1030 for the rest.

```
bird> show mpls labels
Label   Protocol         Meaning
20      static1          static, 1 route
        via 10.0.0.3 on eth0 mpls 77
1000    bgp1             192.0.2.0/24
        via 10.0.0.2 on eth0 mpls 1005
1001    red              VRF red, 120 routes
        dev red
```

### Many routes over one path

```bird
protocol indirect {
        mpls { table labels; label range dynamic; };
        mtu 1500;                               # the largest packet with labels, 1280 to 65520
}
protocol bgp pe8 {
        local 192.0.2.1 as 65000;
        neighbor 192.0.2.8 as 65000;
        ipv4 { gateway indirect; import all; export none; };           # besides `direct` and `recursive`
}
protocol static far {
        ipv4;
        gateway indirect;                       # of `recursive` routes; the default is `recursive`
        route 203.0.113.0/24 recursive 192.0.2.8;
}
```

With `gateway indirect`, routes get a local label of their next hop, and only the route for this label changes when the path
moves. Each packet goes through the kernel twice. Without protocol `indirect`, it is the same as `gateway recursive`. When to use
it, what it costs and what to look at is in [MPLS.md](MPLS.md#many-routes-over-one-path-gateway-indirect).

- The option is not for channels `evpn` and `flow`, nor for source-specific static routes.
- There can be one protocol `indirect`, for all tables and VRFs.
- `show indirect` shows the next hops with their labels, paths and numbers of routes. The reply code is 1040.

### The attribute Prefix-SID of BGP

It has an index from which every router makes its label for a network (RFC 8669), or the SIDs of a
service over SRv6, such as a VPN (RFC 9252). Interior neighbors get it as it was received. Others do
not belong to the same domain of segment routing, unless the channel says so:

```bird
ipv4 table labelled;

protocol static {
        ipv4 { table labelled; };
        route 192.0.2.1/32 via "lo" { bgp_prefix_sid_index = 1; };
}

protocol bgp pe9 {
        local 192.0.2.1 as 65001;
        neighbor 192.0.2.9 as 65009;            # another AS of the same operator
        ipv4 mpls {
                table labelled;
                import all;
                export all;
                prefix sid on;                  # accept and send the attribute
        };
}
```

Without the option, the attribute is removed from routes of an exterior neighbor and not sent to it,
and routes of VPN and EVPN with a SID are neither accepted nor sent, because the neighbor would take
parts of the SID for a label. `prefix sid off` does the same for an interior neighbor.

Routes of VPN and EVPN with a SID are not sent with another next hop, because packets would come to us,
and we have no SID for them. So a neighbor in another AS needs `next hop keep` as well.

`show route all` shows the contents:

```
BGP.prefix_sid: index 20, srgb 16000-23999
BGP.prefix_sid: l3 2001:db8:a2:: End.DT4 structure 32/16/16/0 bits 48-63 in label
```

Filters know the whole attribute, `bgp_prefix_sid`, only for `defined` and `unset`. Its parts are
`bgp_prefix_sid_index`, which can be set, also for an own route, and `bgp_srv6_l3_sid` and
`bgp_srv6_l2_sid`, which can be read. Bits of a SID which are in the label are zero there. To keep routes of
VPNs with a SID away, use `prefix sid off` and not `unset(bgp_prefix_sid)`: without the attribute, the rest of the
SID in their label field is a wrong label.

## LDP

A protocol which the original does not have. [MPLS.md](MPLS.md) explains all options, with a complete VPN over it.

```bird
ipv4 table lsp4;

protocol ldp {
        ipv4 { table lsp4; };                   # paths; a VPN uses them by `igp table lsp4;` in its channel of BGP
        mpls { table labels; };
        interface "eth*" { hello 5; hold 15; bfd; };
        neighbor 192.0.2.9 { password "secret"; };
}
```

## RSVP-TE

Tunnels over a chosen way, which the original does not have. [MPLS.md](MPLS.md#rsvp-te-tunnels-over-a-chosen-way) explains all
options, with a complete VPN over a tunnel.

```bird
ipv4 table lsp4;

protocol rsvp {
        ipv4 { table lsp4; };                   # paths; a VPN uses them by `igp table lsp4;` in its channel of BGP
        mpls { table labels; };
        interface "eth*" { refresh 30 s; hello 9 s; bfd; };
        tunnel "to pe9" {
                to 192.0.2.9;
                path { 10.0.1.2; loose 192.0.2.7; };    # tried in this order
                path igp;
        };
}
```

## Segment routing

SR-MPLS in one area of OSPFv2, which the original does not have. [MPLS.md](MPLS.md#segment-routing) explains all options, with a
complete VPN over it and the way from LDP to segment routing.

```bird
ipv4 table lsp4;

protocol ospf v2 ospf1 { ipv4 { import all; }; area 0 { interface "lo" { stub; }; interface "eth*" { type ptp; }; }; }
protocol kernel { mpls { table labels; export all; }; mpls setup on; }

protocol sr {
        igp ospf1;                              # may be left out when there is one
        ipv4 { table lsp4; };                   # paths; a VPN uses them by `igp table lsp4;` in its channel of BGP
        mpls { table labels; };
        prefix sid 192.0.2.1/32 index 1;        # our loopback; also { php off; }, { explicit null; }, { anycast; }
        interface "eth1" { adjacency sid 15001; };
}
```

The label ranges `srgb` (16000 to 23999) and `srlb` (15000 to 15999) are there without a definition when a protocol `sr` uses the
MPLS domain. Another range must not overlap with them.

## BFD

```bird
protocol bfd {
        interface "eth*" {
                interval 50 ms;
                dampening { half life 5 s; reuse 1000; suppress 2000; max suppress time 20 s; };
                ttl security hops 1;            # or on, off, tx only
                tx dscp 48;
                tx priority 7;
        };
        multihop 10.1.0.0/16, fd00::/8 {        # some neighbors only
                interval 300 ms;
                demand;                         # demand mode, RFC 5880 6.6
        };
}
```

## OSPF

```bird
protocol ospf v2 {
        router information;                     # RFC 7770; segment routing announces it in any case
        traffic engineering;                    # RFC 3630, OSPFv2 only
        graceful restart aware;
        graceful restart max time 600;          # as a helper
        spf delay { initial 50 ms; short 200 ms; long 5 s; learn 500 ms; holddown 10 s; };
        area 0 {
                interface "eth*" {
                        secondary;              # secondary addresses too
                        link damping { half life 10; suppress 2000; reuse 750; max suppress time 60; };
                        neighbor damping;
                        te metric 20;           # for paths with constraints, default: the cost
                        admin group 3, 40;      # colors of the link, 0 to 1023
                        srlg 100, 200;          # links which fail together
                };
        };
        area 1 {
                interface "eth9";
                virtual link 192.0.2.9 { tx dscp 48; tx priority 7; };
        };
}
```

`link damping` and `neighbor damping` have the parameters `half life`, `suppress`, `reuse` and
`max suppress time` with the meaning they have in `import damping`. `spf delay` is RFC 8405.

`traffic engineering` announces an address of the router and all links to neighbors in opaque LSAs, with
the attributes given for their interfaces. This does not change any route. They are for programs and
protocols which compute paths, here and in other routers. The address is the router ID when an interface
of the protocol has it, otherwise that of a loopback. Bandwidth is announced when a protocol which
reserves it says how much there is. When the free bandwidth changes by less than a tenth, this is
announced after 30 seconds, larger changes at once.

`show ospf state` and `show ospf lsadb` tell what LSAs about traffic engineering, segment routing and
router information say:

```
bird> show ospf state
...
        router 192.0.2.2
                distance 10
                router 192.0.2.1 metric 10
                stubnet 192.0.2.2/32 metric 0
                te address 192.0.2.2
                te link router 192.0.2.1 local 10.0.0.2 remote 10.0.0.1, te metric 20, groups 3 40
                capabilities help with graceful restart, stub router, traffic engineering
                sr algorithms 0, global labels 16000-23999, local labels 15000-15999
                prefix 192.0.2.2/32 index 2 node
                adjacency router 192.0.2.1 label 15001
```

## Babel, RIP

```bird
protocol babel {
        metric smoothing 4 s;                   # RFC 8966 A.3
        interface "eth*" { type wired; hello interval 4; };     # a unit is not necessary
}

protocol rip {
        interface "eth*" {
                authentication cryptographic;
                authentication length rfc;      # or trailer, auto
                password "secret" { algorithm hmac sha256; };
        };
}
```

## RPKI

```bird
protocol rpki validator {
        roa4 { table rpki4; };
        remote "rpki.example.net" port 324;
        backup remote "rpki2.example.net" port 324;     # used when the first one does not work
        transport tls {                                 # RFC 8210 9.2
                ca certificate "/etc/bird/ca.pem";
                certificate "/etc/bird/router.pem";     # optional, with the private key
                private key "/etc/bird/router.key";
                server name "rpki.example.net";         # optional
        };
}

protocol rpki validator2 {
        roa4 { table rpki4; };
        remote 192.0.2.10;
        transport tcp {
                authentication ao;
                keys { key { id 1; secret "secret"; algorithm hmac sha256; preferred; }; };
        };
}
```

## BMP

```bird
protocol bmp collector {
        station address "bmp.example.net" port 1790;    # a name, or ip <address>
        connect retry time 30;
        monitoring protocols "uplink*";                 # all BGP protocols by default
        monitoring rib in pre_policy;
        monitoring rib out pre_policy;                  # RFC 8671
        monitoring rib out post_policy;                 # needs export table in BGP channels
        monitoring rib local;                           # RFC 9069
        statistics interval 60;
        route mirroring;
        route distinguisher 65000:1 vrf "red";
        authentication md5;
        password "secret";
}
```

## MRT

```bird
protocol mrt dumps {
        table "master*";
        filename "/var/log/bird/rib.%F.%H%M%S";
        period 3600;
        dump on start;                          # the first one at once
        multicast no;                           # yes for tables of multicast routes
        messages to "/var/log/bird/updates.%F" {
                protocols "uplink*";
                received on;
                sent off;
                states on;
                extended timestamp on;          # microseconds
        };
}
```

## Filters

The operator `%`, custom attributes of route variables, `.label` of MPLS networks, `.ifindex` of
neighbor networks, sets of matching values of flow specifications and the constants of all
route sources:

```bird
attribute int my_attr;

function is_dns(prefix n) -> bool {
        return 17 ~ n.flow_proto && 53 ~ n.flow_dport;
}

filter additions {
        if source = RTS_RADV then reject;
        my_attr = net.len % 8;                  # remainder
        if bgp_aggregator_asn = 65000 then reject;      # also bgp_aggregator_id, bgp_aigp_metric
        if net ~ [ 192.0.2.0/24+ ] then damping = false;        # exempt from route flap damping
        accept;
}
```

The attributes `bgp_pmsi_type`, `bgp_pmsi_label`, `bgp_pmsi_endpoint` and `evpn_gateway` give access
to parts of EVPN routes, whose networks with IP prefixes have the type `NET_EVPN_PREFIX`.

For [ASPA validation on the receiving session](RFC.md#filters), set the local BGP
role and populate the ASPA table, for example from an RPKI cache. BGP enables the import
table automatically and rejects an explicit `import table off`. The filter decides which
results to accept. This example accepts both `ASPA_VALID` and `ASPA_UNKNOWN`.

```bird
aspa table customer_aspa;

protocol bgp downstream {
        local 192.0.2.1 as 65001;
        neighbor 192.0.2.3 as 65003;
        local role provider;
        ipv4 {
                import where aspa_check_session(customer_aspa) != ASPA_INVALID;
                export none;
        };
}
```

## Logs

```bird
log fixed "/var/log/bird.log" 1000000 all;      # a circle of a constant size
```
