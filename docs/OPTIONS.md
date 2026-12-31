# New options

All additions to the configuration language of BIRD 2.20.1 in one place, with an example of
each. A configuration without them works as before, and their names are not reserved: when it
uses them as names of its own, it keeps its meaning. What they are for and where the original
differs is in [DIFFERENCES.md](DIFFERENCES.md). Details of route flap damping are in
[DAMPING.md](DAMPING.md), those of `l3vpn`, `evpn`, `bridge`, `aggregator` and `perf` in
[VPN.md](VPN.md).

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

## BGP

```bird
protocol bgp downstream {
        local 192.0.2.1 as 65001;
        neighbor 192.0.2.3 as 65003;
        graceful restart;
        graceful restart stale time 600;        # limit for the end of the initial transfer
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

`show bgp statistics [<name>]` shows numbers of messages, of octets and of established sessions.

## MPLS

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
- A route `unreachable` is no way, so the next table is asked. A route `blackhole` or `prohibit` is one.
- A VPN needs a path: with a plain route its packets would come to the next router with just the label of the VPN, which
  it does not know (RFC 4364 5). When a protocol makes paths (`ldp`, `rsvp`, `sr`) and the channel of a labelled family does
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
`not in the kernel` that a protocol `kernel` could not install the route. Asked for a label which
nobody has, the command tells whether it is free, rests after its last use, or is still in the
kernel since before a restart with `-R`. Labels of MPLS routes written in the configuration of
protocol `static` are not taken from a range. The command does not know them, `show route table`
does. The reply codes are 2030 for the heading and 1030 for the rest.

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
        router information;                     # RFC 7770
        graceful restart aware;
        graceful restart max time 600;          # as a helper
        spf delay { initial 50 ms; short 200 ms; long 5 s; learn 500 ms; holddown 10 s; };
        area 0 {
                interface "eth*" {
                        secondary;              # secondary addresses too
                        link damping { half life 10; suppress 2000; reuse 750; max suppress time 60; };
                        neighbor damping;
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

## Logs

```bird
log fixed "/var/log/bird.log" 1000000 all;      # a circle of a constant size
```
