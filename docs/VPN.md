# VPN and other special protocols

Additions to the protocols `l3vpn`, `evpn`, `bridge`, `aggregator` and `perf`
against BIRD 2.20.1. The rest is described in its documentation. Corrected defects
are listed in `docs/DIFFERENCES.md`.

## L3VPN

`rd auto` (or `route distinguisher auto`) assigns a route distinguisher of the form
`<router id>:<number>`, where the number is the lowest one not used by another
instance of the protocol. It does not change as long as the instance exists, even
over a restart of the protocol. It may change with a restart of the daemon when
instances were added or removed. `show protocols all` prints it.

`route origin <ec> | none` attaches a route origin community, such as `(ro, 65000,
1)`, to exported routes which do not have any. It identifies the site from which
the routes come (RFC 4364 7). It may be used in filters between the VRF and its
customers to prevent routes from returning to the site where they were learned.

```bird
protocol l3vpn customer1 {
        vrf "customer1";
        ipv4 { table aggregates; };
        vpn4 { table vpntab; };
        mpls { table labels; label policy vrf; };
        rd auto;
        route target (rt, 65000, 1);
        route origin (ro, 65000, 1);
}
```

Routes of a VRF are announced by BGP with the address of this router and the label of the
channel `mpls`; `next hop self` is not needed for that. A router which only distributes VPN
routes and does not forward packets has the option `next hop keep` in the channel of BGP: the
gateway of the route in the VRF and its labels are announced then.

Next hops of IPv6 routes of a VPN may be IPv4 addresses, as in a network of IPv4 with LDP (RFC 4659
3.2.1.2). They are accepted, found in the IPv4 table of the network, and announced when the
interface of the session has no IPv6 address. `extended next hop` in the channel announces
the address of an IPv4 session always.

Of several routes to a network, those with a next hop which can be reached come first, then
those whose neighbor is not down (the community LLGR_STALE), then rules of BGP decide.

Packets between routers of the network have MPLS labels. Encapsulation of MPLS in IP or
GRE (RFC 4023), mentioned as future work in the original, is not supported.

Routes whose service has a SID of SRv6 instead of a label (RFC 9252) are distributed by BGP, for example
by a route reflector, but not imported to a VRF. `show route` tells it: `not used as an MPLS route: the
service has an SRv6 SID`. The same is true for `evpn`.

## Aggregator

- `merge by filter <name>;` uses a filter defined elsewhere. The routes to be merged
  are available as `routes` in such a filter, and in all functions called by it:

```bird
filter shortest_path {
        for route r in routes do
                if ! defined(bgp_path) || r.bgp_path.len < bgp_path.len then bgp_path = r.bgp_path;
        accept;
}

protocol aggregator {
        table master4;
        peer table aggregates;
        export all;
        aggregate on net;
        merge by filter shortest_path;
}
```

  Outside of the aggregator, access to `routes` is a run-time error.

- `aggregate to <prefix>|length <number> [, ...];` merges routes of more specific
  networks. A route goes to the longest listed prefix which contains its network.
  Networks outside of all of them are shortened to the given `length`. When neither is
  possible, the network is not changed. The attribute `net` in `aggregate on`, which
  stays mandatory, means the resulting network then. Only IPv4 and IPv6 tables are
  supported.

```bird
protocol aggregator {
        table master4;
        peer table aggregates;
        export where net.len <= 24;
        aggregate to 10.0.0.0/8, 172.16.0.0/12, length 16;
        aggregate on net;
        merge by { accept; };
}
```

  Merged routes are `unreachable` unless `merge by` sets a destination, so they can be
  used as summary routes. Groups with 1000 routes or more are merged at most once per
  second.

- Within one aggregator, all groups for an output prefix must agree on the received MED and,
  for unicast, OTC. Otherwise the aggregator withdraws every group for that prefix. A missing
  MED differs from zero, even if an import filter assigns the same MED to every route.
  BGP also withholds the aggregate from each neighbor that contributed a route to it.
- A route merged from longer prefixes gets the attribute ATOMIC_AGGREGATE when AS numbers or
  communities of its components are missing in it, or when one of them has the attribute. BGP
  adds AGGREGATOR with the own AS number and router ID to it. `unset(bgp_atomic_aggr);` in
  `merge by` prevents both, `unset(bgp_aggregator);` in the export filter of BGP the second one,
  and `bgp_aggregator_asn` and `bgp_aggregator_id` may be set in `merge by`. The default ORIGIN
  is the least certain one of the components (`INCOMPLETE`, then `EGP`, then `IGP`). Neither
  `merge by` nor a BGP export filter can make it more certain than any contributing BGP route.
- NO_EXPORT, NO_ADVERTISE, NO_EXPORT_SUBCONFED and LLGR_STALE on a component restrict all
  groups for the same output prefix. A community added in `merge by` also applies to the merged
  route. To give the neighbor a new NO_EXPORT instruction, add it in the final BGP export filter.
- `aggregate on` accepts expressions without parentheses. An attribute in parentheses is
  an expression too: it is not copied to the merged route.
- `preference <number>` sets the preference of merged routes, which is 0 by default.

## Perf

Options of the original which are missing in its documentation:

- `attributes <number>` says for how many routes the block of attributes is looked
  up once. The default is 0, which means for every route.
- `keep <switch>` leaves the routes in the table instead of withdrawing them after
  the measurement. They stay there until the protocol goes down. Default: off.

```bird
protocol perf {
        ipv4;
        mode import;
        attributes 5;
        keep;
}
```

`crates/proto/perf/parse.py` turns log messages of the protocol into tables, and
graphs when `gnuplot` is installed.

## EVPN

The protocol is described in the manual of BIRD. It connects one bridge with an EVPN table,
with VXLAN between routers (RFC 8365). These are the differences and additions.

```bird
protocol evpn {
        eth { table etab; };
        evpn { table evpntab; };
        rd auto;
        route target (rt, 65000, 10);
        encapsulation vxlan { tunnel device "vxlan0"; router address 192.0.2.1; default yes; };
        vlan 10; vlan 20 { range 5; vni 2000; };
        duplicate detection { moves 5; time 180 s; hold time 1800 s; };
}
```

- `rd auto` chooses a free route distinguisher from the router ID, as with L3VPN. Targets may
  be `none`, `all` (for import only) or `[]`.
- `default` in the block `encapsulation`: use this encapsulation for routes without any
  community which says what it is. Such routes are not used otherwise.
- Untagged traffic: without `vlan`, the instance has one network with the options `vni`,
  `vid` and `tag`. The VNI and the address of the router are learned from the device when they
  are missing, and `show protocols all` shows them. With `vlan`, the option `vni` has to be
  given to have such a network too. On a bridge with VLAN filtering, it is the VLAN which is
  the default for ports (`vlan_default_pvid`) unless `vid` says otherwise.
- Only addresses which are not behind the tunnel device are announced. The kernel should not
  learn addresses from there (options `nolearning` of the device and `learning off` of its
  port), but if it does, routes from EVPN replace them.
- Without `vlan`, the device may have a fixed VNI. More networks need the options `external`
  of the device and `vlan_tunnel on` of its port.
- The channel `mpls` is accepted for compatibility, but not used: MPLS is not supported as an
  encapsulation of EVPN, only VXLAN is.

### Addresses which move

Every router announces addresses of its hosts. When an address appears here and another router
has announced it before, it has moved: our route gets a higher sequence number in the community
MAC mobility (RFC 7432 7.7). When a route with a higher number comes, the address has moved
away: the remote route gets a preference higher than the local one, so it replaces the entry in
the bridge, and our route is withdrawn. For equal numbers, the lower router address wins.
After the last number, the next one is zero. A route with the community LLGR_STALE, whose router
is down for a long time, does not win over any other route or a local address.

Addresses from protocol static and those with `kbr_source` `KBR_SRC_LOCAL` or
`KBR_SRC_STATIC` do not move. They have the static flag and win over any other. When an address
which is static at another router is learned here, a warning is logged.

An address which has moved here five times in three minutes is probably used by two hosts. It is
logged and frozen: the local host is used and our route is withdrawn, so routers do not
announce it in turns for ever. That ends when one of them does not announce it any more, or
after `hold time` if it is set. `moves` and `time` change the limits and `duplicate detection
off` turns it off.

A filter of the channel `eth` which assigns `preference` to routes from EVPN also decides about
their use instead of the rules above.

### Routes of other types

EVPN routes of all types are received, kept, shown, filtered and forwarded by BGP. Those with an
IP prefix which do not say how to forward packets (RFC 9136 3.2) are withdrawn. The protocol
uses the types 2 (MAC/IP advertisement) and 3 (inclusive multicast). Therefore:

- Routes of ethernet segments (type 4) and ethernet auto-discovery (type 1) have no effect on
  forwarding. The procedures of multihoming (RFC 7432 8), as the election of the designated
  forwarder, split horizon, aliasing and mass withdrawal, are not implemented. A site
  must not be connected to two routers which run this protocol.
- IP addresses in routes of type 2 are kept but not used, there is no suppression of ARP.
  Routes with IP prefixes (type 5) are not used either.

## Bridge

The protocol synchronizes an ethernet table with a Linux bridge, as described in the manual
of BIRD. Its channel exports all routes to the zero address, which are destinations of
flooded frames, and the best route to any other address.

- Routes learned from the bridge have the preference 100 by default, more than the 80 of
  routes from EVPN: a host connected to this router is reached directly. The option
  `preference` of the channel changes that. Addresses learned from traffic of a VXLAN device
  have 0, so any other route to them is better.
- The attribute `kbr_source` tells where a learned entry comes from. It has the type
  `enum kbr_source` with values `KBR_SRC_BIRD`, `KBR_SRC_LOCAL` (address of an interface),
  `KBR_SRC_STATIC` (added by the administrator) and `KBR_SRC_DYNAMIC` (learned from
  traffic). For example, `import where kbr_source = KBR_SRC_DYNAMIC;` hides addresses of the
  router itself. `show route` shows it as one of the letters `B`, `L`, `S` and `D`.
- With `vlan filtering`, only entries with a VLAN ID (VID) pass between Bridge and the kernel.
  With filtering off, only entries without a VID pass. Adding, replacing or deleting
  a `master` entry without a VID can affect the same MAC on every VLAN of the target port,
  even if the Linux bridge filters VLANs. If other programs manage FDB entries for individual
  VLANs, enable filtering on both the Linux bridge and BIRD's `bridge` protocol and specify
  the VID for each entry. Bridge can defer changes on ports with many VLANs until a full scan.
  The export count alone does not confirm installation. Check the FDB on the affected ports.
  If you change port membership outside BIRD, pause updates and complete a scan with
  `reload in b` (for a bridge protocol named `b`) before sending further updates.
  An untagged write using stale membership can overwrite another writer's entry.

Protocol EVPN asks for VLANs on the port with its VXLAN device, and Bridge configures them.
VLANs of this port are managed completely then: those nobody has asked for are removed. All
changes are taken back after EVPN or Bridge stops. There are two kinds of VXLAN devices:

- With the options `external` and `vlan_tunnel on`, as in the manual, VLANs are mapped to
  network identifiers (VNI) as EVPN requests it.
- A device with a fixed VNI carries one VLAN. Its port becomes an untagged member of it.
