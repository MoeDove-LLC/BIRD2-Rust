# Differences of bird5 from main

The branch `main` behaves as BIRD 2.20 does, also where BIRD does not follow an RFC. The
branch `bird5` follows the RFC. This is the list of changes to know before a configuration
is moved from `main`; "Old behaviour" is the way back, when there is one. Differences which
both branches have from BIRD are in [DIFFERENCES.md](DIFFERENCES.md). Where it or
[OPTIONS.md](OPTIONS.md) says something else about a default value or a behaviour, this
document is right for `bird5`.

Written by `tools/bird5.py doc` from `upstream/bird5.toml`.


## MPLS

- **Stacks of 16 labels** (RFC 3031 3.9, no limit of depth)
  - Before: At most 8 labels in configuration, filters, received routes and next hops.
  - Now: At most 16, as repair paths, policies and services together need more than 8.
- **Labels after a restart** (RFC 4781 5, RFC 3478 3.2)
  - Before: After a restart with `-R`, labels were given from the lowest one again, and label routes of the previous daemon were replaced or removed at the first scan. A neighbor could use a label which already led elsewhere. With `graceful restart` of protocol `kernel`, new label routes waited for the end of the recovery.
  - Now: BIRD checks ownership again before removing or replacing a batch of labels. An acknowledgement of an earlier write does not prove that BIRD still owns the label. A kernel instance in the same daemon can hand over confirmed routes. The new daemon reserves old labels of uncertain ownership, even after recovery, and leaves their routes untouched. Neither a request for a particular label nor exhaustion of the range permits reuse. Allow spare labels for new bindings. A route needing a label may have to wait. A returned LDP label can wake a waiting route immediately if it is free. A label held for a neighbor cannot be used during the hold period. A waiting route can need a reload afterwards.
- **Weights and MTU of label routes**
  - Before: Weights of next hops and `krt_mtu` of label routes were ignored, so packets were divided equally.
  - Now: Packets are divided by the weights. For the usual module of the kernel, next hops are repeated, at most 16 in sum, so 1 : 256 becomes 1 : 15. The module mpls-router-enhanced is recognized and gets the weights and the MTU of `krt_mtu`, which includes the labels.
- **Settings of the kernel for labels** (RFC 8402 8.1)
  - Before: When the kernel had no module for MPLS or accepted no labels, each label route was sent and refused at every scan with the message of the kernel only.
  - Now: The kernel protocol reports missing settings and checks them again at each scan. With `mpls setup on;` it can raise `net.mpls.platform_labels` and enable input on `lo` and the interfaces registered by `sr` and `rsvp`. Set `net.mpls.conf.IF.input` by hand on the interfaces which should accept labels from LDP or directly connected BGP neighbors. `show mpls kernel` shows the capabilities of the kernel and which interfaces accept labels.

```bird
protocol kernel {
        mpls {
                table labels;
                export filter { krt_mtu = 9000; accept; };      # MTU of label routes
        };
        mpls setup on;                          # change settings of the kernel, off by default
}
```

- **Label routes which lead nowhere**
  - Before: A label route with the destination `unreachable`, `blackhole` or `prohibit` was exported to protocol `kernel`, marked by `!` and counted as refused by the kernel, so every interface which came up caused a scan.
  - Now: Protocol `kernel` rejects such routes, as the kernel drops packets with unknown labels anyway. They are not counted as exported, have no mark and cause no work.
- **Label routes of other programs**
  - Before: When another program had a route for a label which BIRD exported too, the kernel refused that of BIRD. But when this was changed or withdrawn later, the route of the other program was replaced or deleted, because the kernel does not look at the origin of label routes.
  - Now: A label route of another program is never changed. The route of BIRD for the same label waits with the mark `!` and is tried again by every scan.
- **One local label for each egress router**
  - Before: Next hops of BGP channels were `direct` or `recursive`. When the path to another router moved, each of its routes was changed in the kernel, one after another.
  - Now: With `gateway indirect` in a channel of BGP or in protocol `static`, routes get a local label of the other router with the interface `lo`, and only the route for this label changes when the path moves. Protocol `indirect` has the MPLS channel for these labels, which needs the same table as that of protocol `kernel`. Without it, without a free label, or when the kernel cannot do what is needed, routes have their usual next hops and the log says why. `show indirect` shows routers, labels, paths and numbers of routes. Each packet goes through the kernel twice, and large TCP transfers become slower, so the option is off by default.

```bird
ipv4 table lsp4;                        # paths to other routers

protocol indirect {
        mpls { table labels; };
        mtu 1500;                               # the largest packet with labels
}
protocol bgp pe9 {
        local 192.0.2.1 as 65000;
        neighbor 192.0.2.9 as 65000;
        ipv4 { igp table lsp4, master4; gateway indirect; import all; export none; };
}
```


## Protocol rip

- **Dead neighbors on demand circuits** (RFC 2091 6.3, 3.1)
  - Before: Routes of a neighbor on a demand circuit stayed for ever when it was gone, also when it did not acknowledge updates any more. Only BFD or the loss of the link removed them.
  - Now: A neighbor which has not acknowledged an update, or has not sent the table it was asked for, for `timeout time` (180 s by default) is lost: its routes are removed and advertised as unreachable for `garbage time`. It is asked for its table, at most once a minute later on, and when it returns, both sides send everything at once. A neighbor which has nothing to answer is still presumed to be reachable.
  - Old behaviour: `timeout time` with a high value

```bird
protocol rip {
        ipv4 { export all; };
        interface "isdn*" {
                demand circuit;
                timeout time 600;       # how long a neighbor may not answer
        };
}
```

- **RIPv2 entries without a mask** (RFC 2453 4.3)
  - Before: An entry with a zero mask and a nonzero address became the default route. A diagnostic request with such an entry was answered with the metric of the default route.
  - Now: A zero mask on a nonzero address means the mask is missing. Responses and individual queries use the subnet that matches the sender on the receiving interface. Within that subnetted network a destination can be a subnet or a host. Elsewhere only aligned classful networks are accepted. An ambiguous entry is ignored in a response and answered with infinity in a query.
- **Metric zero and network zero in RIP** (RFC 2453 3.9.2, RFC 2080 2.4.2)
  - Before: Routes with the metric 0 were accepted and won over all others. 0.0.0.0/8 and longer prefixes of 0.0.0.0, and ::/128, were accepted too. A filter with `rip_metric = 0` made us send zero.
  - Now: Such routes are ignored with the message "invalid metric" or "invalid prefix", in RIPv1, RIPv2 and RIPng. When a filter sets `rip_metric = 0` for an exported route, it is reported as other wrong values are, and 1 is sent.
- **Next hops on demand circuits** (RFC 2091 5.3)
  - Before: Routes via another router of the same link were advertised with its address as the next hop, also on demand circuits.
  - Now: The next hop is always zero on demand circuits, which means the sender, and RIPng sends no next hop entry there. A change of just the next hop does not cause an update there.
- **Length of RIP authentication data** (RFC 4822 2.1, RFC 2082 3.1)
  - Before: The field with the length was 20 for keyed MD5 by default, as in BIRD: the length of the code and of the header of the trailer.
  - Now: It is the length of the code, 16 for MD5. Both values are accepted, as before; the field is covered by the code, so this is no loss of security.
  - Old behaviour: `authentication length auto`

```bird
protocol rip {
        ipv4 { export all; };
        interface "eth*" {
                authentication cryptographic;
                authentication length auto;     # as BIRD does; the default is rfc
                password "secret";
        };
}
```

- **Long keys of HMAC in RIP** (RFC 4822 2.5)
  - Before: Keys were used as RFC 2104 says: only those longer than a block of the hash function (64 or 128 octets) were hashed.
  - Now: Each key which is longer than the authentication code is hashed first. Received packets are accepted in both forms, so routers can be changed one after another. A new neighbor which uses the other form than we do is reported by a warning, as it may refuse our packets.
  - Old behaviour: `authentication long keys whole`

```bird
protocol rip {
        ipv4 { export all; };
        interface "eth*" {
                authentication cryptographic;
                authentication long keys whole;         # as BIRD does; the default is hashed
                password "0123456789abcdef0123456789abcdef0123" { algorithm hmac sha256; };
        };
}
```

- **Random time between triggered updates of RIP** (RFC 2453 3.10.1, RFC 2080 2.5.1)
  - Before: The next triggered update was possible after exactly 5 s, or half of `update time` when that is shorter.
  - Now: It is possible after a random time from 1 to 5 s, and never later than half of `update time`. A regular update which is due replaces it, as before.
- **Tags of RIP routes with several next hops** (RFC 2453 4.2, RFC 2080 2.1)
  - Before: When routes with the same metric had different tags, the route made of them had the tag 0 and was advertised without one.
  - Now: It has the tag of the first of them, which is the route RIP would use without multipath routes. The others add only their next hops.
- **The last key of RIP has expired** (RFC 4822 5.1)
  - Before: When the last key of cryptographic authentication expired, nothing was sent or accepted any more. There was only the message "No suitable password found for authentication", without the interface and the key.
  - Now: The key which expired as the last one is used until there is another valid one, also after a restart. It is accepted as long as it would be used for sending, also when a new key is already valid for received packets only. Every expiration is logged with the interface and the key ID, and so is the use of an expired key. Packets without authentication are never sent.
  - Old behaviour: `authentication fail secure`

```bird
protocol rip {
        ipv4 { export all; };
        interface "eth*" {
                authentication cryptographic;
                authentication fail secure;     # do not use the last key after its end
                passwords {
                        password "first" { id 1; algorithm hmac sha256; to "2030-01-01"; };
                        password "second" { id 2; algorithm hmac sha256; from "2029-12-01"; };
                };
        };
}
```


## Protocol l3vpn

- **VPN routes with an unreachable next hop** (RFC 4271 9.1.2)
  - Before: Among routes from several routers to one network of a VRF, the one with the better attributes of BGP or the lower metric won, even when its next hop could not be reached.
  - Now: L3VPN ranks usable imports across route distinguishers, comparing MED within each neighboring AS. If no path is usable, a local discard in the VRF prevents fallback to a less specific route. A failed site lookup cannot supply a VPN advertisement. An explicit discard remains a policy choice. EVPN compares reachable paths before considering MAC mobility. For a directly connected PE with a separate loopback, an LDP implicit null mapping for that host permits the VPN label alone. An ordinary IP route through the same gateway does not.
- **Stale routes in L3VPN and EVPN** (RFC 9494 4.4)
  - Before: The community LLGR_STALE was not considered when routes of several routers were compared, so the route of a router whose session is down could win.
  - Now: Such a route is the last choice in l3vpn and evpn, before local preference and before the number of MAC mobility. In evpn it also loses against a local address, which is announced again. An address which comes here gets a number after the latest one of all routes, stale ones included.

## BGP: messages and routes

- **Communities and OTC of converted routes** (RFC 1997, RFC 9234 5, RFC 9494 4.3)
  - Before: A route from a BGP neighbor which went through l3vpn or got a source of its own in the aggregator was exported by BGP in spite of NO_EXPORT, NO_ADVERTISE, NO_EXPORT_SUBCONFED, LLGR_STALE or OTC.
  - Now: Conversion through l3vpn and aggregation preserve propagation restrictions. Groups of the same output prefix in one aggregator share them. If components disagree on the received MED or, for unicast, OTC, the aggregator withdraws all groups for that prefix. A missing MED differs from zero even when an import filter assigns the same MED to every route. BGP withholds each aggregate from its contributing neighbors. A community set in `merge by` also applies to the aggregate. To give the neighbor a new NO_EXPORT instruction, set it in the final BGP export filter. A neighbor must understand long-lived restart to receive LLGR_STALE. On unicast sessions with roles, a route carrying OTC cannot go to a provider, peer or route server. At a confederation boundary, an OTC added on export must use the confederation identifier. A known member number cannot leave the confederation, even after a filter rewrites AS_PATH. BIRD identifies members from the receiving session and confederation path segments. BIRD also checks members configured on other sessions of each contributing confederation and of the exit confederation. Changes to those memberships trigger a new export pass on affected unicast channels. If an OTC set by the merge matches members of several contributing confederations, BIRD withholds the aggregate from member eBGP sessions.
  - Old behaviour: `interpret communities off` for NO_EXPORT, NO_ADVERTISE and NO_EXPORT_SUBCONFED only
- **Unknown attributes of converted routes** (RFC 4271 5)
  - Before: Unknown transitive attributes of a route which went from one session to another through l3vpn or an aggregator were sent without the flag Partial.
  - Now: Unknown transitive attributes get Partial as on other forwarded routes. A new optional transitive attribute attached to a learned route after VPN conversion also gets Partial. Locally originated routes keep their own attributes complete.
- **Invalid EVPN IP prefix routes** (RFC 9136 3.1, 3.2)
  - Before: EVPN routes of type 5 were accepted and passed on with any combination of fields.
  - Now: They are treated as withdrawn, with a message, when there is neither a label nor an overlay index (ESI, gateway or MAC address of the router), when ESI and gateway are both set, or when the MAC address of the router is a multicast or broadcast one and there is no gateway.
- **Routes whose next hop is not resolvable are not used** (RFC 4271 9.1.2, 9.1.2.1)
  - Before: A BGP route with an unresolvable next hop could be selected, was written to the kernel as unreachable and announced to neighbors.
  - Now: BGP keeps the route but excludes it from selection, installation, pipes and announcements until its next hop resolves. An explicit static `blackhole` or `prohibit` resolves the lookup. An explicit static `unreachable` does too in the last or only IGP table. In an earlier table it lets the lookup continue. A local discard protecting an unresolved destination cannot resolve another route. `show route` gives the reason and `show protocols all` counts the unused routes.
  - Old behaviour: `allow unresolved next hop on` for failed recursive lookups in the BGP channel, default off

```bird
protocol bgp {
        local 192.0.2.1 as 65001;
        neighbor 192.0.2.7 as 65001;
        ipv4 { import all; export all; allow unresolved next hop; };
}
```

- **Routes refused by the kernel are not announced** (RFC 4271 9.1.3)
  - Before: A route which the kernel had refused had only the mark `!` in `show route` and was announced, so neighbors sent packets to a router which dropped them.
  - Now: The kernel protocol reports a refused network to the table. By default BGP withholds routes to it until installation is confirmed. `File exists` alone proves neither that the right route is installed nor that BIRD owns it. A conflicting route stays untouched and BIRD retries the installation even with `scan time 0`.
  - Old behaviour: `allow uninstalled routes on` (channel option of BGP, default off)

```bird
protocol bgp {
        local 192.0.2.1 as 65001;
        neighbor 192.0.2.7 as 65001;
        ipv4 { import all; export all; allow uninstalled routes; };
}
```

- **The right route with deterministic MED after a loss of several next hops** (RFC 4271 9.1.2.2 c)
  - Before: With `deterministic med`, when several routes from one neighboring AS changed their next hops at once, marks of suppressed routes were taken from the state before the first change. The remaining good route could stay suppressed and lose against a worse one from another AS.
  - Now: Each change works with the present marks, as in the original.
- **AS 0 in AS_PATH and AGGREGATOR** (RFC 7607 2, RFC 7606 7.2 and 7.7, RFC 6793 6)
  - Before: Routes with AS 0 in AS_PATH, AS4_PATH, AGGREGATOR or AS4_AGGREGATOR were accepted and passed on, and filters could send them.
  - Now: A received route with AS 0 in its path is treated as withdrawn. AGGREGATOR, AS4_PATH and AS4_AGGREGATOR with AS 0 are discarded. A path to which a filter has added AS 0 is not sent (`Malformed AS_PATH attribute - reserved AS number (0)`), and such an AGGREGATOR is left out with a warning.
- **Capability for multiple labels** (RFC 8277 2)
  - Before: Labels of a network were read up to the bottom-of-stack bit and any number of them was sent, without asking whether the neighbor can handle it. There was no capability.
  - Now: Without the capability (code 8) of both neighbors, a network has one label whatever its bottom-of-stack bit is, and a network with more labels is not sent. The new channel option `multiple labels` announces the capability. It is on by default with 8 labels for `ipv4 mpls`, `ipv6 mpls`, `vpn4 mpls` and `vpn6 mpls`. Networks with more labels than the neighbor announces are not sent, and a message with more labels than we announce is treated as a withdrawal.
  - Old behaviour: `multiple labels always` in the channel: stacks are sent and expected without the capability, as BIRD 2.20 does. It is needed for a neighbor with BIRD 2.20 which announces networks with more than one label.

```bird
protocol bgp {
        local 192.0.2.1 as 65000; neighbor 192.0.2.2 as 65000;
        mpls { label policy prefix; };
        vpn4 mpls {
                table vpntab; import all; export all;
                multiple labels 4;      # receive up to 4 labels; or a switch, or `always`
        };
}
```

- **Own cluster ID in routes from neighbors which are not clients** (RFC 4456 8)
  - Before: A route with our cluster ID in CLUSTER_LIST was ignored only when it came from a client.
  - Now: It is ignored from all internal neighbors. For a session which is not with a client, our cluster IDs are those of all client sessions with the same local AS and router ID. Two reflectors with the same cluster ID do not use each other's routes from their common clients any more.
  - Old behaviour: `allow local cluster id`

```bird
protocol bgp {
        local 192.0.2.1 as 65000; neighbor 192.0.2.2 as 65000;
        allow local cluster id;         # use also routes which have been in our cluster
        ipv4 { import all; export all; };
}
```

- **prefer older inside a confederation** (RFC 5004 3)
  - Before: With `prefer older`, the older of two equal routes from other members of the confederation was preferred.
  - Now: The option applies only to routes from outside of the confederation. Among members, the router ID decides.
- **Repeated large communities** (RFC 8092 3)
  - Before: Repeated values of a large community were kept in the route and sent.
  - Now: They are removed on receipt, where the first one stays, and never sent, whatever a filter has done.
- **Deterministic comparison of MED** (RFC 4271 9.1.2.2 c)
  - Before: MED was compared between pairs of routes, so the best route could depend on the order in which routes came. The right selection was behind `deterministic med`, which compared all routes of a network for each change.
  - Now: The deterministic selection is the default. It is done only when a network has routes of more neighboring ASs and different values of MED in one of them, and when the changed route has been or gets better than others of its group. `show route` marks suppressed routes (`100-`) in such networks only; a mark may stay for a while when the difference is gone. Sorted tables do not use it and are still accepted when the option is not given.
  - Old behaviour: `deterministic med off`
- **Validation of flow specifications from external neighbors** (RFC 8955 6, RFC 8956 5, RFC 9117 1 and 4)
  - Before: Flow specifications were validated only with `validate on`, so any neighbor could ask to drop traffic of others.
  - Now: External sessions validate by default. Sessions inside the AS or confederation still require explicit validation. Failed rules stay available for revalidation but cannot displace a valid route or be exported. Validation uses the received originator and AS path on both sides, including after filter changes. For an external rule both received paths must have matching leftmost AS numbers. Only the corresponding unicast family supplies coverage. Every eligible more-specific unicast path counts, even a backup. A locally originated rule may have another originator but still needs coverage and must pass the subnet check. Each session defaults to its own unicast table and warns when it has no matching channel. Validation builds a missing trie in place unless the configuration explicitly disables it.
  - Old behaviour: `validate off` in the channel
- **Communities on a route server** (RFC 7947 2.2, 2.2.4, RFC 8097 2)
  - Before: A route server acted on NO_EXPORT, NO_ADVERTISE and NO_EXPORT_SUBCONFED of its clients, and removed extended communities and unknown attributes which are not transitive.
  - Now: Between two route server clients, BIRD passes ordinary communities, non-transitive extended communities and unknown attributes by default. For routes from other neighbors, it applies the ordinary community restrictions. LLGR_STALE still requires a capable neighbor (RFC 9494 4.3). On eBGP, including between confederation members and between route server clients, BIRD discards the origin validation state extended community on receipt and omits it on export. It preserves this community on iBGP.
  - Old behaviour: `interpret communities on` for ordinary communities
- **The attribute Prefix-SID stays inside of the network** (RFC 8669 4, 5.1, 6 and 8, RFC 9252 7)
  - Before: The attribute (code 40) was unknown, so it was accepted from everybody and sent to everybody, whatever its contents were.
  - Now: It is known (`BGP.prefix_sid` in `show route all`, `bgp_prefix_sid` in filters) and checked. Neighbors in the same AS or confederation get it as it was received, without repeated TLVs of known kinds. From other neighbors it is discarded with a message, and it is not sent to them. A malformed one is discarded, or the routes are treated as withdrawn when they belong to a service over SRv6, a VPN or EVPN. `attribute bgp 40 bytestring <name>` works as before.
  - Old behaviour: `prefix sid on` in the channel, for a neighbor in another AS of the same operator

```bird
ipv4 table labelled;
protocol bgp {
        local 192.0.2.1 as 65001;
        neighbor 192.0.2.9 as 65009;            # another AS of the same operator
        ipv4 mpls { table labelled; import all; export all; prefix sid on; };
}
```

- **VPN routes with an SRv6 SID have no label** (RFC 9252 3.2.1, 5, 6 and 7)
  - Before: The label field of a VPN or EVPN route whose service has a SID of SRv6 has a part of the SID. It was taken for an MPLS label or a VNI, so packets were sent to a wrong place.
  - Now: Such a route is in the table of BGP, and a route reflector passes it on with its SID and label field, but `l3vpn` and `evpn` do not import it and no label is assigned to it. `show route` says `not used as an MPLS route: the service has an SRv6 SID`. A route without a valid SID is treated as withdrawn. A route with a SID is not sent with another next hop, nor to a neighbor for which `prefix sid` is off.
- **Routes over labelled paths are announced with our own address and label** (RFC 8277 3.2.2, RFC 4271 5.1.3)
  - Before: A static route whose next hop is reached with labels, for example over a static label route, was sent to interior neighbors with the gateway of the path as its next hop and with the labels of the path. That gateway is not the end of the path and has given the label to us only. In channels without labels, the gateway of a route with a label of its own (`via 10.0.0.9 mpls 77`) was sent as well, so neighbors sent plain packets there.
  - Now: Such a route is sent with our own address, and in labelled channels with our own label. In labelled channels, routes over a plain gateway with labels of their own are sent as before. A VPN route over a path for which this router has no label is not sent, and the log says `This router has no MPLS label for the route of a VPN`; a channel `mpls` in the protocol which makes the route gives it one. Routes of protocols which make paths are treated in the same way.
- **Messages about routes without a next hop name the tables** (RFC 4271 9.1.2)
  - Before: `show route` said `not used: next hop 10.9.0.1 is not reachable`.
  - Now: It says `not used: next hop 10.9.0.1 is not reachable in table master4`, or `in tables lsp4, master4`. Next hops which a filter has set are not looked for in a table, so their message is as before.

## Protocol evpn

- **Alert about a static address learned here** (RFC 7432 15.2)
  - Before: An address which another router announces as static and which is learned here was ignored silently.
  - Now: A warning is logged once for every appearance, at a limited rate: `e: Address 02:00:00:00:00:01 was learned here, but it is static at 192.0.2.2`.
- **Numbers of moves which go round** (RFC 7432 15)
  - Before: The sequence number of MAC mobility stayed at 4294967295 and was compared as a plain number, so an address which moved here after that number was not announced when the other router had a lower address.
  - Now: After the last number the next one is 0, and a number is later when it is less than half of the range ahead (as RFC 1982).

## BGP: next hops

- **Next hop and label of routes from a VRF** (RFC 4364 4.3.2)
  - Before: A VPN route made by l3vpn was sent to an internal neighbor with the gateway in the VRF, that is the address of the customer router, and with the labels of that gateway or label 3, unless `next hop self` was set.
  - Now: It is sent with the address of this router and the label assigned by the channel `mpls`, as with `next hop self`. The same holds for a route imported from the VPN and sent to a neighbor in the VRF.
  - Old behaviour: `next hop keep` in the channel, meant for routers which only distribute routes
- **IPv4 next hops of IPv6 VPNs** (RFC 4659 3.2.1.2)
  - Before: In a network with IPv4 only, VPN-IPv6 routes needed `extended next hop` on both sides. Without it, received ones with an IPv4 next hop were withdrawn, and own ones could not be sent.
  - Now: An IPv4 next hop of a VPN-IPv6 route is accepted and found in the IPv4 table (`igp table`). The IPv4 address of the session is announced when its interface has no IPv6 address.

## Protocol aggregator

- **ATOMIC_AGGREGATE and AGGREGATOR of aggregates** (RFC 4271 5.1.6, 5.1.7, 9.1.4, 9.2.2.2)
  - Before: A route merged by `aggregate to` had none of the attributes, even when AS numbers of its components were lost. With `bgp_aggregator` in `aggregate on`, AGGREGATOR of a component was copied.
  - Now: It gets ATOMIC_AGGREGATE when AS numbers or communities of a component are missing in it or a component has the attribute, unless the merge filter has set or unset it. AGGREGATOR of components is not copied; BGP adds the own one with the AS number (that of the confederation, if there is one) and the router ID, unless a filter has set or unset it.
  - Old behaviour: `unset(bgp_atomic_aggr);` in `merge by`; `unset(bgp_aggregator);` in the export filter of BGP for the second attribute alone
- **Origin of aggregates** (RFC 4271 9.2.2.2)
  - Before: A route merged by `aggregate to` was announced with the origin IGP, whatever its components had.
  - Now: An aggregate takes the least certain origin of its components, with INCOMPLETE before EGP and EGP before IGP. A missing origin counts as IGP on a local static route and INCOMPLETE on a learned BGP route. Neither the merge nor the export filter can make the origin more certain than that of a contributing BGP route.

## BGP: sessions

- **Unspecified neighbor addresses in BGP**
  - Before: A template could use `neighbor :: as 65002;` and leave the address to a protocol derived from it.
  - Now: BIRD rejects `::`, `0.0.0.0` and `::ffff:0.0.0.0` as individual neighbor addresses, even in a template. Use `neighbor as 65002;` in the template and, for example, `neighbor 192.0.2.2;` in the protocol. A `neighbor range` may still cover the entire address family.
- **BGP defaults in derived protocols** (RFC 8212 3, RFC 7311 3.3, RFC 8669 5.1 and 8)
  - Before: A protocol copied with `from` passed on the defaults it had received. An external session derived from an internal one could accept routes without an explicit import policy. A disabled parent could also reject connections to the child.
  - Now: Templates and concrete parents pass on explicit settings. Each session derives its AS numbers, reachability checks, gateway, next hop, IGP and validation tables, AIGP and Prefix-SID policy from its own settings. External neighbors outside the confederation need both policies on every address family. The child applies its own error handling and damping rules to inherited limits and damping settings. An explicit `long lived graceful restart off` on a channel overrides the session default. Turning this off or back on under a session configured as `aware` restarts the session. Sorted table requirements use the final table declaration. For equally specific incoming matches, an enabled protocol takes precedence. To retain a former default, configure it explicitly on the parent or child. Check both import and export policies before reloading.
- **A restart needs separate evidence of preserved forwarding** (RFC 4724 3, 4.2, RFC 8538 4, RFC 9494 4.2)
  - Before: The forwarding flag in the capabilities for graceful and long-lived restarts was set only after a start with `-R`. When just the session had ended, the neighbor removed our routes as soon as the session came back.
  - Now: The restart bit (R) reports local recovery. BIRD cannot verify that forwarding for every exported path of an address family survived an interruption. It leaves the forwarding bit (F) clear for both graceful and long-lived restarts, even with `-R` and when reconnecting to the same address. Neighbors can remove our old routes on reconnection, so traffic may be interrupted until the new announcements arrive.
- **Dynamic neighbors wait for the end of a planned restart** (RFC 4724 4.1)
  - Before: Protocols spawned after a start with `-R` announced routes and End-of-RIB at once, so neighbors removed routes which we had not learned again yet. The protocol with the range kept the recovery of the whole daemon open for the whole `graceful restart wait`.
  - Now: Spawned protocols take part in the recovery like others. The protocol with the range waits for `graceful restart time`: who comes later has removed our routes anyway.
- **Stale routes stay when the neighbor restarts again** (RFC 9494 4.2, RFC 8538 4.1)
  - Before: A second end of the session before End-of-RIB removed all routes which the neighbor had not announced again.
  - Now: They stay when long-lived graceful restarts are used for the address family, or when both sides support RFC 8538. When only RFC 4724 is used, they are removed as it asks. When the long-lived time ends during the transfer and the session ends before End-of-RIB, all routes are removed.
- **Address families with the long-lived restart only** (RFC 9494 4.2)
  - Before: Address families which the neighbor had listed only in the capability for long-lived graceful restarts waited for the regular restart time first.
  - Now: The regular time is zero for them, so their routes are long-lived stale at once. A long-lived time of zero, by the neighbor or by `max long lived stale time 0`, means that only the regular restart is used.
- **Missing capabilities are named and end attempts to connect** (RFC 5492 3, 5)
  - Before: The notification 2.7 had no data. A neighbor which had sent it was asked again at once without any capabilities, and a neighbor to which we had sent it after the delay for errors.
  - Now: The notification lists the missing capabilities as in OPEN, and both sides log their names. No side connects any more until the neighbor does, a command is given or the configuration changes. Only 2.4 leads to an attempt without capabilities.
  - Old behaviour: `refusal damping off` for connecting again after `error wait time`, `capabilities off` for an OPEN without capabilities
- **Long-lived graceful restarts are off by default** (RFC 9494 5)
  - Before: Routes of any neighbor which asked for it were kept for the long-lived time which the neighbor wanted.
  - Now: This is done only where `long lived graceful restart` is configured, in the protocol for all address families or in a channel for one. `aware` is new in channels. `require long lived graceful restart` alone gives a warning.
  - Old behaviour: `long lived graceful restart aware`

```bird
protocol bgp a5 {
        local 192.0.2.1 as 65001;
        neighbor 192.0.2.6 as 65006;
        ipv4 {
                import all;
                export none;
                long lived graceful restart aware;      # for this address family only
        };
}
```

- **Limit for End-of-RIB of a restarted neighbor** (RFC 8538 4.1, 9)
  - Before: Without `graceful restart stale time`, routes of a neighbor which had come back but never sent End-of-RIB stayed for ever.
  - Now: Without long-lived recovery, stale forwarding is limited to 180 seconds from the first disconnect, or 360 seconds if the returning neighbor reports a restart. The advertised Restart Time also bounds reconnection. With long-lived recovery the default wait for End-of-RIB starts at Established and expiry moves eligible routes into long-lived recovery. An explicit positive stale time starts at Established or the first BoRR and removes unconfirmed paths on expiry. Repeated BoRR does not extend the deadline. Zero disables this additional limit.
  - Old behaviour: `graceful restart stale time 0`
- **Send hold time of at least 8 minutes** (RFC 9687 6)
  - Before: The default of `send hold time` was twice the negotiated hold time.
  - Now: The default is the greater of 8 minutes and twice the negotiated hold time.
  - Old behaviour: `send hold time double`

```bird
protocol bgp a1 {
        local 192.0.2.1 as 65001;
        neighbor 192.0.2.2 as 65002;
        send hold time double;                  # twice the hold time, as in BIRD
        ipv4 { import all; export none; };
}
```

- **Send hold time is greater than the hold time** (RFC 9687 4.4)
  - Before: `send hold time` could be equal to the hold time, either as configured or after both were reduced to the hold time of the neighbor.
  - Now: It is at least one second longer.
- **Attempts to connect after a Cease** (RFC 4486 4, RFC 4271 8.1.1)
  - Before: After a Cease because of a shutdown, removal, rejection or missing resources, we connected again every `connect delay time` (5 s) for ever.
  - Now: The first attempt comes at the usual time, then the delay is doubled up to the second value of `error wait time` (300 s), also when sessions come up but last less than `error forget time` (300 s). After 1000 attempts, about three days, we wait for the neighbor. It may connect at any time, and `restart` resets all this.
  - Old behaviour: `refusal damping off`

```bird
protocol bgp a2 {
        local 192.0.2.1 as 65001;
        neighbor 192.0.2.3 as 65003;
        refusal damping off;                    # keep connecting at the usual pace
        ipv4 { import all; export none; };
}
```

- **Unwanted connections are answered** (RFC 4486 4)
  - Before: Connections from unknown addresses, to a disabled protocol or above `dynamic limit` were just closed.
  - Now: They get the notification 6.5 (Connection Rejected) before they are closed.
- **UPDATE before the first KEEPALIVE is an error** (RFC 6608 4)
  - Before: An UPDATE in the state OpenConfirm established the session.
  - Now: It is answered by the notification 5.2 and the session is closed.
  - Old behaviour: `allow missing keepalive`

```bird
protocol bgp a3 {
        local 192.0.2.1 as 65001;
        neighbor 192.0.2.4 as 65004;
        allow missing keepalive;                # old devices, which send UPDATE after OPEN
        ipv4 { import all; export none; };
}
```

- **Type of an unexpected message in the notification** (RFC 6608 4)
  - Before: Notifications about messages which are not expected in a state (5.1 to 5.3) had no data.
  - Now: The data is the type of the message, and its name is logged on both sides.
- **Long messages from a neighbor without the capability** (RFC 8654 4, 5, 6)
  - Before: With `enable extended messages`, a message over 4096 octets was refused unless the neighbor had announced the capability, too.
  - Now: Our own capability is enough. OPEN and KEEPALIVE are still limited to 4096 octets, and so is a notification for a neighbor without the capability.
- **Notification for a silent neighbor with long-lived restarts** (RFC 4271 6.5, RFC 4724 4, RFC 8538 4)
  - Before: When the hold timer expired and long-lived graceful restarts were negotiated, the connection was closed without a notification and routes were kept.
  - Now: The notification 4.0 is sent and routes are removed. When both sides announce RFC 8538 (`graceful restart notification` here), it is sent and routes stay, as before.
  - Old behaviour: `hold timer graceful`

```bird
protocol bgp a4 {
        local 192.0.2.1 as 65001;
        neighbor 192.0.2.5 as 65005;
        long lived graceful restart aware;
        hold timer graceful;                    # no notification, routes stay
        ipv4 { import all; export none; };
}
```

- **Changes of RPKI data are applied to received routes** (RFC 6811 4, RFC 9324 4 and 5)
  - Before: When ROA or ASPA tables changed, received routes were not validated again unless the channel had `import table` or `rpki reload interval`; there was only a warning.
  - Now: An import filter using ROA or ASPA validation, including through functions, requires a local copy of the received paths. Remove any conflicting import table off before upgrading. Disabling automatic reload or setting a reload interval still keeps that copy. Adding validation to a running session with no retained inputs withdraws the old results and requests a refresh, or restarts a session without refresh support. Use configure without soft for the first fill. During a graceful restart or an enhanced refresh, policy changes revalidate the saved paths without confirming them for the peer.

## BFD: sessions

- **First packets on point-to-point links** (RFC 5881 6)
  - Before: The first packet of a session (Your Discriminator is zero) was accepted only from the configured address of the neighbor, also on a point-to-point link. A tunnel whose ends use other addresses than expected got no session when both sides were passive or both addresses were wrong.
  - Now: On a point-to-point interface, a first packet sent to the local address of a session is accepted with any source address. Our packets still go to the configured address, and TTL and authentication are checked as before.
- **Neighbor which has started again** (RFC 5881 3)
  - Before: When a session was up, packets of a restarted neighbor (Your Discriminator zero, another My Discriminator) were refused as `mismatched remote id` until the detection time passed.
  - Now: Such a packet with TTL 255 belongs to the session of the link, so the session goes down at once and comes up again. It is still refused by sessions which accept a lower TTL (multihop, or `ttl security off`), and when it comes from or goes to other addresses than the packets of the known neighbor.
- **Idle interval of at least one second** (RFC 5880 6.8.3)
  - Before: `idle tx interval` below 1 s was used and announced while a session was not up.
  - Now: A session which is not up sends at most about one packet per second and announces 1 s. A smaller value gives a warning, also in the options `bfd { }` of BGP; it is still used as the time between verifications of the path in demand mode, where the session is up.
- **Held back intervals when a session goes down** (RFC 5880 6.8.3)
  - Before: An interval waiting for the confirmation of the neighbor kept its old value when the neighbor signalled that the session is down, so a session which was not up could send with a short interval.
  - Now: Waiting intervals are used as soon as the session leaves the state Up, whatever the reason is.
- **Answers to BFD polls are not mixed up** (RFC 5880 6.8.3)
  - Before: The next poll sequence began right after the first answer to the last one, so a late second answer was taken for the confirmation of a newer change. An answer was accepted even before a poll was sent. Two changes made together needed two sequences.
  - Now: When more than one packet of a sequence was sent, the next one waits until no more answers can come. Changes made together are told by one packet and confirmed by one answer. An answer to nothing is ignored.
- **Demand mode uses periodic packets for polls** (RFC 5880 6.5 and 6.8.4)
  - Before: With demand mode on our side only, each verification of the path sent an additional packet, and its detection time began with the request.
  - Now: The flag Poll is set in the next periodic packet, and the detection time begins with the first packet which has it.
- **Changes in demand mode are confirmed** (RFC 5880 6.6)
  - Before: With demand mode on either side, a changed multiplier or type of authentication was not confirmed by a poll, and a silent neighbor did not hear about it at all. The start of demand mode was confirmed only by the next verification.
  - Now: Every change of what packets say, and the start and end of demand mode, begins a poll sequence at once.
- **BFD tells changes at once** (RFC 5880 6.8.7 and 6.7.3)
  - Before: The state Init and a new multiplier were told by the next periodic packet, up to 0.9 s later. With `keyed md5` or `keyed sha1` the sequence number increased only once per second, so an old packet with another state could be replayed within that time.
  - Now: A packet which differs from the last one is sent immediately, and each such change increases the sequence number.
- **Source port of a BFD session** (RFC 5881 4)
  - Before: A change of `tx class`, `tx priority` or `ttl security` opened a new socket, so a running session continued with another source port.
  - Now: The new socket gets the port of the old one, and a session keeps its source port as long as it exists.
- **TTL of packets of direct BFD sessions** (RFC 5881 5)
  - Before: With `ttl security off`, packets of a direct session were sent with the default TTL of the system.
  - Now: Packets of direct sessions are always sent with TTL 255. `ttl security off` only means that the TTL of received ones is not checked, the same as `tx only`.
- **End of a BFD session is repeated until the neighbor reacts** (RFC 5880 6.8.16)
  - Before: The state AdminDown was sent three times within 0.8 s and then the session was forgotten, also when the detection time of the neighbor was longer.
  - Now: After these three packets, one per second follows until the neighbor reacts or its detection time is over, for 5 s at most. When the neighbor has ended the session before us, three packets are sent as before.

## Protocol rpki

- **Another session of the RPKI cache** (RFC 6810 5.1, RFC 8210 5.1, draft-ietf-sidrops-8210bis-32 5.1)
  - Before: When Cache Response or End of Data had another Session ID, the connection ended with an error, but the records stayed until they expired (2 hours by default), and the next attempt came after the retry interval.
  - Now: A conflicting Session ID in Serial Notify, Cache Response or End of Data invalidates this cache and closes the connection with error 0. Notifications during negotiation are ignored. A Reset Query can establish a new ID. An error 0 received in response to Serial Query also invalidates this cache, without a reply. Only one immediate reconnect is allowed per retry interval.
- **Records which do not fit to known ones** (RFC 8210 5.6 and 12, draft-ietf-sidrops-8210bis-32 5.12 and 13)
  - Before: Announcements of known records and withdrawals of unknown ones were accepted silently, so a router with other data than the cache did not notice it.
  - Now: An incremental duplicate prefix or unknown withdrawal elicits error 7 or 6 when the router can tell. Matching uses the original maximum length. A change to `ignore max length` takes effect on a full update. In version 2, an ASPA announcement replaces the provider list for its customer. Fatal errors invalidate the cache. Full updates count repeated announcements and version 2 rejects withdrawals.
- **RPKI records are used at the end of a synchronisation** (RFC 8210 6, draft-ietf-sidrops-8210bis-32 6 and 12)
  - Before: Records were used as soon as they were received. A part of them could make valid routes invalid, and an interrupted synchronisation left a table changed halfway.
  - Now: Records wait for End of Data up to a staging limit of 32 MiB. An interruption before publication leaves the previous complete version intact. If early batches have been published, an interrupted transfer invalidates the incomplete data. The first such transfer is bounded from Cache Response. Once valid End of Data arrives, its receipt time determines expiry even through batch processing, reconnects and configuration changes.
- **Cache Reset of a backup server** (RFC 8210 8.3)
  - Before: After Cache Reset, all data were requested from the same backup server.
  - Now: The first server is tried before that; when it does not work, the backup server is asked. Known records stay meanwhile, unless the cache has said before that its session has changed.
- **Retry times during cache failover** (RFC 8210 6, draft-ietf-sidrops-8210bis-32 6 and 9.1)
  - Before: After the last cache failed, BIRD waited a full retry interval before trying the list again.
  - Now: With a valid snapshot, each failed server has a deadline measured from its own failure. BIRD uses the effective retry interval from that server if its last End of Data was still valid at failure. Otherwise it uses the configured interval. A successful backup replaces the routes but preserves the timing of the primary. Neither expiry of the old reply nor a disconnect following No Data resets a running countdown. BIRD tries eligible servers in preference order, one at a time. Removing a failed backup recalculates the next deadline.

## Core: reconfiguration

- **Confirmation and undo of a configuration**
  - Before: A reload could replace an unconfirmed configuration. Even a failed reload could cancel an automatic undo.
  - Now: The confirmation period starts when the configuration takes effect. While confirmation or a queued undo is pending, `configure` and `configure soft` return 8010 and BIRD ignores SIGHUP. `configure check` remains available. The deadline applies even before the timer callback runs. If reading or preparing a new configuration fails, the previous undo point remains available.

## Core: next hops

- **A route which comes through pipes does not resolve its own next hop** (RFC 4271 9.1.2.1)
  - Before: A BGP route in a table of its own which got through a pipe into the IGP table lost the trace of its next hop there. A route covering its own next hop supported itself after the IGP route was gone, and was announced forever.
  - Now: Copies made by pipes keep the entry of their next hop, and the resolver follows it through any chain of pipes. It leaves out routes which lead to the address it looks for, or which are not resolved themselves, and takes another route to the network or a shorter prefix; when there is none, the next hop is unreachable and a message is logged.
- **Next hops set by filters are lost with their interface** (RFC 1812 5.3.12.3)
  - Before: A route whose `gw` or `ifname` was set by a filter stayed valid and announced when the interface went down, although the kernel had removed it. The same was true for next hops of BGP with `gateway direct` on another interface than that of the session.
  - Now: Such routes are marked and their table watches the interfaces, their links and addresses. The routes are not used while the interface or gateway is missing, return with it, and follow a gateway which has moved to another interface. Multihop BGP sessions (the default for iBGP) always check the carrier of a next hop set by a filter, even with `check link off`. When an address change triggers local policy replay on a limited channel, BIRD rechecks occupied slots before admitting recovered paths. Separate updates from upstream protocols still count as they arrive.
  - Old behaviour: `check link off` for loss of carrier only, except on multihop BGP sessions

```bird
protocol static {
        ipv4 { import filter { gw = 192.0.2.7; accept; }; };
        check link off;
        route 198.51.100.0/24 blackhole;
}
```

- **Next hops looked for in several tables** (RFC 4364 5)
  - Before: `igp table` of BGP channels and of protocol `static` named one table. Traffic with labels from a table of paths had no way without a path, unless the paths were in the main table.
  - Now: `igp table` can be a list, such as `igp table lsp4, master4;`. A next hop is looked for in the first table, and in the next one only when that has no way to it. Tables of both families can be in one list. `show mpls path <ip>` shows each step, or why there is no way. An existing configuration works as before.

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

- **Next hops of routes copied by pipes do not change forever** (RFC 4271 9.1.2.1)
  - Before: Recursive routes which got through pipes to the table where next hops are looked for could keep an old metric of each other. Then their next hops changed forever and the daemon used the processor all the time. About one of 20000 dense random networks showed it.
  - Now: The present metric of the way decides, not the one which the copy still has. More than a million random networks come to rest.

## Filters

- **ASPA validation on the receiving session**
  - Before: `aspa_check_upstream` and `aspa_check_downstream` used the current `bgp_path`, including any filter edits.
  - Now: [`aspa_check_session(table)`](OPTIONS.md#filters) checks the original AS path on IPv4 and IPv6 unicast eBGP imports outside the local confederation. The two existing functions still use the current path. Revalidation uses the original neighbor AS and local role even if the session name is reused. Missing session information or a missing `local role` is a filter error. The role `customer` selects downstream checking. The roles `provider`, `peer`, `rs_server` and `rs_client` select upstream checking. A first AS different from the neighbor AS gives `ASPA_INVALID`, except for `rs_client`. If enabled, `enforce first as` still runs before the filter. Use separate sessions for different relationships with the same AS.
- **Our own AS is the origin of routes whose path does not leave it** (RFC 6811 2, RFC 8481 4, RFC 8893 3, 4)
  - Before: `roa_check(table)` took AS 0, which is never valid, for an empty AS_PATH, and the number of a member AS for a path which ends with a confederation segment. For a route without AS_PATH in an export filter of BGP it was an error.
  - Now: For empty paths and paths ending in a confederation segment, `roa_check(table)` uses the local AS of the receiving session or its confederation identifier, including on replay and through a pipe. On BGP export it uses the effective origin of the path to be sent. A later policy edit that changes this origin disqualifies the candidate.
- **Warning about constants which no route can have**
  - Before: `preference = 65536;` or a wrong constant for `weight`, `gw_mpls` or `dest` ended the filter with an error for each route, and `bird -p` said nothing.
  - Now: There is a warning when the configuration is read, such as `Setting preference value out of bounds, so the filter ends with an error here`. The behaviour of the filter is the same.
- **ATOMIC_AGGREGATE can be set** (RFC 4271 5.1.6, 9.1.4)
  - Before: The attribute could be received, passed on and removed, but nothing could create it: `bgp_atomic_aggr` had an opaque type without values.
  - Now: `bgp_atomic_aggr` is a bool: `= true` sets it and `= false` removes it, in filters, in `merge by` of the aggregator and in attributes of static routes. In a route without the attribute it is undefined, so `defined()` and `unset()` work as before.

```bird
protocol aggregator {
        table master4; peer table aggregates; export all;
        aggregate on net;
        merge by { bgp_path.empty; bgp_atomic_aggr = true; accept; };   # false removes it
}
```


## Protocols static and direct

- **Static and direct routes need a link by default** (RFC 1812 5.3.12.3)
  - Before: The option `check link` was off by default, so routes through an interface without a carrier stayed and were announced.
  - Now: It is on by default. A bridge without ports has no carrier but counts as having a link, as nothing has failed; loopbacks, dummy interfaces and tunnels have a carrier in Linux.
  - Old behaviour: `check link off`

```bird
protocol static {
        ipv4;
        check link off;
        route 198.51.100.0/24 via 192.0.2.7;
}

protocol direct {
        ipv4;
        check link off;
}
```


## Protocol ospf: database and routes

- **Addresses of the other ends of point-to-point links are announced** (RFC 2328 12.4.1.1)
  - Before: With an address such as `10.9.0.1 peer 10.9.0.2/32`, the other end was used as a forwarding address of exported routes, but nobody announced it. Other routers ignored the LSA, so routes through tunnels were missing there.
  - Now: While the interface is in the state Point-to-Point, the address of the other end is announced as that of a host with the cost of the interface (option 1 of the RFC), in OSPFv3 without the LA-bit. As the RFC says, the state of the neighbor does not matter, so an address which is also the loopback address of a neighbor is announced over a dead tunnel, too, as long as the interface is up.
  - Old behaviour: `ptp peer no` of an interface

```bird
protocol ospf v2 {
        area 0 {
                interface "wg*" {
                        type ptp;
                        ptp peer no;            # do not announce the address of the other end
                };
        };
}
```

- **Forwarding addresses are only those which others can reach** (RFC 2328 16.4, RFC 3101 2.5 (3))
  - Before: Any next hop in a network of an OSPF interface (in OSPFv3 any on the device) was the forwarding address, also when the network was not announced (a hidden stubnet, a point-to-multipoint interface, a gateway outside of all prefixes) or was in a stub area.
  - Now: The forwarding address is used only when the network is in an announced LSA and not in a stub area. Otherwise it is zero and packets go to this router; in an NSSA with the P-bit, an address of this router is used.
- **External LSAs with a forwarding address in a stub area or an NSSA** (RFC 3101 2.5 (3))
  - Before: A border router used an external LSA also when its forwarding address was reached through one of its stub areas or NSSAs. Routers there do not know the external route, so packets could return and loop.
  - Now: Such an LSA is ignored, as the RFC asks for a path through an area with external LSAs. In an NSSA, the NSSA-LSA of the same route is used instead.
- **Border router without its backbone** (RFC 2328 12.4.1, 16.2)
  - Before: A router with more areas in the configuration was always a border router. With a dead link to the backbone it used no summaries and external routes of the other area, and went on attracting traffic by its own summaries and default routes.
  - Now: Only areas with an interface which is up, or with an announced stubnet, count. A router attached to one area uses its summaries and external LSAs, clears the B-bit, withdraws its own summaries and default routes and stops translating; it is a border router again when the backbone returns.
  - Old behaviour: `count inactive areas yes`

```bird
protocol ospf v2 {
        count inactive areas;                   # a border router also when eth0 is down
        area 0 { interface "eth0"; };
        area 1 { stub; interface "eth1"; };
}
```

- **Discard routes for address ranges** (RFC 2328 11.1)
  - Before: Border routers installed no route for active ranges of `networks` or for announced ranges of `external`, so packets to unused addresses followed a less specific route and could loop, or two translators with the same range sent them to each other.
  - Now: Each active range of `networks`, also a hidden one, has an unreachable route of the type OSPF-IA, unless there is an intra-area route to the same network. Each announced range of `external` has one of the type OSPF-E2, unless an internal or NSSA route to the same network exists. They get only to the kernel and through pipes to other tables, no other protocol exports them; a range 0.0.0.0/0 has none.
  - Old behaviour: `discard routes no`

```bird
protocol ospf v2 {
        discard routes no;                      # as before: only the ranges are announced
        area 0 { interface "eth0"; };
        area 1 {
                networks { 10.1.0.0/16; };
                interface "eth1";
        };
}
```

- **RFC 1583 compatibility defaults to on in OSPFv2 and is disabled in OSPFv3** (RFC 2328 C.1, RFC 5340 4.8.5)
  - Before: `rfc1583compat` defaulted to off. Both versions accepted explicit activation.
  - Now: OSPFv2 enables compatibility by default. Keep this setting consistent across the domain. OSPFv3 always calculates external routes with compatibility disabled and rejects both `rfc1583compat yes` and the bare option.
  - Old behaviour: Use `rfc1583compat no` to preserve the old OSPFv2 default. Remove the option in OSPFv3 or set it to `no`.
- **Default route of an NSSA with summaries** (RFC 3101 2.4, 2.7)
  - Before: With `summary yes`, a border router announced no default route to an NSSA unless `default nssa yes` was given.
  - Now: It announces a type 7 default route without the P-bit; `default nssa` is on whenever summaries are imported. With `summary no`, the default route is a type 3 LSA as before.
  - Old behaviour: `default nssa no`
- **Default route from inside of an NSSA** (RFC 3101 2.5 (3))
  - Before: With summaries, a border router used and translated a default route with the P-bit from a router inside of the NSSA always, although routers inside may prefer the default route of a border router and return the packets.
  - Now: With summaries enabled, a border router considers a Type 7 default from inside only if the P-bit is set and neither its own default nor another default without the P-bit in the same NSSA is better. Its own default (E1, cost 1000) beats any E2, including the usual exported default (E2, metric 10000). The E1 total includes both the advertised metric and the cost of reaching the forwarding address. If that cost is 11 and no other border router offers a better default, external metrics 988 and 989 qualify (totals 999 and 1000) and 990 fails (1001).
  - Old behaviour: `default nssa no` on border routers, or a larger `default cost2`, when the default route comes from inside

```bird
protocol ospf v2 {
        area 0 { interface "eth0"; };
        area 1 {
                nssa;
                default cost2 20000;            # the exported default route inside, 10000, is better
                interface "eth1";
        };
}
```

- **Summaries are imported into an NSSA** (RFC 3101 2.7)
  - Before: Border routers announced just a default route to an NSSA unless `summary yes` was given.
  - Now: Summaries are imported by default. Nothing changes for stub areas, where the RFC leaves the choice open.
  - Old behaviour: `summary no` of the area
- **P-bit of routes exported to an NSSA** (RFC 3101 2.3, 2.4, appendix D)
  - Before: The P-bit was always set and could not be cleared, and a route without a usable forwarding address was not announced at all.
  - Now: The attribute `ospf_propagate` (bool) in the export filter clears or sets it. Routes without the P-bit stay inside of the NSSA and may have the forwarding address 0.0.0.0; those with it must have one, as before.

```bird
filter to_nssa {
        # Routes to our branch offices stay inside of the NSSA
        if net ~ [ 10.64.0.0/10+ ] then ospf_propagate = false;
        accept;
}
protocol ospf v2 {
        ipv4 { export filter to_nssa; };
        area 1 { nssa; interface "eth0"; };
}
```

- **NSSA-LSAs of border routers for exported routes** (RFC 3101 2.4)
  - Before: A border router announced exported routes only by type 5 LSAs, which do not get into the NSSA, also when the next hop was there.
  - Now: When the forwarding address is in an NSSA of the router, it originates a type 7 LSA there, too, without the P-bit, so that nobody translates it. An exported default route has no forwarding address then, because our own default route is in the NSSA already.
  - Old behaviour: `import external no` of the area

```bird
protocol ospf v2 {
        ipv4 { export where source = RTS_BGP; };
        area 0 { interface "eth0"; };
        area 1 {
                nssa;
                import external no;             # just the default route, no exported routes
                interface "eth1";
        };
}
```

- **Translation of NSSA-LSAs** (RFC 3101 3.1, 3.2)
  - Before: A range of `external` was used also when the only network inside was the same, which raised its metric and removed its forwarding address. LSAs without a forwarding address counted for ranges, and all translators originated equal LSAs.
  - Now: A network which is alone in an equal range is translated unchanged, with its own tag. Only translatable LSAs count for ranges, and of equal translations just that of the translator with the highest router ID is originated; others take over when it is lost. Rivals in the election are border routers seen as boundary routers outside of the NSSA (E-bit).
  - Old behaviour: `aggregate equal networks` of the area, for equal ranges

```bird
protocol ospf v2 {
        area 0 { interface "eth0"; };
        area 1 {
                nssa;
                external { 172.16.0.0/16 tag 8; };
                aggregate equal networks;       # also when the only network is 172.16.0.0/16
                interface "eth1";
        };
}
```

- **Range of external routes after an exported route** (RFC 3101 3.2 (3))
  - Before: A border router which exports a route to the same network as a range of `external` announces the route and not the range. When another protocol withdrew the route, the range was not announced before the next change of topology.
  - Now: The range is announced at once.
- **LSAs of an old router ID are flushed** (RFC 2328 5, C.1, RFC 5340 C.1)
  - Before: After a reconfiguration with another router ID, LSAs of the old one stayed in databases of others for up to an hour.
  - Now: They are flushed before the restart. It waits until neighbors acknowledge that, 5 seconds at most, usually below one second.
- **Routes return after a short failure of a link**
  - Before: When a link or an adjacency failed and returned within MinLSInterval (5 s) and routes were calculated in between, routes over it stayed lost until the next change of topology.
  - Now: Routes are calculated again when the interface or the neighbor is back, although the router-LSA is the same.
- **LSAs of extended prefixes and links with a broken structure** (RFC 7684 5)
  - Before: Opaque LSAs of the types 7 and 8 were stored, acknowledged and flooded whatever was in them.
  - Now: They are refused and logged when a TLV or sub-TLV goes beyond the end of what contains it. Wrong lengths of known TLVs, which fit, are still flooded, but segment routing does not use such an LSA. A refused LSA which is not used for routes, also router information and Grace-LSAs in both versions, is not requested again, so the adjacency with a neighbor who has it comes up. Before, it stayed in the state Loading.
- **Opaque LSAs in words** (RFC 3630, RFC 7684, RFC 7770, RFC 8665)
  - Before: `show ospf lsadb` showed only headers of opaque LSAs in OSPFv2, and `show ospf state` did not mention them.
  - Now: Lines of `show ospf lsadb` end with what a known opaque LSA says, and `show ospf state` has the same as lines of the router, also for reachable routers of other areas. Known are traffic engineering, router information, extended prefixes and extended links.
- **Options in the header of router information LSAs** (RFC 2328 12.1.2)
  - Before: With `router information`, the options in the header of the LSA were zero in OSPFv2.
  - Now: The E-bit is set outside of stub areas and NSSAs. With `traffic engineering`, the LSA also tells this capability.

## Protocol ospf: configuration, interfaces and neighbors

- **Wait time follows the dead interval** (RFC 2328 9)
  - Before: The default of `wait` was `dead count` times the hello interval, also when `dead` gave another interval.
  - Now: It is the dead interval, however that is configured.
  - Old behaviour: `wait <seconds>`

## Protocol babel

- **Cost of a link is never zero** (RFC 8966 3.4.3)
  - Before: A neighbor which said that its reception cost is 0 was used without any cost, so metrics did not grow on that link and it attracted all traffic.
  - Now: A link cost must be positive. An IHU reporting zero makes the link unusable until a positive cost is received. A neighbor can still announce a directly connected route with metric zero.
- **A refused TLV does not affect others in the packet** (RFC 8966 4.3, 4.6)
  - Before: The first TLV with an error ended the processing of its packet, so all updates behind it were lost, again and again when the neighbor sent it regularly.
  - Now: Only that TLV is left out and the fault is logged as before. Just a TLV longer than the rest of the packet ends the reading. TLVs with an unknown encoding of addresses are ignored silently.
- **State established by ignored updates** (RFC 8966 4.5, 4.6.9)
  - Before: An update without a usable next hop, or one for link-local networks, did not set the default prefix and the router ID for following updates. Bits behind the length of a prefix got into the router ID.
  - Now: The state is updated by every such TLV, also when it is ignored for any reason. When it cannot be read, that part of the state is unknown, and routes which need it are ignored until the next one.
- **Router IDs of zeros or ones** (RFC 8966 4.1.3, 4.6.7, 4.6.11)
  - Before: Routes and requests with a router ID of eight zero octets, or of eight octets 255, were accepted.
  - Now: Such an ID is reported as a wrong TLV and is not used, so routes with a finite metric which would have it are ignored.
- **Timestamps which are short or in a wrong TLV** (RFC 9616 6.1, 6.2; RFC 8966 4.4)
  - Before: A timestamp sub-TLV which was too short, or in a TLV where it does not belong, was an error of the whole TLV and packet.
  - Now: Only the sub-TLV is ignored, the rest of the TLV is used.
- **Requests for link-local prefixes are answered** (RFC 8966 3.8.1.1, 4.1.4)
  - Before: A route request with the encoding for link-local addresses (AE 3) was an error.
  - Now: It is read, and answered by a retraction when there is no such route. Updates for such networks are still ignored.
- **Sequence number in requests for lost routes** (RFC 8966 3.8.2.1)
  - Before: The request asked for the number of the lost route plus 1. When a newer route was lost before it was advertised, the source was asked for a higher number than needed.
  - Now: It is the number in the table of sources, that is the advertised one, plus 1. When nothing was advertised for the source, the present number is asked for, and the source does not have to change it.
- **Requests when neighbors have unfeasible routes only** (RFC 8966 3.8.2.1, B)
  - Before: After a loss, a newer route was asked for only when the lost one was exported back to the protocol. The request was repeated four times, also when another route was found meanwhile.
  - Now: The request is always sent when a neighbor has a route which is not feasible, unless the network is our own. It is repeated three times at most, and not when there is a route again.
- **Requests for a newer route go to a router which can answer** (RFC 8966 3.8.1.2)
  - Before: A forwarded request went to the neighbor with the lowest metric. When two sources had the same metric, that could be a neighbor with a route from another source, whose answer was of no use, so the router which asked used a worse route forever.
  - Now: Neighbors with a route from the wanted source go first, then those with the lowest metric.
- **Hysteresis of the route selection** (RFC 8966 3.6, A.3)
  - Before: A better route was used at once, so routes with metrics around one value alternated. The option `metric smoothing` was off.
  - Now: Metrics are smoothed by default with the time constant of A.3, three hello intervals of the interface. A lost or much worse route is replaced at once, and a new better route is used at once. Only a route which was worse or lost a while ago has to wait, with default intervals mostly 10 to 40 s.
  - Old behaviour: `metric smoothing 0`
- **Split horizon** (RFC 8966 3.7.4, 3.8.1; RFC 9229 5)
  - Before: Every route was advertised to all interfaces, also to the one from which it had come.
  - Now: It is not sent back on interfaces of the type `wired`, nor on point-to-point tunnels. When the used route moves to a link where neighbors have our old one, it is retracted there with an acknowledgment. A neighbor which asks for a hidden route gets it by unicast. An IPv4 route with an IPv6 next hop is not hidden when we have an IPv4 address there, since some routers can use only that.
  - Old behaviour: `split horizon no` in the interface

```bird
protocol babel {
        ipv6 { import all; export all; };
        interface "eth*" { type wired; };
        interface "vpn*" { split horizon no; };        # its spokes do not hear each other
}
```

- **Distances of hidden routes are remembered** (RFC 8966 2.4, 3.7.3, 3.8.2.3)
  - Before: In main every route is advertised regularly, so this case comes with the split horizon: an answer about a hidden route is valid for more than half an hour, but its feasibility distance was forgotten after 5 minutes.
  - Now: The distance is remembered as long as the neighbor may use the answer. Without that, we could use the neighbor which uses us after a loss of our route.
- **Random delays and gaps between packets** (RFC 8966 3.1)
  - Before: Hellos and regular updates had an exact period, answers were sent at once, and all packets of a table were sent without gaps, so slow neighbors lost some of them.
  - Now: Regular messages are sent up to a tenth of their interval sooner, and never later than promised, also when they wait in the queue. Triggered updates follow after 50 to 110 ms, others after up to 10 ms. There is 1 ms between packets; a long queue goes in larger portions, about 50 ms for the whole.
- **Urgent updates in 200 ms** (RFC 8966 3.1, 3.7.2, 3.8.1.2)
  - Before: A change of the source of a route could wait for a second behind another triggered update. When the route was withdrawn just before, the change was not recognized as important.
  - Now: Changes of the source, lost routes and answers to passed requests are sent in 200 ms. A route which changes all the time gets two such updates in a second, after a burst of 20.
- **Wired links need 2 of the last 3 hellos** (RFC 8966 A.2.1, B)
  - Before: A wired link worked when 12 of the last 16 hellos were received. A dead link was found in 22 seconds, and after 20 seconds without hellos it was used again only after five of them.
  - Now: 2 of the last 3 hellos are needed, so a dead link is found in 10 seconds and a repaired one is used after two hellos. The first hello of a new neighbor is enough, as before.
  - Old behaviour: `limit 12` in the interface

```bird
protocol babel {
        ipv6 { import all; export all; };
        interface "eth*" { type wired; };
        interface "radio*" { limit 12; };       # 12 of the last 16 hellos, for a link which loses some
}
```

- **Unreachable routes end with acknowledgments** (RFC 8966 3.5.4)
  - Before: A lost route was replaced by an unreachable one for four update intervals, 64 seconds by default, also when a less specific route could be used.
  - Now: The unreachable route ends when all neighbors on all links have acknowledged the retraction, usually in a second. The whole time is used when somebody does not answer the first time, does not hear us, or may remember something from before the start of a link.
- **Retractions do not change feasibility distances** (RFC 8966 3.7.3)
  - Before: A sent retraction updated the table of sources as an advertised route did. Safe routes with an older number could become unfeasible, and the distance was remembered longer.
  - Now: Only updates with a finite metric change the distance and its time.
- **One hello in a packet** (RFC 8966 4.6.5; RFC 9616 3.2)
  - Before: Several hellos could be in one packet, for example when new neighbors were greeted.
  - Now: No other hello is made while one is waiting for transmission. An IHU for a new neighbor goes directly behind the waiting hello, as its timestamps are useful only in the same packet.
- **IHU with each hello after losses or a longer interval** (RFC 8966 3.4.2, B)
  - Before: An IHU was sent with every third hello. After a configured longer hello interval, the next one could come later than it was promised, and the link was lost.
  - Now: There is one with each hello when some of the last 16 hellos of the neighbor were lost, and at once when the interval gets longer.
- **Lengths of packets and the MTU** (RFC 8966 4)
  - Before: `tx length` higher than the MTU gave packets which had to be fragmented, and with a low `rx buffer`, packets allowed by the MTU could not be received.
  - Now: Packets have at most the length of the MTU, and all up to it can be received. The options are accepted as before.
- **Longest update interval** (RFC 8966 4.6.9)
  - Before: `update interval` of 655.35 s was sent as the value which means that updates are not repeated.
  - Now: 655.34 s is used instead.
- **New sequence number of our own networks** (RFC 8966 3.7.2, 3.8.1.2)
  - Before: A request for a new number of one of our networks caused updates of all our networks.
  - Now: Only the wanted network is sent at once. Others have the new number in the next regular update.
- **Encoding of link-local next hops** (RFC 8966 4.6.8, 4.1.4)
  - Before: A configured link-local next hop was sent as a whole IPv6 address. The address in an IHU was cut to its last 8 octets even when it was not in fe80::/64.
  - Now: The recommended shorter encoding is used for next hops in fe80::/64, and whole addresses for all others.
- **Requests on interfaces without a next hop** (RFC 8966 3.8.1.1)
  - Before: A request for an IPv4 network on an interface without an IPv4 address and with `extended next hop no` was not answered.
  - Now: The answer is a retraction.

## OSPF and RIP: exported routes

- **Gateways which get labels are not announced by OSPF and RIP** (RFC 2328 A.4.5, RFC 2453 4.4)
  - Before: An exported route whose next hop has labels was announced with this gateway as the forwarding address (OSPF) or the next hop (RIP), when it was on a link of the protocol. Neighbors sent plain packets there, and the gateway may not know the network without the label.
  - Now: Such a route is announced without another next hop, so packets come to this router, which adds the labels. Routes without labels are announced as before.

## Protocol radv

- **Multicast router advertisements with many options** (RFC 4861 6.2.4–6.2.6, RFC 4191 4)
  - Before: When options did not fit in one packet, all the packets were sent together. Withdrawals could disappear when their linger time ended.
  - Now: An unchanged reload keeps the periodic timer. A trigger needs an exported route even when the channel has an export limit. Multicast advertisements rotate through packets. Pending withdrawals can get an earlier turn but do not count as solicitations. When a live option has a short lifetime, the regular rotation takes precedence and expired withdrawals can stay until the rotation wraps. A zero linger time still removes the option immediately. Check the advertised lifetimes against the time for one rotation and the limit of 64 packets.

## Protocol bridge

- **Withdrawal of an external bridge address**
  - Before: BIRD queued a delete and forgot the withdrawn address even if the kernel refused the request.
  - Now: BIRD checks unicast entries before changing them and retries an unconfirmed withdrawal after a complete scan, even with periodic scans disabled. A failed withdrawal can leave traffic on the old port until the retry. A master write without a VLAN ID can affect all VLANs on the target port. Check port membership and use one writer for each affected entry. A replacement with identical attributes on the same port is indistinguishable, and after a move the scan cannot attribute orphaned VLAN copies to their original writer.

## Protocol mrt

- **RIB record boundaries and incomplete appends**
  - Before: RIB records split at 65535 entries. On a failed append BIRD tried to truncate the file, which could discard output from another writer.
  - Now: A RIB record also splits before the next entry would take the body over 1 MiB. If one entry needs more than 65535 bytes of attributes, the table is not published. A partial append of a dump or message stays on disk. The process blocks further MRT writes to that file, even through a hard link. Rotate to a new file or empty the damaged one before reuse.

## Configuration: local time

- **Repeated local times**
  - Before: When the clock moved back, the interpretation of an ambiguous local time could depend on the date parsed before it.
  - Now: BIRD chooses the first occurrence of a repeated local time. This affects the start and end times for generating and accepting passwords.
