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
  - Now: A zero mask means that it is missing, so the entry is understood as in RIPv1: a classful network or a host.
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
  - Now: A route whose next hop cannot be reached is chosen only when there is no other. The comparison is one function for l3vpn and evpn (evpn puts MAC mobility after it).
- **Stale routes in L3VPN and EVPN** (RFC 9494 4.4)
  - Before: The community LLGR_STALE was not considered when routes of several routers were compared, so the route of a router whose session is down could win.
  - Now: Such a route is the last choice in l3vpn and evpn, before local preference and before the number of MAC mobility. In evpn it also loses against a local address, which is announced again. An address which comes here gets a number after the latest one of all routes, stale ones included.

## BGP: messages and routes

- **Communities and OTC of converted routes** (RFC 1997, RFC 9234 5, RFC 9494 4.3)
  - Before: A route from a BGP neighbor which went through l3vpn or got a source of its own in the aggregator was exported by BGP in spite of NO_EXPORT, NO_ADVERTISE, NO_EXPORT_SUBCONFED, LLGR_STALE or OTC.
  - Now: The rules hold for such routes too. An own route with NO_EXPORT given by the user is still sent, as the community is for the neighbor. A merged route obeys one of these four communities when a component received by BGP has it, and not when only `merge by` has added it. A route with OTC is never sent to providers, peers and route servers, whatever its origin is.
  - Old behaviour: `interpret communities off` for the communities; none for OTC, as RFC 9234 5 forbids to change the procedure
- **Unknown attributes of converted routes** (RFC 4271 5)
  - Before: Unknown transitive attributes of a route which went from one session to another through l3vpn or an aggregator were sent without the flag Partial.
  - Now: They get the flag as in other forwarded routes. Attributes which a user has given to an own route do not get it.
- **Invalid EVPN IP prefix routes** (RFC 9136 3.1, 3.2)
  - Before: EVPN routes of type 5 were accepted and passed on with any combination of fields.
  - Now: They are treated as withdrawn, with a message, when there is neither a label nor an overlay index (ESI, gateway or MAC address of the router), when ESI and gateway are both set, or when the MAC address of the router is a multicast or broadcast one and there is no gateway.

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
  - Now: It has the least certain origin of its components: INCOMPLETE, then EGP, then IGP. Components without an origin, such as static routes, count as IGP.
  - Old behaviour: `bgp_origin = ORIGIN_IGP;` in `merge by`
