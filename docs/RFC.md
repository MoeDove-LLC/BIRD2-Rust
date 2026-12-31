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

## BGP: sessions

- **Forwarding continues when only the session has ended** (RFC 8538 4, RFC 4724 4.2)
  - Before: The forwarding flag in the capabilities for graceful and long-lived restarts was set only after a start with `-R`. When just the session had ended, the neighbor removed our routes as soon as the session came back.
  - Now: The flag is set in every session which has been up before since the start of the daemon, also when the protocol was replaced by a reconfiguration or spawned again. The first session after a start without `-R` still has no flag.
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
  - Now: The limit is 180 seconds after the return of the neighbor, or 360 seconds when it says that it has restarted itself. More restarts do not extend it. With long-lived graceful restarts, routes become long-lived stale then; when the option is set, they are removed also in this case. `show protocols all` shows the timer. Route refreshes have a limit only when the option is set.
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

