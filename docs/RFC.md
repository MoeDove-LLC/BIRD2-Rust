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

