# Route flap damping

Route flap damping (RFC 2439) suppresses routes which change too often. BIRD
2.20.1 does not have it; this implementation adds it as an option of a channel.
It is off by default. Without it nothing in the behaviour or in the output
changes.

## How it works

Every flap of a route adds a penalty. The penalty decays exponentially: it falls
to a half in every `half life`. When it exceeds the `suppress` threshold, the
route is suppressed. When it decays to the `reuse` threshold, the route is used
again.

A suppressed route stays in the routing table, but it is never selected as the
best route and never exported. Another route to the same network is used instead,
if there is one. The neighbor is not told anything.

Penalties are kept separately for every network and source of a route, for
example for every path of a neighbor with BGP ADD-PATH.

A flap is one of these events:

| Event | Penalty | Default |
|---|---|---|
| withdraw of a route by the neighbor | `withdraw penalty` | 1000 |
| announcement of a route which the neighbor has withdrawn | `readvertise penalty` | 0 |
| announcement of a known route with different attributes | `change penalty` | 500 |

These are **not** flaps:

- The first announcement of a route.
- A repeated announcement with the same attributes, such as a reply to a route
  refresh.
- The withdraw of an unreachable route which has replaced a lost Babel route; the
  replacement counted as a withdraw already. A change of the sequence number of a Babel
  route is not a flap either.
- Loss of the session. Neither the disappearance of its routes nor their return
  counts. Penalties from the time before the session was lost are kept and go on
  decaying, so a suppressed route is still suppressed when it returns too early.
- Removal of stale routes after a route refresh or a graceful restart.
- Changes made by the neighbor for all routes at once: after a request for a route
  refresh and when the neighbor begins one, the next announcement of each route is
  taken as its first one, even with other attributes.
- `reload`, `configure` and changes of filters. Attributes are compared as they
  were received, before the import filter.
- Changes inside of our network, such as another IGP metric, another resolution of a
  recursive next hop or another result of the validation of a flow specification.
- Routes blocked by a limit.

## Configuration

`import damping` is an option of a channel. It takes a switch, or a block with
parameters:

```bird channel
import damping;                 # with default values
import damping off;             # cancels a setting from a template

import damping {
        half life 900;
        suppress 6000;
        reuse 750;
        max suppress time 3600;
        withdraw penalty 1000;
        readvertise penalty 0;
        change penalty 500;
};
```

The values above are the defaults; any of the options may be left out. A block replaces the
one of a template as a whole: options missing in it have the default values, not those of the
template.

- `half life` *time* – Time in which a penalty falls to a half. Allowed values
  are 1 s to 24 h. Times are in seconds, or with a unit (`s`, `ms`, `us`).
- `suppress` *number* – A route is suppressed when its penalty exceeds this
  threshold.
- `reuse` *number* – A suppressed route is released when its penalty falls to
  this threshold. It must be lower than `suppress`.
- `max suppress time` *time* – A route is released at the latest this time after
  its last flap, 1 s to 7 days. It works as an upper limit of the penalty,
  `reuse * 2^(max suppress time / half life)`, which is 12000 for the defaults.
  A configuration whose `suppress` is above that limit could never suppress
  anything and is refused.
- `withdraw penalty`, `readvertise penalty`, `change penalty` *number* – Penalties
  of the three kinds of flaps. Zero means that the event is not a flap. At least one of
  them must not be zero.

The history of a route is deleted when its penalty falls below half of `reuse`, but not
earlier than one `half life` after the last flap or after the release of the route. That is
also how long a withdraw is remembered for `readvertise penalty` when `withdraw penalty` is
zero.

The memory needed by a channel is limited. It remembers at most 524288 histories. If more
routes are flapping, those closest to deletion are dropped; suppressed routes are never
dropped this way. Changes of attributes and withdraws are recognized for at most 14680064
announced routes. When a limit is reached, there is a warning in the log. `show memory` counts
this memory in the line `Protocols`. For example, 500000 announced routes take 17 MB, and
about 60 MB more when all of them have a history. A channel without damping needs nothing.

Suppressed routes count for `receive limit`, as they are in the table, but not for `import
limit`, which is checked when they are released. A route refused by one of these limits is not
known to damping, so its changes are not flaps.

Damping can be enabled in any channel which imports routes. It is meant for
sessions with external BGP neighbors. Metrics of RIP and Babel are attributes of routes, so
each change of them is a flap; on wireless links, where they change all the time, set `change
penalty 0`.

Other protocols and tools see suppressed routes like this: channels, pipes and the kernel do
not get them at all. BMP reports them among received routes (`monitoring rib in pre_policy`)
and as a number in its statistics. MRT dumps of a table contain them, since they are routes
announced by the neighbor.

In a pipe, damping applies to import to the primary table. It sees routes of the
peer table after the import filter, so all their changes count, including another
resolution of a recursive next hop. It is better to enable damping where routes
are received from the neighbor.

It has no effect on internal BGP sessions and on those between members of a confederation,
where a warning is given: RFC 2439 warns that routers of one AS would then disagree about
usable routes, which may lead to loops. Enable it where routes enter the AS.

### Changes at run time

Parameters may be changed by `configure` without a restart of the protocol.
Penalties are kept and decay by the new `half life` from that moment. Suppressed
routes stay suppressed until their penalties reach the new `reuse` threshold,
even if they are below the new `suppress` threshold. Use `clear damping` to
release them. When damping is switched off, all suppressed routes are released.

When damping is switched on in a running channel, it gets to know each route by
its next announcement. The first withdraw of a route after that moment is
therefore not counted. The same holds after an exemption by a filter ends.

If the change of configuration restarts the protocol for another reason, all
penalties are forgotten.

## Exemption by a filter

The import filter may exempt a route by setting the attribute `damping`:

```bird
filter from_customer {
        # Our own prefixes and root name servers
        if net ~ [ 192.0.2.0/24+, 198.41.0.0/24 ] then damping = false;
        accept;
}
```

Such a route is never suppressed and its history is deleted at once. The
attribute is of the type `bool`. A route without it is damped. Its other possible
value `true` is the same as no attribute.

If the configuration defines a symbol named `damping`, the symbol hides the
attribute, so existing configurations keep their meaning.

## Recommended values

Defaults of router vendors used to be too aggressive: with a suppress threshold
of 2000 or 3000, a single change somewhere in the Internet could suppress a
route, because routers explore alternative paths and send several updates before
they settle. RIPE-378 therefore advised against damping altogether. RFC 7196 and
RIPE-580 returned to it with one essential change, a higher suppress threshold,
which affects only the small number of prefixes causing most of the updates:

| Parameter | Recommended | Reason |
|---|---|---|
| `suppress` | at least 6000 | RFC 7196 section 6 and RIPE-580. Path exploration does not reach the threshold, permanently flapping routes do. |
| `suppress`, conservative | at least 12000 | RFC 7196, for those who want to affect only the worst cases. |
| `half life` | 900 (15 min) | The common value; RFC 7196 changes only the threshold. |
| `reuse` | 750 | The common value. |
| `max suppress time` | 3600 (1 h) | The common value. It has to grow together with the `suppress` threshold, see below. |
| penalties | defaults | The thresholds above are meant for a penalty of 1000 per withdraw and 500 per change of attributes. |

With the default values:

- A route which is withdrawn and announced every minute is suppressed after 7
  withdraws. One which flaps every two minutes is suppressed after 9 withdraws,
  and one which flaps less often than once in 4 minutes is never suppressed.
- A route whose penalty has just exceeded the threshold is released about 45
  minutes after its last flap, and at most after one hour.

RFC 7196 requires that a router can hold penalties of 50000 or more. Here the
only limit is the one given by `max suppress time`. For the conservative
threshold use for example

```bird channel
import damping { suppress 12000; max suppress time 5400; };
```

which limits penalties to 48000. The default `max suppress time` allows exactly
12000, so that a route would be suppressed only just at the limit.

### Coming from another router

The options have the same meaning as in other implementations, but the default threshold is
the recommended one. These are their defaults (RFC 7196, table 1). Their times are in minutes,
those here in seconds.

| | `half life` | `reuse` | `suppress` | `max suppress time` | penalties: withdraw, readvertise, change |
|---|---|---|---|---|---|
| here | 900 | 750 | 6000 | 3600 | 1000, 0, 500 |
| Cisco IOS, FRR | 900 | 750 | 2000 | 3600 | 1000, 0, 500 |
| Junos | 900 | 750 | 3000 | 3600 | 1000, 1000, 500 |

For example, the defaults of Junos are

```bird channel
import damping { suppress 3000; readvertise penalty 1000; };
```

## Commands

### show route damped

`show route damped` lists suppressed routes. The other arguments of `show route`
may be used too, except for `primary`, `filtered` and export modes, which make no
sense for such routes. Other forms of `show route` do not show suppressed routes, only `show route import table`
does, as it shows what was received.

With `all`, there is one more line for routes with a history. The route in the
first example is suppressed, the other one is not:

```
bird> show route damped all
Table master4:
10.77.0.0/16         unicast [peer1 10:15:42.130] (100) [AS65002i]
	via 192.0.2.2 on eth0
	Type: BGP univ
	BGP.origin: IGP
	BGP.as_path: 65002
	BGP.next_hop: 192.0.2.2
	BGP.local_pref: 100
	damping: suppressed, penalty 6716, 7 flaps, reuse in 2846 s

bird> show route 10.78.0.0/16 all
...
	damping: penalty 1830, 2 flaps
```

### show damping [*protocol*[.*channel*]] [*network*]

Lists all routes with a history:

```
bird> show damping peer1
Network              Source     Protocol          Penalty  Flaps    Reuse  State
10.77.0.0/16         0          peer1.ipv4           6716      7     2846  suppressed
10.78.0.0/16         0          peer1.ipv4           1830      2      ---  history
10.79.0.0/16         0          peer1.ipv4            944      1      ---  history, withdrawn
```

`Source` is the identifier of the source inside of the protocol, which is the
path identifier for BGP ADD-PATH. `Penalty` is its present value and `Reuse` is
the time to the release in seconds. `withdrawn` means that the neighbor does not
announce the route now. The reply codes are 2029 for the heading and 1029 for
the rows; 8003 is returned when no matching channel has damping enabled.

### clear damping [*protocol*[.*channel*]] [*network*]

Deletes histories and releases suppressed routes immediately. The command is
refused in a restricted session.

### show protocols all

Channels with damping have additional lines:

```
    Damping:        1 suppressed, 3 with history
      Thresholds:   suppress 6000, reuse 750, maximum 12000
      Times:        half life 900 s, max suppress 3600 s
      Penalties:    withdraw 1000, readvertise 0, change 500
```

## Example

```bird
filter from_transit {
        if net.len > 24 then reject;
        if net = 192.0.2.0/24 then damping = false;     # needed to reach the neighbors
        accept;
}

template bgp upstream {
        local as 65001;
        ipv4 {
                import filter from_transit;
                export where source = RTS_STATIC;
                import damping;
        };
}

protocol bgp upstream1 from upstream {
        neighbor 192.0.2.2 as 65002;
}

# A neighbor under observation gets stricter treatment
protocol bgp upstream2 from upstream {
        neighbor 192.0.2.6 as 65003;
        ipv4 {
                import damping { half life 1800; max suppress time 7200; };
        };
}
```
