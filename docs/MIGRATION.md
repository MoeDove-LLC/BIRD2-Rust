# From BIRD 2 or main to bird5

中文：[MIGRATION.zh-CN.md](MIGRATION.zh-CN.md)

`bird5` (BIRD Rust 5.0) follows the RFC where BIRD 2 and `main` (BIRD Rust 2.20) do not. Most of its changes are repairs
which nobody notices. This document has those which can take away routes or sessions, or send packets another way, in a
network which worked before. [RFC.md](RFC.md) describes all of them, and the [table](#all-changes) at the end lists them.

There is no release of `bird5` yet. [README.md](../README.md) tells how to build it.

## What stays

- **Configuration.** Check the old file with the new binary. Rejected configurations include `aggregator` without `merge by`,
  `perf` without a channel, EVPN VLANs which collide at tag 4294967295, and the settings in items 7 and 9 below.
  BGP sessions derived with `from` inherit explicit settings and calculate their own defaults. For every address family of an
  external neighbor outside the confederation, set both import and export policy explicitly on the parent or the child.
  If the child sets the neighbor address, write `neighbor as 65002;` in the template. BIRD now rejects the placeholder
  `neighbor :: as 65002;` when it reads the template.
- **Programs and paths.** `bird`, `birdc` and `birdcl` still accept the old options. The package replaces these programs of
  `bird2` and nothing else: service, user and `/etc/bird` stay ([INSTALL.md](INSTALL.md)).
- **Commands.** All commands of BIRD 2 are there. Some answers have more lines, such as `not used: ...` below a route, and the
  version is `5.0.0`, in case a script looks at it.
- **Neighbors** may go on with BIRD 2, `main` or other programs.

Who comes from BIRD 2 also gets the repairs of `main`, see [DIFFERENCES.md](DIFFERENCES.md).

## Before you change over

What concerns the most networks comes first. **Find** works while BIRD 2 is still running. **Back** is the option for the old
behaviour where available. The [next section](#compatibility-options) shows where it belongs.

**1. Static and direct routes need a link.** A route of protocol `static` or `direct` over an interface without a carrier is
withdrawn, also from BGP: the cable is unplugged, or no port of a bridge has a link. Before, it stayed until the interface was set
down.\
Find: `birdc show interfaces`, those with `AdminUp LinkDown`. Back: `check link off;`

**2. BGP routes without a reachable next hop are not used.** Before, they were `unreachable` in the kernel and announced to
neighbors. Now neighbors do not get them, and packets take a less specific route when there is one. Look at

- route reflectors and collectors without an IGP, which do not know the way to next hops: they would announce none of these routes;
- static routes used to discard traffic. An explicit `unreachable` tries the next IGP table if there is one. In the last
  table it counts as an intentional discard. Use `blackhole` to stop the search at the first match.
- routes whose `gw` or `ifname` is set by a filter: they are not used while that interface is missing or has no link.

Find: `birdc 'show route where source = RTS_BGP && dest = RTD_UNREACHABLE'`. Back: `allow unresolved next hop;` for failed
recursive lookups. For a next hop set by a filter, `check link off;` ignores loss of carrier on direct BGP sessions only.
Multihop sessions (the default for iBGP) still check the link. A missing interface always makes the route unusable.

**Check static routes used as next hops for black holes.** If the only or last IGP table has an explicit
`route 192.0.2.254/32 unreachable;`, the discard still works. With several tables a later match can instead
forward the traffic. To discard it at the first match without an ICMP reply, use `blackhole`. Use `prohibit`
to send an administrative rejection.

```bird
protocol static {
        ipv4;
        route 192.0.2.254/32 blackhole;
}
```

Check the main table and repeat with `table NAME` for each BGP `igp table`.

    birdc 'show route where source = RTS_STATIC && dest = RTD_UNREACHABLE'

**3. BGP does not announce routes which the kernel has refused**, for example because `krt_prefsrc` is no address of this router.
`File exists` alone does not confirm installation. Check the route and metric in the kernel for a conflict with another program.\
Find: `birdc show route | grep ' ! '`. Back: `allow uninstalled routes;`

**4. MED may choose another route.** `deterministic med` is on by default except in sorted tables. It matters for networks with
several routes from one neighboring AS with different MED, and others from another AS. All routers of an AS should have the same setting.\
Find: `birdc 'show route where defined(bgp_med)'`, or try `deterministic med on;` in BIRD 2. Back: `deterministic med off;`

**5. A session which the neighbor has shut down comes back later.** The time between our attempts to connect grows from 5 s to
5 minutes, and after about three days there are none. A neighbor which connects itself is back at once, but one which is
`passive` or behind a firewall may need `birdc restart NAME` here. When one side requires a capability which the other one does not
have, we do not try again at all.\
Find: neighbors which never connect. Back: `refusal damping off;`

**6. Routes of a dead neighbor go sooner.** Long-lived graceful restart requires explicit configuration.
Without long-lived recovery, the default time for unconfirmed routes runs from the first disconnect.
It is 180 s, or 360 s if the returning neighbor reports a restart. The neighbor's Restart Time can end the wait for reconnection
earlier. With long-lived recovery, the default wait for End-of-RIB starts when the session comes back. Eligible routes can then
enter long-lived recovery. A stale time of zero disables only the extra End-of-RIB limit.\
Find: `birdc show protocols all | grep 'LL stale time'`. Back: `long lived graceful restart aware; hold timer graceful; graceful
restart stale time 0;`

**7. BGP keeps received routes for validation.** An import filter using `roa_check` or any form of `aspa_check`,
even through a function, requires an import table. Remove `import table off;` even if automatic revalidation is disabled.
Export validation alone does not require this table. When adding validation without a complete copy of the input, use
`birdc configure` without `soft`. Old results can disappear until a route refresh or a session restart supplies the routes again.

Automatic revalidation replays saved imports locally. On export it requires an export table or a positive
`rpki reload interval`. Enabling it applies the whole filter to existing routes in the affected direction.
While it is active, the same happens when a filter starts using another validation table or a new kind
of check on the same table, even on `configure soft` or undo. [`aspa_check_session`](OPTIONS.md#filters)
and ordinary ASPA queries count as two kinds. On `configure soft`, removing a check or changing only
the direction of an ASPA query does not itself trigger revalidation.
For IPv4 and IPv6 unicast, `configure soft timeout` checks whether BIRD can keep the input needed
for undo. If it refuses the change, see the [channel options](OPTIONS.md#channels).

**8. Route servers pass on routes with NO_EXPORT and NO_ADVERTISE** by default between two `rs client` sessions.
Routes marked LLGR_STALE still require a neighbor that supports long-lived graceful restart.\
Find: `birdc 'show route where (65535, 65281) ~ bgp_community || (65535, 65282) ~ bgp_community'`. Back: `interpret communities;`

**9. OSPFv2 is compatible with RFC 1583 by default**, unlike BIRD 2 and `main`. In a network with several areas, the cost alone
decides about the way to a router with external routes, not the area. All routers need the same setting, otherwise packets can loop.\
Find: `birdc show ospf`, the line `RFC1583 compatibility`. Back: `rfc1583compat no;` in OSPFv2.
OSPFv3 always disables compatibility. Remove `rfc1583compat;` and `rfc1583compat yes;` there before upgrading.

**10. OSPF border routers drop packets to unused parts of an address range.** They can install an unreachable route for
an active range of `networks` or an announced range of `external`, except for /0. This can cut off addresses previously
reached by a default route. A route to the same range from a protocol with a lower preference, such as BGP or RIP,
loses against it and is no longer announced.\
Find: `networks` and `external` in the configuration. Back: `discard routes no;`

**11. An NSSA gets more routes.** By default it receives summaries from other areas, exported routes with a next hop inside
and a Type 7 default. Routers inside prefer a Type 3 default from a border router still using the old defaults.

**If the Internet exit is inside the NSSA, other areas can lose their default route.** A border router needs `summary yes;`
and the P-bit on the Type 7 default from inside. It rejects that route if its own default or another default without the
P-bit in the same NSSA is better. The border router's default is E1 with cost 1000, which beats any E2. The E1 total
includes both the advertised metric and the cost of reaching the forwarding address. If that cost is 11 and no other
border router offers a better default, metrics 988 and 989 qualify (totals 999 and 1000), but 990 does not (1001).\
Find: `nssa` in the configuration. Back: `summary no; import external no;` for the old defaults. If summaries were already
enabled and the default comes from inside, keep them enabled and set `default nssa no;` on all border routers of the NSSA.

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

**16. Flow specifications of external neighbors are validated.** Check the covering unicast route in the matching address family,
the received originator and AS path, and all eligible more-specific routes, including backups. Failed rules stay available for
revalidation but are not passed on.\
Find: `flow4` and `flow6` in external sessions. Back: `validate off;`

**17. Babel does not send a route back to the link from which it came**, when the type of the interface is `wired` (the default),
or on a point-to-point tunnel. Neighbors of a hub which do not hear each other lose their routes to each other. Besides, a wired link
fails when two of the last three hellos are lost, and a route which was lost or worse a moment ago waits for 10 to 40 s.\
Find: hubs, and links with losses. Back: `split horizon no;`, `limit 12;`, `metric smoothing 0;`

**18. RIP peers running BIRD 2 or `main` refuse our packets for some HMAC key lengths.** The key must be longer than the
digest and at most one hash block. The affected lengths include 21–64 octets for SHA-1, 33–64 for SHA-256 and 65–128
for SHA-512. We accept their packets.\
Find: such passwords. Back: `authentication long keys whole;`

**19. VPNs.** A route with NO_EXPORT or NO_ADVERTISE from a customer is not announced to customers in other VRFs. VPN routes are sent
with our own address, as with `next hop self`. Networks with several labels are not sent to BIRD 2, which cannot tell that it
accepts them. VPN routes with a SID of SRv6 are neither accepted from another AS nor sent there.\
Find: `birdc 'show route table VPNTAB where (65535, 65281) ~ bgp_community'`. Back: `interpret communities off;` in sessions
with customers; `next hop keep;`, `multiple labels always;` and `prefix sid on;` in the VPN channel

**20. Wrong data are refused:** BGP routes with AS 0 in the path, RIP routes with the metric 0, and an UPDATE before the first
KEEPALIVE, which some old devices send.\
Find: `birdc 'show route where bgp_path ~ [= * 0 * =]'`. Back: only for the last one, `allow missing keepalive;`

## Compatibility options

To change behaviour one step at a time, copy the options you need into your own protocols or templates.
Apply channel and interface options to each relevant channel and interface. `# new`
marks options which BIRD 2 does not know.

```bird complete
router id 192.0.2.1;

ipv4 table sums;
flow4 table flows;
vpn4 table vpntab;
mpls domain core;
mpls table labels;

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
        mpls { table labels; };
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
        merge by { unset(bgp_atomic_aggr); accept; };
}
```

Check the resulting routes locally, in the kernel and at the neighbors. An aggregator withdraws every group of an output
prefix if the received MED values differ, or if applicable unicast OTC values differ. A missing MED differs from zero.
Setting a common MED in an import filter does not fix the mismatch. On BGP export, an aggregate cannot claim a more
certain ORIGIN than its BGP contributors, even if the merge filter sets `bgp_origin = ORIGIN_IGP;`.

Then take out one line after another with `birdc configure timeout 300`, compare as described below, and say `birdc configure
confirm`. Changing `deterministic med`, `interpret communities`, `long lived graceful restart`, `send hold time`, `refusal damping`,
`allow local cluster id` or `import table` can restart the session. `rfc1583compat` restarts OSPF, `check link` protocol `direct`.

Use `birdc -v` to see reply codes. Reply 0005 means the request is queued. A later reload can replace a queued
configuration and `birdc configure undo` can cancel it. If the queued reload fails, `birdc configure status`
can still say `Daemon is up and running`. Check the log and the running configuration.
The confirmation timer starts when the configuration takes effect, even if the previous protocols are still stopping.

If a command returns 8010, use `birdc configure status`. You can check another file while confirmation is pending,
but you must confirm the change before the deadline or let BIRD undo it. Use `birdc configure undo` to revert early.
Wait for a queued undo to finish before submitting another configuration. BIRD ignores SIGHUP during these waits.

`birdc -v configure confirm` replies 0018 on confirmation or 0019 when there is nothing to confirm, including
after the deadline. Both give exit status zero. Avoid `birdc configure || birdc configure undo` in scripts.
A failed reload can leave the previous undo point intact, so the script may undo the last successful change.

If BIRD cannot prepare a log, global `mrtdump` file or control socket, the current configuration stays in use.
This can happen after queueing. Keep the original `log fixed` file if you may need it for undo. BIRD refuses to
reopen a replacement, even an identical copy. After rotation, if a reload creates a fresh log at the old
name, undo can reuse that live file. Directory aliases and `./` refer to the same entry. If undo fails,
the timer stops. Correct the problem and repeat `birdc configure undo` before the next reload.

A 0020 reply to `configure check` covers parsing and read-only checks on individual declarations.
These catch a regular file in place of a control socket or a fixed-size log too small to reopen.
When applying the change, BIRD checks for conflicting writers, reads the file marker and binds new listeners.
If a listener fails its final check after publication, BIRD disables it and reports the configuration
generation. Keep a log destination for error messages. Check the active configuration before retrying.

The [table](#all-changes) lists available compatibility options. Check these changes even when using those options.

- Check password schedules around clock changes. When local time repeats, BIRD uses the first occurrence
  for both `generate` and `accept` limits. Schedule changes outside the repeated interval.
- Check MRT readers that expect a single record for each prefix. A dump can split one prefix across records.
  The files for table dumps and `messages to` open on use, so check them after the configuration takes effect.
  If BIRD reports incomplete MRT output, preserve the damaged file for inspection and rotate to a new file.
  Restarting BIRD clears the warning state but leaves the partial output in place.
- On role-aware unicast sessions, BGP withholds routes carrying a received OTC from providers, peers and route servers,
  including routes from `l3vpn`. On export from a confederation, a new OTC must use its identifier. Check filters
  that set OTC or rewrite the AS path. A known member number in OTC can prevent export even after a filter
  removes it from the path. When you change confederation membership on another session, BIRD rechecks OTC on
  affected unicast channels and may withdraw or reannounce routes.
  Dependencies include candidates examined since the last export pass, even if already withdrawn.
  A membership change can therefore apply a new export filter to the entire channel during `configure soft`.
  Change membership separately if you need to defer a filter change.
  The LLGR_STALE check in item 8 applies even with `interpret communities off`.
- On eBGP, BIRD removes the Origin Validation State (OVS) extended community on receipt and on export, including
  between confederation members and between route server clients. iBGP preserves it.
- Next hops: a filter has set an interface which is missing, or a route comes back through pipes and is the way to its own next hop.
  Such routes are not used.
- RPKI normally publishes records at End of Data. BIRD can publish a batch early when the estimated size of buffered
  records reaches 32 MiB. If that transfer fails before End of Data, BIRD withdraws all records from that source,
  even those from the previous successful update. The primary and backup caches can have
  different Retry intervals. After failover, BIRD keeps each cache's interval while its last End of Data remains valid.
- Before restarting, check the free MPLS label range. BIRD reserves existing labels whose ownership it cannot verify,
  even when marked `proto bird`. A full range can prevent new bindings. Withdrawing or replacing an MPLS route
  can trigger an extra scan of the kernel MPLS table to check who owns the label.
- Give each external bridge FDB entry a single writer. A `master` write without a VLAN ID (VID) can affect the same MAC
  on every VLAN of the target port. If other programs manage individual VLANs, enable VLAN filtering on both the
  Linux bridge and BIRD's `bridge` protocol and specify the VID for each entry. First check the entries on your bridge
  with `bridge fdb show br br0`, replacing `br0` with its name.
  After a failed withdrawal, BIRD retries from a complete scan. It cannot distinguish an identical entry recreated
  by another writer on the same port. If the MAC moved, old per-VLAN copies can remain.
- For router advertisements, multiply the number of packets by `max ra interval` and allow for loss when setting
  lifetimes. Check for warnings about short lifetimes and the limit of 64 packets. Setting `prefix linger time`
  or `route linger time` to zero removes the corresponding options immediately.
- RIP: a neighbor on a `demand circuit` which does not answer is lost after `timeout time`. A high value comes close to the old
  behaviour.
- OSPF: external routes whose next hop is in a stub area (12). A forwarding address is announced only when others can reach it,
  otherwise packets come to this router. Of several border routers which translate the same route of an NSSA, one announces it.
- BFD and Babel: times and contents of packets.

## Step by step

**1. Save the running configuration and state.** Keep a copy of the configuration, including all included files, and the
old binary or Rust package. Save the script below as `state.sh` and run `sh state.sh before` as root in a fresh directory.
It records kernel routes, protocol states and the prefixes eligible for export to each established BGP session.
Check the routes received by the neighbors separately.

```sh
set -eu
export LC_ALL=C
dir=$1
mkdir -m 700 "$dir"
for family in 4 6; do
        ip "-$family" route show table all proto bird > "$dir/raw"
        sort "$dir/raw" > "$dir/kernel$family"
done
birdc show protocols > "$dir/raw"
awk 'NR > 2 {print $1, $2, $4}' "$dir/raw" | sort > "$dir/protocols"
while read -r name proto state; do
        [ "$proto" = BGP ] && [ "$state" = up ] || continue
        birdc "show route export '$name'" > "$dir/raw"
        awk '/^[^[:space:]]/ && sub(/( mpls [0-9]+)? +[a-z]* *\[.*/, "")' "$dir/raw" |
                sort -u > "$dir/export.$name"
done < "$dir/protocols"
rm "$dir/raw"
```

**2. Check the configuration** with the new program, which need not be installed: `./bird -p -c /etc/bird/bird.conf`. Read its
warnings, go through the list above and decide. Many of the new defaults can be tried in BIRD 2 already: `check link on;`,
`deterministic med on;` on unsorted tables, `import table on;`, `long lived graceful restart off;`, `rfc1583compat yes;` in OSPFv2, and `summary; default
nssa;` in an NSSA.

Keep the configuration and all included files separate from the PID file, logs (including `-D` and rotated copies),
MRT files and control sockets. Check that `include` patterns also exclude files created at startup or on rotation.
Check each `ExecStartPre` command too. Even `bird -p` can write to the file named by `-D`. Keep it separate
from the PID file, MRT dumps and fixed-size logs. If `-u` changes the user, give it its own path so the
daemon need not reopen a newly created file as another user.
Give each rotating log its own file and backup name. Keep both separate from `-D` and other writers.
Rotation replaces the backup name itself. Avoid using a symlink there if a configuration file, output
or control socket relies on it, even as part of a directory path.
Multiple plain appenders can still share a log file.

If `-P` names a symlink, its target must exist. BIRD writes the PID to that file. On shutdown it removes
only the link, provided the directory, link and target are still the original ones. If you rely on the
link, arrange to recreate it before the next start.

Older Rust versions left a `log fixed` file unmarked until the first message. On upgrade BIRD accepts
such a nonempty file only if it contains nothing but newlines and matches the configured size (minimum
16384 bytes). Keep the old size until BIRD writes the marker at startup, then resize with `birdc configure`.
To change size on the first start, choose a new path and keep the old file for rollback.

Reserve the main control socket (`-s`) for one instance. Avoid concurrent starts on that path. BIRD may remove
a socket that refuses connections there at startup. After changing user, the daemon needs search permission
on each directory and access to `/proc/self/fd`. It leaves existing entries for additional `cli` sockets
in place. Use a dedicated runtime directory and [check for leftover sockets after a crash](INSTALL.md#startup-checks).
Pause configuration edits and reloads for the duration of each switch.

**3. Choose the order** of several routers. Begin with one which the network can do without, and wait for a day.

- OSPFv2 with several areas: write `rfc1583compat no;` before the first router is changed. When all are, remove it everywhere at the
  same time.
- NSSA: keep the existing `summary` setting explicit on all border routers until all have been upgraded (see item 11).
- Two border routers with a common network in a stub area or an NSSA: change both at the same time.
- BGP in one AS: give `deterministic med` the same value on all routers.
- Route reflectors: first give each client a session with all reflectors of its cluster, or each reflector its own cluster ID.
- RIP with long keys: `authentication long keys whole;` until the last router is changed.
- Babel: any order.

**4. Change the program.** Plan for a forwarding interruption. For a planned restart with `graceful restart;` in both BGP and
`kernel` and neighbors that support it, run `birdc graceful restart`. After the old daemon exits, start the new one with `-R`.
BGP signals recovery (R) but leaves the forwarding flag (F) clear for both ordinary and long-lived graceful restart.
Neighbors can drop all old routes of a family on reconnection, even those still working, until new announcements arrive.

When you start the new Rust daemon in the background, `bird` reports success only after applying the initial
configuration. Check the sessions separately.

With the package, `bird2-rust on` checks the configuration with both versions. Check `sudo bird2-rust status`
even if installation succeeded. [Finish the switch](INSTALL.md#if-a-switch-is-incomplete) before adding
options marked `# new` with `birdc configure`.
[`--force`](INSTALL.md#go-back) skips preflight and disables automatic rollback if the new process fails.
After a forced retry in place, `status` still shows `startup checks pending` if the switcher saved
a startup input list or the package retains a previous Rust version.
If `dpkg` was interrupted, [finish the installation](INSTALL.md#updates) before switching manually.

Some older Rust daemons can interpret `configure status` as a reload if the configuration defines a string
constant called `status`. Rename it, update its uses and reload the old daemon before switching.
The [startup checks](INSTALL.md#startup-checks) wait for restricted access on each connection before sending
a query. A refused query during preflight blocks the switch.

With the new daemon, `configure status` always asks for status. To load the file named by a string constant
called `status`, use `birdc 'configure (status)'`. For a literal file name use `birdc 'configure "status"'`.

**5. Compare** when all sessions are up:

```sh
sh state.sh after && diff -ru before after
```

Why a route is missing:

- `birdc show route 10.9.0.0/16 all` shows the exact prefix, including `not used: next hop 10.0.0.9 is not reachable in table master4`.
  With `for`, the lookup skips prefixes without a usable route. `birdc show protocols all` counts the unused routes.
- The mark `!` in `show route` means that the kernel has refused the route, `100-` that another route of the same AS has a better MED.
- The log is silent about routes which are not used, unless `debug { routes };` is set in the protocol: `b2.ipv4 > not used [next hop]
  10.9.0.0/16`. Refusals of the kernel are `Netlink: ...`, those of number 5 above end with `Not connecting any more, waiting for
  the neighbor`, and RIP says `uses long keys in another way`.

**6. Roll back.** Restore the saved configuration and binary. With systemd, `sudo bird2-rust off` selects
the distribution's C version of BIRD 2. Without systemd, stop BIRD and [remove the package](INSTALL.md#go-back).
To return to Rust 2.20, reinstall the saved 2.20 package. A normal switch removes the temporary copy of
the previous Rust version once the running service passes its checks.

With systemd, automatic rollback, `off` and removal may still need the new checker if the package keeps an
older Rust version as `previous`. This applies whenever `previous` lacks `--check-start`. If it has
`--check-start` but lacks `--check-unit`, the new checker is needed in these cases too.

- Another instance keeps running during the switch.
- A pre-start check uses `-D`, reads different files from the main command or cannot be verified by the old checker.
- The main command uses `-D` and changes user with `-u`.

In these cases `off` and removal require both Rust versions and the C version to accept the configuration.
Fix incompatible options and check the [service state](INSTALL.md#if-a-switch-is-incomplete) before retrying.

An older checker that accepts `--check-unit` can still miss a conflict between
`ExecStartPre` and the main command. While the package keeps `previous` for
rollback, `off` and removal may use it even if another version is selected.
Before either operation, check that each pre-start `-D` file is separate from
the PID file, MRT dumps, fixed-size logs and both names of each rotating log.

## All changes

One line for each change, with the RFC and its section. The first line of each group leads to the descriptions in RFC.md.
The files and tests of each change are in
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
