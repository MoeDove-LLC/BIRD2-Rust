# Differences from BIRD

Every entry says what the original (BIRD 2.20) does and what this implementation does.
Existing configuration files are valid without changes, apart from rare cases where an entry
says that something is refused here. Options with values which cannot work, but do not
prevent C from doing the rest, give just a warning.

New options are listed with examples in [OPTIONS.md](OPTIONS.md).

## Library

- `lib/patmatch.c`: after a `*`, C searches the string for the next character of the
  pattern as it is, even when that is `*` or `?`. So `**` and `*?` match only strings
  which have this very character there: `**` matches `*`, but not `eth0`. Here every
  `*` stands for any string and `?` for any character.
- Times in configuration (`"2026-07-01 12:00:00"`) are read by C as if summer time
  never applied, so they are an hour off in summer; here they are local time. Of the hour
  which occurs twice in autumn, both use the second one.
- `%t` of negative times prints two minus signs in C; here one.
- Flowspec: numeric values of 8 octets are treated as zero by C when printing;
  here they are printed.
- Flowspec: a prefix component with an offset equal to a nonzero length is
  accepted by C, but malformed according to RFC 8956 3.1; here it is rejected
  when received, and `... offset` equal to the length in configuration gives the
  equivalent component which matches everything.
- Flowspec: rules over 4095 octets get a wrong length field in C; here they are
  an error (`Exceed maximal length`).
- Flowspec: `fragment` accepts also numbers with a mask as `tcp flags` do, for
  instance `fragment !0/0x5`. Conditions about several flags at once are shown in
  this way, but C does not parse them.
- Flowspec: C prints some lists in a form which it does not parse, such as
  `port 80,>= 90` or `fragment !!is_fragment`; here it is `port 80 || >= 90` and
  `fragment is_fragment`. Long rules are not shortened.
- AS paths: comparison in C ignores segments and may ignore the rest of a longer
  path, so `1`, `1 1` and `{1}` are equal; here they differ and the order is
  total.
- Path masks: in `[= * + 2 =]` C applies the repetition to the item after `+`;
  here it belongs to the item before it.

## Configuration

Messages and positions:

- Syntax errors name the word which was not expected (`unknown symbol foo`)
  instead of a token of the C parser (`CF_SYM_UNDEFINED`), and list what was
  expected more often.
- Errors in values are reported at the value or its last word; C reports many of
  them at the word after it, as its parser had to read it already.
- A missing end of a block or comment is reported at the end of the file; C gives
  the line 1 for blocks and a line after the end for comments.
- An error found while a value is read may be reported instead of a syntax error
  which follows it.
- `protocol foo` with an unknown `foo` says `Unknown protocol foo`.
- `include` of a directory is reported at the directive as `Unable to open
  included file`; C says `Read error` at the first line of the directory.

Accepted or rejected in another way:

- Strings and quoted names of 4096 octets and more abort C; here there is no limit
  for strings, and quoted names are too long over 64 octets as others.
- An IPv6 or MAC address before a colon, as in `case i { ::1: ... }`, is an invalid
  address in C; here it works.
- VLAN identifiers over 4095 and MPLS labels over 1048575 in network literals are
  accepted by C and later cut to a smaller number; here they are cut at once, with a
  warning.
- Repeated components of `flow4 { ... }` and `flow6 { ... }` are left out by C
  silently, and reversed ranges as `port 20..10` match nothing; here there is a warning.
- BFD `multiplier` over 255 is cut to 8 bits and intervals over 4294 s to 32 bits
  by C, and zero is accepted for both; here the nearest valid value is used, with a
  warning.
- Passwords after the 255th in a list get an identifier which does not fit to the
  range by C; here there is a warning unless they have an explicit `id`.
- Explicit bounds of `label range static` and `label range dynamic` are left out
  of the check of intersecting ranges by C; here there is a warning for them too.
- Empty statements (`;`) are accepted in all blocks; C accepts them only in some,
  for example not in those of tables, `cli` and MPLS label ranges.
- When there are no names in `/etc/iproute2`, those which new versions of iproute2
  install to `/usr/share/iproute2` are defined (`ipt_*`, `ipp_*`, `ips_*`, `ipr_*`).
  The configuration may define them again, names from `/etc` may not be, as in C.

Reconfiguration:

- `configure` and SIGHUP with a wrong file cancel a pending automatic undo in C,
  which leaves an unconfirmed configuration active; here the undo remains
  scheduled until another configuration is used.

## Commands

- A name defined in configuration hides a keyword of the same name in commands in
  C, so `define show = 1;` makes most commands unusable; here the command is
  recognized when nothing else fits.
- `show mpls ranges <range>` works only after a name of its domain in C; here the
  name of the range is enough.
- `show memory` shows estimates of sizes of main data structures. `Total` is the
  resident memory of the process and the second column its part shared with other
  processes. There are no lines about pages, as there is no page allocator.
- Replies longer than 511 octets, such as that of `eval`, are replaced by `<line
  overflow>` in C; here the limit is 4095, as clients have a buffer of 4096. Longer messages
  about errors in a configuration or a command are shortened, so they keep their code.
- `dump resources` shows numbers of objects instead of the tree of memory pools.
- `dump routes` has names from filters for types and destinations of routes, values of
  attributes in network order and no hashes and use counts, which describe memory of C.
- `show symbols` lists symbols in the order of their definition; the order in C is
  that of its hash table.

## Route attributes

- `dump attributes`: C has a shorter list of route sources, so it prints a wrong
  name for L3VPN and later sources and reads outside of the list for bridge and
  EVPN; here every source has its name. `show route all` in C has no name for
  routes learned from router advertisements, here it is `RAdv`.
- Next hops of a multipath route which differ only in `onlink` are equal for C,
  so one of them gets lost on merging; here both are kept.
- Long AS paths, opaque attributes and lists of ASPA providers are cut in the
  output of `show route all` by C; here they continue on further lines, as
  communities do.
- Numbers over 2^31, such as `babel_metric = 4294967295`, are shown by `show route all` as
  negative ones in C, unlike by filters; here both show the number itself.

## Show route

- `show route in <prefix> table <t>` works also for tables of VPN, ROA, flowspec and
  source-specific routes, where the prefix is compared with the destination, and for a
  VPN prefix. `show route for <ip or prefix> table <t>` shows all ROA or flowspec rules
  which contain it. C refuses both.
- `show route <prefix> stats` and `show route <prefix> count` print no statistics
  in C; here they do.
- C does not print the weight of a device next hop (`dev eth0`) of a multipath
  route; here it is printed as for other next hops.
- C aborts when a session goes down while `show route import table` or
  `export table` of its channel is being printed; here the listing goes on or
  ends with a message.
- A listing which is not finished when the configuration is changed and changed back (`configure
  undo`) goes on in C, although its protocols may be others now; here it ends as after any other
  change (`Stopped due to reconfiguration`).

## Routing tables

- Order of consequences: C announces a change from inside of the import, so a
  channel may hear about a change caused by the first one before it hears about
  the first one, and in tables with such protocols (`aggregator`) end with an old
  route. Here all channels hear about changes of a table in the order in which
  they were made. When a route gets to a table through several pipes, another way
  may therefore win than in C; the other ones are still refused with `Pipe
  collision detected`. Routes which a protocol adds at once get through pipes
  after all of them were added, so when it resolves next hops through a table
  behind a pipe, equally good routes may have another order there. A reload caused
  by a changed option of a channel begins after the protocol has been
  reconfigured, not in the middle of that, with the same effect.
- `import keep filtered`: C may keep filtered routes between others. When such a
  route is accepted later, it keeps that place; here it is the last one of equally
  good routes, as a new one.
- When a second filter sets an attribute to the value it already has, C announces
  the route as changed, because an internal flag of the attribute is different;
  here nothing has changed.
- A protocol may keep a stale route as it is at the start of long-lived graceful
  restart. C then examines the route again in every run and never finishes; here
  once.
- The longest match in SADR tables may return in C a network without any valid
  route; here such networks are skipped.
- `debug { routes }` of a channel does not report routes exported by it in C, only
  the same option of the protocol does; here both have the same effect.
- Statistics: C counts a rejected update without a previous route among ignored
  withdraws and one with a previous route among accepted ones; here withdraws are
  only what the protocol has withdrawn.
- A next hop resolvable through a recursive route is refused by C even when that
  route is only kept as a filtered one; here just valid routes matter.
- When the recursive route in the way of a next hop was not the best one of its network, C does
  not notice that it is gone. The next hop and all routes which need it stay unreachable, perhaps
  for good; here they are usable at once.
- A pipe to the table which resolves next hops may make two recursive routes the ways to next
  hops of each other. In C, they may exchange their next hops for ever, which takes all the time of
  the processor and is announced each time. Here this ends after 32 changes which have caused each
  other, with the message `Next hops depend on each other through routes for ...`, until something
  else changes.
- Recursive routes with labels or with next hops on a directly connected network
  are announced by C after every update of next hops in the table, even when
  nothing has changed; here only when they have changed.
- C does not keep sorted tables sorted after an update of next hops and does not
  tell channels with `secondary` about it. Here the routes are sorted again and
  the channel selects again.
- Next hops of a recursive route resolved through a multipath route with several
  direct next hops may be unsorted in C, so the route is refused or compared
  wrongly; here they are sorted.
- Removal of routes from an import table at the end of its refresh leaks their
  identifiers and is not announced to channels of the table (BMP) in C.
- After `reload in` with an import table, C uses next hops as they were when the
  routes were received; here they are resolved again.
- `merge paths` with a limit may drop the next hop of the best route itself in C;
  here it is always present and the others fill the rest.
- When a protocol with several routes to one network goes down, C removes the best one first,
  so others hear about each of them which is the best one for a moment, and a neighbor with
  many paths of a network (`add paths`) blocks the daemon: 20000 of them for 13 s. Here the
  worst one is removed first, and it takes 0.1 s.
- Addresses of recursive next hops which no route uses any more are forgotten by C only when
  the table which resolves them changes, and path identifiers only when a table is pruned. A
  neighbor which announces one route with ever new next hops, or withdraws paths which do not
  exist, takes 10 to 30 MB each second. Here both are forgotten when their number has doubled.
- In a `sorted` table with more than 256 routes to one network, the place of a new one is found
  by halves; C compares it with all routes before that place.
- Addresses on which nobody waits, like next hops of learned routes and those of OSPF, stay in the
  list of neighbors in C (`dump neighbors`) as long as their interface is up, though a program or
  a router may use ever new ones. Here unused ones are forgotten when their number has doubled.
- When a protocol stops a channel in the middle of its feed, C marks the export of
  the channel as running again; here it stays stopped.
- Warnings about invalid routes, next hops, pipes and MPLS labels caused by received data are
  limited in frequency.
- The option `debug` of a table does nothing in C. Here `states` reports creation
  and removal, `events` finished background work and `routes` changes of best
  routes.

## Route flap damping

- C has none. See [DAMPING.md](DAMPING.md). New are `import damping`, the filter
  attribute `damping` and the commands `show damping`, `clear damping` and
  `show route damped`.

## Filters

Evaluation:

- Deep recursion of functions (about 1400 calls of a simple one) aborts C, even in
  `configure check`; here the limit is 4096 calls and exceeding it is a run-time
  error `Recursion too deep in function f`.
- Statements which modify `net`, `proto` and other read-only attributes by a
  method or by `bt_check_assign` abort C; here they are configuration errors
  (`This static attribute is read-only.`).
- `case` with a label of another type than the value takes the first examined
  branch in C; here such a label never matches and there is a warning.
- Items of sets may have variables and arguments of the function, as in
  `function f(int x) { bgp_large_community.delete([(65000, 1, x), (65000, 2, x)]); }`.
  The set is made with their values whenever the code runs. C computes sets when it
  reads the configuration, and takes numbers which are left on its stack: this function
  deletes `(65000, 1, 1)` and `(65000, 2, 2)` there, whatever `x` is, or it is refused with
  `Expression of type int expected`, depending on what is before it. Labels of `case`
  cannot depend on variables here.
- A set with items of several types loses some of them in C, for example
  `[1, (2,3)]` is `[(2,3)]`. Here items of another type than the first one are
  left out with a warning.
- `path ~ [set]` with a set of anything but integers is always true in C for a path
  which is not empty; here it is a run-time error.
- Reversed ranges (`[10..5]`) match nothing in C and may spoil their neighbours;
  here they are left out with a warning.
- An undefined logical value in a condition with `&&` or `||` may be reported as the
  argument of `CONDITION`, where C names the operator.
- Order of MAC addresses (`<`, sets, `case`) is right in C only when the first different
  octets differ by one, so an address may be found in a set which does not have it.
- `gw_mpls` and `gw_mpls_stack` of a route without a next hop, such as a blackhole, keep an
  assigned value in C until the end of the filter, although it has no use; here the
  assignment has no effect.
- `ip.mask(n)` with `n` over the length of the address gives a shorter mask in C;
  here the whole address is kept.
- SADR networks never match prefix sets in C; here their destination prefix is
  matched, as the documentation says.
- `preference` over 65535 is cut to 16 bits by C; here it is a run-time error.
- `unset(krt_lock_mtu)` and similar remove all flags of the same attribute in C;
  here just the given one.
- `r.net` and `r.proto` of a route variable `r` give values of the route the filter
  runs on in C; here those of `r`.
- `format()` cuts long values in C, so comparisons of the results may be wrong;
  here it does not.
- `printn` without a following `print` is lost in C; here it is logged when the
  filter ends. `print;` logs the previous text again in C; here an empty line.
- A nested `flow4 { ... }` or `flow6 { ... }` in an expression spoils the outer one
  in C; here they are independent.

Syntax:

- `!a ~ b` means `(!a) ~ b` in C. That is an error unless `a` is a boolean value, so
  here it is `!(a ~ b)` in such a case. For boolean `a` there is a warning.
- `&&` and `||` have the same precedence, as in C; here `a || b && c` gives a
  warning.
- `case` with a constant value and overlapping labels is not checked by C; here
  there is a warning.
- `return;` in functions without a result, and `else :` with a space in `case`, are
  described in the documentation but rejected by C; here they work.
- Sets of extended communities may have an IPv4 address as the key, as in
  `[(rt, 1.2.3.4, *)]`; C accepts only numbers.
- The nesting of expressions and commands is limited by the size of the stack; C
  has a limit of its parser (`memory exhausted`). A chain of `else if` has no limit
  here and about 2000 branches in C.

New features:

- Operator `%` (remainder).
- Attribute `damping`: `damping = false;` exempts a route from route flap damping.
- Custom attributes of a route variable (`r.myattr`).
- `.label` of MPLS networks and `.ifindex` of neighbor networks.
- `.flow_proto`, `.flow_port`, `.flow_dport`, `.flow_sport`, `.flow_icmp_type`,
  `.flow_icmp_code`, `.flow_length`, `.flow_dscp` and `.flow_label` of flowspec
  networks: the set of matching values, all values when there is no such component.
- Constants of the remaining route sources: `RTS_PERF`, `RTS_RADV`, `RTS_BRIDGE` and
  `RTS_EVPN`. They are not reserved, a configuration may define them itself.

Reconfiguration and dumps:

- Filters which differ only in the flag (`krt_lock_mtu` and `krt_lock_window`) or in
  the variable of the same name are the same for C, so channels are not reloaded;
  here they differ. Renaming a variable is not a change here.
- `dump filter all` prints only import filters of channels in C; here export
  filters too.
- Messages name all types; C prints `?` for some.

## Protocols and channels

- Routes refused by a limit with the action `block` are missing in C until the
  next reload, even when the limit is raised or removed by `configure`; here they
  are requested again. That is also so when there is space for them by the time of
  `configure`, because other routes are gone.
- A changed `import keep filtered` applies in C to routes received later; here
  routes are reloaded.
- `receive limit` is checked by C on reconfiguration without routes in the import
  table; here with them.
- An update refused by `receive limit` with the action `block` is counted by C also
  as an ignored withdraw; here just as an ignored update.
- After a start with `-R`, C waits for protocols which should recover until the time limit
  even when they were disabled or removed meanwhile; here it does not.
- Subscriptions to ROA tables stay in C when a protocol goes from `up` to `start`, and have no
  effect then; here they end, except for the following case.
- Changes of ROA and ASPA tables while `rpki reload` is off are forgotten by C. When the option is removed,
  routes stay as they were before these changes until the next one; here they are loaded again then, if
  there was a change since they passed the filter.
- While a neighbor restarts gracefully, its routes stay in use. C empties their import table, so a
  route which has become invalid by a change of a ROA table, or is rejected by a new import filter,
  stays too until the neighbor is back, which may take days with long-lived graceful restart.
  Here the import table is kept over the restart, and reloads use it. Routes in it which the
  neighbor did not announce again are not counted by `receive limit`.
- A limit with the action `block` which was hit before a neighbor restarts gracefully stays hit in C. So
  all new routes of the next session are refused, and with an import table all routes, even when
  there are fewer than before; here limits begin again with each session.
- When an option of a table like `sorted` is changed, a new table replaces the old one. For tables
  used by `roa_check` and `aspa_check`, that has two bad consequences in C. Channels which follow
  their changes keep the old one, so the reconfiguration never ends, and all later ones just wait
  in the queue. Others use the new one at once, which is empty until the protocol `rpki` has started
  again and got its data, so they accept invalid routes meanwhile. Here options of such tables are
  changed in place, and nothing is restarted.
- Two protocols waiting for a socket, one with any local address and another with a
  given one, may both get the lock in C; here the second one waits.

## Interfaces and neighbors

- A neighbor equal to an address of an interface which is down is found or lost
  by C depending on the order of changes; here always according to the present
  state.
- A next hop with an interface outside of the VRF of its protocol (`route ... via
  10.0.0.1 dev "eth0"` with `vrf "red"`) is used by C, which then ignores that the
  interface goes down or, when it was down at the beginning, up; here all changes are
  followed.
- A new MAC address of an interface without other changes is ignored by C; here
  it is known to protocols.
- Interfaces are never forgotten by C; here they are when nothing refers to them.
- When an interface is renamed or deleted and another one gets its name soon, C may
  show addresses of the old one on the new one, which stay there; here each has its own.
- A new address of an interface is considered for known neighbors by C only when its
  prefix is inside of one on the present interface of the neighbor, so an own address may
  be taken for a remote one; here always.
- When an interface is replaced by another one of the same name and changes once
  more before its addresses are known, C reports it as up without them; here it
  is up when they are known.
- Names of interfaces over 15 characters, which cannot exist, are cut by C, so each
  `configure` restarts protocols with such a `vrf`; here nothing happens.
- Neighbors of RIP, next hops of OSPF and gateways of routes learned from the kernel are not
  remembered (`dump neighbors`) when they are not used any more; in C they are until the
  protocol is down, so ever new addresses fill the memory.
- When the system refuses to open the socket of `rip`, `babel` or `radv` on an interface, C does
  not try it again before the interface changes or the protocol is restarted; here the next
  `configure` does.
- `dump interfaces` in C prints `LINK-UP` for interfaces which are up
  administratively; here `ADMIN-UP` and `LINK-UP` are separate.

## MPLS

- Labels 0-15 are reserved and never allocated, whatever the range is. In C they
  may be allocated by a range which begins below 16. A reserved label in
  configuration of a route is ignored by C silently; here there is a warning, and
  0, 2 and 3 (explicit and implicit null) are kept in the route.
- A route refused because its range was full stays missing in C when the range
  gets larger; here it gets a label.
- Two routes with one static label and different next hops overwrite each other;
  here there also is a warning.
- A channel `mpls` together with a main channel of some types (`ipv6 sadr`,
  `flow4`...) corrupts memory in C; here it works.
- Routes refused by the import filter but kept in the table take labels in C;
  here they do not.
- `mpls_policy` set by the import filter of the channel `mpls` itself leads to
  endless recursion in C; here it has no effect on labels.
- `show mpls ranges <range>` without a domain is refused by C; here it works.
- When one change of configuration concerns a static route and also the label policy or
  range of its protocol, dynamic labels are assigned in another order than in C.
- `label range static` (or `dynamic`) before `domain` in a channel is refused by C, as it
  takes the range of the default domain; here the order does not matter.

## BGP: sessions

Additional options, all of them with the behaviour of C as the default:

- `graceful restart stale time <n>`: limit for End-of-RIB of a restarted neighbor
  and for the end of a route refresh, after which stale routes are removed.
- `graceful restart notification <switch>`: RFC 8538, notifications do not end a
  graceful restart, except for Hard Reset and those which disable the protocol.
- `disable after cease { hard reset, bfd down }`: new subcodes of Cease, which
  have texts too.
- `rpki reload interval <n>`: at most one automatic reload in this time after
  changes of RPKI tables, counted from the begin of the last one. With it, channels of BGP
  without import and export tables are reloaded too, by a route refresh. That is not the
  default, because RFC 9324 does not recommend it. A reload which waits for the end of the interval is not lost when the
  configuration changes, and a changed interval applies to it. It is not needed any more when all
  routes are loaded for another reason. Those which a neighbor announces again after its restart or
  in a refresh do not count as loaded, so there may be a needless reload afterwards, but never one
  too few.
- `send hold time standard`: at least 8 minutes, as recommended by RFC 9687.
- `advertise domain <text>`: domain name in the hostname capability.
- `dynamic limit <n>`, `dynamic idle time <n>`, `dynamic release <switch>`: limit of
  the number of spawned protocols (neighbors above it are used when a place gets free),
  removal of those without a session, and end of
  sessions with neighbors withdrawn from the neighbor channel.
- Command `show bgp statistics [<name>]`.

Dynamic BGP, `interface range`, `neighbors`:

- A password is never set for sockets opened by `interface range` in C, so that
  neighbors without it are accepted; here it is, and a socket which cannot be
  opened or protected is logged and tried again.
- `strict bind`, `free bind`, a local address and `interface range` together
  abort C; here the address is bound on each interface.
- A change of `interface range` has no effect in C until a restart; here it has.
  Interfaces which are down are not used.
- Protocols with the same `neighbor range` and different `interface range` work together. In
  C, only the first of them starts.
- TCP-AO works with `neighbor range`, C rejects it.
- C uses the last configured protocol with a matching range; here the one with the
  longest matching range.
- Spawned protocols whose neighbor was withdrawn from the neighbor channel stay
  for ever in C. Here they are removed when they have no session, and the neighbor is
  not just restarting gracefully.
- Neighbors which appear during a reconfiguration are ignored by C; here they are
  used after it.
- A new configuration with a protocol which has the name of a spawned one crashes C; here it
  replaces the spawned one.

Connections:

- Data after a header with a wrong marker are processed in C; here they are not.
- KEEPALIVE of a wrong length is accepted by C; here it is an error 1.2.
- The hold timers are up to 25 % shorter in C, only the other ones should be
  randomized (RFC 4271 10).
- Collisions of neighbors with the same router ID are resolved by the AS number
  from OPEN; C uses the configured one, which may be missing, and then both
  connections are closed.
- Connections from a neighbor for which there are two protocols are refused by C when the
  first of them is disabled; here the enabled one gets them, also of two with the same
  `neighbor range`.
- An incoming connection replaces another one whose OPEN has not been received
  yet. C refuses it, so a restarted neighbor may have to wait for 4 minutes.
- The default of `capabilities` falls back to OPEN without them when the neighbor
  refuses them (2.4, 2.7), as documented but not done by C, unless something in the
  configuration needs them. It is forgotten after `error forget time`.
- `disable after cease` works for notifications received before the session is
  established too; C goes on with connecting.
- Route limits with `action restart` and `disable after error`: C restarts at once
  for limits other than `import limit`; here the protocol is disabled for each.
- Several TCP-AO keys: C uses only the preferred one for connecting; here the
  others are tried after a timeout. Failures of queries about keys are not
  detected by C; here they are logged and the session is restarted.
- The shutdown message is cut between characters, not inside of them.
- The end of a session because of BFD is announced by the subcode 6.10 (RFC 9384),
  C sends 6.0.

Capabilities and graceful restart:

- An unknown value in the ADD-PATH capability is ignored; C logs that, but uses it.
- A neighbor with the AS number zero is refused also when its number is not configured
  (`neighbor ... external`), as RFC 7607 asks. C accepts it.
- The hostname of the neighbor may have letters outside of ASCII, C replaces them
  by spaces. A name longer than 253 octets is shortened, it breaks OPEN in C. The
  domain name is shown.
- The long-lived graceful restart capability is ignored by C when it is in an optional
  parameter of OPEN before that with the regular one; here their order does not matter.
- Protocols spawned by a dynamic BGP after a start with `-R` tell their neighbors that this is
  a restart and that forwarding was preserved. In C they do not, so neighbors remove all
  routes when the session comes back. As in C, their exports do not wait for the end of the
  recovery.
- After a long-lived restart, the forwarding flag of the long-lived capability is
  used; C looks at the regular one.
- `min long lived stale time` starts a long-lived restart in C even for address
  families for which the neighbor has not announced it; here it does not.
- Own next hop addresses are found again after a graceful restart, as the neighbor
  may have other capabilities.
- A channel which is not negotiated after a graceful restart has its routes
  flushed at the end of the session; in C the protocol stays in the state `flush`
  for ever.

Others:

- `disable rx` gives a warning, as it is intended for tests only.
- Statistics of TCP-AO which cannot be read are not shown; C prints garbage.
- Damping (`docs/DAMPING.md`) is for EBGP only. With a warning, it is ignored for
  internal sessions and inside of a confederation.

## BGP: messages and routes

- A new neighbor gets networks in the order in which they were added to the table, in C
  in the order of their hashes. Networks with the same attributes are often neighbors
  then, so there are fewer messages. Routes come from an import table in this order too,
  if just BGP neighbors hear about them.
- Next hops of received routes: loopback and multicast addresses and the like, and our
  own address of the session are accepted by C with `gateway recursive`, and refused with
  `gateway direct`; here the route is withdrawn in both cases
  (`Invalid NEXT_HOP attribute - invalid address`, `- address ... is local`).
- When several channels of one session use the same table, as `ipv4` and `ipv4 multicast` or
  `ipv4 mpls` do by default, and the neighbor announces a network in more of them, C has just one
  route for it: the last one replaces others, and a withdrawal in any channel removes it. Here each
  channel has its own route.
- An UPDATE with IPv4 networks and no attributes at all withdraws them silently
  in C; here a missing mandatory attribute is logged too.
- The default LOCAL_PREF is attached by C only if no LOCAL_PREF was received,
  even if the received one was ignored; here it is attached whenever the route
  has none.
- Role `peer`: C compares OTC with `neighbor as` from the configuration, which is
  missing with `neighbor external`; here the AS number of the session is used.
- Segments of a confederation are left in the path sent by a route server to its
  clients outside of the confederation in C; here they are removed.
- An attribute with the code 254 withdraws all routes of the message in C, as the
  code is used internally; here it is an unknown attribute like any other.
- EVPN: labels and VNIs above 2^20 cannot be exported by C, 3 is taken for the
  implicit null label, and labels are lost with `next hop self` or on EBGP; here
  they are kept as fields of 24 bits.
- A flowspec rule which does not fit into the rest of a message leaves its path
  identifier there in C. A rule longer than a whole message makes C send
  endless empty messages, which are End-of-RIB marks; here it is logged and the
  route withdrawn.
- A route whose attributes take more than 3072 octets (64511 with extended messages) is not
  sent by C (`Attribute list too long`), such as one with 800 communities. Here they may take the
  whole message except for the network.
- EVPN routes without a label have no next hop with `gateway recursive` in C, or
  that of the route before them in the message; here every route has its own.
- A network with more than 8 labels makes all networks behind it in the message
  unreachable in C; here only itself.
- The log message about too many labels has the number of them.
- Labelled networks with a reserved label (1 and 4 to 15) are unreachable, with the
  log message `Reserved MPLS label (7)`; C uses these labels for next hops.
- Merged routes (`merge paths`) differ in AIGP in C; here they do not.
- With `gateway direct`, every next hop received at any time stays in the list of neighbors in
  C (`dump neighbors`), and there may be 2^64 of them on a link; here it does not get there.
- Each message which begins or ends a refresh means a walk through the table. C does not serve
  anybody else before it has processed all received ones, up to 1400 of them, which takes
  seconds with 100 thousand routes; here others have their turn after each one.
- Received messages are read in larger parts than in C, but when their processing takes more than
  20 ms, as with thousands of paths of one network, others have their turn before the rest.
- Messages of the log about received data, as invalid routes and unknown address families, are
  limited to 10 per second after the first 1000 for each neighbor. C logs all of them, up to
  60 MB in a second. The same holds for wrong packets from a cache of RPKI.
- `deterministic med` in C may choose a filtered route (`import keep filtered`) as the
  best of its group, and mishandles a best route which is not from BGP. When the best
  route is replaced by one with another neighboring AS, and there is no other route of the
  former one, C may take the new one without a comparison, even if it is worse than others.
  It reads attributes of all routes of the group for each new one, so a neighbor with
  8000 paths of a network (`add paths`) takes 6 to 8 s; here 0.2 to 0.5 s.
- Withdrawn labelled networks carry the label 0 in C; here 0x800000 recommended by
  RFC 8277 2.4.
- `bgp_med` and `bgp_next_hop` set for own routes, as in `route 10.0.0.0/8 blackhole {
  bgp_med = 5; }`, are sent to external neighbors by C only when it is the only attribute of
  the route; here always. Those of routes from neighbors have to be set by the export
  filter, as in C, where they get lost with `export table`; here they do not.
- Unknown attributes, among them those defined by `attribute bgp`, get the flag Partial in C
  also when they were attached to an own route; here just when they were attached to a route
  of another neighbor or received with it (RFC 4271 5).
- EVPN routes of type 5 (IP prefix, RFC 9136) are opaque octets in C, `evpn type 5
  ...`. Here they are networks `evpn prefix <rd> <tag> <prefix>`, which can be
  written in the configuration, with the type `NET_EVPN_PREFIX` and the methods
  `rd`, `evpn_tag`, `ip`, `len` and `dst` (the IP prefix). The gateway address is
  the attribute `evpn_gateway`. Other types are opaque as before. A neighbor with
  BIRD 2.20 does not recognize withdrawals of such routes, as it compares all
  octets, while the label, segment and gateway are not repeated (RFC 9136 3.1).
- Parts of the attributes AGGREGATOR, AIGP and PMSI_TUNNEL are accessible in
  filters: `bgp_aggregator_asn` (int), `bgp_aggregator_id` (quad),
  `bgp_aigp_metric` (int, larger metrics are read as 4294967295), and, read-only,
  `bgp_pmsi_type` (int), `bgp_pmsi_label` (int) and `bgp_pmsi_endpoint` (ip). They
  are undefined in routes without the attribute; `unset` removes all of it.
- New channel option `advertisement interval <time>`, the minimum route
  advertisement interval of RFC 4271 9.2.1.1, off by default. Announcements are
  sent in rounds; after a round, the next one waits for 75 to 100 % of the time.
  Withdrawals, the initial transfer and repeated ones (route refresh, changes of the
  export filter) do not wait.

## Protocol aggregator

- When both tables are the same one, which is documented, or another aggregator has
  the same `peer table`, C refuses merged routes as a collision of pipes; here such a
  route gets a source of its own, so it is shown as a route of the aggregator.
- `merge by` which ends without `accept` or `reject` aborts C; here it is a run-time
  error which rejects the route.
- The source of a merged route changes with the newest route of its group. C tells pipes and
  BGP neighbors with ADD-PATH only about the route with the new source, so every old one stays
  there, even when nothing is merged any more; here it is withdrawn.
- `aggregate on` with `proto`, `source`, `ifindex`, `onlink`, `gw_mpls_stack` or a custom
  attribute of the types `string` or `mac` aborts C, and all values of the type
  `bytestring` are considered equal; here all of them work.
- `aggregate on` with `dest`, or with `gw` or `ifname` for a route without a next hop, crashes
  C when the merged route is shown or exported; here it works.
- Paths and lists of communities in `aggregate on` are read by C from attributes of the first
  route of a group even when it does not exist any more, so routes may get to wrong groups.
- Expressions in `aggregate on` do not need parentheses, as in the example of the
  documentation, and their values may have any type which can be compared.
- The next hop of the merged route depends on the order of attributes in C; here `gw`,
  `ifname`, `gw_mpls`, `weight` and `dest` are applied together. A merged route without a
  next hop is `unreachable` even if `dest` was the same `RTD_UNICAST`.
- Missing `merge by` is an error, C crashes. The messages about missing tables are not
  swapped.
- `preference`, `import limit`, `receive limit`, `import keep filtered` and damping work
  for merged routes, C ignores them. The default preference stays 0.
- A group of 1000 or more routes to one network is merged once in a second, not after every
  change, and the merged route is shown as a route of the aggregator then.
- `configure` applies changes of filters and limits, C uses the old ones, which it has
  freed. The commands `reload` and templates work.
- An expression which modifies the route does not change the merged one.
- The warning `Symbol 'routes' overrides existing keyword` is not printed.
- Tables without destinations of routes, such as `roa4`, can be aggregated; C rejects
  all merged routes there.

## Protocol babel

- Retractions are lost in C when the last router ID in the packet is our own, and those
  for all networks also when there is no IPv6 channel; here they are used.
- C crashes when it needs a sequence number request while a socket of any interface
  is not open.
- An important change while no interface is up blocks triggered updates of C on
  interfaces which come up later; here every interface has a state of its own.
- A request for all routes is answered in 100 ms (at most once in a second), in C with the next
  hello. After three such answers, there is one for each `hello interval`, as in C.
- A request for a known network without a route is answered by a retraction, as is
  one for an unknown network. C does not answer. The answer is sent also when the whole table
  is sent just then. Retractions of source-specific
  networks have an incomplete prefix in C, and those of IPv4 networks have an encoding
  which older routers do not know, even with `extended next hop no`.
- Hellos:
  - An interval of zero means an unscheduled hello (RFC 8966, 4.6.5), which does not
    change the time of expiration. For C it is 10 ms.
  - A lost hello is counted twice by C, first when it is late and then when the next
    one comes.
  - Unicast hellos, ignored by C, have their own history (RFC 8966, 3.4.1). A
    wired link is usable when one of the histories is good; the cost of a wireless
    link depends on multicast hellos, if there are any. Unscheduled ones do not hide a
    loss of scheduled ones, and a neighbor which sends only them is forgotten after a minute.
  - When a link comes back, its known neighbors get an IHU with the first hello. In C it
    may be the third one, and until then they do not use the link.
  - When a longer `hello interval` is configured, there is an IHU with the first hello. In C the
    next one may come after neighbors have given up the link.
  - A neighbor whose numbers of hellos have changed by more than 16 was started again
    (RFC 8966, A.1). It gets an IHU at once, as does one which asks for all routes; in C it
    may wait for three hellos. Its old routes are retracted and it is asked for new ones,
    since it does not remember them. In C they are used until they expire when its first
    packet was lost, also when it uses us meanwhile.
  - The first hello of an interface has a random number, so that neighbors recognize a new
    start even soon after the previous one. C starts by 1.
- Prevention of loops:
  - When a route is lost, feasibility of others is checked with distances advertised until
    now. C uses the state from the time when they were received, so it may choose a
    neighbor which uses us since our metric has become better.
  - An update which cannot be used, as it has our own router ID or an IPv6 next hop with
    `extended next hop no`, replaces the previous route of the neighbor, which is ignored by
    C and may be used until it expires.
  - Advertised distances are remembered as long as neighbors may use our routes, which is
    more than 300 s, the only value of C, when `update interval` is more than 75 s.
- A request for a newer route is not forwarded to a neighbor which has retracted the
  route. In C it is, even when another one has it. It goes to a neighbor with a route from the
  wanted router ID, if there is one. C takes the one with the lowest metric, whose route may come
  from another router, so the answer is of no use and the asking router keeps a worse route.
- Router IDs taken from IPv4 prefixes (flag R of an update) are ignored by C.
- Host bits of a received prefix are cleared; C logs "Ignoring bogus prefix" for each
  such update.
- The cost of a round-trip time is calculated by 64-bit numbers; it overflows in C when
  `rtt cost` or `rtt max` is large.
- A round-trip time is forgotten when a neighbor sends no timestamps for 3 minutes. In C, the
  last one is used forever.
- `rtt cost 0` of an interface of the type `tunnel` is respected, so its timestamps may
  be disabled. They may be disabled also without it: the default cost is then zero.
- Packets:
  - C may exceed the limit of length by timestamps. A message which does not fit an
    empty packet, for example because of many keys, blocks C forever; here it is
    dropped with a message. `rx buffer` and `tx length` are at least 560.
  - A packet waiting for transmission can be overwritten by another one in C.
  - The reserved octet of a next hop may contain old data in C.
  - Positions in messages about damaged TLVs are counted from the start of the packet. In C
    those of framing errors are counted from other places or wrong.
  - Acknowledgements are read, as they are asked for (see below), so a damaged one ends the
    processing of its packet. C ignores them.
- Authentication:
  - An answer to a challenge can be used only once. C accepts it again for 30 seconds,
    so somebody who has recorded it can also replay older packets.
  - An unknown neighbor always gets a challenge. C accepts it without one when the
    index of its packet counter is empty.
  - `show babel neighbors` shows whether the last packet was authenticated, C whether
    any one was.
  - When a neighbor has answered a challenge, it gets a hello and a request for all routes at
    once, since previous packets were refused. In C, both sides wait for the next regular
    hello and update. A neighbor with a new index was started again, so its old routes are
    retracted.
  - A change between `mac`, `mac permissive` and `none` does not change the index of the packet
    counter, so neighbors do not lose packets before the next challenge.
  - A packet for which no key is valid is sent without authentication, as in C, but
    a warning is logged.
- Retractions and changes of a source are sent again to neighbors which do not
  acknowledge them in 0.4 seconds, at most three times with growing delays. When there are
  more than four such neighbors, they are repeated for all of them together. C relies on
  regular updates.
- A triggered update is sent also when a metric gets much worse (at least by 96 and
  by a quarter); in C, when a route is lost or has a new source.
- A change of the router ID or of `randomize router id` restarts the protocol; it is
  ignored by C.
- Costs and next hops changed by reconfiguration, and a new IPv4 address, are announced in a
  second. C waits for the next hello or regular update.
- `reload in` works for the protocol. In C, its import filter can be changed only by a
  restart.
- The option `metric smoothing <time>` of the protocol is new. A route is replaced by
  another one only when both the current metric and its exponential average, whose half
  value is reached in the given time, are better (RFC 8966, A.3). It prevents changes
  of routes when costs of links oscillate. It is off by default.
- `hello interval` and `update interval` may be given without a unit, in seconds.
- Templates may be used; interfaces of a template are not inherited.
- Corrections of the original documentation: a password may be shorter than the key size of
  its algorithm. The attribute `babel_metric` can be 0, which it is for routes of other
  protocols by default. State is shown by commands `show babel interfaces` and
  `show babel neighbors` with optional arguments `[<name>] ["<interface>"]`, and by
  `show babel entries` and `show babel routes` with `[<name>]`.
- When a route is lost, an unreachable route replaces it until neighbors have surely heard
  about it. The original documentation warns about unknown interaction with other
  protocols; it is covered by tests with BGP, OSPF, RIP and kernel routes now. Route
  flap damping counts the whole loss as one flap.
- A neighbor sends its whole table at once, and C loses the last packets when there are
  thousands of routes, the same ones in each period, so they never come. Sockets of `babel`,
  `rip` and `ospf` have a queue of 2 MB here, also above the limit `net.core.rmem_max` when
  the daemon may do that.
- Updates for link-local networks and for radio diversity are ignored on purpose,
  as in C.
- At most 1024 answers to requests wait for a neighbor which cannot be reached, and a
  neighbor which asks for all routes again and again gets an IHU once in a second. Many
  answers do not delay hellos. When the cost of a neighbor with at least 100 routes changes more
  than 5 times in a second for a longer time, their metrics follow with a delay of 0.2 seconds.
- When the kernel does not take packets for a long time, newer hellos, updates and requests
  replace those which wait. In C, the queue grows without a limit.
- At most 4096 neighbors are remembered for one interface.

## Protocol bridge

- The default preference is 100 instead of 0, so that addresses learned locally win
  over those from EVPN (80). An address which has moved here is not announced by C as
  long as the old remote route exists. Only addresses which the kernel has learned from
  the traffic of a VXLAN device have 0, so any other route is better.
- Exporting a route which is not unicast or has several next hops crashes C; such routes
  are rejected, as are networks with a VLAN when VLAN filtering is off and networks
  without one when it is on, which the kernel refuses or puts to all VLANs.
- Entries are kept with their network identifiers, so those left by a previous run are
  deleted also from VXLAN devices with the option `external`, and a scan does not write
  entries again only because the kernel leaves out the identifier of the device. In C
  that interrupts flooding in each scan.
- Routes with the same destination of flooded frames share one entry in the kernel. In C
  the withdrawal of one of them removes it for all.
- When a local route which has hidden another one disappears, the other one is installed
  immediately and not by the next scan. When an entry of the kernel is replaced by a
  route, the imported local route is withdrawn immediately too.
- Entries which wait for a VLAN are not installed by scans before the VLAN exists, and
  those of a removed VLAN are deleted.
- VLANs of ports: after the last request is withdrawn or when the protocol ends, the port
  is left as it was before; C keeps the VLANs and goes on deleting those added by others.
  The first of conflicting requests is valid and the conflict is logged; in C the last
  one is. Network identifiers may be exchanged between VLANs at once.
- A VXLAN device with one network identifier works on a bridge with VLAN filtering: its
  port gets the requested VLAN untagged.
- The device is checked again after changes of its attributes and when another instance
  releases it, and `scan time` is changed by `configure`.
- After lost notifications of the kernel, C waits for the next periodic scan; here a scan
  follows in a second, or later when the last one took more than a tenth of that.
- Notifications about entries learned externally, as all of ours are, and about entries of
  VXLAN devices are not received at all, so own changes do not fill the buffer. An address
  taken over by another program in this way is noticed by the next scan, as in C.
- Failed requests are logged with the error of the kernel only, without the additional
  `NL error` with an unrelated text. Deleting a missing entry is not a failure.
- A template needs neither a channel nor a device.

## Protocol evpn

- Several routes for one address, as with and without an IP address, are one route in
  C and the withdrawal of any of them removes it; here the best of them is used as
  long as there is one. The same holds for multicast routes of several routers with
  one route distinguisher, which are separate destinations here.
- Routes in the ethernet table keep attributes of BGP and the IGP metric. They are
  compared by the sequence number of MAC mobility, rules of BGP and the address of the
  router; C compares the metric, which is always zero there. `show route` shows it. MED is
  compared as with `deterministic med` of BGP, except in sorted tables.
- MAC mobility (RFC 7432 7.7) and detection of duplicate addresses are implemented. The
  place to which an address has moved last wins. In C, a remote route always wins over the
  local one, whichever is newer. New option `duplicate detection`, see `docs/VPN.md`.
- Untagged traffic besides VLANs needs the option `vni`; without it, C announces a
  multicast route with VNI 0. On a bridge with VLANs, it belongs to the VLAN which is
  the default for ports; C never requests a VLAN for it, so it does not work.
- After a change of VLANs, C forgets the multicast route of untagged traffic. After a
  change of targets or a reload, multicast routes stay as they were. Both are announced
  again here. VLANs which have not changed are not touched.
- Changes of options `tag` and `default` and the removal of `router address` have no
  effect in C until a restart.
- Devices which can not be used are checked again when they change, not only when they
  go up. A change of the VNI, address or bridge of a running tunnel restarts the
  protocol.
- Addresses behind the tunnel, which are learned by the kernel without `bridge link set
  ... learning off` or come from other protocols, are announced by C as if they were
  local, so traffic to them may get lost; here they are not announced.
- Ethernet routes of the zero address and of groups are not announced as addresses.
  Routes of other types than MAC and multicast are not counted as exported.
- Additional checks of the configuration: collisions with the greatest tag are errors. Too
  large `vni`, collisions with options of untagged traffic, a missing tunnel device, an
  empty range of VLANs and the channel `mpls`, which have no use in C either, are accepted
  with a warning.
- Changes of an address with more than 16 routes in the EVPN table (IP addresses or route
  distinguishers) are evaluated together, and in 0.1 s when there are more than 1000 routes.
- Values `none`, `all` (import only) and `[]` of targets are accepted, as documented.
  New option `rd auto`.
- The type of an encapsulation has 16 bits, C compares just 8. Errors in routes are
  logged at a limited rate.

## Protocol l3vpn

- A reload of the MPLS channel, also after a change of its label policy or range,
  crashes C when the protocol has channels of a single address family; here just
  existing channels are used.
- Routes in one table are compared only by the IGP metric in C; here by rules of BGP
  before it (local preference, length of the path, origin, MED) and by the
  originator after it. Routes without these attributes have default values, so the
  result is the same as in C when BGP is not involved. MED is compared as with
  `deterministic med` of BGP, except in sorted tables.
- A range in `export target` attaches its lowest value, as in C, but with a warning.
- `label policy vrf` without `vrf` gives routes without a label in C silently; here
  there is a warning in the configuration and another one at the start.
- New options: `rd auto` and `route origin <ec>`, see `docs/VPN.md`.

## Protocol bfd

- Clients of a session get in C only the last of several quick changes, so a route
  or a BGP session may miss that the path failed; here every change is delivered. Only when
  a session changes more than 8 times before clients could handle that, some of the changes
  between the first ones and the last one are left out.
- A request which moves to another instance, as after `disable bfd1`, reports a
  failure in C; here clients keep working while the new session is established.
- When a session is not requested any more, C stops sending and the neighbor sees
  a failure; here it is told with the state `AdminDown` (RFC 5880 6.8.16), so its
  protocols are not reset. A protocol going down waits for that (0.8 s at most).
- A socket which cannot be opened, as with an IPv6 address which is not usable
  yet, stays closed in C; here it is opened later. The error is shown by `show bfd
  sessions all` and `show protocols all`.
- Options of a session are those of its first request in C, even after that
  request is gone; here they are computed again from all requests: the shortest
  intervals, and authentication of the oldest request which has some. A request
  with `authentication none` overrides the configuration of the interface.
- The last sequence number of a neighbor is forgotten by C when the detection time has
  passed; here after twice that time (RFC 5880 6.8.1). The window of accepted numbers
  depends on the multiplier of the neighbor and not on the local one (RFC 5880 6.7.3).
- Without a valid key, C sends packets with an empty authentication section; here
  nothing is sent.
- C accepts a packet of a direct session with a multihop port and the other way
  round, thus without a check of TTL; here it is dropped.
- C finds a session by the address of the neighbor only. Here multihop sessions
  differ in the local address and the VRF as well. A request in another VRF than
  the one of the instance gets its own socket.
- Errors of sending and wrong packets are logged without a limit by C; here their
  number is limited, and there is a message when a socket works again.
- Neighbors defined twice end in one shared session and a warning. An address of
  another family in the option `local` gives a warning.
- Options `accept`, `strict bind` and `zero udp6 checksum rx` change without a
  restart of the protocol.
- A session created during a reconfiguration may get options from the old configuration
  of its interface in C. When a session fails before the neighbor has confirmed new
  intervals, C uses the old ones until they are changed again.
- Blocks `interface` and `multihop` and neighbors of a template are used by its
  instances after their own ones; C ignores them.
- Source ports are random (RFC 5881 4); C leaves them to the system.
- A session is lost only when all packets which came before the end of the detection time
  were read, even if the daemon got no processor meanwhile. Common sockets for receiving
  have buffers of 4 MB, those of the default size overflow with 300 packets.
- A direct session belongs to the VRF of its interface, so it works without the sysctl
  `net.ipv4.udp_l3mdev_accept` also when nobody mentions the VRF.
- Times of transmission, which are random between 75 and 90 % of the interval as in C,
  are rounded to 1 ms at most, so that packets of many sessions are sent together. Above
  4000 packets per second, received ones may wait for 0.5 ms for others.

New options of blocks `interface` and `multihop`:

- `demand <switch>`: demand mode (RFC 5880 6.6). The neighbor stops sending
  periodic packets; the path is verified once per `idle tx interval`.
- `tx class|dscp <number>`, `tx priority <number>`: as in other protocols.
- `ttl security <switch>|tx only|hops <number>`: whether packets are sent with the
  highest TTL, and how many hops away the neighbor may be. The default is `on` for
  direct sessions, which means 1 hop, and `off` for multihop ones.
- `dampening <switch>|{ half life <time>; reuse <number>; suppress <number>;
  max suppress time <time>; }`: a session failing again and again is not reported
  as up until its penalty, 1000 for a failure, falls to `reuse`. Defaults are 5 s,
  1000, 2000 and 20 s. Until then, static routes with `bfd` stay away. BGP, OSPF and RIP,
  which work without a session too, are not told about its failures.
- `multihop <prefix>[, ...] { ... }`: options for some neighbors only.

The echo function (RFC 5880 6.4) is not implemented, as in C.

## Protocol ospf: configuration, interfaces and neighbors

Configuration, interfaces and neighbors:

- `template ospf` works and `from` copies channels, areas, interfaces and virtual
  links; C refuses to inherit a configuration. Interfaces of a protocol precede those
  of its template.
- `secondary <switch>` of interfaces, documented but missing in C, creates interfaces
  of OSPFv2 also for secondary addresses. There is one for each network, preferably
  for its primary address.
- Repeated blocks of one area are merged; C creates two areas with the same ID.
- Values which C truncates or which cannot work:
  - `ecmp yes limit` may be more than 255.
  - `stubnet` cost above 65535 is adjusted with a warning.
  - The dead interval of OSPFv3 is limited to 65535 with a warning; with a longer one,
    identical routers refuse each other in C.
  - A virtual link through a stub or NSSA area is ignored with a warning, one with an
    instance ID wrong for the address family gives a warning.
  - Prefixes in areas which do not belong to the address family are ignored with a
    warning, as is another type of an area defined twice.
  - Authentication without passwords gives a warning.
- Channels for multicast routes are named `ipv4-mc` and `ipv6-mc`.
- Options which C accepts but does not document: `vpn pe <switch>` (the DN bit is set
  in exported and checked in received LSAs, RFC 4576) and `stub cost <number>` of an
  area, the same as `stub` with `default cost`.
- Documentation of C says that `wait` is 4 times the hello interval by default, that
  infinity is 65535 and that `ospf_router_id` is read-only; its code uses `dead count`
  times the hello interval, 16777215, and allows filters to change the attribute. The
  code is followed here.
- New options:
  - `graceful restart max time <number>` (default 1800): the longest time for which
    another router is helped to restart. C accepts any time from the other router, which
    can also prolong it repeatedly.
  - `spf delay <switch>|{ initial|short|long|learn|holddown <time> }`: delays between
    changes and calculations of routes according to RFC 8405 instead of `tick`.
  - `link damping` and `neighbor damping` of interfaces, with parameters of `import
    damping`: a link (or a neighbor) which fails too often stays in the state Loopback
    (or 2-Way) until its penalty decays. `show ospf interface` and `show ospf neighbors`
    show that.
  - `tx class`, `tx dscp` and `tx priority` of virtual links.
- Defects of C which crash it or corrupt its memory: a change of `tx length` of an
  interface which waits for its lock; MTU of 65536 and more; a change of
  authentication while a Database Description packet waits for retransmission; a change
  from the area 0 to another single area.
- An interface whose socket cannot be opened is a stub until the next `configure` in C.
  Here it is tried again, and `show ospf interface` tells the reason.
- A change of `retransmit` affects also existing neighbors, not just new ones.
- When the MTU of an interface changes while databases are exchanged, C repeats its last
  Database Description packet with the old MTU, which the neighbor refuses for ever (`MTU mismatch`);
  here with the present one.
- Virtual links are identified also by their instance ID. C removes all but one of
  those to the same router during `configure`, and ignores a change of the ID.
- When an address of a neighbor on a point-to-point link changes, the BFD session and
  routes follow it.
- Netmasks with holes in Hello packets are refused (`prefix garbled`).
- At most 4096 neighbors are remembered for one interface.

Authentication:

- Without a valid password, nothing is sent; C logs an error and sends the packet
  without authentication.
- Virtual links of OSPFv3 can be authenticated. C computes the code from a wrong source
  address.
- Sequence numbers of OSPFv3 start with the current time, so neighbors do not refuse
  packets after a restart; C starts from zero.
- The first Hello packet of a new neighbor cannot be replayed.

Flooding:

- A neighbor which repeats old LSAs gets at most one answer per second for each of them
  (MinLSArrival, RFC 2328 13 (8)).
- When a neighbor has lost many LSAs, for example because its receive queue was full,
  they are sent again in parts as it acknowledges them. C sends 124 of them (on Ethernet)
  per `retransmit` interval, so that 50000 withdrawn routes may take minutes. Delayed
  acknowledgements are sent as soon as they fill a packet, and receive queues of sockets
  are larger.
- Flushed LSAs are removed as soon as all neighbors have acknowledged them.
- The end of an LSA (`MaxAge`) is accepted also within a second after the LSA itself, for which
  RFC 2328 13 (5a) and C refuse it (MinLSArrival). Where routers form a circle, an old instance of a
  flushed LSA may otherwise go round for minutes, with its end always behind it, and routes
  come and go with it.
- A neighbor which describes an LSA in its database description has it, so the LSA is
  not sent to it again; C waits for an explicit acknowledgement.
- An LSA which is longer than the largest possible packet is reported once in a while
  and not kept for retransmission forever.
- After a restart of the protocol while a neighbor was exchanging the database, C never
  removes flushed LSAs again, as it keeps the number of such neighbors; here not.
- Opaque LSAs of OSPFv2 with the opaque type 3 (Grace-LSA) and another scope than the link
  are flooded like other unknown ones (RFC 5250); C refuses them as invalid.
- OSPFv3 packets may be followed by other data, such as an LLS block (RFC 5613). In C, the
  system computes the checksum of both and drops them.

Graceful restart:

- Grace-LSAs are sent up to four times, until neighbors acknowledge them. C sends them
  once.
- A designated router restarts successfully and takes its role again. In C, its restart
  ends always by `grace period expired`.
- LSAs originated before a restart are kept if they are still true. C flushes its
  router-LSA after a quick restart, for MinLSInterval has not passed.
- A neighbor which restarts stays in LSAs of the helper and its routes are kept. C
  forgets both when it calculates routes or updates its LSAs during the restart.
- Help is not refused because of an unacknowledged LSA whose content has not changed.
- When no neighbor in an area has kept our router-LSA, our restart ends as soon as databases
  are exchanged. C waits for the end of the grace period and does not originate LSAs.
- Cryptographic sequence numbers of a neighbor which restarts are forgotten after the dead
  interval. In C, a neighbor whose numbers are lower after the restart, for example because
  its clock went back, is refused for the whole grace period.
- A neighbor in the state Down is removed also when its Grace-LSA is flushed.

## Protocol ospf: database and routes

- A path with a cost of exactly 0xffffff crashes C; here it is unreachable as longer
  ones.
- `networks` and `external` of areas may lead to a use of freed memory in C, when the
  table of routes grows at that moment; here not.
- The backbone removed by a reconfiguration is still used by C; here not.
- LSA IDs in OSPFv2: when two networks need the same ID, C announces just the first
  one of them. Here another free address of the network is used, or the route with
  the ID is moved, and networks left out are tried again when some ID is
  released.
- C finds out whether the next hop of an exported route is a usable forwarding
  address just when the route is exported, so all of them are missing after a start
  or a restart, when interfaces are not known yet. Here LSAs are corrected when
  interfaces appear or disappear.
- A route exported to an NSSA by a router without a usable address there is lost in
  C; here it is announced as soon as there is an address. Changes of the address
  are followed, too. When the only area of a router, an NSSA, is replaced by another one,
  C does not announce exported routes there before the next reload; here it does.
- Every changed LSA starts a calculation of routes in C; here those which the calculation
  does not read do not: opaque LSAs, such as those of traffic engineering, which may
  change often, those with information about routers, and unknown types.
- Requests for a calculation of routes which appear during the calculation are lost
  in C; here they start another one.
- When a link fails and returns within MinLSInterval (5 seconds), the router-LSA does not change
  at all, but a calculation in between has removed routes over the link. C does not calculate
  them again before the next change of the topology; here they come back with the link. The same
  holds for the interface of a route when a network moves to another one in that time.
- A neighbor which waits for just our router-LSA becomes adjacent while a new one is flooded. C forgets then
  that another one with the link to this neighbor is needed, so the link is missing until something else
  changes, up to half an hour; here the next one follows after MinLSInterval.
- In OSPFv2, positions of links in the router-LSA belong to its last origination in
  C, although an older instance may still be in use; here to the instance.
  The same applies to prefixes in OSPFv3.
- Link-LSAs of interfaces on the same device, such as with two instance IDs in one
  protocol, replace each other in C; here every interface has an identifier of its
  own.
- Virtual links of OSPFv2 whose last hop is a point-to-point or point-to-multipoint
  link never come up in C, as the address of the peer is not found, and those with such a
  path of the same cost might not; here it is taken from the link back. They use the interface of the path, in C it is the first
  one on the device.
- The forwarding address of an external route is looked up among internal routes only. C
  looks it up among external routes calculated before too, and when one of them is the
  longest match, it ignores the LSA. So the result depends on the order of LSAs there.
- More paths of the same cost (`ecmp`): C may use a next hop without a gateway when
  weights differ, and it leaves out paths over parallel networks and those of equal
  summary LSAs in a transit area; here all of them are used.
- When an exported route to the same network as a range of `external` is withdrawn, C announces
  the range only after the next change of the topology; here at once.
- A range configured in two areas hides more specific routes in C, although it is
  active just in one of them; here all areas are considered.
- Metrics of aggregates and of translated routes may exceed 24 bits in C; here
  networks which are unreachable are left out and the metric is limited.
- One unusable next hop removes the whole route in C without a message; here the
  others are used and there is a message.
- Of equal paths through virtual links, C takes the one whose LSA came first, which can be
  seen as `ospf_router_id`; here it is that of the router with the highest ID.
- A router with several router-LSAs (OSPFv3): C uses its links in the order of its hash
  table, and the router is unreachable while the LSA with the lowest identifier is being
  flushed; here they are in the order of identifiers and flushed ones are left out.
- Checksums of LSAs in the memory are verified periodically as RFC 2328 14 requires;
  C does not do that. The protocol is restarted when some is wrong.
- `router information <switch>` is new: it announces a router information LSA
  (RFC 7770) with capabilities for a graceful restart and stub routers. C has an
  unfinished code for that.
- `show ospf lsadb` in C reads freed memory when the protocol is disabled, and needs a
  stack for the whole database.
- `show ospf lsadb` in C mixes routers and areas whose IDs are more than 2^31 apart;
  here the order is always that of IDs. Filters `type 0`, `lsid 0.0.0.0` and
  `router 0.0.0.0` have no effect in C; here they have.
- `show ospf state` of OSPFv3 puts prefix-LSAs with references to unknown types to
  the router; here they are left out.
  When a prefix-LSA refers to another router than its own one, C does not show the rest
  of that router; here everything is shown.
- Long outputs of these commands do not block the daemon.
- C takes memory from the stack for every changed route of one calculation (`alloca` in
  a loop of `rt_sync`), so it crashes when about 85000 routes change at once and the
  stack has the usual 8 MB; here there is no such limit.

## Protocol static

- C crashes on reconfiguration when a list of ASPA providers was added to a route
  or removed from it; here it works.
- A changed `check link` does not affect multipath routes in C until some next hop
  changes; here it is applied at once.
- `reject` in the block of a route has no effect in C; here the route is not
  announced.
- `bfd` in routes of an `eth` channel, where next hops are not in networks of the
  interface, is a crash in C; here the session uses an address of the interface.
- `bfd` with a next hop without an address (`via "eth0" bfd`) is ignored by C
  silently; here with a warning. There are warnings in the configuration also about
  `onlink` without an interface and ASPA routes without providers, which C logs when
  the protocol runs.
- `show static` also prints labels, weights and ASPA providers after the original
  text.

## Protocol perf

- A missing channel and an address which appears after the end of a measurement crash C;
  here the channel is required and nothing is measured after the end.
- With a channel `ipv6`, C announces IPv4 routes; here IPv6 ones.
- When `exp from` is higher than `exp to`, C goes on over it; here just the first
  one is measured.
- Times of import contain all its consequences, such as export to other protocols,
  as in C.
- `proto/perf/parse.pl` does not understand messages of 2.20.1; here
  `crates/proto/perf/parse.py` replaces it and reads messages about exports too.

## Protocol pipe

- When a pipe is replaced by another one between the same tables, C refuses routes
  of the new pipe as long as those of the old one are there (`Pipe collision
  detected`), and they are missing then. The same happens when one of two parallel
  pipes is disabled. Here refused routes are tried again.
- Errors about loops and collisions are logged for every route by C when loops are
  concerned; here both are limited.
- A route which has got back to its table through a pipe and another protocol, for
  example after a restart of the pipe, keeps its old attributes in C when the original
  changes, as the new version is refused (`Pipe loop detected`); here it is removed then.
- `preference` in a pipe has no effect, C says nothing; here there is a warning.

## Protocol direct

- Changes of `host` and `prefix` are ignored by C on reconfiguration until the
  protocol is restarted; here they are applied at once.
- With a channel `ipv6 sadr`, C announces host routes as common IPv6 routes, which
  do not belong to the table; here they are SADR routes with zero source prefix.
- When an interface has two addresses in one network, C withdraws the route of the
  network with the first of them which is removed; here with the last one.
- `reload` and a change of the import filter work without a restart of the protocol; in C
  the former fails (`reload failed`).

## Protocol radv

- Messages `Invalid domain dame` and `RA cusom type must be in range 0-255` are
  spelled correctly. A domain may end with a dot, C refuses it. An IPv4 address
  of a DNS server is ignored with a warning; C advertises it as
  `::ffff:a.b.c.d`. So is a custom option longer than the protocol allows.
- C drops options which do not fit into one packet, and logs an error. Here they
  are split to several packets, and only after 64 packets there is a warning
  `Too many RA options on interface`.
- Long lists of DNS servers and domains are split to several options; C writes
  a wrong length of the option.
- `route lifetime 4294967295` means infinity as RFC 4191 says. C takes it for a missing
  value and uses the default one.
- Prefixes are sorted in advertisements; in C they are in the order of their creation.
- C never sends the last advertisement with a zero router lifetime when an
  interface is removed from the configuration, since the lifetime becomes zero only when
  the whole protocol ends.
- When `trigger` is changed, C keeps the state given by the old route until the
  new one changes, and it goes on advertising the new trigger as a route. Routes
  stay advertised after `propagate routes` was turned off. Here all of that is
  in effect immediately.
- Solicitations are answered after a random delay up to 0.5 s as RFC 4861
  requires, C answers at once. The number of `solicited ra unicast` answers is
  limited; a multicast one follows when there are too many solicitations. C sends
  any number of them, and calls the router unspecified address by unicast.
- Received packets are checked by all rules of RFC 4861 6.1. C tests just the
  length and the hop limit and accepts, for instance, advertisements from global
  addresses. Bad packets are logged with a rate limit.
- Discovered routers are withdrawn when the interface or its link goes down and
  when `router discovery` is turned off; C keeps them until they expire. Routes
  have an attribute `ra_lifetime` with the advertised lifetime. At most 256
  routers are remembered for one interface.
- Routes from the table of neighbors are never exported to the protocol, C
  handles them as routes to be advertised.
- State `Suppressed` is shown just for a running protocol.
- A protocol with only a `neighbors` channel gets the default `ipv6` channel too.

## Protocol rip

- C crashes when an interface with `demand circuit` which has no socket is
  stopped; here the last message is sent only from a running interface.
- A triggered update pending on an interface which stops, or on a passive one, can
  block triggered updates of all interfaces in C; here every interface has a
  state of its own.
- A change of tag, next hop or outgoing interface alone does not cause a triggered
  update in C; here it does. When the difference is just in the next hop or in the split
  horizon, the update is sent only to interfaces where it can be seen.
- A route worse than the best one is forgotten in C. This is right when it comes
  again with every update, but on demand circuits it is never sent again; here
  such routes from demand circuits are kept and used when the best one is lost.
- For routes with more next hops, C applies the split horizon only to the interface
  of the first one; here to all interfaces the used routes were received from.
  The attribute with the source (`from`) is set for these routes, too.
- `infinity` and `limit` of `ecmp` over 255 are stored modulo 256 by C, so 256 means
  zero; here the nearest possible value is used with a warning. The metric 255
  is reserved in RIPng.
- A changed `address` of an interface is ignored during reconfiguration in C; here
  the interface is restarted.
- With `version 1` and the default `check zero`, C refuses all received routes
  because of a wrong comparison ("RIPv1 reserved field is nonzero").
- In C, a RIP and a RIPng instance with the same `port` on one interface wait for each
  other, although their sockets do not collide; here they do not.
- C remembers a neighbor after any packet from its address, even if it is refused;
  here after the first valid one. At most 4096 are remembered for one interface. Those on
  demand circuits are forgotten after `timeout time` when they have neither sent a route nor
  acknowledged ours; C remembers them forever. Those lost because of BFD are asked for their
  tables until they are back, new ones first and 64 at once. When there are more than 4096,
  those asked last are forgotten; they are known again when they send something.
- When a shorter `timeout time` is configured and a neighbor is lost because of it, its routes
  are removed with it; in C they stay for up to another `timeout time`.
- RIPng in C may announce a global address as a next hop, which is against RFC 2080
  and is ignored by receivers; here `::` is sent, which means the sender.
- An IPv6 next hop of an IPv4 route is not advertised; C sends the last 32 bits of it as an
  IPv4 address.
- When no password can be used, C sends packets with an empty authentication entry;
  here they are not sent. The message is not logged for every packet.
- Sequence numbers of cryptographic authentication are kept for each key as
  RFC 4822 says, in C for each neighbor. A change of keys on a router with a
  worse clock is therefore not refused.
- `authentication length rfc|trailer|auto` is new. It says what the field *auth
  data length* contains: the length of the authentication code, or together with
  its 4 octets of a header. The default, `auto`, is as in C: the latter for keyed
  hashes and the former for others. Both are always accepted.
- Passwords longer than 16 characters are cut by plaintext authentication; here with
  a warning.
- When there are at least 100 routes, only 20 requests of neighbors for all of them are answered
  at once, and then one in a second. Others get a common answer: the next regular update is sent
  in a second. C sends the whole table for each request.
- Requests for specific routes and requests from other ports than the one of the
  protocol, both used by diagnostic programs, are ignored by C; here they are
  answered (RFC 2453, 3.9.1) when they come from an address on the link, in RIPng from a
  link-local one, except on passive interfaces, at most five in a second, and not while an
  update is waiting for a slow link.
- Demand circuits (RFC 2091):
  - C sends the acknowledgement to the destination of its own last update; here to
    the neighbor which needs it.
  - After an error of sending, C repeats an empty packet and the update is lost; here
    it is repeated from the last acknowledged route.
  - A router without any route does not answer a request in C, so the neighbor
    repeats it forever and keeps old routes; here it sends an empty response.
  - In C, an acknowledgement of one neighbor is enough for all; here all known
    neighbors have to acknowledge an update. One which does not do it five times (twice when
    it has not acknowledged anything before), while others do, is not waited for until it
    acknowledges something. It gets the whole table when it asks for it or when it is heard
    after 10 seconds, or after a longer time when that fails repeatedly. Changes for all
    neighbors precede it.
    A neighbor whose first messages were missed is asked for its table.
  - C forgets a withdrawn route after `garbage time` even if no neighbor has acknowledged
    the withdrawal yet, so a neighbor which is out of reach for a longer time keeps the
    route forever. Here the whole table is sent instead of changes in this case.
  - An update which was duplicated or delayed on the way replaces newer information in C, and
    the first packet of a table makes the whole table expire. Here, packets with a sequence
    number lower by less than 16 are ignored for 5 seconds. One with the last number is
    acknowledged again, as RFC 2091 repeats updates with the same number. The first number of
    an interface is random here, so neighbors recognize a new start, and do not accept
    packets from the time before it. A neighbor which acknowledges a number not used since
    the start was misled by such a packet and gets the whole table again.
  - A neighbor which was given up after several attempts gets the whole table when it is heard
    again, and also without that after 10 s, 20 s and so on up to 10 minutes, if it has ever
    acknowledged anything: nobody says anything on a demand circuit when nothing changes.
  - Packets of an update are repeated with the same number of cryptographic authentication by
    C, so a neighbor which has seen a higher one, from the time before a quick restart, refuses
    them for ever. Here, this number is the time of each packet.
  - The request for the table is repeated in C until any neighbor answers, here until all known
    neighbors have answered. It is sent also when a neighbor was lost because of BFD, to its
    address until it answers.
  - A neighbor heard for the first time gets the whole table unless it has just acknowledged
    or requested it. It may have been there before a restart which it has not noticed.
  - A changed `metric`, `split horizon` or `poison reverse` does not affect routes which were
    exchanged before in C; here both sides send their tables again.
  - A request which comes while something else is being sent is ignored by C, so the
    neighbor may miss routes forever, as there are no regular updates; here it is
    answered later.
  - The time between repetitions grows from `retransmit time` up to 60 seconds; in C it
    is constant. A request for the table causes a repetition at once, unless there are more
    than three of them, then once in a second.
- Options `retransmit time <time>` (for demand circuits, a time with a unit, 1 s by default) and
  `bfd <switch>` of interfaces are missing in the original documentation.
- Templates may be used; interfaces of a template are not inherited. The template has to be
  of the same version, RIP or RIPng.

## Protocol rpki

- After Cache Reset, C waits for the retry interval before it asks for all data;
  here it asks at once, and waits only when the cache has no data either.
- When the first synchronisation is interrupted, C keeps its records even if the next
  one does not contain them; here every full synchronisation removes records which
  were not repeated.
- With `ignore max length`, a withdrawal of one record removes the route also when
  another record with the same prefix and AS exists; here the last one removes it.
- A Serial Notify which comes during a synchronisation is lost in C; here the query
  follows the synchronisation. Serial numbers are compared as RFC 1982 says. A
  notification of another session causes a full synchronisation. Known records are used until
  its end, and removed when it fails.
- After a message with a wrong length C throws received data away and goes on with
  whatever comes next; here Error Report is sent and the connection is closed. The same
  happens after a malformed router key and after an ASPA record without providers or with
  AS 0 beside others. Other mistakes in lists of providers are accepted, as in C.
- C may block all protocols when a cache does not read its queries for a while and then
  starts again (an endless loop); here unsent data wait as in other protocols.
- A cache which stops answering is noticed after the retry interval; in C the retry timer
  does not run for queries after the first synchronisation.
- The version is checked in the first message only by C; here in all of them. The
  codes 8 (Unexpected Protocol Version) and 9 (ASPA Provider List Error) of
  the current draft of RTR version 2 are used and understood.
- After a downgrade C keeps the lower version for ever; here each server is asked
  again with the maximal version after a failure.
- When a cache closes the connection instead of answering the first query, C repeats the
  same after the retry interval, perhaps for ever; here a lower version is tried at once
  after the second time. StayRTR 0.6 behaves so for version 2, its Error Report
  mostly gets lost. If the higher version would add something, that is ASPA records or
  intervals, it is tried again with every refresh.
- A fatal error takes all routes away in C; here they are kept until the expire
  interval passes, and another attempt comes after the retry interval. The draft of
  version 2 wants to flush them, but routers would lose all protection by a
  single malformed message.
- When an answer of the cache has another Session ID than before, or the cache says so about our
  query, all records are removed (RFC 8210 5.1) as in C, and the next connection is made at once,
  but only once within the retry interval.
- The last error is shown by `show protocols all`.
- Names are resolved without blocking other protocols, and all addresses of the server
  are tried; C blocks and uses only the first one. There is a warning when the address is
  of another family than `local address`.
- Changed intervals and `ignore max length` are applied without a restart. A change of
  the server, port, addresses, transport, password or version causes a new connection,
  but routes are kept meanwhile; C restarts the protocol for most of them and ignores a
  changed `local address` and a higher `max version`.
- `reload in` asks the cache for all data, and a changed import filter does so, too. C
  does not support that and restarts the protocol after a change of the filter.
- The server and transport of a template may be replaced by a protocol; an error in C.
- Text of errors is sent without a zero octet at the end, and received text may contain
  UTF-8.
- SSH: an unknown server is refused when `remote public key` is set, C only warns about
  it. Without this option there is a warning that the server is not verified. A connection
  does not block other protocols. Password protected private keys and host
  certificates are not supported.
- `transport tcp { authentication ao; keys { ... }; }` is new, with keys as in BGP.
- `transport tls { ca certificate "<file>"; certificate "<file>"; private key "<file>"; server
  name "<name>"; }` is new (RFC 8210, 9.2), with files in the format PEM and the default
  port 324. The certificate of the server has to be issued by the given authority for the
  name or address used in `remote`, or for `server name`. The certificate of the router is
  optional. Files are read again for every connection.
- `backup remote <server> [port <port>];` is new and may be repeated. These servers are
  used in the given order when the previous ones do not work. The first one is tried
  again with every refresh.
- Router keys are checked, but not used, as in C.
- With `ignore max length`, the known lengths of records whose routes are refused by a filter or
  a limit are forgotten from time to time, so that endless records do not fill the memory.
- A cache which sends new versions of all data without a pause blocks C, for 12 s with 50
  thousand records; here others have their turn after each one.

## Protocol bmp

- C documents this protocol as preliminary: only received routes are monitored. New
  options:
  - `monitoring rib out pre_policy <switch>` and `monitoring rib out post_policy <switch>`:
    routes for the neighbor before and after the export filter (RFC 8671). The
    latter need `export table` in the BGP channel, and they have attributes in the
    form which is really sent.
  - `monitoring rib local <switch>`: best routes of tables used by BGP (RFC 9069).
    Default tables form the instance `global`. Other tables are instances with
    names of their own and a distinguisher made from the name.
  - `monitoring protocols "<pattern>"`: selection of monitored sessions. It can be
    changed without a restart; sessions which are not monitored any more end with the
    reason 5.
  - `statistics interval <seconds>`: periodic messages Statistics Report, with numbers of
    routes suppressed by damping too (RFC 9972).
  - `route mirroring <switch>`: copies of received BGP messages.
  - `route distinguisher <rd> vrf "<name>"`
  - `connect retry time <seconds>`, 10 as in C by default.
  - `authentication none|md5|ao`, `password "<text>"` and `keys { ... }` as in BGP.
  - `station address "<name>" port <port>`: a name which is resolved for every
    connection, all its addresses are tried.
- C reports internal neighbors as Local Instance Peer. The type depends on the VRF
  here, as RFC 7854 says: Global Instance Peer without one, RD Instance Peer when
  its route distinguisher is configured, otherwise Local Instance Peer with a number made
  from the name of the VRF.
- The option `vrf` applies to the connection with the station too, C ignores it.
  There is a warning about addresses of different families in `local address` and
  `station address`.
- Reasons in Peer Down describe what was really sent or received. C reports a loss of
  BFD or of the interface as a failure of the other side although it has sent a
  NOTIFICATION.
- The flag of AS numbers of 2 octets is not set in Peer Down, because it belongs to
  messages with AS_PATH.
- The warning about a missing table is given for 1000 channels at most, as protocols of a dynamic
  BGP have ever new names.
- When a session comes back after a graceful restart, its routes which are still in the table are
  sent again. C leaves them out until they change.
- End-of-RIB is sent only for address families negotiated in the session.
- When `monitoring rib in pre_policy` is set and a BGP channel has no `import table`, there
  is a warning; C is silent.
- A message which does not fit to the limit of the buffer ends the session. C may continue with a
  cut message, which makes the stream unreadable. The initial synchronisation
  waits for a slow station and does not fill the buffer.
- Termination is sent after all waiting messages, within 3 seconds; the protocol is in the state
  `stop` meanwhile. C sends it at once, even in the middle of another message, and may
  crash when the connection is broken at that time.
- Data from the station are ignored. C closes the connection when anything comes.
- A route which cannot be encoded is withdrawn from the station.
- Templates can be used.
- `show protocols all` has also the number of monitored peers.

## Protocol mrt

- Without the option `table`, the default tables for IPv4 and IPv6 (`master4` and
  `master6`) are dumped, also by the command `mrt dump`. This is documented for C, but
  it is an error there.
- Tables of VPN, flowspec and EVPN routes are written as `RIB_GENERIC`. C writes
  garbage for them when they are named, and leaves them out when they match a
  pattern; here they are written in both cases. Tables of other types, as `roa4`, are
  refused by the command; in the configuration there is a warning and nothing is written.
- `multicast <switch>` is new: networks belong to the multicast RIB and have the
  corresponding types of records.
- IPv4 routes with an IPv6 next hop are written without the next hop by C; here with
  it, in the attribute `MP_REACH_NLRI`.
- Routes of a session established during a dump belong to an unknown peer in C; here
  another index of peers is written before them.
- Networks with more than 65535 routes give a wrong record in C; here more of them.
- A failure of writing is logged for every record in C, and a part of a record may stay in
  the file. Here the dump ends by a single message with the name of the file, and
  nothing of it stays there. The same holds for records of messages: C leaves a part of
  the one which did not fit, and nobody can read the file after it.
- A new file has a temporary name until the dump is complete
  (`<file>.<pid>-<number>.tmp`). Dumps into an existing file are appended as in C.
- `dump on start <switch>` is new, the first dump comes at once. Then `period` is not
  necessary. `always add path` can be used in the command `mrt dump`, too.
- `messages to "<file>" { ... };` is new. BGP messages and changes of states are written
  to the file, independently of the global option `mrtdump`, which works as before. The
  name may contain items of time as `%F`, a new file is made when it changes. Options:
  `protocols "<pattern>"` (all by default), `received <switch>` (on), `sent <switch>`
  (off), `states <switch>` (on) and `extended timestamp <switch>` (on), which means
  times in microseconds. Sent messages have types for locally generated messages.
- A file of `mrtdump` or `messages to` which was renamed or removed is made again within
  a second, so a program which rotates logs does not need to do anything else. C does
  that after `configure` only.
- Options of a template may be incomplete.

## Interfaces and kernel routes

- When the kernel reports that a list of interfaces or routes was interrupted by
  changes or failed, C uses it as if it was complete and removes what is not
  there; here it is requested again and nothing is removed until there is a
  complete one.
- The kernel reports that an interface is down before it marks next hops of its routes. A
  scan in between makes C refuse a learned route with several next hops, with the message
  "strange next-hop", until the next scan. Here just the next hop on that interface is
  left out.
- Requests to change routes of the kernel are sent together, at the end of each step
  of the main loop or when there are 128 of them. C sends one after another and waits
  for every answer.
- After an overrun of the notification socket, C misses interfaces and routes
  until the next periodic scan; here they are scanned after one second.
- When another program removes or changes an installed route, C repairs it at the next
  periodic scan, and never with `scan time 0`; here the table is scanned after a second. Each
  time when that happens again, the delay is twice as long, up to a minute, so there is no endless
  fight with a program which removes the route again and again. Changes made by means which do not
  tell the kernel who wants them (the old command `route`) are repaired as in C. A route of another
  origin with the same metric, as made by `ip route replace` without `proto bird`, excludes ours in
  both programs; when it is removed, ours comes back after the same time here, and at the next
  periodic scan in C.
- `netlink rx buffer` has no effect in C when the daemon runs in a user namespace (an
  unprivileged container); here sizes up to the limit of the system are set there, too.
- Errors when receiving from a netlink socket terminate the daemon in C; here
  they are logged and the operation is repeated later.
- C handles messages of bridges about their ports as messages about interfaces,
  which do not contain attributes of bridges and VXLAN devices, so these are
  lost; here such messages are used just for VLANs of the port.
- Protocol `kernel` updates an installed route whose attributes (`krt_mtu`,
  `krt_prefsrc`, `krt_scope`...) were changed in the kernel; C compares
  destinations only. This is done once: when another program changes them again, they stay.
- After a start, C installs all exported routes again, although the previous daemon has left
  the same ones in the kernel (`persist`, a crash or a graceful restart). IPv6 routes without a
  gateway (to an interface, `blackhole` and the like) are deleted and added, so packets are lost
  meanwhile, others are replaced; here routes which are the same are not touched.
- When there are several routes of BIRD to one network with the same metric, added by something
  else (`ip route append`), C keeps all of them, and the kernel may use another one than wanted
  as soon as the right one is withdrawn; here just the exported one stays.
- A weight of the only next hop is not kept by the kernel, so C updates such
  route at every scan; here it is known to be the same.
- A multipath route with next hops both with and without a gateway gets the scope
  `link` in C and is refused by the kernel; here it is installed.
- With `metric 0`, C deletes any route of protocol `bird` to the network, so a
  withdrawn route may stay and another one is lost; here the installed metric is
  remembered.
- Own routes left in the kernel with a next hop which is not reachable, those with another
  metric than wanted when metrics are chosen by the filter (`metric 0`), and routes created
  by ICMP redirects are never removed by C; here they are. With a configured metric, routes
  of BIRD with another one are left alone, as in C, because they may belong to another daemon
  with the same kernel table; here there is a message in the log.
- An installed route with a next hop which is not a neighbor anymore is refused by C in the
  next scan (`Received route ... with strange next-hop`), installed again without success
  and marked by `!`, although the kernel has it; here it is known to be there.
- When the kernel refuses the new version of a route, the old one stays there in C as long
  as BIRD has the route; here the next scan removes it when it leads elsewhere.
- Routes with many next hops with labels, `via` or realms abort C, as its buffer
  is short; here there is no such limit.
- Several protocols `kernel` may be connected to one table when their kernel tables
  differ; an error in C.
- `persist` keeps routes also when the protocol is removed or gets another
  kernel table or metric in C; here just when the daemon exits or the protocol is
  disabled by a command.
- When a protocol is restarted by a new configuration or gets another name, also by a change
  of the order of protocols without names, C removes all of its routes and adds them again. With
  `persist`, it just installs all of them again, which interrupts IPv6 routes without a gateway.
  Here a protocol of the new configuration with the same kernel table and metric takes them
  over, and those which stay the same are not touched.
- A new version of a route is sent to the kernel in C even when it is the same for it, as after
  a change of the metric of OSPF or of an attribute of BGP; IPv6 routes without a gateway are
  deleted and added then. Here nothing is sent, unless the kernel may have lost the
  route: it was refused, or an interface went down since the last scan. After a change of the
  export filter, this begins with the next scan.
- Changes of `scan time` and `learn` restart the protocol in C, which reinstalls
  all routes; here they take effect without a restart.
- When the kernel cannot list a single table, one timer with the period of the
  first protocol is used for all of them in C; here each protocol keeps its own.
- A protocol `kernel` whose kernel table is used by another one stays in the
  state `start` forever in C, and disabling it crashes; here it starts when the
  table is released.
- With `kernel table 0`, C installs routes to the main table, but does not find
  them there and repeats it at every scan; here zero is the main table.
- Learned routes: several routes with the same metric replace each other at every
  scan in C; here all are kept and the first one is used, as in the kernel.
  Removal of one IPv6 next hop withdraws the whole route in C; here the rest
  stays.
- The kernel does not tell that routes are gone with the last address of an interface or
  a moment after the interface, and that next hops are usable again. C has such learned
  routes wrong until the next periodic scan; here the table is scanned after a second, or
  after five times the duration of the last scan when that is longer.
- Learned routes which refer to next hop objects (`ip route add ... nhid`) are
  refused by C when the kernel does not list their next hops; here the objects are
  resolved.
- MPLS routes are sent to the kernel without weights and flags of next hops and
  without attributes, as it does not support them and refuses such routes; C
  sends them. Those with another destination than a next hop (`blackhole` and the like), which it
  refuses too, are not sent; C tries it again at every scan. Both mark them by `!`.
- An MPLS route without a gateway (`via "lo"`) replaces the previous one of the label at once. C
  deletes that before, so packets are lost meanwhile.
- Notifications about MPLS routes are ignored by C and learned by the next scan;
  here they are learned at once.

## Clients

- The daemon greets clients with `BIRD 2.20.1 ready, Rust 2.20.1-3.`, in C `BIRD 2.20.1 ready.` The number behind the hyphen is
  ours, and a build between two releases has more behind it. The beginning is that of C, as Bird's Eye refuses all answers
  without it. `show status` and `bird --version` have the whole number in the usual words.
- `birdc help` and `birdc quit` as single commands wait forever in C, because the
  daemon does not know them; here they work. `birdc 'show route ?'` prints help.
- The C clients send commands of any length and a C daemon hangs on those over
  4094 octets; here they are refused (`Input too long.`). In `birdcl` C runs the
  rest of a long line as another command.
- `birdcl` in C leaves a part of its input unread until more input comes when it
  gets several lines at once; here lines are processed as they come.
- The pager loops forever in C when the terminal disappears, and uses the window
  size from the start of the client; here it ends and follows the current size.
- `birdc` completes also names of protocols, tables and filters.
- `birdc` appends to `~/.birdc_history`; C overwrites it, so commands of clients
  which run at the same time are lost.
- `birdcl` interrupted by SIGINT or SIGTERM returns success in C, even when a
  command was not finished; here it is terminated by the signal.
- Messages of `echo` shown while a line is edited in `birdc` leave the line
  undisplayed in C; here it is displayed again below them.
- `birdc` with input from a pipe prints prompts and commands like `birdcl`,
  without control sequences for a terminal.
- `birdc` works like `birdcl` on terminals without control sequences (`TERM=dumb`), so
  there is no completion by Tab. Typed octets which are not in UTF-8 are left out by the
  editor of lines; everywhere else they are passed as they are.

## Command line, control sockets, logs, main loop

- A command longer than 4093 octets makes C loop forever; here the reply is
  `9000 Command too long`. When 1024 or more octets of commands come at once, C
  may close the session; here all of them are executed.
- A client which closes only its sending side (`printf 'show status\n' | nc -U`)
  is disconnected by C immediately; here it gets replies to all its commands.
- `show route` whose client does not read, such as one with a stopped pager, blocks every
  reconfiguration in C which removes the table, and shutdown. It may even be a client of a
  restricted socket. Here such a client is disconnected after 10 seconds.
- A path of a control socket over 107 octets aborts C when the configuration is
  used; here it is an error in the log.
- `cli` with the path of the main socket, or two of them with one path, replace
  each other in C and the socket disappears later; here there is one socket with
  the options of the last definition, also when the names of its directory are different
  (`/run` and `/var/run`). Changed owner and mode are applied to
  existing sockets, C ignores them.
- `echo`: the note about lost messages and further lines of long messages have no
  mark in C, so clients take them for a wrong reply; here they begin with `+`.
- When more than eight neighbors connect at the same moment, C ignores the others and they try
  it again after a second or later; here up to 1024 connections wait. C accepts one connection in
  an iteration of the main loop and here up to 64, so 12000 clients of the control socket take
  0.6 s instead of 15 s.
- A signal which comes while the previous one is being handled is lost in C, one
  which comes just before waiting is delayed up to 3 seconds; here it is handled
  at once.
- `bird` in C goes to the background before it uses the configuration, and ends with status 0
  even when the daemon cannot start (`Cannot determine router ID`). Here it waits until the
  configuration is in use, reports the error to the terminal and ends with status 1. `SIGINT` and
  `SIGTERM` sent to it meanwhile end the daemon, too. A failed start,
  also with a wrong configuration, leaves the control socket and the PID file behind in C; here it
  removes them.
- At its end C removes the PID file also when another daemon has written its number there
  meanwhile; here the number of another one stays.
- `SIGINT` (Ctrl-C with `-f` or `-d`) kills C, which leaves the control socket
  and PID file behind; here it is a regular shutdown and only the second one
  kills.
- `-u <user>` without `-g` keeps group 0 and all supplementary groups in C; here
  the primary group of the user is used.
- An error of writing during `dump ... "file"` aborts C; here it is reported
  (`8009`).
- `SIGUSR1` does nothing in C when there is `bird.dump` from the previous one; here the
  next file has its time in the name.
- When a log file cannot be opened again after rotation, C stops logging to it for
  good; here it logs to the old file, shortened if needed, and tries again.
- `log udp` with a host which cannot be resolved logs to the local syslog in C;
  here it is tried again every minute and first messages wait for it. Names are
  resolved without blocking and all addresses are tried.
- Messages longer than 1023 octets are logged as empty lines by C; here they are
  complete.
- New: `log fixed "<file>" <size> ...` logs to a file of a constant size which is
  overwritten in a circle.
- `dump events` has no line breaks in C. Events are described here by their kind
  and protocol, as in `Event timer ospf1 took 1200.000 ms`, because addresses of
  functions say nothing. The watchdog prints them again before it aborts; C has
  lost that.
- When there are no free descriptors, C tries to accept a connection all the time
  and logs every attempt; here there is a pause of one second. Sockets of protocols
  leave the last 16 descriptors for clients and files, so the daemon can be controlled
  when there are too few of them. The limit is raised at the start as far as the
  administrator permits (`ulimit -Hn`), as 1024 is not enough for thousands of neighbors.
- A message which does not fit in the receive buffer of a stream looks like a
  closed connection in C; here it is the error `Message too long`.
