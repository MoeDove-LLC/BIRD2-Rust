# Differences from BIRD 2.20.1

Every entry says what BIRD 2.20.1 does and what this implementation does.
Existing configuration files are valid without changes.

## Library

- `lib/patmatch.c`: patterns with `**` or with `*?` never match in C; here every
  `*` stands for any string and `?` for any character. A backslash at the end of
  a pattern never matches in C; here it stands for itself.
- Times in configuration (`"2026-07-01 12:00"`) are read by C as if summer time
  never applied, so they are an hour off in summer; here they are local time.
- `%t` of negative times prints two minus signs in C; here one.
- Flowspec: numeric values of 8 octets are treated as zero by C when printing;
  here they are printed.
- Flowspec: a prefix component with an offset equal to a nonzero length is
  accepted by C, but malformed according to RFC 8956 3.1; here it is rejected
  when received, and `... offset` equal to the length in configuration gives the
  equivalent component which matches everything.
- Flowspec: rules over 4095 octets get a wrong length field in C; here they are
  an error (`Exceed maximal length`).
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
- An IPv6 address before a colon, as in `case i { ::1: ... }`, is an invalid address
  in C; here it works.
- VLAN identifiers over 4095 and MPLS labels over 1048575 in network literals are
  accepted by C and cut to a smaller number; here they are errors.
- Repeated components of `flow4 { ... }` and `flow6 { ... }` are left out by C
  silently; here there is a warning.
- BFD `multiplier` over 255 is cut to 8 bits by C; here it is an error.
- Passwords after the 255th in a list get an identifier which does not fit to the
  range by C; here it is an error unless they have an explicit `id`.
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
- `dump resources` shows numbers of objects instead of the tree of memory pools.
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

## Show route

- `show route <prefix> stats` and `show route <prefix> count` print no statistics
  in C; here they do.
- C does not print the weight of a device next hop (`dev eth0`) of a multipath
  route; here it is printed as for other next hops.
- C aborts when a session goes down while `show route import table` or
  `export table` of its channel is being printed; here the listing goes on or
  ends with a message.

## Route flap damping

- C has none. See [DAMPING.md](DAMPING.md). New are `import damping`, the filter
  attribute `damping` and the commands `show damping`, `clear damping` and
  `show route damped`.

## Protocol direct

- Changes of `host` and `prefix` are ignored by C on reconfiguration until the
  protocol is restarted; here they are applied at once.
- With a channel `ipv6 sadr`, C announces host routes as common IPv6 routes, which
  do not belong to the table; here they are SADR routes with zero source prefix.
- When an interface has two addresses in one network, C withdraws the route of the
  network with the first of them which is removed; here with the last one.

## Interfaces and kernel routes

- A list of interfaces or routes which failed or was interrupted by changes is
  used by C as if it was complete, so objects seem to disappear; here it is
  requested again and nothing is removed until there is a complete one.
- After an overrun of the notification socket, C waits for the next periodic
  scan; here interfaces and routes are scanned after one second.
- Errors when receiving from a netlink socket terminate the daemon in C; here
  they are logged and the operation is repeated later.
- A port removed from a bridge is taken for a removed interface by C, and other
  changes of a port drop attributes of bridges and VXLAN devices; here these
  messages are used just for VLANs of the port.
- Protocol `kernel` updates an installed route whose attributes (`krt_mtu`,
  `krt_prefsrc`, `krt_scope`...) were changed in the kernel; C compares
  destinations only.
- A weight of the only next hop is not kept by the kernel, so C updates such
  route at every scan; here it is known to be the same.
- A multipath route with next hops both with and without a gateway gets the scope
  `link` in C and is refused by the kernel; here it is installed.
- With `metric 0`, C deletes a route with any metric, or with the metric before
  the export filter; here the installed metric is remembered.
- Own routes left in the kernel with another metric than configured, and routes
  created by ICMP redirects, are never removed by C; here they are.
- Routes with many next hops with labels, `via` or realms abort C, as its buffer
  is short; here there is no such limit.
- `persist` keeps routes also when the protocol is removed or gets another
  kernel table or metric in C; here just when the daemon exits, the protocol is
  disabled by a command, or its successor has the same table and metric.
- Changes of `scan time` and `learn` restart the protocol in C, which reinstalls
  all routes; here they take effect without a restart.
- When the kernel cannot list a single table, one timer with the period of the
  first protocol is used for all of them in C; here each protocol keeps its own.
- A protocol `kernel` whose kernel table is used by another one stays in the
  state `start` forever in C, and disabling it crashes; here it starts when the
  table is released.
- `kernel table 0` and tables over 2147483647 are scanned as other tables by C;
  here zero is the main table and the others work.
- A kernel table which does not exist yet is an empty one; C logs a warning
  `FIB table does not exist` at every scan.
- Learned routes: several routes with the same metric replace each other at every
  scan in C; here all are kept and the first one is used, as in the kernel.
  Removal of one IPv6 next hop withdraws the whole route in C; here the rest
  stays.
- Learned routes which refer to next hop objects (`ip route add ... nhid`) are
  refused by C when the kernel does not list their next hops; here the objects are
  resolved.
- Notifications about MPLS routes are ignored by C and learned by the next scan;
  here they are learned at once.

## Clients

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

## Command line, control sockets, logs, main loop

- A command longer than 4093 octets makes C loop forever; here the reply is
  `9000 Command too long`. When 1024 or more octets of commands come at once, C
  may close the session; here all of them are executed.
- A client which closes only its sending side (`printf 'show status\n' | nc -U`)
  is disconnected by C immediately; here it gets replies to all its commands.
- A path of a control socket over 107 octets aborts C when the configuration is
  used; here it is an error in the log.
- `cli` with the path of the main socket, or two of them with one path, replace
  each other in C and the socket disappears later; here there is one socket with
  the options of the last definition. Changed owner and mode are applied to
  existing sockets, C ignores them.
- `echo`: the note about lost messages and further lines of long messages have no
  mark in C, so clients take them for a wrong reply; here they begin with `+`.
- A signal which comes while the previous one is being handled is lost in C, one
  which comes just before waiting is delayed up to 3 seconds; here it is handled
  at once.
- `SIGINT` (Ctrl-C with `-f` or `-d`) kills C, which leaves the control socket
  and PID file behind; here it is a regular shutdown and only the second one
  kills.
- `-u <user>` without `-g` keeps group 0 and all supplementary groups in C; here
  the primary group of the user is used.
- An error of writing during `dump ... "file"` aborts C; here it is reported
  (`8009`).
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
  and logs every attempt; here there is a pause of one second.
- A message which does not fit in the receive buffer of a stream looks like a
  closed connection in C; here it is the error `Message too long`.
