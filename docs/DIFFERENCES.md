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
