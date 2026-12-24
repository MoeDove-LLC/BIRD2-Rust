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

## Aggregator

- `merge by filter <name>;` uses a filter defined elsewhere. The routes to be merged
  are available as `routes` in such a filter, and in all functions called by it:

      filter shortest_path {
        for route r in routes do
          if ! defined(bgp_path) || r.bgp_path.len < bgp_path.len then bgp_path = r.bgp_path;
        accept;
      }

  Outside of the aggregator, access to `routes` is a run-time error.

- `aggregate to <prefix>|length <number> [, ...];` merges routes of more specific
  networks. A route goes to the longest listed prefix which contains its network.
  Networks outside of all of them are shortened to the given `length`. When neither is
  possible, the network is not changed. The attribute `net` in `aggregate on`, which
  stays mandatory, means the resulting network then. Only IPv4 and IPv6 tables are
  supported.

      protocol aggregator {
        table master4;
        peer table summary;
        export where net.len <= 24;
        aggregate to 10.0.0.0/8, 172.16.0.0/12, length 16;
        aggregate on net;
        merge by { accept; };
      }

  Merged routes are `unreachable` unless `merge by` sets a destination, so they can be
  used as summary routes. Groups with 1000 routes or more are merged at most once per
  second.

- `aggregate on` accepts expressions without parentheses. An attribute in parentheses is
  an expression too: it is not copied to the merged route.
- `preference <number>` sets the preference of merged routes, which is 0 by default.

## Perf

Options of the original which are missing in its documentation:

- `attributes <number>` says for how many routes the block of attributes is looked
  up once. The default is 0, which means for every route.
- `keep <switch>` leaves the routes in the table instead of withdrawing them after
  the measurement. They stay there until the protocol goes down. Default: off.

`crates/proto/perf/parse.py` turns log messages of the protocol into tables, and
graphs when `gnuplot` is installed.

## Bridge

The protocol synchronizes an ethernet table with a Linux bridge, as described in the manual
of BIRD. Its channel exports all routes to the zero address, which are destinations of
flooded frames, and the best route to any other address.

- Routes learned from the bridge have the preference 100 by default, more than the 80 of
  routes from EVPN: a host connected to this router is reached directly. The option
  `preference` of the channel changes that.
- The attribute `kbr_source` tells where a learned entry comes from. It has the type
  `enum kbr_source` with values `KBR_SRC_BIRD`, `KBR_SRC_LOCAL` (address of an interface),
  `KBR_SRC_STATIC` (added by the administrator) and `KBR_SRC_DYNAMIC` (learned from
  traffic). For example, `import where kbr_source = KBR_SRC_DYNAMIC;` hides addresses of the
  router itself. `show route` shows it as one of the letters `B`, `L`, `S` and `D`.
- With `vlan filtering`, only networks with a VLAN are exchanged with the kernel, without it
  only those without any.

Protocol EVPN asks for VLANs on the port with its VXLAN device, and Bridge configures them.
VLANs of this port are managed completely then: those nobody has asked for are removed. All
changes are taken back after EVPN or Bridge stops. There are two kinds of VXLAN devices:

- With the options `external` and `vlan_tunnel on`, as in the manual, VLANs are mapped to
  network identifiers (VNI) as EVPN requests it.
- A device with a fixed VNI carries one VLAN. Its port becomes an untagged member of it.
