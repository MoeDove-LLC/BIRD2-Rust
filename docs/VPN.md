# VPN protocols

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
