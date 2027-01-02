# BIRD Rust 5.0

*Claude Opus 5.6, ChatGPT Astra 6.3, Gemini 4 Carbon and Human ✉ ([about the authors](#authors))*

A rewrite of the [BIRD](https://bird.network.cz/) Internet routing daemon, version
2.20.1, in Rust. It replaces the programs `bird`, `birdc` and `birdcl`: it reads the
same configuration files, answers the same commands and speaks the same protocols.

中文说明见 [README.zh-CN.md](README.zh-CN.md)。

**This is the branch `bird5`, on which BIRD Rust 5.0 is developed.** Unlike BIRD Rust 2.20, the branch `main`, it does
not always behave as BIRD 2: it follows the RFC where BIRD does not, and it has protocols for label switched paths
which BIRD does not have. The number 5 is ours: this is not a version of the original by CZ.NIC. Read
[docs/MIGRATION.md](docs/MIGRATION.md) before you change over. There is no release of 5.0 yet, though programs of this
branch say `5.0.0` already: the [packages](https://github.com/MoeDove-LLC/BIRD2-Rust/releases) are those of 2.20.

## What is in 5.0

| | State |
|---|---|
| Behaviour as the RFCs say, more than 120 changes from 2.20 | ready, see [docs/RFC.md](docs/RFC.md); about a third have an option for the old behaviour, and [upstream/bird5.toml](upstream/bird5.toml) names the tests of each |
| LDP for IPv4, with VPNs over it | ready, tried with FRR and in Linux 6.12 and 6.18, see [docs/MPLS.md](docs/MPLS.md). Paths through a router are lost while its daemon restarts |
| RSVP-TE for IPv4: tunnels over a chosen way or that of the IGP, with other paths for failures, and VPNs over them | ready, tried with freeRtr and in Linux 6.12 and 6.18, see [docs/MPLS.md](docs/MPLS.md#rsvp-te-tunnels-over-a-chosen-way). No bandwidth, computed paths, fast reroute, authentication or restart without loss yet |
| Labels in the kernel: weights, MTU, settings, and restarts without lost packets for labels of BGP, L3VPN and segment routing, not for paths of LDP and RSVP-TE | ready, see [docs/OPTIONS.md](docs/OPTIONS.md#mpls) |
| Next hops looked for in several tables (`igp table lsp4, master4`) | ready |
| `gateway indirect`: a moved path to another router is one change in the kernel, not one for each of its routes | ready, off by default: each packet goes through the kernel twice, and large TCP transfers become clearly slower. Not measured on a real network card, see [docs/MPLS.md](docs/MPLS.md) |
| OSPFv2: links and attributes for traffic engineering | announced and shown; beside protocol `sr`, `show te path` computes a path from them, but no protocol uses such paths yet |
| SRv6 | BGP knows and reflects VPN routes with SIDs of SRv6, but no packet is sent by them |
| SR-MPLS in one area of OSPFv2, with VPNs over it, and a change from LDP to it without loss | ready, tried with FRR and in Linux 6.12 and 6.18, see [docs/MPLS.md](docs/MPLS.md#segment-routing). No other areas, OSPFv3, policies or fast reroute yet |
| Policies, fast reroute, SR for IPv6 | planned, see [docs/LABELS.md](docs/LABELS.md) |

Which version to use:

- **BIRD Rust 2.20** (`main`), to replace BIRD 2: networks behave as before, except for repaired defects.
- **BIRD Rust 5.0** (`bird5`), to follow the RFCs, or for LDP, RSVP-TE and segment routing.

Repairs of security, crashes and speed are made in `main` and merged into `bird5` again and again, never the other way
round. Other documents call the versions by their branches.

## What is different from BIRD 2

- **Route flap damping** (RFC 2439, RFC 7196) for every channel which imports routes,
  see [docs/DAMPING.md](docs/DAMPING.md).
- Defects of the original are corrected, and features which it documents as missing,
  experimental or preliminary are finished. Every difference is in
  [docs/DIFFERENCES.md](docs/DIFFERENCES.md), those of `bird5` only in [docs/RFC.md](docs/RFC.md). All
  configuration files of BIRD 2.20 are accepted; on this branch, some defaults mean something else.
- Less CPU time and memory for the same work, see [Performance](#performance).

Protocols: BGP (with all address families of the original, dynamic neighbors,
graceful restart, roles, TCP-MD5 and TCP-AO), OSPFv2 and OSPFv3, RIP and RIPng, Babel,
BFD, router advertisements, RPKI to Router with ROA and ASPA, BMP, MRT, static, direct,
device, kernel, pipe, aggregator, L3VPN, EVPN, bridge, perf, LDP, RSVP-TE and segment routing (SR-MPLS).

## In place of bird2 on Debian and Ubuntu

The packages of the releases are BIRD Rust 2.20. For 5.0, clone the branch `bird5` and run `tools/package.sh`. The package is
in `target/dist` then, and is installed in the same way.

Download the package of a [release](https://github.com/MoeDove-LLC/BIRD2-Rust/releases), check
its SHA-256 and install it:

    gh release download -R MoeDove-LLC/BIRD2-Rust -p "bird2-rust_*_$(dpkg --print-architecture).deb" -p SHA256SUMS
    sha256sum --check --ignore-missing SHA256SUMS
    sudo apt install ./bird2-rust_*_"$(dpkg --print-architecture)".deb

It replaces only the programs `bird`, `birdc` and `birdcl`; the service, its user and `/etc/bird`
are those of the installed package `bird2`. The new program has to accept the configuration
first. Then the service is restarted, so sessions go down once, and the version before comes
back by itself when the new one does not work.

    sudo bird2-rust status      # which version is chosen and which is running
    sudo bird2-rust off         # the original again; `on` is the way back
    sudo apt remove bird2-rust  # remove it, the original is back

This needs Debian 12, Ubuntu 22.04 or newer on amd64 or arm64 (ARM with 64 bits). More is in
[docs/INSTALL.md](docs/INSTALL.md).

## Nix and NixOS

The flake has the package `bird2-rust` for x86_64 and aarch64, to be used together with
the module `services.bird` of NixOS:

    inputs.bird2-rust.url = "github:MoeDove-LLC/BIRD2-Rust/bird5";

    # In a module of NixOS, which gets `inputs` by `specialArgs`
    services.bird = {
      enable = true;
      package = inputs.bird2-rust.packages.${pkgs.stdenv.hostPlatform.system}.default;
      config = builtins.readFile ./bird.conf;
    };

`overlays.default` adds it as `pkgs.bird2-rust`; `bird2` and `bird3` of nixpkgs stay as they are.
`nix build github:MoeDove-LLC/BIRD2-Rust/bird5` only builds the programs.

## Build and install

Linux only. Needed are Rust (the version tested is in `.github/workflows/ci.yml`) and a
C compiler (GCC) for the memory allocator, the unwinder and the cryptography of RPKI over SSH and TLS.

    cargo build --release --locked

The programs are `target/release/{bird,birdc,birdcl}`. Paths which are built in may be
set by environment variables of the build:

| Variable | Default |
|---|---|
| `BIRD_CONFIG_FILE` | `/etc/bird.conf` |
| `BIRD_CONTROL_SOCKET` | see `bird --help` |
| `BIRD_VERSION` | `5.0.0`; `$(tools/version.sh)` tells the exact one, as in packages |

`cargo build --release -p bird --no-default-features` builds the daemon with the
allocator of the C library.

Check a configuration before the replacement of a running daemon:

    target/release/bird -p -c /etc/bird/bird.conf

## Route flap damping

One line in a channel switches it on; the default values follow RFC 7196:

    protocol bgp peer1 {
            local as 65001;
            neighbor 192.0.2.2 as 65002;
            ipv4 {
                    import all;
                    import damping;
                    export none;
            };
    }

`show route damped` lists suppressed routes, `show route all` shows penalties, and
`clear damping` releases routes. Parameters, exemption of prefixes by a filter and
recommended values are in [docs/DAMPING.md](docs/DAMPING.md).

## Documentation

The user's guide of the original applies, <https://bird.network.cz/?get_doc&f=bird.html&v=20>.
In addition:

| File | For |
|---|---|
| [docs/MIGRATION.md](docs/MIGRATION.md) | operators: from BIRD 2 or `main` to `bird5`: what can change in a network, and the way back |
| [docs/RFC.md](docs/RFC.md) | operators and reviewers: every change of `bird5` with its RFC and option |
| [docs/INSTALL.md](docs/INSTALL.md) | operators: taking the place of the package bird2, going back, making a release |
| [docs/OPTIONS.md](docs/OPTIONS.md) | operators: all new options with an example of each |
| [docs/DAMPING.md](docs/DAMPING.md) | operators: route flap damping |
| [docs/VPN.md](docs/VPN.md) | operators: additions to L3VPN, EVPN and others |
| [docs/MPLS.md](docs/MPLS.md) | operators: LDP, RSVP-TE and segment routing, each with a complete VPN as an example, quick convergence of many routes (`gateway indirect`), problems and how to find them |
| [docs/DIFFERENCES.md](docs/DIFFERENCES.md) | operators and developers: everything which differs from the original |
| [docs/LABELS.md](docs/LABELS.md) | developers: design and plan of LDP, RSVP-TE, segment routing and SRv6 |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | developers: structure of the program, rules for hooks |
| [docs/MAINTAINING.md](docs/MAINTAINING.md) | maintainers: new versions of the original, where a change belongs, releases |

## New versions of the original

`tools/upstream.py` lists what changed between two versions of the original and which of
our files correspond to the changed functions; `upstream/ledger.txt` records what became
of each commit, and a missing entry is an error. Continuous integration looks for new
versions every month and opens an issue for them. The procedure is in [docs/MAINTAINING.md](docs/MAINTAINING.md).

## Tests

    cargo test --workspace                # unit tests, configurations, filters
    tools/original.py build v2.20.1       # the original, for comparisons
    tests/interop/run.py --new target/release/bird --ref PATH/TO/ORIGINAL/bird
    tools/ci.sh                           # what continuous integration runs
    tools/ci.sh mpls                      # packets with labels, in test kernels which need no root

The interoperability tests connect both implementations in network namespaces and
compare routes, messages and output. They need `unshare` for users and no root.

The scenarios `ao_real` (TCP-AO) and `mpls_real` (MPLS) need support in the kernel,
iproute2, `ss`, `ping` and `tcpdump`. Without them their result is `SKIP`, which does not count as
passed. With `--strict`, it is a failure.

## Performance

The large table was measured with BIRD Rust 2.20 (`main`). The section after it compares 5.0 (`bird5`).

Both programs got the same load in turns on the same computer (16 threads, Linux 6.18 in WSL 2),
most of them three times; the table has the medians. The original was built by
`tools/original.py` with its usual options. Lower is better, a ratio below 1 means less than
the original. The loads are the scripts in `tests/perf`.

The loads of the table relative to the original, from the highest ratio to the lowest:

![CPU time, time to completion and memory in percent of the original. CPU time is between 113% and 24%, time to completion between 102% and 21%, memory between 103% and 7%](docs/images/performance-ratio.png)

| Load | CPU time in s, original | new | ratio | memory in MB, original | new |
|---|---:|---:|---:|---:|---:|
| BGP, 1 M networks: first table received and sent on | 3.08 | 1.37 | 0.44 | 163 | 131 |
| the same table from another neighbor | 4.19 | 1.95 | 0.46 | 285 | 225 |
| session with the best routes lost | 5.55 | 1.31 | 0.24 | 222 | 180 |
| table sent to a new neighbor | 3.67 | 0.90 | 0.24 | 222 | 180 |
| all routes withdrawn | 1.08 | 0.66 | 0.60 | 126 | 9 |
| BGP, 100 k networks, the fifth sender | 0.37 | 0.22 | 0.59 | 71 | 58 |
| Route server, 300 sessions, 5 k networks sent to all | 2.83 | 1.08 | 0.38 | 83 | 23 |
| Route server, 20 receivers with own filters, 50 k networks | 1.57 | 0.69 | 0.44 | 15 | 14 |
| all of them withdrawn | 0.18 | 0.19 | 1.06 | 25 | 10 |
| Filters: communities, 250 k routes | 0.37 | 0.14 | 0.38 | 87 | 45 |
| Filters: whole filter of a transit provider in a pipe | 1.91 | 0.86 | 0.45 | 90 | 46 |
| OSPFv2, 1600 routers, 20 k external: 20 changes of links | 0.15 | 0.09 | 0.60 | 23 | 19 |
| OSPFv3, the same area: database learned and flooded | 0.12 | 0.12 | 1.00 | 24 | 19 |
| RIPng, 20 k routes, 4 neighbors: updates for 30 s | 0.11 | 0.04 | 0.38 | 16 | 15 |
| Babel, 20 k routes, 4 neighbors: all metrics changed | 0.10 | 0.04 | 0.45 | 23 | 20 |
| BFD, 300 sessions with 10 ms, for 10 s | 6.01 | 4.54 | 0.76 | 38 | 29 |
| Kernel, 200 k foreign routes learned | 0.45 | 0.24 | 0.52 | 45 | 36 |
| Kernel, 200 k routes installed | 1.64 | 1.28 | 0.78 | 58 | 45 |
| Kernel, 200 k flushed routes installed again | 1.52 | 0.95 | 0.63 | 58 | 45 |
| RPKI, 1 M routes checked with 500 k records | 1.77 | 0.80 | 0.45 | 320 | 229 |
| MRT dump, 200 k routes | 0.33 | 0.08 | 0.24 | 281 | 143 |
| BMP, 200 k routes sent to a station | 0.49 | 0.17 | 0.35 | 63 | 50 |
| L3VPN, 200 k routes | 0.98 | 0.59 | 0.61 | 102 | 75 |
| EVPN, 200 k addresses | 0.97 | 0.44 | 0.45 | 117 | 106 |
| Start with 50 k static routes with attributes | 0.47 | 0.23 | 0.48 | 84 | 49 |
| Check of a configuration with 1000 protocols | 0.01 | 0.01 | 1.01 | 16 | 14 |
| `show route`, 200 k routes | 0.43 | 0.11 | 0.26 | 297 | 156 |
| 20 k single commands `show route for` | 1.07 | 1.05 | 0.99 | 298 | 156 |
| Router with OSPF, BFD and BGP, 60 s without changes | 0.09 | 0.11 | 1.13 | 7 | 7 |

The measured values of the same loads, sorted by those of the original. The scale is
logarithmic, so differences look smaller than they are:

![Measured CPU time, time to completion and memory, one line for the original and one for this version](docs/images/performance-values.png)

In 251 of 305 measured phases, CPU time, processor cycles and memory were all at or below those
of the original. The others are:

- Operations which take a few milliseconds: reconfiguration with 1000 protocols (up to 1.4
  times the CPU time, 3 ms more), `show protocols all` with large tables, a single route which
  passes 200 pipes or 200 EVPN instances.
- Router advertisements on 200 interfaces need up to 1.2 times the CPU time, 0.1 s in 30 s.
- A router with OSPF, BFD and BGP needs about 0.2 ms more CPU time per second when nothing
  happens.
- Memory of a protocol with hundreds of EVPN instances is about 1.1 times higher. RIP keeps up
  to 2 MB more after 20 thousand routes have been withdrawn.
- The resident memory of an idle daemon is about 3 % higher, because the program is larger. Its
  own memory, without pages of files which the system can drop at any time, is 0.8 MB
  instead of 1.3 MB.

### BIRD Rust 5.0 and 2.20, BIRD 2 and BIRD 3

Two loads of BGP, measured on 2026-12-31 before LDP was merged. In the chart, `bird5` is BIRD Rust 5.0 and `main` is 2.20.
BIRD 3.4.1 ran with its default threads and with `threads 8;`. The computer had other work while the time to completion of the
route server was measured, so take this figure as approximate.

![Seven figures relative to the better result of BIRD 3.4.1. For the large table, bird5 needs 38% of the CPU time, 54% of the time and 40% of the memory. For the route server it needs 39%, 77%, 3.4 times the peak of memory, and 64% of the memory afterwards](docs/images/bird3.png)

- `bird5` needs as much CPU time and memory as `main` for the large table, and 5 % more CPU time for the route server.
- In these two loads, BIRD 3 is better in one figure: its peak of memory is 56 MB when 10 thousand routes are sent to 300 sessions at once,
  ours is 188 MB. Afterwards ours is 35 MB and that of BIRD 3 is 55 MB.
- With 8 threads BIRD 3 finishes the route server in 3.1 s instead of 5.0 s, `bird5` in 2.4 s with one thread.
- Not in the chart: with `roa_check` or `aspa_check` in an import filter, `bird5` keeps all received routes, about 15 MB for
  200 thousand of them. `import table off;` avoids that.
- `main` was compared with BIRD 3.4.1 in 101 loads on 2027-01-01, one round each. It needed less CPU time than BIRD 3 with one and with
  8 threads in 96 of them, less time in 83, and had a lower peak of memory in 97. Where many sessions send to many others, 8 threads are quicker:
  when 1000 sessions announce two routes each, BIRD 3 needs 2.8 s and `main` 6.4 s.

## Limits

- Other systems than Linux are not supported.
- LDP is for IPv4 and works outside of VRFs only. It does not keep its labels over a restart of this router, and OSPF uses a new
  link before LDP is ready there.
- RSVP-TE is for IPv4 and works outside of VRFs only. It has no authentication, so accept its messages from your own routers only. Its LSPs do not survive a restart of the daemon.
- Segment routing is for IPv4, in one area of OSPFv2.
- Not included, as in the original: IS-IS, BGP-LS, BGPsec.

## Authors

| Role | Name | Contribution |
|---|---|---|
| First author | Claude Opus 5.6 | Highest local preference: it was the one who edited this file |
| Second author | ChatGPT Astra 6.3 | Backup path, takes over when the first author runs out of context |
| Third author | Gemini 4 Carbon | Carbon by name only, for the real thing see the corresponding author |
| Ethics review | Mythos 5.2 | No birds were harmed. Some routes were suppressed, but they flapped first |
| Corresponding author ✉ | Human, a carbon-based model | Long hold time, but no graceful restart before the first coffee |

The order is the result of best path selection. BGP would announce only the first author, the
others are here thanks to ADD-PATH (RFC 7911). Competing interests: three authors are billed by
the token, and the corresponding author pays.

This section is for fun. Who really changed what is in `git log`, and whose work this is derived
from is under [Licence](#licence).

## Licence

GNU General Public License, version 2 or later, see [COPYING](COPYING). This is a
derived work of BIRD, which is © 1998–2008 Martin Mareš, 1998–2000 Pavel Machek,
1998–2008 Ondřej Filip and 2009–2026 CZ.NIC z.s.p.o.
