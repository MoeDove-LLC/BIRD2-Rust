# BIRD in Rust

*Claude Opus 5.6, ChatGPT Astra 6.3, Gemini 4 Carbon and Human ✉ ([about the authors](#authors))*

A rewrite of the [BIRD](https://bird.network.cz/) Internet routing daemon, version
2.20.1, in Rust. It replaces the programs `bird`, `birdc` and `birdcl`: it reads the
same configuration files, answers the same commands and speaks the same protocols.

中文说明见 [README.zh-CN.md](README.zh-CN.md)。

What is different:

- **Route flap damping** (RFC 2439, RFC 7196) for every channel which imports routes,
  see [docs/DAMPING.md](docs/DAMPING.md).
- Defects of the original are corrected, and features which it documents as missing,
  experimental or preliminary are finished. Every difference is in
  [docs/DIFFERENCES.md](docs/DIFFERENCES.md). New options only add to the
  configuration language, existing files keep their meaning.
- Less CPU time and memory for the same work, see [Performance](#performance).

Protocols: BGP (with all address families of the original, dynamic neighbors,
graceful restart, roles, TCP-MD5 and TCP-AO), OSPFv2 and OSPFv3, RIP and RIPng, Babel,
BFD, router advertisements, RPKI to Router with ROA and ASPA, BMP, MRT, static, direct,
device, kernel, pipe, aggregator, L3VPN, EVPN, bridge and perf.

## In place of bird2 on Debian and Ubuntu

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

    inputs.bird2-rust.url = "github:MoeDove-LLC/BIRD2-Rust";

    # In a module of NixOS, which gets `inputs` by `specialArgs`
    services.bird = {
      enable = true;
      package = inputs.bird2-rust.packages.${pkgs.stdenv.hostPlatform.system}.default;
      config = builtins.readFile ./bird.conf;
    };

`overlays.default` adds it as `pkgs.bird2-rust`; `bird2` and `bird3` of nixpkgs stay as they are.
`nix build github:MoeDove-LLC/BIRD2-Rust` only builds the programs.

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
| `BIRD_VERSION` | the version of the original; `$(tools/version.sh)` tells the exact one, as in packages |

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
| [docs/INSTALL.md](docs/INSTALL.md) | operators: taking the place of the package bird2, going back, making a release |
| [docs/OPTIONS.md](docs/OPTIONS.md) | operators: all new options with an example of each |
| [docs/DAMPING.md](docs/DAMPING.md) | operators: route flap damping |
| [docs/VPN.md](docs/VPN.md) | operators: additions to L3VPN, EVPN and others |
| [docs/DIFFERENCES.md](docs/DIFFERENCES.md) | operators and developers: everything which differs from the original |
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

The interoperability tests connect both implementations in network namespaces and
compare routes, messages and output. They need `unshare` for users and no root.

The scenarios `ao_real` (TCP-AO) and `mpls_real` (MPLS) need support in the kernel,
iproute2, `ss`, `ping` and `tcpdump`. Without them their result is `SKIP`, which does not count as
passed. With `--strict`, it is a failure.

## Performance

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

## Limits

- Other systems than Linux are not supported.
- Not included, as in the original: IS-IS, LDP, segment routing, BGP-LS, BGPsec.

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
