# Maintenance

How to follow new versions of the original BIRD, and where changes belong. The
tools are in Python 3.11 without other packages: the interoperability tests need
Python anyway, and nothing has to be compiled first.

| Command | What for |
|---|---|
| `tools/upstream.py fetch` | clone or update the history of the original |
| `tools/upstream.py news` | new releases and commits, with a work list |
| `tools/upstream.py diff OLD NEW` | work list for an upgrade, in Markdown |
| `tools/upstream.py where NAME` | our place for a function, option or keyword of C |
| `tools/upstream.py check` | everything in the base version is found in our sources or explained |
| `tools/upstream.py ledger` | what became of later commits |
| `tools/upstream.py fixes RANGE` | fixes of a branch, such as 3.x, in code which we have too |
| `tools/original.py build VERSION` | build the original at a Git revision in the upstream repository, e.g. `v2.20.1` |
| `tools/original.py record BIRD` | write its behaviour to the data of our tests |
| `tools/original.py verify BIRD` | run everything which compares us with it |
| `tools/bird5.py news` | commits of `main` to merge, and what they could break here |
| `tools/bird5.py check` | every change of `bird5` has its files and tests |
| `tools/testkernel/build.sh` | build kernels with MPLS for tests, see "Tests without the original" |
| `tools/ci.sh [STEP...]` | what CI runs |

| Data | Content |
|---|---|
| `upstream/ledger.txt` | the base version, that is the one we correspond to, and the state of commits after it |
| `upstream/map.toml` | places of C code which has another name here, and reasons why other code is missing |
| `docs/DIFFERENCES.md` | intended differences |
| `upstream/bird5.toml` | changes of the branch `bird5` against `main`, the source of `docs/RFC.md` |
| `docs/OPTIONS.md` | additions to the configuration, with examples |

The clone `bird.git` and builds are in `target/upstream`, or below `CARGO_TARGET_DIR`.
`BIRD_GIT` is another place of the clone. `BIRD` is a version, which is built when needed, or a program; libraries
which it needs from an unusual place are given by `--libs DIR`. Building the
original needs autoconf, m4, flex, bison, make, a C compiler and headers of
libssh, readline and ncurses.

If the compiler enables `_FORTIFY_SOURCE` by default, as on Ubuntu, the `Completeness`
tests in `tools/test_upstream.py` report inline wrappers of libc as missing functions.
A separate build helps (after `tools/upstream.py fetch`):

    (
        set -eu
        d=$(mktemp -d)
        BIRD_GIT="$PWD/target/upstream/bird.git" CARGO_TARGET_DIR="$d" \
            CFLAGS='-g -O2 -U_FORTIFY_SOURCE' tools/original.py build v2.20.1
        test -x "$d/upstream/v2.20.1/bird"
        BIRD_BUILD="$d/upstream/v2.20.1" python3 tools/test_upstream.py Completeness
    )

## The branches main and bird5

`main` behaves as BIRD 2.20 does. `bird5` is a fork of it for good: it follows the RFC where
BIRD does not, and has protocols which BIRD does not have (LDP, RSVP-TE, segment routing).
Changes go one way, from `main` to `bird5`.

- **What goes to `main`:** repairs of security, crashes, memory and speed, and new versions of
  the original. They are made there first, also when they were found in `bird5`, and come
  here by a merge. Never copy them by `cherry-pick`: git would not know that they are here.
- **What goes to `bird5` only:** everything which changes the behaviour of an existing
  configuration, and the new protocols.

A repair of security is merged at once, others before every release of `bird5` and at least once
a month:

    git fetch origin
    tools/bird5.py news
    git merge --no-ff origin/main
    tools/ci.sh
    tools/bird5.py news

`news` lists the commits and, for each, the changes of `bird5` in the same files with their
tests. Git finds only conflicts of lines, so look at these for conflicts of meaning:

1. **The repair relies on the old behaviour.** Read its test: when it expects what `main`
   does and an entry of `docs/RFC.md` says otherwise, change the test here, not the entry.
   When the repair makes an entry wrong or unnecessary, change the entry in the same merge.
2. **The repair has another place here.** A check added to code which `bird5` has replaced
   must be added to the replacement, too. This matters most for security: write or port the test
   which fails without it before the merge is finished.
3. **Default values.** A new option of `main` keeps its name and meaning here. Its default
   value may differ only when an RFC says so, and then it gets an entry.
4. **Configurations.** What `main` accepts is accepted here. `cargo test -p bird --test config`
   has the cases of both branches.
5. **Speed.** After repairs of the core or BGP, run `tools/original.py verify BIRD load`.

To keep merges small, changes of `bird5` stay where they are needed: no reformatting, renaming
or moving of code which `main` has, new protocols in crates of their own, new configuration
tests in `crates/bird/tests/config/rfc_*.txt`, and entries in `upstream/bird5.toml` instead of
`docs/DIFFERENCES.md`. Examples are tested as those of other documents; `channel_example` has options of a
channel only. An entry looks like this:

    [["BGP: messages and routes"]]
    title = "AS 0 in a path"
    rfc = "RFC 7607 2"
    before = "Routes with AS 0 were accepted."
    now = "They are treated as withdrawn."
    option = "`accept as zero on`"                # the way back, may be missing
    example = "..."                               # a new option in a configuration, may be missing
    files = ["crates/proto/bgp/src/attrs.rs"]
    tests = ["as_zero_withdraws"]

## Upgrade from X to Y

1. Get the work list and what the new version does:

       tools/upstream.py fetch
       tools/upstream.py ledger Y
       tools/upstream.py diff X Y > worklist.md
       tools/original.py record Y

   `ledger Y` adds the new commits of Y and of the followed branches, and prints those
   which are pending for Y. Those which concern only parts without a counterpart get
   the state `n/a` at once.
2. `record` shows how answers of the original have changed and writes them to our
   tests, so `cargo test` fails now where we differ. A difference which we have
   recorded for a changed answer is removed, too: it has to be judged again.
3. Go through the work list. It has the commits and all changed functions, rules
   of the grammar, options, commands, constants, texts and default values with our
   places, then tests, documentation and what can be ignored. Read the last part, too:
   a reason may not fit any more. Where nothing of ours is known, the next known item
   of the file is named; types and constants are only found by similar names. At the end
   of the line are the commits. A change is shown by `git -C target/upstream/bird.git show
   COMMIT`. For every commit, port the change with its test and edit its line in the ledger:

       ported    abcdef123 2026-12-02 Title | test `name_of_the_test`
       n/a       abcdef124 2026-12-03 Title | reason

   Commit both together. An upgrade may take several days; `tools/upstream.py
   ledger Y` prints what is pending. It also copies the state to the same commit of
   another branch, so only one of them has to be edited. A new work list omits what
   only commits with a state have changed. Until the upgrade is finished,
   `check` compares with X, but accepts names which are only in Y.
4. Accept a remaining difference only when it is intended: add it to
   `docs/DIFFERENCES.md` and record it (`BIRD_BLESS=1 cargo test -p bird --test
   config`, or `-p bird-core` for `eval.txt`), then read `git diff`.
5. Look for what was forgotten:

       tools/upstream.py check --version Y
       tools/original.py verify Y

   `check` lists new functions, options and commands which are neither found nor
   explained, and names in our comments which do not exist any more. Replace them
   or the entries of `upstream/map.toml`. `verify` runs all tests, compares the
   recorded data, runs the interoperability scenarios and randomized comparisons of OSPF
   (`tests/interop/ospf_fuzz.py`, `ospf_net.py`, `ospf_paths.py`) with both programs, looks for
   differences which the original does not have any more, and runs the load tests.
6. Y becomes the base version. The first command refuses when something is pending:

       tools/upstream.py ledger --finish Y
       edit the version in Cargo.toml, run `cargo check`
       tools/upstream.py ledger --check

The version may be raised only after `--finish`; `ledger --check` compares both. `--finish`
also follows the stable branch of Y, when there is one, instead of an older one.

## One fix of the original

- **From the 2.x branch or a stable branch:** `tools/upstream.py ledger` adds new
  commits of the followed branches (lines `follow` in the ledger). Port the pending
  one and change its state. It is recognized by its title and author when it comes
  again in a release. `the change differs` means that the backport is not the same,
  so look at both.
- **From 3.x:** `tools/upstream.py fixes v3.4.0..stable-v3.4` lists fixes in functions
  which 2.x has as well, without those known already. `--grep .` shows all commits,
  not only titles which look like fixes. Many of them do not concern us, as 3.x has
  another core. With `--add`, those without a state are added to the ledger as pending;
  judge them there, then they are not asked for again.
- Write the test first. When the original has the defect as well, the scenario is
  `new_only` until the base version has the fix.

## Release

1. `tools/upstream.py ledger --check`, `tools/ci.sh` with all four test kernels (see "Tests
   without the original"), `tools/original.py verify` with the base version. The step `load`
   compares times and memory of both programs, and fails where ours needs more. Run it on a
   computer which does nothing else.
2. The version is only in `Cargo.toml` (`[workspace.package]`). Everything else
   takes it from there: `bird --version`, `show status`, the greeting of the control
   socket, and `Cargo.lock` with the next `cargo check`. On the branch `bird5` it is our own, such as `5.0.0`, and so is the
   tag, `v5.0.0`. On `main` it is the base version, and releases have a number after it, which is only in the tag:
   `v2.20.1-1`, `v2.20.1-2`. A merge of `main` with another base version leaves the number of `bird5` as it is;
   `tools/upstream.py check` watches that.
3. Run `nix flake update`. It renews the compiler and the C library of the Nix package, which are
   fixed in `flake.lock`. Do this before every release, and whenever `RUSTUP_TOOLCHAIN` in
   `.github/workflows/ci.yml` is raised.
4. Commit, start the workflow `CI` by hand for the comparison with the original, and push the
   tag when it has passed. CI then builds, tests and publishes the packages for amd64 and
   arm64, see `docs/INSTALL.md`. Programs for other systems are built with
   `cargo build --release --locked -p bird -p bird-client`. A build of the whole workspace
   would give programs with the movable clock and the network of tests.

## Where a change belongs

The table of crates is in `docs/ARCHITECTURE.md`. Every protocol is a crate described
by its `ProtoClass`.

| Change | Places | What fails when it is forgotten |
|---|---|---|
| option of a protocol | `config.rs` of the crate: field, default value, `parse_item`, comparison in `reconfigure`; new words of the original in `crates/core/src/conf/keywords.rs` | `check`: the option is not in a configuration test |
| option of a channel | `crates/core/src/conf/options.rs`, `channel/config.rs` | `check` |
| global option | `crates/core/src/conf/grammar.rs` | `check` |
| route attribute | `attrs` of the `ProtoClass`, or `crates/core/src/attrs.rs`; its text in `attr_text` | `check` |
| function or method of filters | `crates/core/src/filter/methods.rs`, others in `parse.rs`, `code.rs` and `block.rs` (commands with jumps); cases in `testdata/eval.txt` | `check` |
| command | `cmds.rs` in the core or `commands` of the `ProtoClass`; `crates/client/src/table.rs`, with `.added()` when it is our own | `clients_know_all_commands` |
| protocol | a crate in `crates/proto`; `crates/bird/src/classes.rs`; `[subsystem.NAME]` in `upstream/map.toml` | `check` |
| wire format | `packet.rs`, `nlri.rs`, `attrs.rs` and similar of the crate | interoperability scenarios |

Options, commands and attributes which the original does not have are also in
`docs/OPTIONS.md` with an example, commands and details of label switched paths in `docs/MPLS.md`. Examples in
documents are tested (`cargo test -p bird --test docs`) when their block begins with ` ```bird `, or with
` ```bird channel ` for options of a channel. A whole configuration has ` ```bird complete NAME `, and what is
different in another one ` ```bird with NAME ` or ` ```bird instead NAME `, so nothing has to be there twice.

Every new option needs a case in `crates/bird/tests/config/*.txt`. `BIRD_REFERENCE=/path/to/bird
BIRD_BLESS=1 cargo test -p bird --test config` fills in the answers of both programs.

Doc comments name the ported function in backticks, `` `rte_update2` ``. This is what
the tools read; a name which is not in the code of the original is an error. When the
comment would not help the reader, put the pair into `upstream/map.toml` instead.
Neither is needed when the counterpart is evident: it has the same name, perhaps without
the prefix of the protocol, or a message which no other function of the original has. A name or
message which several have proves nothing.

## Intended differences

`docs/DIFFERENCES.md` says for every difference what the original does and what we do.
There are corrected defects, and additions such as damping (`docs/DAMPING.md`). They
must survive upgrades:

- Each has a test which fails without it: `>>` lines in the configuration tests, `+`
  lines in `eval.txt`, a unit test, or a scenario marked `new_only`.
- The work list refers to the sections of every changed part. Read them before
  porting: a function may be different on purpose.
- When a test of a difference fails after `record` or a port, the difference was not
  lost by mistake but must be decided: keep it, or retire it.

An entry is retired when the original fixes the defect. Signs are a removed `>>` line
in the diff after `record`, whose case passes; a commit of the work list which
describes the defect; or a `new_only` scenario which the original passes: the step
`repaired` of `verify` looks for them (`tests/interop/run.py --baseline --marked`). Then
delete the entry, remove the mark `new_only` so that the scenario compares both programs, and
take over the behaviour of the original where it differs from ours only in details.

## Data files

`upstream/map.toml`:

- `[subsystem.NAME]`: `c` are beginnings of paths in the original, `rust` ours, `tests`
  the files whose words count as tests of options, `differences` the beginnings of
  titles in `docs/DIFFERENCES.md`, `prefix` the beginning of names of functions when it is
  not NAME. With `unfinished = true`, missing parts are counted
  but `check` does not fail (`check NAME` lists them, `--strict` fails).
- `[inside]`: `"file.rs:name" = ["file.c:function", ...]`. When a function of the same
  name is in `file.rs`, this one is shown.
- `[without]`: `"reason" = ["file.c", "file.c:function", ...]`. Changes there are listed
  as ignorable in work lists.
- `foreign_names`: names in our comments which are from neither program.

Patterns are `[KIND ]FILE[:NAME]` with wildcards of the shell and `{a,b}`. `KIND` is one of
function, instruction, method, rule, option, keyword, command, enum, attribute, reply. A
pattern which matches nothing is an error. Prefer names to wildcards: a new function
which matches a wildcard is not reported as missing. The same is true for reasons in
`[without]` for whole files, whose commits are not even pending: use them only for files whose
behaviour nobody can see from outside.

Rules of the grammar which only pass values on need no entry. Those with checks or default
values do.

`upstream/ledger.txt` is described in its head. The states are for editing, new lines are
added by the tool.

## What is recorded

| File | How |
|---|---|
| `crates/bird/tests/config/*.txt` | `bird -p` for every case |
| `crates/core/src/filter/testdata/eval.txt` | command `eval` in a daemon with `eval.conf` |
| `crates/bird/tests/filters/*.log` | logs of daemons with `*.conf` |
| `crates/bird/tests/filters/test*` | copies of `filter/test*` |
| `crates/lib/src/testdata/*_kat.txt` | from `lib/blake2-kat.h` |

Two things are by hand: numbers of assertions and names of empty tests in
`crates/bird/tests/filters.rs`, whose tests fail when they change, and
netlink requests in `crates/sys/src/netlink/route.rs` for labels, which not every
kernel accepts. Get the latter by `strace -e trace=sendmsg` when they change.
Interoperability scenarios and load tests always run the original itself. Those in
`scenarios/others.py` need FRR, StayRTR and OpenSSH, which nothing else does: unpack their
packages into a directory (`apt-get download`, `dpkg -x`) and set the variable `OTHERS` to it. `tests/mpls/run.py`
uses ldpd and ospfd of FRR from there, too. `scenarios/freertr.py` and a case of `tests/mpls/run.py` try
protocol `rsvp` with freeRtr, which is written in Java.
`tools/freertr.sh DIR` makes a directory with both, one fixed version, for the variable `OTHERS_JAVA`. Nothing is installed in the
system. Scenarios are skipped without these variables, so run them before a release.

Scenarios `random_*` compare both programs with random input: programs in the language of
filters (`random_filters`), damaged configurations (`random_config`), commands.
`random_reconfigure` changes the configuration many times, while clients work, and compares
the result with a daemon which has just started. `ospf_database` sends random link state
databases to both programs and `ospf_random` builds random networks of them, whose routes and
outputs of commands are compared after every change. Another
input is chosen by `BIRD_SEED=N`, more of it by `BIRD_PROGRAMS=N`. Run them with several
seeds after a change of the parser or of the interpreter of filters, whose mistakes are
often in combinations which nobody has thought of. The message has the shortest failing
input.

## Tests without the original

Protocols which the original does not have need other partners. New tests of label switched paths are made
with these, the quickest one which is sufficient first:

- **`bird_testkit::net::Net`** runs several daemons in one Rust test. Their sockets belong to a simulated
  network, whose links lose, delay and reorder packets, and the clock is moved, so a minute of ten routers
  takes a fraction of a second. `check_paths("lsp4")` follows the labels of every path in a table through all
  nodes, as Linux would forward them. It finds loops, paths which end at a wrong router and labels which nobody
  knows. `set_full` takes the space of a raw socket away. `random_event` and `repair` are for long tests with a seed. `TRACE=1` prints events and logs. The
  hooks for sockets are in `bird_sys::sock` with the feature `test-net`, which programs do not have.
- **`bird_testkit::kernel`** stands for protocol `kernel` with label routes. The log says when requests to the kernel were
  sent, and an option gives the limit of labels.
- **`bird_testkit::segments`** is a protocol which reads the link states of an IGP and asks it to announce segments
  and bandwidth, for tests of the IGP. `cargo build -p bird-testkit --example segments` makes a daemon with it for
  scenarios with other programs, such as `others.frr_ospf_segments`, which is skipped without it.
- **`_ldp_speaker.py` and `_rsvp_speaker.py`** in `tests/interop/scenarios` are neighbors for scenarios. They
  follow the RFC and break the rules which a test names, by options which can be changed at any time.
  Their lists of mistakes have the right answers, and `problems` is what the tested daemon did wrong. No
  MPLS is needed in the kernel. `tests/interop/test_speakers.py` tests one speaker against another.
- **`tests/perf/ldp_labels.py`** measures the daemon with many labels of LDP, and with `--ldpd` that of FRR.
  **`tests/perf/rsvp_lsps.py`** sends many LSPs of RSVP through it, and **`tests/perf/sr_area.py`** measures segment routing in a
  large area, with `--ospfd` also that of FRR. Other load tests compare it with the original.
  `tests/perf/indirect.py` does so in a test kernel for one moved path of many routes, and measures how long the kernel needs
  for packets which go through `lo`. With `--here`, it uses the kernel of the computer.
- **`tests/mpls/run.py`** measures forwarding: it counts packets with their labels on links. Every case of
  `tests/mpls/cases` runs in each test kernel, which is Linux as a program (User Mode Linux) and needs no
  rights. `tools/testkernel/build.sh` makes them once in `target/testkernel`: `linux-stock` and, with
  mpls-router-enhanced, `linux-enhanced`. Linux 6.12 is supported too: `stock-6.12` and `enhanced-6.12` as
  arguments build it. Each version takes some minutes, 2 GB and the network. Versions and checksums of the
  sources are in `build.sh`. `tools/testkernel/run.sh linux-stock COMMAND` runs a command as root in one of
  them. The step `mpls` of `tools/ci.sh` also runs tests in Rust there which need such a kernel. It is skipped
  when no kernel was built, and `ci.yml` does not have it, so run it before a release.
- **Scenarios with the original which need TCP-AO or MPLS** (`ao_real`, `mpls_real`) are skipped when the kernel of the computer
  has neither, and do not count as passed. They run in a test kernel as well. Programs, their libraries and `tcpdump` must not be
  below `/tmp`, which is another one there:

      LIMIT=170 MEM=1536M tools/testkernel/run.sh linux-stock env BIRD_TEST_UNSHARE=-nm \
          tests/interop/run.py --strict -j 3 --new target/debug/bird --ref PATH/TO/ORIGINAL/bird mpls_real ao_real.rotation

## CI

`.github/workflows/ci.yml` calls `tools/ci.sh`, which works anywhere. It only reads the
repository. Every push is built and tested, on amd64 and on arm64, also as the Nix package.
Once a month, and when somebody starts the workflow by hand, it also runs the scenarios
against the original, which takes an hour, looks for new versions and prints the work list into
the summary of the run. For a new release it opens an issue with the list, once; a person
decides what to do with it. A tag makes a release.

The tools compare text, not meaning. They find that something has changed and where it
belongs; whether our code does the same is up to tests and the reader. `check` in
particular says that a counterpart exists, not that it is right.
