# Taking the place of the package bird2

On Debian and Ubuntu, the package `bird2-rust` takes the place of the programs of the
installed package `bird2`. It leaves the service `bird`, its user and `/etc/bird` in place.
Review [scripts that reload the configuration](MIGRATION.md#compatibility-options) before switching.
It works with the packages of Debian, Ubuntu and the developers of BIRD
(`pkg.labs.nic.cz`). The amd64 releases target Debian 12, Ubuntu 22.04 or newer.
A local build can require a newer glibc.

## Get the package

For the [2.20 releases](https://github.com/MoeDove-LLC/BIRD2-Rust/releases), use the
[GitHub CLI](https://cli.github.com) in an empty directory.

    gh release download -R MoeDove-LLC/BIRD2-Rust -p "bird2-rust_*_$(dpkg --print-architecture).deb" -p SHA256SUMS
    sha256sum --check --ignore-missing SHA256SUMS

The second command has to say `OK`. It finds damaged files. The sums come from the same place
as the packages, so they do not help when somebody else can write to the repository.

For 5.0, run `tools/package.sh` on `bird5` and change to `target/dist`. The build sets
the minimum `libc6` version from the symbols used by the executables. Check the package
on the target host before installing.

    dpkg-deb -f ./bird2-rust_*_"$(dpkg --print-architecture)".deb Depends

## Install

Wait for pending configuration changes to finish. Pause edits to the service, configuration
and included files, and suspend reloads until the switch finishes. Save the old package
and all configuration files. A restart interrupts sessions and clears the daemon's
`configure undo` history.

    sudo apt install ./bird2-rust_*_"$(dpkg --print-architecture)".deb
    sudo bird2-rust status

Installation can succeed even if the switch fails. Compare `chosen` (the programs for
the next start) with `running` (the main service) and look for `startup checks pending`.
Only `bird.service` is restarted. Other instances listed by `status` keep running their
old programs until you restart them.

## Startup checks

Packages built from this branch check both the target and the version needed for rollback.
Add new options such as `import damping` only after the switch.

- The switcher reads the systemd unit. It checks each `bird -p` in `ExecStartPre`, the
  main command and each running instance using these programs. A pre-start command may
  read the default file even if the main command uses `-c`. The check recognizes Debian's
  `prepare-environment` but does not run it. Output directories must already exist.
  Unsupported commands such as shell wrappers prevent the switch.
- Even `bird -p` in `ExecStartPre` can write to the file named by `-D`. Keep it separate
  from the PID file, MRT dumps, fixed-size logs, rotating logs and their backups.
- Keep startup outputs separate from all configuration files and from the main control
  socket of each instance that will keep running. Check any additional sockets yourself.
  Give each instance its own `-s` path. Start one process at a time on that path and
  make sure the daemon can still look it up and access `/proc/self/fd` after `-u` and
  `-g` take effect. Put additional `cli` sockets in a runtime directory reserved for the service.
  The daemon removes them when it accepts a shutdown request. After a crash, confirm
  ownership and check for other users of a socket before removing a leftover entry.
  The switcher compares files on disk. It does not save a copy of the running configuration.
- Before each query the switcher waits for the daemon to confirm restricted access on
  that connection. The distribution's `birdcl` must get replies to `show status` and
  `configure status` showing that the daemon is running and no change is pending.
- After a restart the switcher allows 60 seconds for both replies. It waits up to
  90 seconds for previously established BGP sessions, watches the process for another
  10 seconds and allows another 60 seconds for both replies. A change of main PID
  during these checks fails the switch, even before the first reply. The switcher also
  checks the selected programs, arguments, working directory, user, group, control
  socket and configuration inputs.
- An unreadable `show protocols` reply fails the check. Missing sessions in a valid
  reply produce a warning. The switcher compares protocol names. Check the actual
  neighbors of dynamic sessions separately.

## If a switch is incomplete

Check `sudo bird2-rust status` and `sudo journalctl -u bird.service`. Correct the problem
before retrying `sudo bird2-rust on` for Rust or `sudo bird2-rust off` for the original.

- An inactive service stays stopped. If you see `stopped during a switch`, both
  `on` and `off` refuse to change the selection. Check the version and configuration
  before a manual start. Then repeat the switch command to finish the checks.
  The switcher can restart a service in the `failed` state.
- If the pending version is already running, a normal retry checks it in place.
  Any saved startup arguments and inputs must still match. The input list includes
  inode numbers and change times, so restoring the same contents may still fail.
  If `on` keeps reporting changed inputs, check that the C and Rust versions can use
  the current configuration. Allow for two restarts. Complete `off` and its checks
  before trying `on` again.
- The opposite command can cancel a switch in place only if it reselects the same
  service instance that was running before the first switch. The program and PID
  alone cannot prove this. Older pending records cannot identify the instance.
- If asked to `finish the pending switch`, follow the direction named in the message.
  For example, if `on` stopped during startup checks and `off` then stopped before
  the restart, finish `off` before retrying `on`. Even `--force` cannot bypass this.
- If a restart fails without changing the main PID, the switcher selects the rollback
  version for the next start. If a replacement process fails its checks, the switcher
  verifies the executable and asks systemd to stop the service. If it cannot confirm
  a clean stop, the new selection stays pending. Check the unit and its control sockets.
- After a confirmed stop the switcher attempts to restore the previous selection. It starts that
  version only if the service was running and the startup inputs still pass their
  checks. `bird2-rust` reports failure even if the previous version runs again.
- If rollback to C was interrupted, `sudo bird2-rust off` can restore the selection
  while inactive once the switcher has recorded the stop. The `switching back`
  message precedes that record. If you see `stopped during a switch`, follow the
  first step above. After `off` succeeds and `sudo bird2-rust status` shows
  `chosen: the original`, start `bird.service` and repeat `off` to finish the checks.
  If C is already running, `off` checks it in place.

## Go back

    sudo bird2-rust off         # keep the package; `sudo bird2-rust on` uses it again
    sudo apt remove bird2-rust  # remove it

Both commands switch back to the original C programs from `bird2`. Remove any options they
do not understand first. Before removing the package, stop any other instances still
using Rust.

Without systemd, stop all BIRD processes using these programs before running
`sudo apt remove bird2-rust`. Removal needs access to `/proc` and stops if a service
restart was interrupted. The original `bird -p` must be able to read the configuration
(default `/etc/bird/bird.conf`) before removal can switch back.

With `/etc/init.d/bird` installed, `/etc/bird/envvars` must set `BIRD_RUN_USER` and
`BIRD_RUN_GROUP`. Options in `BIRD_ARGS` can override the user and group.
Use simple assignments and arguments without shell expansions.
If the init script is absent, the check still reads `BIRD_ARGS` when the file exists.
Relative paths start at `/`. Check custom startup commands and permissions yourself.

With `on` or `off`, `--force` skips preflight and the input comparison. It still checks
the programs, restart policy and running service. If a replacement process fails its
checks, there is no automatic rollback.

A forced retry in place preserves any saved startup input list. Checks stay pending
if there is such a list or the package retains a previous Rust version. A switch
forced while stopped saves no list. [Finish the checks](#if-a-switch-is-incomplete)
without `--force`.

## Updates

- Finish any pending `on` or `off` before the next upgrade. Install a newer `bird2-rust`
  in the same way. After `bird2-rust off`, the original stays in use.
- If an old `log fixed` file contains only newlines, keep its size unchanged for the
  first start. [Resize it after the switch](MIGRATION.md#step-by-step).
- If `dpkg` was interrupted, finish installing the package before switching manually.
  The daemon and clients may be from different versions. An older `bird2-rust` command
  can miss the `package installation incomplete` warning.
- Keep the new package intact even if the previous Rust version is still in use. Rollback,
  `off` and removal may need its checker. See the [migration guide](MIGRATION.md#step-by-step)
  for the limits of older versions.
- Updates of `bird2` go on as usual. They change the original programs, which wait as
  `/usr/sbin/bird*.distrib` (`dpkg-divert`), and restart the service.

## After a crash

The package `bird2-rust-dbgsym` of the same version has names of functions and lines for
debuggers: install it, then for example `coredumpctl gdb bird`.

## Make a release

    git tag v5.0.0 && git push origin v5.0.0

The tag has the version in `Cargo.toml`, which `bird --version` says. BIRD Rust 2.20 is released from the branch `main`,
where the tags have the version of the original and a number of ours, such as `v2.20.1-3`. CI runs all checks, builds the packages, installs them over `bird2` on a computer of
GitHub (`tests/package.sh`) and publishes them only if everything has passed.
