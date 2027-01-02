# Taking the place of the package bird2

On Debian and Ubuntu, the package `bird2-rust` takes the place of the programs of the
installed package `bird2` and of nothing else: the service `bird`, its user, `/etc/bird` and
all scripts which use `birdc` stay as they are. It works with the packages of Debian, of
Ubuntu and of the developers of BIRD (`pkg.labs.nic.cz`). Needed are Debian 12,
Ubuntu 22.04 or newer (glibc 2.35), on amd64 or arm64 (ARM with 64 bits).

## Get the package

From the [releases](https://github.com/MoeDove-LLC/BIRD2-Rust/releases), here with the
[command of GitHub](https://cli.github.com), which can log in to a private repository:

    gh release download -R MoeDove-LLC/BIRD2-Rust -p "bird2-rust_*_$(dpkg --print-architecture).deb" -p SHA256SUMS
    sha256sum --check --ignore-missing SHA256SUMS

The second command has to say `OK`. It finds damaged files. The sums come from the same place
as the packages, so they do not help when somebody else can write to the repository.

Or build it with `tools/package.sh`; the packages are in `target/dist` then. They may need a
C library as new as that of the computer on which they were built; `apt` refuses them otherwise.

## Install

    sudo apt install ./bird2-rust_*_"$(dpkg --print-architecture)".deb

- The new program has to accept the configuration first. If it does not, nothing is changed
  and the running daemon goes on. Repair the configuration, then run `sudo bird2-rust on`.
- The service is restarted, so sessions go down once, as with every restart of BIRD.
- When the new daemon does not start, does not answer, or stops while BGP sessions come back
  (up to 90 seconds) and in the 10 seconds after that, the version before is started again.
- New options, such as `import damping`, are for later: the switch is refused when the
  original does not accept the configuration, as there would be no way back.

Say `sudo bird2-rust status` to see which version is chosen and which is running. Daemons which are
not started by `bird.service` use the same programs. Their configurations are checked too, but
they are not restarted; `status` lists them.

## Go back

    sudo bird2-rust off         # keep the package; `sudo bird2-rust on` uses it again
    sudo apt remove bird2-rust  # remove it

Nothing is changed when the original does not accept the configuration. Remove options which
only this version has before. `sudo bird2-rust off --force` skips all checks.

## Updates

- Install a newer `bird2-rust` in the same way. If it does not work, the one before stays in
  use. After `bird2-rust off`, the original stays in use.
- One switch runs at a time. Another one, and the installation of a newer `bird2-rust`, wait for
  its end. When an installation was interrupted, the new programs are not used before it is repeated.
- Updates of `bird2` go on as usual. They change the original programs, which wait as
  `/usr/sbin/bird*.distrib` (`dpkg-divert`), and restart the service.

## After a crash

The package `bird2-rust-dbgsym` of the same version has names of functions and lines for
debuggers: install it, then for example `coredumpctl gdb bird`.

## Make a release

    git tag v5.0.0 && git push origin v5.0.0

The tag has the version in `Cargo.toml`, which `bird --version` says. BIRD Rust 2.20 is released from the branch `main`,
where the tags have the version of the original and a number of ours, such as `v2.20.1-3`. CI runs all checks, builds the
packages for amd64 and arm64, each on a computer of GitHub with this architecture, installs them over `bird2` there
(`tests/package.sh`) and publishes them only if everything has passed, except the job for the Nix package.
