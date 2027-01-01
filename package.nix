{
  lib,
  rustPlatform,
  iproute2,
  util-linux,
  revision ? null,
}:

let
  base = (lib.importTOML ./Cargo.toml).workspace.package.version;
in
rustPlatform.buildRustPackage (finalAttrs: {
  pname = "bird2-rust";
  version = base + lib.optionalString (revision != null) "+g${revision}";

  src = ./.;
  cargoLock.lockFile = ./Cargo.lock;

  # Not the whole workspace, or the programs would have the movable clock of tests.
  cargoBuildFlags = [
    "--package=bird"
    "--package=bird-client"
  ];
  cargoTestFlags = finalAttrs.cargoBuildFlags;
  checkType = "debug";
  nativeCheckInputs = [
    iproute2
    util-linux
  ];

  env = {
    BIRD_VERSION = finalAttrs.version;
    BIRD_CONFIG_FILE = "/etc/bird/bird.conf";
    BIRD_CONTROL_SOCKET = "/run/bird/bird.ctl";
  };

  meta = {
    description = "BIRD Internet Routing Daemon, rewritten in Rust";
    homepage = "https://github.com/MoeDove-LLC/BIRD2-Rust";
    license = lib.licenses.gpl2Plus;
    platforms = lib.platforms.linux;
    mainProgram = "bird";
  };
})
