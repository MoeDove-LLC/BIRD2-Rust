{
  description = "BIRD Internet Routing Daemon, rewritten in Rust";

  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

  outputs =
    { self, nixpkgs }:
    let
      systems = [
        "x86_64-linux"
        "aarch64-linux"
      ];
      package =
        pkgs:
        pkgs.callPackage ./package.nix {
          revision = self.shortRev or self.dirtyShortRev or null;
        };
    in
    {
      packages = nixpkgs.lib.genAttrs systems (system: rec {
        bird2-rust = package nixpkgs.legacyPackages.${system};
        default = bird2-rust;
      });

      overlays.default = final: _prev: { bird2-rust = package final; };
    };
}
