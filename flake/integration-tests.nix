{ lib, system, nixpkgs, nixpkgs-stable, self }:

let
  vmPkgs = import nixpkgs {
    inherit system;
    overlays = [ self.overlays.default ];
  };
  vmPkgsStable = import nixpkgs-stable {
    inherit system;
    overlays = [ self.overlays.default ];
  };

  makeIntegrationTests = pkgs: import ../integration-tests {
    inherit pkgs;
    flake = self;
  };

  tests = makeIntegrationTests vmPkgs;
  stableTests = lib.mapAttrs' (name: lib.nameValuePair "stable-${name}") (makeIntegrationTests vmPkgsStable);
in
tests // stableTests
