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
  # Only Garage's S3 variants run on nixpkgs-stable as well.
  stableTests = lib.mapAttrs' (name: lib.nameValuePair "stable-${name}")
    (lib.filterAttrs (name: _: !lib.hasSuffix "-versitygw" name) (makeIntegrationTests vmPkgsStable));
in
tests // stableTests
