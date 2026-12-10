{ lib, pkgs, cranePkgs }:

let
  versions = {
    default = pkgs.nix;
    "2.34" = pkgs.nixVersions.nix_2_34;
  };
in
{
  manifestFile = let
    manifest = lib.mapAttrs (_: nix: {
      inherit nix;
      shellHook = ''
        export NIX_LDFLAGS="-L${nix}/lib $NIX_LDFLAGS"
        export PKG_CONFIG_PATH="${lib.getDev nix}/lib/pkgconfig:$PKG_CONFIG_PATH"
        export PATH="${lib.getBin nix}/bin:$PATH"
      '';
    }) versions;
  in pkgs.writeText "nix-versions.json" (builtins.toJSON manifest);

  internalMatrix = lib.mapAttrs (_: nix: let
    cranePkgs' = cranePkgs.override { inherit nix; };
  in {
    inherit (cranePkgs') attic-tests cargoArtifacts;
  }) versions;
}
