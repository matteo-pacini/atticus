{ config, ... }:
let
  # The keys let NixOS deduplicate these modules when both are imported,
  # so the overlay is applied once.
  atticusd = {
    key = "atticus#nixosModules.atticusd";

    imports = [
      ../nixos/atticusd.nix
    ];

    services.atticusd.useFlakeCompatOverlay = false;

    nixpkgs.overlays = [
      config.flake.overlays.default
    ];
  };
in
{
  flake.nixosModules = {
    inherit atticusd;

    atticd = {
      key = "atticus#nixosModules.atticd";

      imports = [
        atticusd
      ];

      warnings = [
        "nixosModules.atticd is deprecated and will be removed in a future version; use nixosModules.atticusd (services.atticusd) instead."
      ];
    };
  };
}
