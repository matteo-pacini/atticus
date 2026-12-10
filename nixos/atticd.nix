# Deprecated entry point; import ./atticusd.nix instead.
{
  imports = [ ./atticusd.nix ];

  warnings = [
    "Importing nixos/atticd.nix is deprecated and will be removed in a future version; import nixos/atticusd.nix instead."
  ];
}
