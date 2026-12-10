{ makeCranePkgs, ... }:
{
  flake.overlays = {
    default = final: prev: let
      cranePkgs = makeCranePkgs final;
    in {
      atticus = cranePkgs.attic;
      atticus-client = cranePkgs.attic-client;
      atticus-server = cranePkgs.attic-server;

      # Also overrides nixpkgs' attic-client and attic-server.
      inherit (cranePkgs)
        attic
        attic-client
        attic-server
        ;
    };
  };
}
