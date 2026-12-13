# The public cache, independent of where it runs: atticusd on R2, Caddy with
# post-quantum TLS and rate limits, nightly encrypted backups, and the agenix
# secrets they use. A host imports it with this flake's atticusd and agenix
# modules, sets services.atticusCache, and installs its age identity at
# /etc/agenix/host-pq.key before the first boot.
{
  imports = [
    ./options.nix
    ./atticusd.nix
    ./caddy.nix
    ./backup.nix
    ./agenix.nix
  ];
}
