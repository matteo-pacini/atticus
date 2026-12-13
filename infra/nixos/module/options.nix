# Options of the public cache's host-independent module (default.nix).
{ lib, ... }:

{
  options.services.atticusCache = {
    domain = lib.mkOption {
      type = lib.types.str;
      description = "Public host name of the cache. Caddy gets its certificate for it from Let's Encrypt.";
    };

    cloudflareAccountId = lib.mkOption {
      type = lib.types.str;
      description = "Cloudflare account ID that owns the R2 buckets.";
    };

    cacheBucket = lib.mkOption {
      type = lib.types.str;
      default = "atticus-cache";
      description = "R2 bucket of the NARs.";
    };

    backupsBucket = lib.mkOption {
      type = lib.types.str;
      default = "atticus-backups";
      description = "R2 bucket of the encrypted database backups.";
    };
  };
}
