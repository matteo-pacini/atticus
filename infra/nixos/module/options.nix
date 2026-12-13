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

    certIssuer = lib.mkOption {
      type = lib.types.str;
      default = ''
        acme https://acme-v02.api.letsencrypt.org/directory {
          disable_http_challenge
        }'';
      internal = true;
      description = "Caddy's certificate issuer: Let's Encrypt only, by TLS-ALPN-01, matching the CAA record in infra/main.tf. Tests replace it with Caddy's internal CA.";
    };

    backupsBucket = lib.mkOption {
      type = lib.types.str;
      default = "atticus-backups";
      description = "R2 bucket of the encrypted database backups.";
    };
  };
}
