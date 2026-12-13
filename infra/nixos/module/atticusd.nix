# atticusd with SQLite on the VM and the NARs in R2.
{ config, pkgs, ... }:

let
  cfg = config.services.atticusCache;
  secretFile = import ./secret-file.nix pkgs;
in
{
  imports = [ ./options.nix ];

  # ATTICUS_SERVER_TOKEN_ALGORITHM, ATTICUS_SERVER_TOKEN_SECRET_BASE64, and
  # AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY for the cache bucket.
  age.secrets.atticusd-env.file = secretFile "atticusd.env.age";
  # The cache key-encryption key: base64 of 32 random bytes.
  age.secrets.cache-kek.file = secretFile "cache-kek.age";

  services.atticusd = {
    enable = true;
    environmentFile = config.age.secrets.atticusd-env.path;

    settings = {
      # Loopback only: Caddy (caddy.nix) is the only client.
      listen = "127.0.0.1:8080";
      allowed-hosts = [ cfg.domain ];
      api-endpoint = "https://${cfg.domain}/";

      jwt = { };

      storage = {
        type = "s3";
        region = "auto";
        bucket = cfg.cacheBucket;
        endpoint = "https://${cfg.cloudflareAccountId}.r2.cloudflarestorage.com";
      };

      # 0: every NAR is one object, so a download is a 307 to a presigned R2
      # URL and the bytes never pass through the VM.
      chunking = {
        nar-size-threshold = 0;
        min-size = 16 * 1024;
        avg-size = 64 * 1024;
        max-size = 256 * 1024;
      };

      garbage-collection.default-retention-period = "6 months";

      cache-key-encryption.require-encrypted = true;
    };
  };

  systemd.services.atticd = {
    environment = {
      # Send and check the SDK's optional CRC checksums only where S3
      # requires them: R2 rejected them until 2025-02.
      AWS_REQUEST_CHECKSUM_CALCULATION = "when_required";
      AWS_RESPONSE_CHECKSUM_VALIDATION = "when_required";
    };
    # A credential, not a file path: the service's dynamic user can't read
    # the root-owned secret, and systemd reads it as root.
    serviceConfig.LoadCredential = [ "atticus-cache-kek:${config.age.secrets.cache-kek.path}" ];
  };
}
