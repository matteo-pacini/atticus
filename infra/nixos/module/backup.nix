# Nightly backup of atticusd's SQLite database to R2. The copy is encrypted
# on the host to the operator machines' post-quantum age recipients, so the host
# holds no key that decrypts a backup.
{ config, lib, pkgs, ... }:

let
  cfg = config.services.atticusCache;
  secretFile = import ./secret-file.nix pkgs;

  recipients = pkgs.writeText "backup-recipients" (
    lib.concatLines (lib.attrValues (import ../../recipients.nix).pcs)
  );
in
{
  imports = [ ./options.nix ];

  # AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY for the backups bucket.
  age.secrets.backup-r2-env.file = secretFile "backup-r2.env.age";

  systemd.services.atticusd-backup = {
    description = "Encrypted backup of the atticusd database to R2";
    path = [
      pkgs.sqlite
      pkgs.zstd
      pkgs.age
      pkgs.rclone
    ];

    environment = {
      BACKUP_RECIPIENTS = "${recipients}";
      AGE_PQC_REQUIRED = "YES";
      # An rclone remote named "r2", configured entirely from the
      # environment. env_auth: the keys come from AWS_* in EnvironmentFile.
      # no_check_bucket: the bucket-scoped token can't list or create buckets.
      RCLONE_CONFIG_R2_TYPE = "s3";
      RCLONE_CONFIG_R2_PROVIDER = "Cloudflare";
      RCLONE_CONFIG_R2_ENV_AUTH = "true";
      RCLONE_CONFIG_R2_ENDPOINT = "https://${cfg.cloudflareAccountId}.r2.cloudflarestorage.com";
      RCLONE_CONFIG_R2_NO_CHECK_BUCKET = "true";
      BACKUP_DESTINATION = "r2:${cfg.backupsBucket}/atticusd";
    };

    script = ''
      set -euo pipefail
      stamp=$(date -u +%Y%m%dT%H%M%SZ)
      copy="$CACHE_DIRECTORY/server.db"
      out="$CACHE_DIRECTORY/server-$stamp.db.zst.age"
      trap 'rm -f -- "$copy" "$out"' EXIT

      # .backup takes a consistent copy while atticusd keeps writing.
      sqlite3 /var/lib/atticd/server.db ".backup '$copy'"
      test "$(sqlite3 "$copy" 'PRAGMA integrity_check')" = ok

      zstd -q -c "$copy" | age -R "$BACKUP_RECIPIENTS" -o "$out"
      rclone --config /dev/null copyto "$out" "$BACKUP_DESTINATION/$(basename "$out")"
      echo "uploaded $(basename "$out")"
    '';

    serviceConfig = {
      Type = "oneshot";
      # The same dynamic user and state directory as atticd.service, so the
      # database is readable without root.
      DynamicUser = true;
      User = config.services.atticusd.user;
      Group = config.services.atticusd.group;
      StateDirectory = "atticd";
      CacheDirectory = "atticusd-backup";
      # toString: a path value would be copied into the Nix store.
      EnvironmentFile = toString config.age.secrets.backup-r2-env.path;

      CapabilityBoundingSet = [ "" ];
      LockPersonality = true;
      MemoryDenyWriteExecute = true;
      NoNewPrivileges = true;
      PrivateDevices = true;
      PrivateTmp = true;
      ProtectClock = true;
      ProtectControlGroups = true;
      ProtectHome = true;
      ProtectHostname = true;
      ProtectKernelLogs = true;
      ProtectKernelModules = true;
      ProtectKernelTunables = true;
      ProtectProc = "invisible";
      ProtectSystem = "strict";
      RestrictAddressFamilies = [
        "AF_INET"
        "AF_INET6"
        "AF_UNIX"
      ];
      RestrictNamespaces = true;
      RestrictRealtime = true;
      SystemCallArchitectures = "native";
      SystemCallFilter = [ "@system-service" ];
      UMask = "0077";
    };
  };

  systemd.timers.atticusd-backup = {
    wantedBy = [ "timers.target" ];
    timerConfig = {
      OnCalendar = "*-*-* 03:00:00";
      RandomizedDelaySec = "1h";
      Persistent = true;
    };
  };
}
