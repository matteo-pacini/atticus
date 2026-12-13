{
  lib,
  pkgs,
  config,
  ...
}:

let
  inherit (lib) types;

  cfg = config.services.atticusd;

  # unused when the entrypoint is flake
  flake = import ../flake-compat.nix;
  overlay = flake.defaultNix.overlays.default;

  format = pkgs.formats.toml { };

  checkedConfigFile =
    pkgs.runCommand "checked-atticus-server.toml"
      {
        configFile = cfg.configFile;
      }
      ''
        cat $configFile

        # PostgreSQL, not SQLite: a configFile that takes its URL from the environment may set
        # database.max-connections above 1, which only SQLite rejects.
        export ATTICUS_SERVER_DATABASE_URL="postgresql://check-config"
        ${lib.getExe cfg.package} --mode check-config -f $configFile
        cat <$configFile >$out
      '';

  atticadmShim = pkgs.writeShellScript "atticusadm" ''
    if [ -n "$ATTICUSADM_PWD" ]; then
      cd "$ATTICUSADM_PWD"
      if [ "$?" != "0" ]; then
        >&2 echo "Warning: Failed to change directory to $ATTICUSADM_PWD"
      fi
    fi

    exec ${cfg.package}/bin/atticusadm -f ${checkedConfigFile} "$@"
  '';

  atticadmWrapper = pkgs.writeShellScriptBin "atticusd-atticusadm" ''
    exec systemd-run \
      --quiet \
      --pipe \
      --pty \
      --wait \
      --collect \
      --service-type=exec \
      ${lib.concatMapStringsSep " " (p: lib.escapeShellArg "--property=${p}") cfg.adminUnitProperties} \
      --setenv=ATTICUSADM_PWD="$(pwd)" \
      --working-directory / \
      -- \
      ${atticadmShim} "$@"
  '';

  deprecatedAtticadmWrapper = pkgs.writeShellScriptBin "atticd-atticadm" ''
    >&2 echo "warning: atticd-atticadm is deprecated and will be removed in a future version; use atticusd-atticusadm instead"
    exec ${atticadmWrapper}/bin/atticusd-atticusadm "$@"
  '';

  # Names the server looks up in $CREDENTIALS_DIRECTORY: CREDENTIAL_CURRENT and
  # CREDENTIAL_PREVIOUS_PREFIX in server/src/cache_keyring/load.rs.
  cacheKekCredentials =
    lib.optional (cfg.cacheKekFile != null) "atticus-cache-kek:${cfg.cacheKekFile}"
    ++ lib.imap0 (i: path: "atticus-cache-kek-previous-${toString i}:${path}") cfg.previousCacheKekFiles;

  # Must match StateDirectory.
  inStateDirectory = path: path == "/var/lib/atticd" || lib.hasPrefix "/var/lib/atticd/" path;

  # Unit settings shared by atticd.service and the atticusd-atticusadm transient
  # unit, so that atticusadm can reach the same state as the server.
  sharedServiceConfig = {
    # Persisted state: must match the /var/lib/atticd defaults below.
    StateDirectory = "atticd";
    DynamicUser = true;
    User = cfg.user;
    Group = cfg.group;
    # DynamicUser implies ProtectSystem=strict.
    ReadWritePaths =
      let
        storagePath = cfg.settings.storage.path;
        url = cfg.settings.database.url or "";
        sqlitePath = lib.head (
          lib.splitString "?" (lib.removePrefix "sqlite:" (lib.removePrefix "sqlite://" url))
        );
      in
      lib.unique (
        lib.optionals (cfg.settings.storage.type or "" == "local" && !inStateDirectory storagePath) [
          storagePath
        ]
        # The whole directory, because WAL mode creates -wal and -shm files next to the database.
        ++ lib.optionals (
          lib.hasPrefix "sqlite:" url && lib.hasPrefix "/" sqlitePath && !inStateDirectory sqlitePath
        ) [ (dirOf sqlitePath) ]
      );
  }
  // lib.optionalAttrs (cfg.environmentFile != null) {
    # toString, not the path itself: nixpkgs renders a path value in a unit by
    # interpolating it, which copies the secret file into the Nix store.
    EnvironmentFile = toString cfg.environmentFile;
  }
  // lib.optionalAttrs (cacheKekCredentials != [ ]) {
    LoadCredential = cacheKekCredentials;
  };

  unitProperties = lib.concatLists (
    lib.mapAttrsToList (
      name: value:
      map (v: "${name}=${if lib.isBool v then lib.boolToString v else toString v}") (lib.toList value)
    ) sharedServiceConfig
  );

  aliasedOptions = [
    "enable"
    "package"
    "environmentFile"
    "user"
    "group"
    "settings"
    "configFile"
    "mode"
    "useFlakeCompatOverlay"
  ];

  # A verify-only server needs no secret: its public key can be in settings.
  hasPublicKeyInSettings =
    let
      signing = cfg.settings.jwt.signing or { };
    in
    signing ? "token-pubkey-base64" || signing ? "token-rs256-pubkey-base64";

  hasLocalPostgresDB =
    let
      url = cfg.settings.database.url or "";
      # atticusd accepts both schemes.
      hasPostgresScheme = lib.hasPrefix "postgresql://" url || lib.hasPrefix "postgres://" url;
      queryParams = lib.splitString "&" (lib.last (lib.splitString "?" url));
      hasQueryHost = lib.any (
        param: lib.hasPrefix "host=" param || lib.hasPrefix "hostaddr=" param
      ) queryParams;
      # With no host in the authority, the query or PGHOST, the connection is local: a local
      # socket, else localhost.
      isHostless =
        lib.hasPrefix "/" (lib.removePrefix "postgres://" (lib.removePrefix "postgresql://" url))
        && !hasQueryHost;
      localStrings = [
        "localhost"
        "127.0.0.1"
        "[::1]"
        "/run/postgresql"
      ];
      hasLocalStrings = lib.any (lib.flip lib.hasInfix url) localStrings;
    in
    config.services.postgresql.enable && hasPostgresScheme && (isHostless || hasLocalStrings);
in
{
  imports =
    map (
      option: lib.mkRenamedOptionModule [ "services" "atticd" option ] [ "services" "atticusd" option ]
    ) aliasedOptions
    ++ [
      (lib.mkRenamedOptionModule [ "services" "atticd" "credentialsFile" ] [ "services" "atticusd" "environmentFile" ])
    ];

  # nixpkgs ships its own services.atticd module, whose option paths clash with the aliases above.
  disabledModules = [
    "services/networking/atticd.nix"
    "services/networking/atticusd.nix"
  ];

  options = {
    services.atticusd = {
      enable = lib.mkEnableOption "atticusd, the Nix binary cache server";

      package = lib.mkPackageOption pkgs "atticus-server" { };

      environmentFile = lib.mkOption {
        description = ''
          Path to an EnvironmentFile containing the JWT signing key, as
          `ATTICUS_SERVER_TOKEN_ALGORITHM` (`hs256`, `ml-dsa-44`, or the deprecated
          `rs256`) plus `ATTICUS_SERVER_TOKEN_SECRET_BASE64`, the base64-encoded
          key, or, for a server that only verifies tokens (`ml-dsa-44` or
          `rs256`), `ATTICUS_SERVER_TOKEN_PUBKEY_BASE64`, the base64-encoded
          public key. Each can instead be set in `settings.jwt.signing`, as
          `token-algorithm`, `token-secret-base64` and `token-pubkey-base64`,
          where a value takes precedence. A public key is no secret, so a
          verify-only server with its public key in settings needs no
          environmentFile for it.

          `atticusadm generate-jwt-key --algorithm <hs256|ml-dsa-44> --secret-file <path>`
          writes such a file, with mode 0600, and prints the public key of an
          `ml-dsa-44` key. Without atticusadm, `openssl rand -base64 32` makes
          a secret for either: any 32 random bytes are an HS256 secret or an
          ML-DSA-44 seed.

          The older variables still work, but not together with the ones above:

          - ATTICUS_SERVER_TOKEN_HS256_SECRET_BASE64 (recommended): The base64-encoded
            HS256 JWT secret, at least 32 random bytes.
          - ATTICUS_SERVER_TOKEN_RS256_SECRET_BASE64 (deprecated): The base64-encoded RSA
            PEM of the RS256 JWT secret. RS256 prints a warning at startup and will be
            refused in a future version; switch to `ml-dsa-44` or `hs256`.

          To keep accepting the tokens of an older HS256 secret after switching keys,
          set `ATTICUS_SERVER_TOKEN_ALSO_VERIFY_BASE64` to the base64 of
          `[[also-verify]]` tables, each with `token-algorithm = "hs256"` and
          `token-secret-base64`. They are added to `settings.jwt.also-verify`, which
          is the place for public keys (`rs256`, `ml-dsa-44`); at most 4 in all.

          With S3 storage, also put the S3 keys here, as `AWS_ACCESS_KEY_ID`
          and `AWS_SECRET_ACCESS_KEY`, rather than in
          `settings.storage.credentials`, which lands in the Nix store.

          Use a quoted absolute path, such as `"/run/secrets/atticusd.env"`.
          A Nix path literal is deprecated: inside a flake, it points into the
          flake's copy in the world-readable Nix store.
        '';
        type = types.nullOr types.path;
        default = null;
      };

      cacheKekFile = lib.mkOption {
        description = ''
          Path to the file holding the current cache key encryption key
          (KEK): 32 random bytes, base64-encoded, for example from
          `openssl rand -base64 32`. atticusd encrypts the signing keys
          of caches with it and decrypts them with it.

          The file is passed to atticusd and to `atticusd-atticusadm` as
          the systemd credential `atticus-cache-kek`, so it can be owned
          by root with mode 0400, such as a secret from agenix or
          sops-nix. It must not be in the Nix store.
        '';
        type = types.nullOr (types.pathWith { inStore = false; absolute = true; });
        default = null;
        example = "/run/agenix/atticus-cache-kek";
      };

      previousCacheKekFiles = lib.mkOption {
        description = ''
          Paths to files holding previous cache key encryption keys,
          used only to decrypt. Keep a key here while stored signing
          keys are still encrypted with it: during a key rotation, and
          to turn encryption on or off.

          Each file is passed as the systemd credential
          `atticus-cache-kek-previous-<index>`.
        '';
        type = types.listOf (types.pathWith { inStore = false; absolute = true; });
        default = [ ];
        example = [ "/run/agenix/atticus-cache-kek-2026" ];
      };

      allowPlaintextKeys = lib.mkOption {
        description = ''
          Whether to keep the signing keys of caches unencrypted without
          a warning. Sets `cache-key-encryption.allow-plaintext` in
          `settings`, so it has no effect with `configFile`.

          Without a cache key encryption key, atticusd stores signing keys
          unencrypted and warns that a future version will refuse them.
        '';
        type = types.bool;
        default = false;
      };

      user = lib.mkOption {
        description = ''
          The user under which atticus runs.
        '';
        type = types.str;
        # Persisted state: owns the existing data and is the PostgreSQL peer-auth role.
        default = "atticd";
      };

      group = lib.mkOption {
        description = ''
          The group under which atticus runs.
        '';
        type = types.str;
        # Persisted state: owns the existing data.
        default = "atticd";
      };

      settings = lib.mkOption {
        description = ''
          Structured configurations of atticusd.
        '';
        type = format.type;
        default = { }; # setting defaults here does not compose well
      };

      configFile = lib.mkOption {
        description = ''
          Path to an existing atticusd configuration file.

          By default, it's generated from `services.atticusd.settings`.
        '';
        type = types.path;
        default = format.generate "server.toml" cfg.settings;
        defaultText = "generated from `services.atticusd.settings`";
      };

      mode = lib.mkOption {
        description = ''
          Mode in which to run the server.

          'monolithic' runs all components, and is suitable for single-node deployments.

          'api-server' runs only the API server, and is suitable for clustering.

          'garbage-collector' only runs the garbage collector periodically.

          A simple NixOS-based Atticus deployment will typically have one 'monolithic' and any number of 'api-server' nodes.

          There are several other supported modes that perform one-off operations, but these are the only ones that make sense to run via the NixOS module.
        '';
        type = lib.types.enum [
          "monolithic"
          "api-server"
          "garbage-collector"
        ];
        default = "monolithic";
      };

      adminUnitProperties = lib.mkOption {
        description = ''
          The properties, in `systemd-run --property` syntax, of the transient
          unit in which `atticusd-atticusadm` runs atticusadm. `atticd.service`
          has the same settings.
        '';
        type = types.listOf types.str;
        internal = true;
        readOnly = true;
      };

      # Internal flags
      useFlakeCompatOverlay = lib.mkOption {
        description = ''
          Whether to insert the overlay with flake-compat.
        '';
        type = types.bool;
        internal = true;
        default = true;
      };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = cfg.environmentFile != null || hasPublicKeyInSettings;
        message = ''
          <option>services.atticusd.environmentFile</option> is not set.

          Run `openssl rand -base64 32` and create a file with the following contents:

          ATTICUS_SERVER_TOKEN_ALGORITHM=hs256
          ATTICUS_SERVER_TOKEN_SECRET_BASE64="output from command"

          Then, set `services.atticusd.environmentFile` to the quoted absolute path of the file.

          A server that only verifies tokens needs no secret: set
          `services.atticusd.settings.jwt.signing.token-algorithm` to "ml-dsa-44" and
          `token-pubkey-base64` to the base64 of its public key instead.
        '';
      }
      {
        # The prefix check is for strings only: a path literal into a flake's own store copy is
        # deprecated, and only warns.
        assertion =
          !(
            lib.isStorePath cfg.environmentFile
            || (lib.isString cfg.environmentFile && lib.hasPrefix "${builtins.storeDir}/" cfg.environmentFile)
          );
        message = ''
          <option>services.atticusd.environmentFile</option> points to a path in the Nix store. The Nix store is globally readable.

          You should use a quoted absolute path to prevent leaking secrets in the Nix store.
        '';
      }
    ];

    warnings =
      lib.optional (builtins.isPath cfg.environmentFile) "services.atticusd.environmentFile is a Nix path literal; this will be rejected in a future release. Use a quoted absolute path string instead. Inside a flake, a path literal points into the flake's copy in the world-readable Nix store."
      ++ lib.optional (cfg.settings.storage ? credentials) "services.atticusd.settings.storage.credentials is set; this will be rejected in a future release. Secrets in settings land in the world-readable Nix store. Remove it and set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY in services.atticusd.environmentFile instead, or let the AWS SDK's default credential chain find them (for example an instance role)."
      ++ (
        let
          encryption = cfg.settings.cache-key-encryption or { };
        in
        lib.optional
          (
            cfg.cacheKekFile == null
            && !cfg.allowPlaintextKeys
            && !(encryption ? kek-file || encryption ? kek-base64)
          )
          ''
            services.atticusd: the signing keys of caches are stored unencrypted in the database, and a future version of atticusd will refuse them.
            To encrypt them, set services.atticusd.cacheKekFile to a file with a key from `openssl rand -base64 32`, then run `atticusd-atticusadm cache-keys encrypt`.
            To keep them unencrypted and silence this warning, set services.atticusd.allowPlaintextKeys = true.
          ''
      );

    services.atticusd.adminUnitProperties = unitProperties;

    services.atticusd.settings = {
      # Persisted state: changing these default paths orphans existing data
      # and starts the server on an empty database.
      database.url = lib.mkDefault "sqlite:///var/lib/atticd/server.db?mode=rwc";

      cache-key-encryption = lib.mkIf cfg.allowPlaintextKeys {
        allow-plaintext = true;
      };

      # "storage" is internally tagged
      # if the user sets something the whole thing must be replaced
      storage = lib.mkDefault {
        type = "local";
        path = "/var/lib/atticd/storage";
      };
    };

    # Persisted state: unit name referenced by existing deployments and tooling.
    systemd.services.atticd = {
      wantedBy = [ "multi-user.target" ];
      # postgresql.target, not postgresql.service: only the target waits for
      # postgresql-setup.service, which creates ensureUsers and ensureDatabases.
      after = [ "network-online.target" ] ++ lib.optionals hasLocalPostgresDB [ "postgresql.target" ];
      requires = lib.optionals hasLocalPostgresDB [ "postgresql.target" ];
      wants = [ "network-online.target" ];

      serviceConfig = sharedServiceConfig // {
        ExecStart = "${lib.getExe cfg.package} -f ${checkedConfigFile} --mode ${cfg.mode}";
        Restart = "on-failure";
        RestartSec = 10;

        CapabilityBoundingSet = [ "" ];
        DeviceAllow = "";
        DevicePolicy = "closed";
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        NoNewPrivileges = true;
        PrivateDevices = true;
        PrivateTmp = true;
        PrivateUsers = true;
        ProcSubset = "pid";
        ProtectClock = true;
        ProtectControlGroups = true;
        ProtectHome = true;
        ProtectHostname = true;
        ProtectKernelLogs = true;
        ProtectKernelModules = true;
        ProtectKernelTunables = true;
        ProtectProc = "invisible";
        ProtectSystem = "strict";
        RemoveIPC = true;
        RestrictAddressFamilies = [
          "AF_INET"
          "AF_INET6"
          "AF_UNIX"
        ];
        RestrictNamespaces = true;
        RestrictRealtime = true;
        RestrictSUIDSGID = true;
        SystemCallArchitectures = "native";
        SystemCallFilter = [
          "@system-service"
          "~@resources"
          "~@privileged"
        ];
        UMask = "0077";
      };
    };

    environment.systemPackages = [
      atticadmWrapper
      deprecatedAtticadmWrapper
    ];

    nixpkgs.overlays = lib.mkIf cfg.useFlakeCompatOverlay [
      overlay
    ];
  };
}
