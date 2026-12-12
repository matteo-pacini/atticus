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

        export ATTICUS_SERVER_TOKEN_HS256_SECRET_BASE64="YXR0aWN1cy1jaGVjay1jb25maWctZHVtbXkta2V5ISE="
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
      --property=Environment=ATTICUSADM_PWD=$(pwd) \
      --working-directory / \
      -- \
      ${atticadmShim} "$@"
  '';

  deprecatedAtticadmWrapper = pkgs.writeShellScriptBin "atticd-atticadm" ''
    >&2 echo "warning: atticd-atticadm is deprecated and will be removed in a future version; use atticusd-atticusadm instead"
    exec ${atticadmWrapper}/bin/atticusd-atticusadm "$@"
  '';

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

  hasLocalPostgresDB =
    let
      url = cfg.settings.database.url or "";
      localStrings = [
        "localhost"
        "127.0.0.1"
        "/run/postgresql"
      ];
      hasLocalStrings = lib.any (lib.flip lib.hasInfix url) localStrings;
    in
    config.services.postgresql.enable && lib.hasPrefix "postgresql://" url && hasLocalStrings;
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
          Path to an EnvironmentFile containing the JWT signing key, as one of
          these environment variables:

          - ATTICUS_SERVER_TOKEN_HS256_SECRET_BASE64 (recommended): The base64-encoded
            HS256 JWT secret, at least 32 random bytes. Generate it with
            `openssl rand -base64 32`.
          - ATTICUS_SERVER_TOKEN_RS256_SECRET_BASE64: The base64-encoded RSA PEM PKCS1 of the
            RS256 JWT secret. Generate it with `openssl genrsa -traditional 4096 | base64 -w0`.
            Use RS256 only if a separate party must verify tokens without being able to
            mint them.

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
        assertion = cfg.environmentFile != null;
        message = ''
          <option>services.atticusd.environmentFile</option> is not set.

          Run `openssl rand -base64 32` and create a file with the following contents:

          ATTICUS_SERVER_TOKEN_HS256_SECRET_BASE64="output from command"

          To use RS256 instead, which only makes sense if a separate party must verify
          tokens without being able to mint them, run
          `openssl genrsa -traditional 4096 | base64 -w0` and set
          ATTICUS_SERVER_TOKEN_RS256_SECRET_BASE64 instead.

          Then, set `services.atticusd.environmentFile` to the quoted absolute path of the file.
        '';
      }
      {
        assertion = !lib.isStorePath cfg.environmentFile;
        message = ''
          <option>services.atticusd.environmentFile</option> points to a path in the Nix store. The Nix store is globally readable.

          You should use a quoted absolute path to prevent leaking secrets in the Nix store.
        '';
      }
    ];

    warnings =
      lib.optional (builtins.isPath cfg.environmentFile) "services.atticusd.environmentFile is a Nix path literal; this will be rejected in a future release. Use a quoted absolute path string instead. Inside a flake, a path literal points into the flake's copy in the world-readable Nix store."
      ++ lib.optional (cfg.settings.storage ? credentials) "services.atticusd.settings.storage.credentials is set; this will be rejected in a future release. Secrets in settings land in the world-readable Nix store. Remove it and set AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY in services.atticusd.environmentFile instead, or let the AWS SDK's default credential chain find them (for example an instance role).";

    services.atticusd.adminUnitProperties = unitProperties;

    services.atticusd.settings = {
      # Persisted state: changing these default paths orphans existing data
      # and starts the server on an empty database.
      database.url = lib.mkDefault "sqlite:///var/lib/atticd/server.db?mode=rwc";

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
