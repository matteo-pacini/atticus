{
  lib,
  pkgs,
  config,
  options,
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

  atticadmWrapper = pkgs.writeShellScriptBin "atticusd-atticusadm" (
    lib.optionalString cfg.confinement.enable ''
      cwd=$(pwd -P)
      properties=()
      # The unit sees only what it binds: show it the caller's working directory, read-only, unless
      # it contains a path the unit shows, which would expose the rest of that directory, or lies
      # inside one, which would turn a writable path read-only. The mount point stays behind as an
      # empty name under ${confinementRoot} until reboot.
      bind=1
      for path in ${lib.escapeShellArgs viewPaths}; do
        if [ "$cwd" = "$path" ] || [[ "$cwd" == "$path"/* ]] || [[ "$path" == "$cwd"/* ]]; then
          bind=
        fi
      done
      if [ -n "$bind" ]; then
        # As in quoteUnitPath, but with % as is: systemd expands no specifiers in a property.
        quoted=''${cwd//\\/\\\\}
        quoted=''${quoted//\"/\\\"}
        properties+=("--property=BindReadOnlyPaths=\"$quoted\"")
      fi

    ''
    + ''
      exec systemd-run \
        --quiet \
        --pipe \
        --pty \
        --wait \
        --collect \
        --service-type=exec \
        ${lib.concatMapStringsSep " " (p: lib.escapeShellArg "--property=${p}") cfg.adminUnitProperties}${
          lib.optionalString cfg.confinement.enable " \"\${properties[@]}\""
        } \
        --setenv=ATTICUSADM_PWD="${if cfg.confinement.enable then "$cwd" else "$(pwd)"}" \
        --working-directory / \
        -- \
        ${atticadmShim} "$@"
    ''
  );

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

  databaseUrl = cfg.settings.database.url or "";
  storage = cfg.settings.storage;

  # Where a PostgreSQL database URL connects to, as far as the URL says: PGHOST and the like in
  # environmentFile are invisible here.
  postgres =
    let
      url = databaseUrl;
      queryParams = lib.splitString "&" (lib.last (lib.splitString "?" url));
      param =
        name:
        let
          values = map (lib.removePrefix "${name}=") (lib.filter (lib.hasPrefix "${name}=") queryParams);
        in
        if values == [ ] then null else lib.head values;
      afterScheme = lib.removePrefix "postgres://" (lib.removePrefix "postgresql://" url);
      authority = lib.head (lib.splitString "/" (lib.head (lib.splitString "?" afterScheme)));
      hostPort = lib.last (lib.splitString "@" authority);
      authorityHost =
        if lib.hasPrefix "[" hostPort then
          lib.head (lib.splitString "]" hostPort) + "]"
        else
          lib.head (lib.splitString ":" hostPort);
      # hostaddr wins over host for TCP; a host starting with / is a socket directory.
      host = lib.replaceStrings [ "%2F" "%2f" ] [ "/" "/" ] (
        if param "hostaddr" != null then
          param "hostaddr"
        else if param "host" != null then
          param "host"
        else
          authorityHost
      );
    in
    rec {
      # atticusd accepts both schemes.
      isPostgres = lib.hasPrefix "postgresql://" url || lib.hasPrefix "postgres://" url;
      # With no host at all, sqlx looks for the socket in /var/run/postgresql (then /private/tmp
      # and /tmp, private to the unit), else connects to localhost.
      socketDirectory =
        if host == "" then
          "/var/run/postgresql"
        else if lib.hasPrefix "/" host then
          host
        else
          null;
      isLoopback = lib.elem host [
        "localhost"
        "[::1]"
        "::1"
      ] || lib.hasPrefix "127." host;
      isLocal = socketDirectory != null || isLoopback;
      files = lib.filter (path: path != null && lib.hasPrefix "/" path) (
        map param [
          "sslrootcert"
          "sslcert"
          "sslkey"
        ]
      );
    };

  # Whether the configuration comes from `settings`, which the unit's confinement is inferred from.
  configFromSettings =
    options.services.atticusd.configFile.highestPrio == (lib.mkOptionDefault null).priority;

  # The root directory of both units. Owned by root, not a RuntimeDirectory: systemd fails to set
  # up an id-mapped root owned by the dynamic user. systemd creates the mount points of both
  # units' binds in it, and they stay there as empty names until reboot.
  confinementRoot = "/run/atticd-root";

  # A path quoted for a unit-file setting that systemd splits on whitespace and ':', such as
  # BindPaths= and RequiresMountsFor=, with % escaped from specifier expansion.
  quoteUnitPath =
    path:
    "\"" + lib.replaceStrings [ "\\" "\"" "%" ] [ "\\\\" "\\\"" "%%" ] path + "\"";

  # A rendered bind as a systemd-run property, which systemd does not expand specifiers in.
  bindProperty = name: bind: "${name}=${lib.replaceStrings [ "%%" ] [ "%" ] bind}";

  # A bind of `source` at `dest`, in BindPaths= syntax. With `optional`, a missing source is
  # skipped, so that atticusd reports a missing file itself.
  renderBind =
    {
      source,
      dest ? null,
      optional ? false,
    }:
    quoteUnitPath ((lib.optionalString optional "-") + source)
    + lib.optionalString (dest != null) ":${quoteUnitPath dest}";

  # What another module or the user grants atticd.service to write, as arguments of renderBind.
  # Under confinement each becomes a bind, since a path outside the root cannot be written; a
  # leading - stays optional. An entry with a leading + names a path inside the root, which a
  # host bind cannot stand for, so it is left out. The binds are in a drop-in, not in
  # serviceConfig: a serviceConfig value that reads another one recurses infinitely.
  serviceWritableBinds =
    let
      value = config.systemd.services.atticd.serviceConfig.ReadWritePaths or [ ];
      # systemd splits a string value on whitespace.
      entries = lib.concatMap (
        entry: lib.filter (word: lib.isString word && word != "") (builtins.split "[[:space:]]+" entry)
      ) (lib.toList value);
    in
    map (entry: {
      source = lib.removePrefix "-" entry;
      optional = lib.hasPrefix "-" entry;
    }) (lib.filter (entry: !lib.hasPrefix "+" entry) entries);

  serviceWritablePathsDropIn =
    pkgs.writeTextDir "lib/systemd/system/atticd.service.d/atticusd-writable-paths.conf"
      (
        "[Unit]\n"
        # An optional path must not make the unit require its mount.
        + lib.concatMapStrings (bind: "RequiresMountsFor=${quoteUnitPath bind.source}\n") (
          lib.filter (bind: !bind.optional) serviceWritableBinds
        )
        + "[Service]\n"
        + lib.concatMapStrings (bind: "BindPaths=${renderBind bind}\n") serviceWritableBinds
      );

  # Host paths outside the StateDirectory that atticusd writes.
  writablePaths =
    let
      storagePath = storage.path;
      sqlitePath = lib.head (
        lib.splitString "?" (lib.removePrefix "sqlite:" (lib.removePrefix "sqlite://" databaseUrl))
      );
    in
    lib.unique (
      lib.optionals (storage.type or "" == "local" && !inStateDirectory storagePath) [
        storagePath
      ]
      # The whole directory, because WAL mode creates -wal and -shm files next to the database.
      ++ lib.optionals (
        lib.hasPrefix "sqlite:" databaseUrl && lib.hasPrefix "/" sqlitePath && !inStateDirectory sqlitePath
      ) [ (dirOf sqlitePath) ]
      ++ cfg.confinement.extraReadWritePaths
    );

  # Files outside the Nix store that settings point atticusd to.
  settingsFiles = lib.filter (
    path: lib.isString path && lib.hasPrefix "/" path && !lib.hasPrefix "${builtins.storeDir}/" path
  ) (
    map (key: storage.${key} or null) [
      "credentials-file"
      "account-key-file"
      "client-secret-file"
      "federated-token-file"
    ]
    ++ [ (cfg.settings.cache-key-encryption.kek-file or null) ]
    ++ cfg.settings.cache-key-encryption.previous-kek-files or [ ]
    ++ lib.optionals postgres.isPostgres postgres.files
  );

  # What the confined unit sees read-only, as arguments of renderBind.
  readOnlyBinds = [
    # World-readable to every local user, so binding all of it grants nothing; the closure would
    # miss store paths named in settings or in the unit's environment.
    { source = builtins.storeDir; }
  ]
  # Name resolution and TLS roots for remote endpoints. rustls-native-certs reads the first.
  ++ map (source: { inherit source; optional = true; }) [
    "/etc/ssl/certs/ca-certificates.crt"
    "/etc/resolv.conf"
    "/etc/hosts"
    "/etc/nsswitch.conf"
  ]
  # glibc asks nscd first, at /var/run/nscd/socket; sqlx names the database user after the
  # process's user when the URL has none, and a dynamic user only resolves through nscd.
  ++ lib.optional config.services.nscd.enable {
    source = "/run/nscd";
    dest = "/var/run/nscd";
    optional = true;
  }
  ++ map (source: { inherit source; optional = true; }) (
    lib.optional (postgres.isPostgres && postgres.socketDirectory != null) postgres.socketDirectory
    ++ settingsFiles
  )
  ++ map (source: { inherit source; }) cfg.confinement.extraReadOnlyPaths;

  # Paths the confined unit shows. atticusd-atticusadm binds its caller's working directory only
  # when it neither contains nor lies inside any of them.
  viewPaths = [
    "/"
    "/dev"
    "/proc"
    "/sys"
    "/tmp"
    "/var/tmp"
    "/run/credentials"
    "/var/lib/atticd"
    "/var/lib/private"
  ]
  ++ writablePaths
  ++ map (bind: bind.source) serviceWritableBinds
  ++ map (bind: if bind ? dest then bind.dest else bind.source) readOnlyBinds;

  isLoopbackUrl =
    url:
    let
      hostPort = lib.head (lib.splitString "/" (lib.last (lib.splitString "://" url)));
    in
    lib.any (host: hostPort == host || lib.hasPrefix "${host}:" hostPort) [
      "localhost"
      "[::1]"
    ]
    || lib.hasPrefix "127." hostPort;

  otlpEndpoints = lib.filter (endpoint: endpoint != "") (
    map (name: toString (config.systemd.services.atticd.environment.${name} or "")) [
      "OTEL_EXPORTER_OTLP_ENDPOINT"
      "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"
    ]
  );

  # Whether every endpoint atticusd connects to, as far as the module can see, is on this host.
  allEndpointsLocal =
    storage.type or "" == "local"
    && (lib.hasPrefix "sqlite:" databaseUrl || (postgres.isPostgres && postgres.isLocal))
    && lib.all isLoopbackUrl otlpEndpoints;

  listensOnLoopback =
    let
      listen = cfg.settings.listen or "[::]:8080";
    in
    lib.hasPrefix "127." listen || lib.hasPrefix "[::1]:" listen;

  # Unit settings shared by atticd.service and the atticusd-atticusadm transient
  # unit, so that atticusadm can reach the same state as the server.
  sharedServiceConfig = {
    # Persisted state: must match the /var/lib/atticd defaults below.
    StateDirectory = "atticd";
    DynamicUser = true;
    User = cfg.user;
    Group = cfg.group;
  }
  // (
    if cfg.confinement.enable then
      {
        # An empty root: besides these binds, the unit sees only what systemd mounts itself, its
        # StateDirectory, credentials, private /tmp, /dev, /proc, /sys and an empty /run.
        RootDirectory = confinementRoot;
        MountAPIVFS = true;
        BindPaths = map (source: renderBind { inherit source; }) writablePaths;
        BindReadOnlyPaths = map renderBind readOnlyBinds;
        PrivateDevices = true;
        ProcSubset = "pid";
        ProtectProc = "invisible";
      }
    else
      {
        # DynamicUser implies ProtectSystem=strict.
        ReadWritePaths = writablePaths;
      }
  )
  // lib.optionalAttrs cfg.restrictNetwork {
    IPAddressDeny = "any";
    IPAddressAllow = "localhost";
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
      map (
        v:
        if lib.elem name [ "BindPaths" "BindReadOnlyPaths" ] then
          bindProperty name v
        else
          "${name}=${if lib.isBool v then lib.boolToString v else toString v}"
      ) (lib.toList value)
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

  hasLocalPostgresDB = config.services.postgresql.enable && postgres.isPostgres && postgres.isLocal;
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

      confinement = {
        enable = lib.mkOption {
          description = ''
            Whether atticusd and `atticusd-atticusadm` see only the paths their
            configuration needs, in an otherwise empty root: the Nix store,
            the state directory, the local storage directory and the SQLite
            database's directory (read-write), the PostgreSQL socket directory,
            files that `settings` names (such as a GCS `credentials-file`, an
            Azure `account-key-file` or a `cache-key-encryption.kek-file`),
            paths in `systemd.services.atticd.serviceConfig.ReadWritePaths`
            (read-write), and what DNS and TLS need: `/etc/resolv.conf`,
            `/etc/hosts`, `/etc/nsswitch.conf`,
            `/etc/ssl/certs/ca-certificates.crt` and nscd's socket. Other
            disks, `/home`, `/srv`, `/mnt` and the rest of `/etc` are not
            visible.

            The paths are inferred from `settings`: with `configFile`, list
            what atticusd needs in `confinement.extraReadOnlyPaths` and
            `confinement.extraReadWritePaths`.

            The module cannot see paths that atticusd learns only from its
            environment: file paths in `environmentFile`, such as
            `ATTICUS_SERVER_CACHE_KEK_FILE`, `GOOGLE_APPLICATION_CREDENTIALS`,
            `AWS_SHARED_CREDENTIALS_FILE`, `AWS_WEB_IDENTITY_TOKEN_FILE` or
            `OTEL_EXPORTER_OTLP_CERTIFICATE`, and a socket directory in
            `PGHOST` or in `ATTICUS_SERVER_DATABASE_URL`. If you pass file paths
            through `environmentFile`, add them to
            `confinement.extraReadOnlyPaths`.

            Each path is bound when the unit starts, so atticusd keeps the
            directory or file it found then:

            - A file replaced by a rename while atticusd runs, such as a
              rotated Azure `federated-token-file`, stays at its old
              contents: restart atticd.service after a rotation, or add the
              file's directory to `confinement.extraReadOnlyPaths`.
            - Storage on a filesystem unmounted and mounted again outside
              systemd (`zfs unmount`, autofs, a manual `umount`) needs a
              restart of atticd.service.
            - A PostgreSQL socket directory recreated on restart is followed
              only for the local `services.postgresql`, which restarts
              atticd.service with it; one from a container or another service
              needs a restart of atticd.service.

            `ReadOnlyPaths` and `InaccessiblePaths` in
            `systemd.services.atticd.serviceConfig` have no effect: nothing
            outside the root is visible anyway.

            `atticusd-atticusadm` also sees its caller's working directory,
            read-only, unless it is `/` or contains or lies inside a path above;
            other file arguments must be inside it.
          '';
          type = types.bool;
          default = false;
        };

        extraReadOnlyPaths = lib.mkOption {
          description = ''
            More absolute paths that atticusd may read when
            `confinement.enable` is set. Each must exist when atticd.service
            starts. For other bind forms, set
            `systemd.services.atticd.serviceConfig.BindReadOnlyPaths`.
          '';
          type = types.listOf (types.pathWith { inStore = false; absolute = true; });
          default = [ ];
          example = [ "/run/secrets/gcs-credentials.json" ];
        };

        extraReadWritePaths = lib.mkOption {
          description = ''
            More absolute paths that atticusd may write. atticd.service
            waits for the mounts they are on.
          '';
          type = types.listOf (types.pathWith { inStore = false; absolute = true; });
          default = [ ];
        };
      };

      restrictNetwork = lib.mkOption {
        description = ''
          Whether atticusd and `atticusd-atticusadm` may exchange IP packets
          only with loopback addresses (`IPAddressDeny=any`,
          `IPAddressAllow=localhost`). This blocks IP traffic to every other
          address, in both directions. It does not block unix sockets,
          abstract ones included, the name lookups that nscd makes for
          atticusd, or anything listening on 127.0.0.0/8 or ::1, such as a
          local proxy.

          Without `confinement.enable` it applies all the same, but the
          default is off. The default is on only when `confinement.enable` is
          set and everything the module can see is local: the configuration
          comes from `settings`, storage is `local`, the database is SQLite or
          PostgreSQL over a socket or a loopback address, any `OTEL_EXPORTER_OTLP_ENDPOINT` or
          `OTEL_EXPORTER_OTLP_TRACES_ENDPOINT` in
          `systemd.services.atticd.environment` is on a loopback address, and
          `settings.listen` is a loopback address, so clients come through a
          reverse proxy on this host.

          Because the filter applies in both directions, with a non-loopback
          `listen` it also drops the replies to remote clients: setting this
          to `true` there needs their addresses added to
          `systemd.services.atticd.serviceConfig.IPAddressAllow`.

          Set it to `false` if atticusd connects somewhere the module cannot
          see, for example through `PGHOST`, `ATTICUS_SERVER_DATABASE_URL` or
          an OTLP endpoint in `environmentFile` or in
          `systemd.services.atticd.serviceConfig.Environment`.
        '';
        type = types.bool;
        default = cfg.confinement.enable && configFromSettings && listensOnLoopback && allEndpointsLocal;
        defaultText = lib.literalMD "`true` with `confinement.enable` when every endpoint and `settings.listen` are local, as described";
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
      lib.optional
        (
          cfg.confinement.enable
          && lib.any (name: config.systemd.services.atticd.serviceConfig ? ${name}) [
            "ReadOnlyPaths"
            "InaccessiblePaths"
          ]
        )
        "systemd.services.atticd.serviceConfig.ReadOnlyPaths and InaccessiblePaths have no effect while services.atticusd.confinement.enable is set: atticd sees nothing outside its root. List paths it must read in services.atticusd.confinement.extraReadOnlyPaths."
      ++ lib.optional (builtins.isPath cfg.environmentFile) "services.atticusd.environmentFile is a Nix path literal; this will be rejected in a future release. Use a quoted absolute path string instead. Inside a flake, a path literal points into the flake's copy in the world-readable Nix store."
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

    services.atticusd.adminUnitProperties =
      unitProperties
      ++ lib.optionals cfg.confinement.enable (
        map (bind: bindProperty "BindPaths" (renderBind bind)) serviceWritableBinds
      );

    systemd.packages = lib.optional (
      cfg.confinement.enable && serviceWritableBinds != [ ]
    ) serviceWritablePathsDropIn;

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
      # BindPaths and ReadWritePaths add no mount dependencies of their own.
      unitConfig.RequiresMountsFor = map quoteUnitPath (
        if cfg.confinement.enable then writablePaths else cfg.confinement.extraReadWritePaths
      );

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

    systemd.tmpfiles.rules = lib.mkIf cfg.confinement.enable [ "d ${confinementRoot} 0755 root root -" ];

    # A bind pins the directory it was made from, and nscd removes its runtime directory when it
    # stops, so a restart would leave atticd with a dead copy. (A local PostgreSQL restarts atticd
    # through postgresql.target.)
    systemd.services.nscd = lib.mkIf (cfg.confinement.enable && config.services.nscd.enable) {
      serviceConfig.RuntimeDirectoryPreserve = lib.mkDefault true;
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
