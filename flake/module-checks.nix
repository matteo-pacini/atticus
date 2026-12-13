{ lib, pkgs, system, nixpkgs, self }:

let
  evalNixosFullWith = nixpkgs: modules: import (nixpkgs + "/nixos/lib/eval-config.nix") {
    inherit system;
    modules = modules ++ [
      { system.stateVersion = nixpkgs.lib.trivial.release; }
    ];
  };
  evalNixosWith = nixpkgs: modules: (evalNixosFullWith nixpkgs modules).config;
  evalNixos = evalNixosWith nixpkgs;

  countDeprecatedModuleWarnings = config:
    lib.count (lib.hasPrefix "nixosModules.atticd is deprecated") config.warnings;

  hasRenameWarning = config: option: lib.any (w:
    lib.hasInfix "`services.atticd.${option}' defined in" w
    && lib.hasInfix "renamed to `services.atticusd.${option}'" w
  ) config.warnings;

  hasCredentialsFileWarning = config: lib.any (w:
    lib.hasInfix "`services.atticd.credentialsFile' defined in" w
    && lib.hasInfix "renamed to `services.atticusd.environmentFile'" w
  ) config.warnings;

  oldOptions = evalNixos [
    self.nixosModules.atticusd
    {
      services.atticd = {
        enable = true;
        credentialsFile = "/run/atticd.env";
        mode = "api-server";
        settings.listen = "[::]:8081";
      };
    }
  ];

  bothModules = evalNixos [
    self.nixosModules.atticd
    self.nixosModules.atticusd
    {
      services.atticusd = {
        enable = true;
        environmentFile = "/run/atticd.env";
      };
    }
  ];

  pathLiteralWarning = "services.atticusd.environmentFile is a Nix path literal; this will be rejected in a future release. Use a quoted absolute path string instead. Inside a flake, a path literal points into the flake's copy in the world-readable Nix store.";

  environmentFileWarnings = config:
    lib.filter (lib.hasPrefix "services.atticusd.environmentFile ") config.warnings;

  # Some messages throw unless their assertion fails, so test the assertion first.
  passesEnvironmentFileAssertions = config: lib.all
    (a: a.assertion || !lib.hasInfix "services.atticusd.environmentFile" a.message)
    config.assertions;

  hasUnitEnvironmentFile = config: path:
    lib.hasInfix "\nEnvironmentFile=${path}\n" config.systemd.units."atticd.service".text;

  pathLiteralModules = [
    self.nixosModules.atticusd
    { services.atticusd = { enable = true; environmentFile = ./module-checks.nix; }; }
  ];
  pathLiteral = evalNixos pathLiteralModules;

  pathLiteralCredentialsFile = evalNixos [
    self.nixosModules.atticusd
    { services.atticd = { enable = true; credentialsFile = ./module-checks.nix; }; }
  ];

  storePathString = evalNixos [
    self.nixosModules.atticusd
    {
      services.atticusd = {
        enable = true;
        environmentFile = "/nix/store/00000000000000000000000000000000-atticusd.env";
      };
    }
  ];

  # A file inside a store path, e.g. `"${inputs.secrets}/atticusd.env"`, is
  # as world-readable as a top-level one.
  storeSubpathString = evalNixos [
    self.nixosModules.atticusd
    {
      services.atticusd = {
        enable = true;
        environmentFile = "/nix/store/00000000000000000000000000000000-source/atticusd.env";
      };
    }
  ];

  withoutEnvironmentFile = signing: evalNixos [
    self.nixosModules.atticusd
    {
      services.atticusd = {
        enable = true;
        settings.jwt.signing = signing;
      };
    }
  ];

  # A server on a host with PostgreSQL enabled, whose database is at `url`.
  withPostgres = url: evalNixos [
    self.nixosModules.atticusd
    {
      services.postgresql.enable = true;
      services.atticusd = {
        enable = true;
        environmentFile = "/run/atticd.env";
        settings.database.url = url;
      };
    }
  ];

  # atticusd accepts both schemes. With no host, the connection is local: a
  # local socket, else localhost.
  localPostgresUrls = [
    "postgresql:///attic?host=/run/postgresql"
    "postgres:///attic?host=/run/postgresql"
    "postgresql:///attic"
    "postgresql://atticd@[::1]/attic"
    "postgresql://atticd@localhost/attic"
    "postgresql://atticd@127.0.0.1:5432/attic"
  ];

  # A host in the query overrides the missing one.
  remotePostgresUrls = [
    "postgresql://db.example/attic"
    "postgresql:///attic?host=db.example"
    "postgres:///attic?hostaddr=10.0.0.5"
  ];

  waitsForPostgres = config: let
    unit = config.systemd.services.atticd;
  in lib.elem "postgresql.target" unit.after && lib.elem "postgresql.target" unit.requires;

  s3Storage = credentials: evalNixos [
    self.nixosModules.atticusd
    {
      services.atticusd = {
        enable = true;
        environmentFile = "/run/atticd.env";
        settings.storage = {
          type = "s3";
          region = "us-east-1";
          bucket = "atticus";
        } // lib.optionalAttrs credentials {
          credentials = {
            access_key_id = "AKIA";
            secret_access_key = "secret";
          };
        };
      };
    }
  ];

  s3CredentialsWarnings = config:
    lib.filter (lib.hasPrefix "services.atticusd.settings.storage.credentials ") config.warnings;

  results = {
    "services.atticd.enable warns" = hasRenameWarning oldOptions "enable";
    "services.atticd.mode warns" = hasRenameWarning oldOptions "mode";
    "services.atticd.settings warns" = hasRenameWarning oldOptions "settings";
    "services.atticd.credentialsFile warns" = hasCredentialsFileWarning oldOptions;
    "services.atticd.enable lands in services.atticusd" = oldOptions.services.atticusd.enable;
    "services.atticd.credentialsFile lands in services.atticusd.environmentFile" =
      oldOptions.services.atticusd.environmentFile == "/run/atticd.env";
    "services.atticd.mode lands in services.atticusd" = oldOptions.services.atticusd.mode == "api-server";
    "services.atticd.settings lands in services.atticusd" =
      oldOptions.services.atticusd.settings.listen == "[::]:8081";

    "both modules: one nixosModules.atticd warning" = countDeprecatedModuleWarnings bothModules == 1;
    "both modules: one overlay" = lib.length bothModules.nixpkgs.overlays == 1;
    "atticusd only: no nixosModules.atticd warning" = countDeprecatedModuleWarnings oldOptions == 0;

    "unit is atticd.service" = bothModules.systemd.units ? "atticd.service";
    "no atticusd.service" = !(bothModules.systemd.units ? "atticusd.service");
    "StateDirectory is atticd" = bothModules.systemd.services.atticd.serviceConfig.StateDirectory == "atticd";
    "atticusadm unit has StateDirectory atticd" =
      lib.elem "StateDirectory=atticd" bothModules.services.atticusd.adminUnitProperties;
    "atticusadm unit has Group" = lib.elem "Group=atticd" bothModules.services.atticusd.adminUnitProperties;

    "environmentFile: absolute string passes the assertions" = passesEnvironmentFileAssertions bothModules;
    "environmentFile: absolute string does not warn" =
      environmentFileWarnings bothModules == [ ] && environmentFileWarnings oldOptions == [ ];
    "environmentFile: absolute string is the unit's EnvironmentFile" =
      hasUnitEnvironmentFile bothModules "/run/atticd.env";
    "environmentFile: path literal warns" = environmentFileWarnings pathLiteral == [ pathLiteralWarning ];
    "environmentFile: path literal passes the assertions" = passesEnvironmentFileAssertions pathLiteral;
    "environmentFile: path literal is the unit's EnvironmentFile" =
      hasUnitEnvironmentFile pathLiteral (toString ./module-checks.nix);
    "services.atticd.credentialsFile: path literal warns" =
      environmentFileWarnings pathLiteralCredentialsFile == [ pathLiteralWarning ];
    "services.atticd.credentialsFile: path literal passes the assertions" =
      passesEnvironmentFileAssertions pathLiteralCredentialsFile;
    "environmentFile: store path string fails the assertion" = lib.any
      (a: !a.assertion && lib.hasInfix "points to a path in the Nix store" a.message)
      storePathString.assertions;
    "environmentFile: string inside a store path fails the assertion" = lib.any
      (a: !a.assertion && lib.hasInfix "points to a path in the Nix store" a.message)
      storeSubpathString.assertions;

    "environmentFile: not needed with a public key in settings" = lib.all passesEnvironmentFileAssertions [
      (withoutEnvironmentFile { token-algorithm = "ml-dsa-44"; token-pubkey-base64 = "pubkey"; })
      (withoutEnvironmentFile { token-rs256-pubkey-base64 = "pubkey"; })
    ];
    "environmentFile: required without a public key in settings" = lib.all
      (config: lib.any
        (a: !a.assertion && lib.hasInfix "environmentFile</option> is not set" a.message)
        config.assertions)
      [
        (withoutEnvironmentFile { })
        (withoutEnvironmentFile { token-algorithm = "ml-dsa-44"; })
      ];

    "settings.storage.credentials warns" = lib.length (s3CredentialsWarnings (s3Storage true)) == 1;
    "S3 without settings.storage.credentials does not warn" = s3CredentialsWarnings (s3Storage false) == [ ];
    "local storage does not warn about S3 credentials" = s3CredentialsWarnings bothModules == [ ];
  } // lib.listToAttrs (map (url: lib.nameValuePair
    "local PostgreSQL at ${url}: atticd waits for postgresql.target"
    (waitsForPostgres (withPostgres url))
  ) localPostgresUrls) // lib.listToAttrs (map (url: lib.nameValuePair
    "remote PostgreSQL at ${url}: atticd does not wait for postgresql.target"
    (!waitsForPostgres (withPostgres url))
  ) remotePostgresUrls);

  # A check that throws counts as failed, so the report lists it by name.
  failed = lib.attrNames (lib.filterAttrs (_: ok: !(let r = builtins.tryEval ok; in r.success && r.value)) results);

  # Each full NixOS evaluation stays resident in CI's single `nix build` process, so the
  # path checks below reuse withKek's options instead of evaluating once per value.
  evalAtticusdFull = extraConfig: evalNixosFullWith nixpkgs [
    self.nixosModules.atticusd
    {
      services.atticusd = {
        enable = true;
        environmentFile = "/run/atticd.env";
      } // extraConfig;
    }
  ];
  evalAtticusd = extraConfig: (evalAtticusdFull extraConfig).config;

  noKek = evalAtticusd { };
  withKekFull = evalAtticusdFull {
    cacheKekFile = "/run/agenix/atticus-cache-kek";
    previousCacheKekFiles = [ "/run/agenix/old-1" "/run/agenix/old-2" ];
  };
  withKek = withKekFull.config;
  plaintext = evalAtticusd { allowPlaintextKeys = true; };
  kekInSettings = evalAtticusd { settings.cache-key-encryption.kek-file = "/run/kek"; };

  # Merges one definition the way the module system merges a definition of the option, so
  # whatever enforces the option's type (its check, a list's per-element checks) applies.
  rejects = option: value: let
    merged = lib.modules.mergeDefinitions option.loc option.type [ { file = "module-checks.nix"; inherit value; } ];
  in !(builtins.tryEval (builtins.deepSeq merged.mergedValue true)).success;
  inherit (withKekFull.options.services.atticusd) cacheKekFile previousCacheKekFiles;

  hasPlaintextWarning = config: lib.any (lib.hasInfix "allowPlaintextKeys") config.warnings;

  kekResults = {
    "cacheKekFile rejects a path literal" = rejects cacheKekFile ./kek;
    "cacheKekFile rejects a store path" = rejects cacheKekFile "${builtins.storeDir}/${lib.fixedWidthString 32 "0" ""}-kek";
    "cacheKekFile rejects a relative path" = rejects cacheKekFile "kek";
    "previousCacheKekFiles rejects a path literal" = rejects previousCacheKekFiles [ ./kek ];
    "cacheKekFile accepts /run/agenix/x" = !(rejects cacheKekFile "/run/agenix/x");

    "no KEK: no LoadCredential" = !(noKek.systemd.services.atticd.serviceConfig ? LoadCredential);
    "no KEK: warns" = hasPlaintextWarning noKek;
    "no KEK: server.toml unchanged" = !(noKek.services.atticusd.settings ? cache-key-encryption);

    "KEK: LoadCredential on atticd.service" = withKek.systemd.services.atticd.serviceConfig.LoadCredential or null == [
      "atticus-cache-kek:/run/agenix/atticus-cache-kek"
      "atticus-cache-kek-previous-0:/run/agenix/old-1"
      "atticus-cache-kek-previous-1:/run/agenix/old-2"
    ];
    "KEK: LoadCredential on the atticusadm unit" = lib.all (p: lib.elem p withKek.services.atticusd.adminUnitProperties) [
      "LoadCredential=atticus-cache-kek:/run/agenix/atticus-cache-kek"
      "LoadCredential=atticus-cache-kek-previous-0:/run/agenix/old-1"
      "LoadCredential=atticus-cache-kek-previous-1:/run/agenix/old-2"
    ];
    "KEK: no warning" = !(hasPlaintextWarning withKek);
    "KEK: server.toml unchanged" = !(withKek.services.atticusd.settings ? cache-key-encryption);

    "allowPlaintextKeys: sets allow-plaintext" =
      plaintext.services.atticusd.settings.cache-key-encryption or null == { allow-plaintext = true; };
    "allowPlaintextKeys: no warning" = !(hasPlaintextWarning plaintext);
    "KEK in settings: no warning" = !(hasPlaintextWarning kekInSettings);
  };

  kekFailed = lib.attrNames (lib.filterAttrs (_: ok: !(let r = builtins.tryEval ok; in r.success && r.value)) kekResults);

  unitLines = config: lib.splitString "\n" config.systemd.units."atticd.service".text;
  # Whether atticd.service has every line of `lines`.
  unitHas = config: lines: lib.all (line: lib.elem line (unitLines config)) lines;
  unitLacks = config: lines: !lib.any (line: lib.elem line (unitLines config)) lines;
  # Whether the atticusd-atticusadm unit has every property of `properties`.
  adminHas = config: lib.all (p: lib.elem p config.services.atticusd.adminUnitProperties);
  adminLacks = config: properties: !lib.any (p: lib.elem p config.services.atticusd.adminUnitProperties) properties;

  confined = [ "RootDirectory=/run/atticd-root" "MountAPIVFS=true" "BindReadOnlyPaths=\"/nix/store\"" ];
  lockedDown = [ "IPAddressDeny=any" "IPAddressAllow=localhost" ];

  # A confined server, with `extra` merged into services.atticusd.
  evalConfined = extra: evalAtticusd ({ confinement.enable = true; } // extra);
  confinedDefault = evalConfined { };
  confinedKek = evalConfined {
    cacheKekFile = "/run/agenix/atticus-cache-kek";
  };

  # On a host with PostgreSQL, a confined server whose database is at `url` and that listens on loopback.
  loopbackPostgres = url: extra: evalNixos [
    self.nixosModules.atticusd
    {
      services.postgresql.enable = true;
      services.atticusd = {
        enable = true;
        confinement.enable = true;
        environmentFile = "/run/atticd.env";
        settings = { database.url = url; listen = "127.0.0.1:8080"; } // extra;
      };
    }
  ];

  loopbackSqlite = evalConfined { settings.listen = "127.0.0.1:8080"; };
  loopbackSqlite6 = evalConfined { settings.listen = "[::1]:8080"; };
  # The Nexus layout: storage on its own mount, PostgreSQL over its socket.
  nexus = loopbackPostgres "postgresql:///attic?host=/run/postgresql" {
    storage = { type = "local"; path = "/mnt/disk8/atticus"; };
  };
  hostless = loopbackPostgres "postgresql:///attic" { };
  encodedSocket = loopbackPostgres "postgresql://atticd@%2Frun%2Fpostgresql/attic?sslrootcert=/run/pg-ca.pem" { };
  tcpLocalhost = loopbackPostgres "postgresql://atticd@localhost:5432/attic" { };
  remotePostgres = map (url: loopbackPostgres url { }) [
    "postgresql://atticd@db.example/attic"
    "postgresql:///attic?hostaddr=10.0.0.5"
    "postgres://atticd@[2001:db8::1]:5432/attic"
  ];
  externalSqlite = evalConfined {
    settings = {
      database.url = "sqlite:///srv/atticus-db/server.db?mode=rwc";
      storage = { type = "local"; path = "/mnt/disk8/atticus"; };
    };
  };
  externalSqliteShort = evalConfined { settings.database.url = "sqlite:/srv/atticus-db2/server.db"; };
  remoteStorages = map (storage: evalConfined { settings = { listen = "127.0.0.1:8080"; inherit storage; }; }) [
    { type = "s3"; region = "us-east-1"; bucket = "attic"; }
    { type = "gcs"; bucket = "attic"; credentials-file = "/run/secrets/gcs.json"; }
    { type = "azure"; account = "a"; container = "attic"; account-key-file = "/run/secrets/azure-key"; }
  ];
  otlp = endpoint: evalNixos [
    self.nixosModules.atticusd
    {
      services.atticusd = { enable = true; confinement.enable = true; environmentFile = "/run/atticd.env"; settings.listen = "127.0.0.1:8080"; };
      systemd.services.atticd.environment.OTEL_EXPORTER_OTLP_ENDPOINT = endpoint;
    }
  ];
  customConfigFile = evalConfined {
    settings.listen = "127.0.0.1:8080";
    configFile = builtins.toFile "server.toml" "";
  };
  unconfined = evalAtticusd {
    settings.storage = { type = "local"; path = "/mnt/disk8/atticus"; };
  };
  # Default off: loopback listen and local storage, which would lock the network down if confined.
  unconfinedLoopback = evalAtticusd { settings.listen = "127.0.0.1:8080"; };
  unconfinedLockdown = evalAtticusd { restrictNetwork = true; };
  unconfinedExtraWritable = evalAtticusd { confinement.extraReadWritePaths = [ "/srv/scratch" ]; };
  extras = evalAtticusd {
    settings.listen = "127.0.0.1:8080";
    restrictNetwork = false;
    confinement = { enable = true; extraReadOnlyPaths = [ "/run/secrets/x" ]; extraReadWritePaths = [ "/srv/scratch" ]; };
    settings.cache-key-encryption.kek-file = "/run/kek";
  };
  gc = evalConfined { mode = "garbage-collector"; };
  # Write and read grants that another module or the user gives atticd.service directly.
  serviceGrants = evalNixos [
    self.nixosModules.atticusd
    {
      services.atticusd = { enable = true; confinement.enable = true; environmentFile = "/run/atticd.env"; };
      systemd.services.atticd.serviceConfig = {
        ReadWritePaths = [ "/mnt/nas/atticus" "-/srv/optional" ];
        ReadOnlyPaths = [ "/srv/ro" ];
      };
      services.nscd.enable = true;
      systemd.services.nscd.serviceConfig.RuntimeDirectoryPreserve = "restart";
    }
  ];
  unconfinedGrants = evalNixos [
    self.nixosModules.atticusd
    {
      services.atticusd = { enable = true; environmentFile = "/run/atticd.env"; };
      systemd.services.atticd.serviceConfig = {
        ReadWritePaths = [ "/mnt/nas/atticus" ];
        ReadOnlyPaths = [ "/srv/ro" ];
      };
    }
  ];
  # The string form of ReadWritePaths, which systemd splits on whitespace, and a % in a path.
  stringGrants = evalNixos [
    self.nixosModules.atticusd
    {
      services.atticusd = {
        enable = true;
        environmentFile = "/run/atticd.env";
        confinement = { enable = true; extraReadWritePaths = [ "/srv/100%" ]; };
      };
      systemd.services.atticd.serviceConfig.ReadWritePaths = "/srv/a  /srv/b -/srv/c +/inside";
    }
  ];
  stringGrantsDropIn = lib.findFirst (p: p.name or "" == "atticusd-writable-paths.conf") null stringGrants.systemd.packages;
  serviceGrantsDropIn = lib.findFirst (p: p.name or "" == "atticusd-writable-paths.conf") null serviceGrants.systemd.packages;
  percentSocketUrls = map (url: loopbackPostgres url { }) [
    "postgresql://atticd@%2Frun%2Fpostgresql/attic"
    "postgresql:///attic?host=%2Frun%2Fpostgresql"
    "postgresql:///attic?host=/srv/pg-sockets"
  ];
  spacedSettingsFile = evalConfined {
    settings.storage = { type = "gcs"; bucket = "attic"; credentials-file = "/run/secrets/gcs key.json"; };
  };
  inherit (withKekFull.options.services.atticusd.confinement) extraReadOnlyPaths extraReadWritePaths;

  # Settings that only confinement or the network lockdown add, as line or property prefixes.
  # PrivateDevices, ProcSubset and ProtectProc are on atticd.service either way.
  confinementOnly = [
    "RootDirectory=" "MountAPIVFS=" "BindPaths=" "BindReadOnlyPaths=" "IPAddressDeny=" "IPAddressAllow="
    "RequiresMountsFor="
  ];
  hasNoConfinement = config:
    !lib.any (line: lib.any (prefix: lib.hasPrefix prefix line) confinementOnly)
      (unitLines config ++ config.services.atticusd.adminUnitProperties)
    && !lib.any (lib.hasInfix "/run/atticd-root") config.systemd.tmpfiles.rules
    && !(config.systemd.services.nscd.serviceConfig ? RuntimeDirectoryPreserve)
    && !lib.any (p: p.name or "" == "atticusd-writable-paths.conf") config.systemd.packages;

  wrapperText = config:
    (lib.findFirst (p: p.name or "" == "atticusd-atticusadm") null config.environment.systemPackages).drvAttrs.text;

  confinementResults = {
    "default: the wrapper binds no working directory" =
      !lib.hasInfix "BindReadOnlyPaths" (wrapperText noKek)
      && lib.hasInfix "--setenv=ATTICUSADM_PWD=\"$(pwd)\"" (wrapperText noKek);
    "confined: the wrapper passes its working directory bind as its own argument" =
      lib.hasInfix "' \"\${properties[@]}\" \\\n" (wrapperText confinedDefault);
    "default: confinement is off" = !noKek.services.atticusd.confinement.enable;
    "default: no confinement or lockdown settings, nscd and tmpfiles untouched" =
      lib.all hasNoConfinement [ noKek withKek unconfined unconfinedLoopback ];
    "default: nscd is enabled, so its override would show" = noKek.services.nscd.enable;
    "default: loopback listen and local storage leave the network open" =
      !unconfinedLoopback.services.atticusd.restrictNetwork;
    "default: storage outside the state directory in ReadWritePaths, no mount dependency" =
      unitHas unconfined [ "ReadWritePaths=/mnt/disk8/atticus" ];
    "default: the atticusadm unit gets the same ReadWritePaths" =
      adminHas unconfined [ "ReadWritePaths=/mnt/disk8/atticus" ];
    "default: serviceConfig.ReadWritePaths stays as is" =
      unconfinedGrants.systemd.services.atticd.serviceConfig.ReadWritePaths == [ "/mnt/nas/atticus" ]
      && hasNoConfinement unconfinedGrants;
    "restrictNetwork = true without confinement: lockdown only" =
      unitHas unconfinedLockdown lockedDown && adminHas unconfinedLockdown lockedDown
      && unitLacks unconfinedLockdown confined;
    "extraReadWritePaths without confinement: writable and mounted" = unitHas unconfinedExtraWritable [
      "ReadWritePaths=/srv/scratch"
      "RequiresMountsFor=\"/srv/scratch\""
    ] && unitLacks unconfinedExtraWritable confined;

    "confined: atticd.service is confined" = unitHas confinedDefault confined;
    "confined: the atticusadm unit is confined" = adminHas confinedDefault confined;
    "confined: no outside paths" = !lib.any (lib.hasPrefix "BindPaths=") (unitLines confinedDefault);
    "confined: network stays open with a non-loopback listen" = unitLacks confinedDefault lockedDown && adminLacks confinedDefault lockedDown;
    "confined: DNS, TLS roots and nscd are visible" = unitHas confinedDefault [
      "BindReadOnlyPaths=\"-/etc/resolv.conf\""
      "BindReadOnlyPaths=\"-/etc/hosts\""
      "BindReadOnlyPaths=\"-/etc/nsswitch.conf\""
      "BindReadOnlyPaths=\"-/etc/ssl/certs/ca-certificates.crt\""
      "BindReadOnlyPaths=\"-/run/nscd\":\"/var/run/nscd\""
    ];
    "confined: nscd keeps its runtime directory" = confinedDefault.systemd.services.nscd.serviceConfig.RuntimeDirectoryPreserve or null == true;
    "confined: the root directory is created" = lib.elem "d /run/atticd-root 0755 root root -" confinedDefault.systemd.tmpfiles.rules;
    "KEK: LoadCredential under confinement" = unitHas confinedKek (confined ++ [ "LoadCredential=atticus-cache-kek:/run/agenix/atticus-cache-kek" ]);

    "SQLite, loopback listen: locked down" = unitHas loopbackSqlite lockedDown && adminHas loopbackSqlite lockedDown;
    "SQLite, [::1] listen: locked down" = unitHas loopbackSqlite6 lockedDown;
    "SQLite at sqlite:///...: its directory and storage are writable and mounted" = unitHas externalSqlite [
      "BindPaths=\"/mnt/disk8/atticus\""
      "BindPaths=\"/srv/atticus-db\""
      "RequiresMountsFor=\"/mnt/disk8/atticus\""
      "RequiresMountsFor=\"/srv/atticus-db\""
    ] && adminHas externalSqlite [ "BindPaths=\"/mnt/disk8/atticus\"" "BindPaths=\"/srv/atticus-db\"" ];
    "SQLite at sqlite:/...: its directory is writable" = unitHas externalSqliteShort [ "BindPaths=\"/srv/atticus-db2\"" ];
    "confined: no ReadWritePaths" = !lib.any (lib.hasPrefix "ReadWritePaths=") (unitLines externalSqlite);

    "Nexus: storage mount, socket, lockdown" = unitHas nexus (confined ++ lockedDown ++ [
      "BindPaths=\"/mnt/disk8/atticus\""
      "RequiresMountsFor=\"/mnt/disk8/atticus\""
      "BindReadOnlyPaths=\"-/run/postgresql\""
    ]) && adminHas nexus [ "BindPaths=\"/mnt/disk8/atticus\"" "BindReadOnlyPaths=\"-/run/postgresql\"" ];
    "Nexus: atticd restarts with PostgreSQL" = lib.elem "postgresql.target" nexus.systemd.services.atticd.requires;
    "host-less PostgreSQL: sqlx's default socket directory, locked down" = unitHas hostless (lockedDown ++ [ "BindReadOnlyPaths=\"-/var/run/postgresql\"" ]);
    "percent-encoded socket host and sslrootcert are visible" = unitHas encodedSocket (lockedDown ++ [
      "BindReadOnlyPaths=\"-/run/postgresql\""
      "BindReadOnlyPaths=\"-/run/pg-ca.pem\""
    ]);
    "PostgreSQL over localhost TCP: locked down, no socket" = unitHas tcpLocalhost lockedDown
      && !lib.any (lib.hasInfix "postgresql") (lib.filter (lib.hasPrefix "BindReadOnlyPaths=") (unitLines tcpLocalhost));
    "remote PostgreSQL: network stays open" = lib.all (c: unitLacks c lockedDown) remotePostgres;

    "S3, GCS, Azure: network stays open" = lib.all (c: unitHas c confined && unitLacks c lockedDown) remoteStorages;
    "GCS credentials-file is visible" = unitHas (lib.elemAt remoteStorages 1) [ "BindReadOnlyPaths=\"-/run/secrets/gcs.json\"" ];
    "Azure account-key-file is visible" = unitHas (lib.elemAt remoteStorages 2) [ "BindReadOnlyPaths=\"-/run/secrets/azure-key\"" ];
    "remote OTLP endpoint: network stays open" = unitLacks (otlp "http://collector.example:4318") lockedDown;
    "loopback OTLP endpoint: locked down" = unitHas (otlp "http://127.0.0.1:4318") lockedDown;

    "configFile, confined: network open" = unitHas customConfigFile confined && unitLacks customConfigFile lockedDown;
    "extra paths and settings kek-file are visible" = unitHas extras [
      "BindReadOnlyPaths=\"/run/secrets/x\""
      "BindPaths=\"/srv/scratch\""
      "RequiresMountsFor=\"/srv/scratch\""
      "BindReadOnlyPaths=\"-/run/kek\""
    ];
    "restrictNetwork = false: network open" = unitLacks extras lockedDown && adminLacks extras lockedDown;
    "serviceConfig.ReadWritePaths: bound read-write in a drop-in and in the atticusadm unit" =
      serviceGrantsDropIn != null
      && lib.hasInfix "BindPaths=\"/mnt/nas/atticus\"" serviceGrantsDropIn.text
      && lib.hasInfix "RequiresMountsFor=\"/mnt/nas/atticus\"" serviceGrantsDropIn.text
      && adminHas serviceGrants [ "BindPaths=\"/mnt/nas/atticus\"" ];
    "serviceConfig.ReadWritePaths: an optional entry stays optional and adds no mount dependency" =
      lib.hasInfix "BindPaths=\"-/srv/optional\"" serviceGrantsDropIn.text
      && !lib.hasInfix "RequiresMountsFor=\"/srv/optional\"" serviceGrantsDropIn.text
      && adminHas serviceGrants [ "BindPaths=\"-/srv/optional\"" ];
    "serviceConfig.ReadWritePaths: a string is split on whitespace, + entries are left out" =
      stringGrantsDropIn != null
      && lib.all (line: lib.hasInfix line stringGrantsDropIn.text) [
        "BindPaths=\"/srv/a\"\n"
        "BindPaths=\"/srv/b\"\n"
        "BindPaths=\"-/srv/c\"\n"
        "RequiresMountsFor=\"/srv/a\"\n"
        "RequiresMountsFor=\"/srv/b\"\n"
      ]
      && !lib.hasInfix "/inside" stringGrantsDropIn.text
      && !lib.hasInfix "/srv/a  /srv/b" stringGrantsDropIn.text
      && adminHas stringGrants [ "BindPaths=\"/srv/a\"" "BindPaths=\"/srv/b\"" "BindPaths=\"-/srv/c\"" ];
    "a % is escaped in the unit file, not in the atticusadm unit" =
      unitHas stringGrants [ "BindPaths=\"/srv/100%%\"" "RequiresMountsFor=\"/srv/100%%\"" ]
      && adminHas stringGrants [ "BindPaths=\"/srv/100%\"" ];
    "serviceConfig.ReadWritePaths: no drop-in without one" = !lib.any (p: p.name or "" == "atticusd-writable-paths.conf") confinedDefault.systemd.packages;
    "serviceConfig.ReadOnlyPaths: warns under confinement" =
      lib.any (lib.hasPrefix "systemd.services.atticd.serviceConfig.ReadOnlyPaths and InaccessiblePaths") serviceGrants.warnings;
    "no serviceConfig grants: no warning" =
      !lib.any (lib.hasPrefix "systemd.services.atticd.serviceConfig.ReadOnlyPaths") confinedDefault.warnings;
    "serviceConfig.ReadOnlyPaths without confinement: no warning" =
      !lib.any (lib.hasPrefix "systemd.services.atticd.serviceConfig.ReadOnlyPaths") unconfinedGrants.warnings;
    "nscd: a user RuntimeDirectoryPreserve wins" = serviceGrants.systemd.services.nscd.serviceConfig.RuntimeDirectoryPreserve == "restart";
    "percent-encoded and custom socket directories: atticd waits for postgresql.target" =
      lib.all waitsForPostgres percentSocketUrls;
    "custom socket directory is visible" = unitHas (lib.elemAt percentSocketUrls 2) [ "BindReadOnlyPaths=\"-/srv/pg-sockets\"" ];
    "a settings file with a space is quoted" = unitHas spacedSettingsFile [ "BindReadOnlyPaths=\"-/run/secrets/gcs key.json\"" ];
    "extraReadOnlyPaths rejects bind syntax and relative paths" =
      rejects extraReadOnlyPaths [ "-/srv/x" ] && rejects extraReadOnlyPaths [ "srv" ] && rejects extraReadWritePaths [ "+/srv/x" ];
    "garbage-collector mode: same confinement" =
      removeAttrs gc.systemd.services.atticd.serviceConfig [ "ExecStart" ]
      == removeAttrs confinedDefault.systemd.services.atticd.serviceConfig [ "ExecStart" ];
  };

  confinementFailed = lib.attrNames (lib.filterAttrs (_: ok: !(let r = builtins.tryEval ok; in r.success && r.value)) confinementResults);
in {
  module-aliases = pkgs.runCommand "module-aliases" {
    failed = lib.concatMapStrings (name: "FAIL: ${name}\n") failed;
    warnings = lib.concatStringsSep "\n" (oldOptions.warnings ++ bothModules.warnings);
  } ''
    if [ -n "$failed" ]; then
      printf '%s' "$failed" >&2
      printf 'Warnings:\n%s\n' "$warnings" >&2
      exit 1
    fi
    touch $out
  '';

  module-cache-kek = pkgs.runCommand "module-cache-kek" {
    failed = lib.concatMapStrings (name: "FAIL: ${name}\n") kekFailed;
  } ''
    if [ -n "$failed" ]; then
      printf '%s' "$failed" >&2
      exit 1
    fi
    touch $out
  '';

  module-confinement = pkgs.runCommand "module-confinement" {
    failed = lib.concatMapStrings (name: "FAIL: ${name}\n") confinementFailed;
  } ''
    if [ -n "$failed" ]; then
      printf '%s' "$failed" >&2
      exit 1
    fi
    touch $out
  '';
}
