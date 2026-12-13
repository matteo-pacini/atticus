{ lib, pkgs, system, nixpkgs, nixpkgs-stable, self }:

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
  # How a path reaches a unit is up to the user's nixpkgs, so check both inputs.
  pathLiteralStable = evalNixosWith nixpkgs-stable pathLiteralModules;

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
    "environmentFile: path literal is the unit's EnvironmentFile on nixpkgs-stable" =
      hasUnitEnvironmentFile pathLiteralStable (toString ./module-checks.nix);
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
}
