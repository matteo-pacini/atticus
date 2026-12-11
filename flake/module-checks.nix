{ lib, inputs, self, ... }:
{
  perSystem = { pkgs, system, ... }: let
    evalNixos = modules: (import (inputs.nixpkgs + "/nixos/lib/eval-config.nix") {
      inherit system;
      modules = modules ++ [
        { system.stateVersion = lib.trivial.release; }
      ];
    }).config;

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
    };

    failed = lib.attrNames (lib.filterAttrs (_: ok: !ok) results);

    evalAtticusd = extraConfig: evalNixos [
      self.nixosModules.atticusd
      {
        services.atticusd = {
          enable = true;
          environmentFile = "/run/atticd.env";
        } // extraConfig;
      }
    ];

    noKek = evalAtticusd { };
    withKek = evalAtticusd {
      cacheKekFile = "/run/agenix/atticus-cache-kek";
      previousCacheKekFiles = [ "/run/agenix/old-1" "/run/agenix/old-2" ];
    };
    plaintext = evalAtticusd { allowPlaintextKeys = true; };
    kekInSettings = evalAtticusd { settings.cache-key-encryption.kek-file = "/run/kek"; };

    rejects = extraConfig: let
      cfg = (evalAtticusd extraConfig).services.atticusd;
    in !(builtins.tryEval (builtins.deepSeq [ cfg.cacheKekFile cfg.previousCacheKekFiles ] true)).success;

    hasPlaintextWarning = config: lib.any (lib.hasInfix "allowPlaintextKeys") config.warnings;

    kekResults = {
      "cacheKekFile rejects a path literal" = rejects { cacheKekFile = ./kek; };
      "cacheKekFile rejects a store path" = rejects { cacheKekFile = "${builtins.storeDir}/${lib.fixedWidthString 32 "0" ""}-kek"; };
      "cacheKekFile rejects a relative path" = rejects { cacheKekFile = "kek"; };
      "previousCacheKekFiles rejects a path literal" = rejects { previousCacheKekFiles = [ ./kek ]; };
      "cacheKekFile accepts /run/agenix/x" = !(rejects { cacheKekFile = "/run/agenix/x"; });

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

    kekFailed = lib.attrNames (lib.filterAttrs (_: ok: !ok) kekResults);
  in {
    checks = lib.optionalAttrs pkgs.stdenv.isLinux {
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
    };
  };
}
