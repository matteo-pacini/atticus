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
    };
  };
}
