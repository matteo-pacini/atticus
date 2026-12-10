# Development shells

toplevel @ { lib, flake-parts-lib, ... }:
let
  inherit (lib)
    mkOption
    types
    ;
  inherit (flake-parts-lib)
    mkPerSystemOption
    ;
in
{
  options = {
    perSystem = mkPerSystemOption {
      options.attic.devshell = {
        packageSets = mkOption {
          type = types.attrsOf (types.listOf types.package);
          default = {};
        };
        extraPackages = mkOption {
          type = types.listOf types.package;
          default = [];
        };
        extraArgs = mkOption {
          type = types.attrsOf types.unspecified;
          default = {};
        };
      };
    };
  };

  config = {
    perSystem = { self', pkgs, config, ... }: let
      cfg = config.attic.devshell;
      toolchain = config.attic.toolchain pkgs;
    in {
      attic.devshell.packageSets = with pkgs; {
        rustc = if config.attic.toolchain == null then [
          rustc
        ] else [
          toolchain
        ];

        rust = [
          cargo-audit
          cargo-expand
          cargo-outdated
          cargo-edit
          cargo-udeps
          tokio-console
        ];

        linters = lib.optionals (config.attic.toolchain == null) [
          clippy
          rustfmt
        ] ++ [
          editorconfig-checker
        ];

        utils = [
          jq
          just
        ];

        ops = [
          postgresql
          sqlite-interactive

          skopeo
          manifest-tool
        ];

        # Checks luajit rather than wrk: wrk's own meta allows every Unix,
        # but its luajit dependency doesn't support some of them (e.g. riscv64)
        bench = lib.optionals (lib.meta.availableOn pkgs.stdenv.hostPlatform luajit) [
          wrk
        ] ++ lib.optionals pkgs.stdenv.isLinux [
          linuxPackages.perf
        ];
      };

      devShells.default = pkgs.mkShell (lib.recursiveUpdate {
        inputsFrom = [
          self'.packages.atticus
          self'.packages.book
        ];

        packages = lib.flatten (lib.attrValues cfg.packageSets);

        env = {
          ATTICUS_DISTRIBUTOR = toplevel.config.attic.distributor;

          RUST_SRC_PATH = if config.attic.toolchain == null
            then pkgs.rustPlatform.rustLibSrc
            else "${toolchain}/lib/rustlib/src/rust/library";

          NIX_PATH = "nixpkgs=${pkgs.path}";

          # Used by `just with-nix` to build/test with alternative Nix versions.
          NIX_VERSIONS = config.attic.nix-versions.manifestFile;
        };
      } cfg.extraArgs);

      devShells.demo = pkgs.mkShell {
        packages = [ self'.packages.default ];

        shellHook = ''
          >&2 echo
          >&2 echo '🚀 Run `atticusd` to get started!'
          >&2 echo
        '';
      };
    };
  };
}
