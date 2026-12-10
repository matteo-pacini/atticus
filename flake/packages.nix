{ self
, lib
, flake-parts-lib
, inputs
, config
, makeCranePkgs
, getSystem
, ...
}:

let
  inherit (lib)
    mkOption
    types
    ;
  inherit (flake-parts-lib)
    mkPerSystemOption
    ;

  # Re-evaluate perSystem with cross nixpkgs
  # HACK before https://github.com/hercules-ci/flake-parts/issues/95 is solved
  evalCross = { system, pkgs }: config.allSystems.${system}.debug.extendModules {
    modules = [
      ({ config, lib, ... }: {
        _module.args.pkgs = pkgs;
        _module.args.self' = lib.mkForce config;
      })
    ];
  };
in
{
  options = {
    perSystem = mkPerSystemOption {
      options.attic = {
        toolchain = mkOption {
          type = types.nullOr (types.functionTo types.package);
          default = null;
          description = ''
            A function from a package set to the Rust toolchain to build and
            develop with. It is called with each package set the build uses
            (native, static, cross), and must return one package providing
            `rustc`, `cargo`, `clippy` and `rustfmt` for that package set's
            target, with the standard library source at
            `lib/rustlib/src/rust/library`. null uses nixpkgs' default
            toolchain.
          '';
        };
        extraPackageArgs = mkOption {
          type = types.attrsOf types.anything;
          default = {};
        };
      };
    };
  };

  config = {
    _module.args.makeCranePkgs = lib.mkDefault (pkgs: let
      perSystemConfig = getSystem pkgs.stdenv.hostPlatform.system;
      craneLib = builtins.foldl' (acc: f: f acc) pkgs [
        inputs.crane.mkLib
        (craneLib:
          if perSystemConfig.attic.toolchain == null then craneLib
          else craneLib.overrideToolchain perSystemConfig.attic.toolchain
        )
      ];
    in pkgs.callPackage ../crane.nix {
      inherit craneLib;
      inherit (perSystemConfig.attic) extraPackageArgs;
    });

    perSystem = {
      self',
      pkgs,
      config,
      cranePkgs,
      cranePkgsStatic,
      ...
    }: (lib.mkMerge [
      {
        _module.args = {
          cranePkgs = makeCranePkgs pkgs;
          cranePkgsStatic = makeCranePkgs pkgs.pkgsStatic;
        };

        packages = {
          default = self'.packages.atticus;

          atticus = cranePkgs.attic;
          atticus-client = cranePkgs.attic-client;
          atticus-server = cranePkgs.attic-server;

          atticus-static = cranePkgsStatic.attic;
          atticus-client-static = cranePkgsStatic.attic-client;
          atticus-server-static = cranePkgsStatic.attic-server;

          # Deprecated aliases
          attic = self'.packages.atticus;
          attic-client = self'.packages.atticus-client;
          attic-server = self'.packages.atticus-server;
          attic-static = self'.packages.atticus-static;
          attic-client-static = self'.packages.atticus-client-static;
          attic-server-static = self'.packages.atticus-server-static;

          attic-ci-installer = pkgs.callPackage ../ci-installer.nix {
            inherit self;
          };

          book = pkgs.callPackage ../book {
            attic = self'.packages.atticus;
          };
        };
      }

      (lib.mkIf pkgs.stdenv.isLinux {
        packages = {
          atticus-server-image = pkgs.dockerTools.buildImage {
            name = "atticus-server";
            tag = "main";
            copyToRoot = [
              self'.packages.atticus-server

              # Debugging utilities for `fly ssh console`
              pkgs.busybox

              # Now required by the fly.io sshd
              pkgs.dockerTools.fakeNss
            ];
            config = {
              Entrypoint = [ "/bin/atticusd" ];
              Env = [
                "SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt"
              ];
            };
          };

          # Deprecated alias
          attic-server-image = self'.packages.atticus-server-image;
        };
      })

      (lib.mkIf (pkgs.stdenv.hostPlatform.system == "x86_64-linux") {
        packages = {
          atticus-server-image-aarch64 = let
            eval = evalCross {
              system = "aarch64-linux";
              pkgs = pkgs.pkgsCross.aarch64-multiplatform;
            };

          in eval.config.packages.atticus-server-image;

          # Deprecated alias
          attic-server-image-aarch64 = self'.packages.atticus-server-image-aarch64;
        };

        # In legacyPackages so that `nix flake show` and `nix flake check` don't walk them
        legacyPackages.cross.riscv64-linux = let
          eval = evalCross {
            system = "riscv64-linux";
            pkgs = pkgs.pkgsCross.riscv64;
          };
        in {
          inherit (eval.config.packages) atticus atticus-client atticus-server;
        };
      })
    ]);
  };
}
