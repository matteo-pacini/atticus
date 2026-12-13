{
  description = "A Nix binary cache server";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";
    nixpkgs-stable.url = "github:NixOS/nixpkgs/nixos-26.11";

    crane.url = "github:ipetkov/crane";

    flake-compat = {
      url = "github:edolstra/flake-compat";
      flake = false;
    };

    # Used only by the public cache's host, nixosConfigurations.cache (infra/).
    agenix = {
      url = "github:ryantm/agenix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    disko = {
      url = "github:nix-community/disko";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, nixpkgs-stable, crane, agenix, disko, ... }: let
    inherit (nixpkgs) lib;

    systems = [
      "x86_64-linux"
      "aarch64-linux"
      "riscv64-linux"
      "aarch64-darwin"
    ];

    # The Rust toolchain to build and develop with. null uses nixpkgs' default
    # toolchain. Otherwise, a function from a package set to the toolchain: it
    # is called with each package set the build uses (native, static, cross),
    # and must return one package providing `rustc`, `cargo`, `clippy` and
    # `rustfmt` for that package set's target, with the standard library
    # source at `lib/rustlib/src/rust/library`.
    toolchain = null;

    makeCranePkgs = pkgs: let
      craneLib = builtins.foldl' (acc: f: f acc) pkgs [
        crane.mkLib
        (craneLib:
          if toolchain == null then craneLib
          else craneLib.overrideToolchain toolchain
        )
      ];
    in pkgs.callPackage ./crane.nix {
      inherit craneLib;
    };

    makePackages = import ./flake/packages.nix { inherit lib makeCranePkgs; };

    perSystem = lib.genAttrs systems (system: let
      pkgs = nixpkgs.legacyPackages.${system};
      packages = makePackages pkgs;
      nixVersions = import ./flake/nix-versions.nix {
        inherit lib pkgs;
        cranePkgs = makeCranePkgs pkgs;
      };
    in {
      inherit packages;
      inherit (nixVersions) internalMatrix;

      devShells = import ./flake/devshells.nix {
        inherit lib pkgs packages toolchain;
        agenix = agenix.packages.${system}.agenix;
        nixVersionsManifest = nixVersions.manifestFile;
      };

      checks = lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux (
        import ./flake/integration-tests.nix { inherit lib system nixpkgs nixpkgs-stable self; }
        // import ./flake/module-checks.nix { inherit lib pkgs system nixpkgs nixpkgs-stable self; }
        // lib.optionalAttrs (system == "x86_64-linux") {
          cache-host = import ./infra/nixos/vm-test.nix { inherit pkgs agenix; };
        }
      );
    });

    forAllSystems = name: lib.mapAttrs (_: outputs: outputs.${name}) perSystem;
  in {
    packages = forAllSystems "packages";
    devShells = forAllSystems "devShells";
    checks = forAllSystems "checks";
    internalMatrix = forAllSystems "internalMatrix";

    # In legacyPackages so that `nix flake show` and `nix flake check` don't walk them
    legacyPackages.x86_64-linux.cross.riscv64-linux = {
      inherit (makePackages nixpkgs.legacyPackages.x86_64-linux.pkgsCross.riscv64)
        atticus atticus-client atticus-server;
    };

    overlays.default = import ./flake/overlays.nix { inherit makeCranePkgs; };

    nixosModules = import ./flake/nixos.nix { overlay = self.overlays.default; };

    # The public cache's host (infra/).
    nixosConfigurations.cache = lib.nixosSystem {
      modules = [
        self.nixosModules.atticusd
        agenix.nixosModules.default
        disko.nixosModules.disko
        ./infra/nixos/hetzner
      ];
    };
  };
}
