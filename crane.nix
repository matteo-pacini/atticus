# For distribution from this repository as well as CI, we use Crane to build
# Atticus.

{ stdenv
, lib
, buildPackages
, craneLib
, runCommand
, writeClosure
, pkg-config
, installShellFiles
, jq

, nix
, boost
, libarchive

, extraPackageArgs ? {}
}:

let
  version = "0.1.0";

  ignoredPaths = [
    ".ci"
    ".github"
    "flake"
    "integration-tests"
    "nixos"
    "scripts"
    "target"
  ];

  src = lib.cleanSourceWith {
    # Markdown files, Nix files and flake.lock are not read by the build.
    # Keeping them out of `src` stops a docs-only or packaging-only change from
    # rebuilding every package. The exception is attic/src/testing/test_nar/drv:
    # the nix_store tests embed Nix files from it with include_bytes!.
    filter = name: type:
      !(type == "directory" && builtins.elem (baseNameOf name) ignoredPaths)
      && !(type == "regular" && lib.hasSuffix ".md" name)
      && !(type == "regular" && (lib.hasSuffix ".nix" name || baseNameOf name == "flake.lock")
           && !lib.hasInfix "/attic/src/testing/test_nar/drv/" name);
    src = lib.cleanSource ./.;
  };

  nativeBuildInputs = [
    pkg-config
    installShellFiles
  ];

  buildInputs = [
    nix boost
    libarchive
  ];

  crossArgs = let
    rustTargetSpec = stdenv.hostPlatform.rust.rustcTargetSpec;
    rustTargetSpecEnv = lib.toUpper (builtins.replaceStrings [ "-" ] [ "_" ] rustTargetSpec);
  in lib.optionalAttrs (stdenv.hostPlatform != stdenv.buildPlatform) {
    depsBuildBuild = [ buildPackages.stdenv.cc ];

    CARGO_BUILD_TARGET = rustTargetSpec;
    "CARGO_TARGET_${rustTargetSpecEnv}_LINKER" = "${stdenv.cc.targetPrefix}cc";
  };

  # pkgsStatic passes `-static` through NIX_CFLAGS_LINK. Crane also puts the
  # build platform's (glibc) cc wrapper in nativeBuildInputs to link build
  # scripts, and that wrapper reads the same variable, so the build scripts
  # fail to link against glibc's shared objects. Only the target's wrapper
  # gets the flag.
  staticArgs = lib.optionalAttrs stdenv.hostPlatform.isStatic {
    preConfigure = ''
      export NIX_CFLAGS_LINK_${stdenv.cc.suffixSalt}="$NIX_CFLAGS_LINK"
      unset NIX_CFLAGS_LINK
    '';
  };

  # For binaries that link libnixstore statically:
  #
  # - The static libstdc++ is not position-independent, so they cannot be
  #   static PIE.
  # - Nix's pkg-config files list their static archives in no dependency
  #   order (Nix's own Meson build links them inside --start-group). GNU ld
  #   scans each archive once and leaves symbols undefined; lld does not
  #   depend on the order.
  # - rustc links musl targets with -nodefaultlibs, and Rust's
  #   compiler_builtins stands in for libgcc but has no __clear_cache.
  #   pcre2's JIT (via Nix's libgit2) calls it on targets whose instruction
  #   cache must be flushed, such as aarch64. Link-args go after
  #   compiler_builtins, so libgcc only supplies what is still undefined.
  #
  # Cargo merges CARGO_BUILD_RUSTFLAGS with `build.rustflags` and, with a
  # `--target`, applies it to target code only.
  staticNixStoreArgs = lib.optionalAttrs stdenv.hostPlatform.isStatic {
    nativeBuildInputs = nativeBuildInputs ++ [ buildPackages.lld ];
    CARGO_BUILD_RUSTFLAGS = "-C relocation-model=static -C link-arg=-fuse-ld=lld -C link-arg=-lgcc";
  };

  # pkgsStatic propagates buildInputs, so the package would record the static
  # Nix, boost and libarchive dev outputs, and their closures, as runtime
  # references of a self-contained binary.
  staticPackageArgs = lib.optionalAttrs stdenv.hostPlatform.isStatic {
    postFixup = ''
      rm $out/nix-support/propagated-build-inputs
      rmdir --ignore-fail-on-non-empty $out/nix-support
    '';
  };

  extraArgs = crossArgs // staticArgs // extraPackageArgs;

  cargoArtifacts = craneLib.buildDepsOnly ({
    pname = "atticus";
    inherit src version nativeBuildInputs buildInputs;

    # By default it's "use-symlink", which causes Crane's `inheritCargoArtifactsHook`
    # to copy the artifacts using `cp --no-preserve=mode` which breaks the executable
    # bit of bindgen's build-script binary.
    #
    # With `use-zstd`, the cargo artifacts are archived in a `tar.zstd`. This is
    # actually set if you use `buildPackage` without passing `cargoArtifacts`.
    installCargoArtifactsMode = "use-zstd";
  } // staticNixStoreArgs // extraArgs);

  mkAttic = {
    packages,
  }: let
    cargoPackageArgs = map (p: "-p ${p}") packages;
  in craneLib.buildPackage ({
    pname = "atticus";
    inherit src version nativeBuildInputs buildInputs cargoArtifacts;

    ATTICUS_DISTRIBUTOR = "atticus";

    # See comment in `attic-tests`
    doCheck = false;

    cargoExtraArgs = lib.concatStringsSep " " cargoPackageArgs;

    postInstall = lib.optionalString (stdenv.hostPlatform == stdenv.buildPlatform) ''
      if [[ -f $out/bin/atticus ]]; then
        installShellCompletion --cmd atticus \
          --bash <($out/bin/atticus gen-completions bash) \
          --zsh <($out/bin/atticus gen-completions zsh) \
          --fish <($out/bin/atticus gen-completions fish)
      fi
    '';

    meta = with lib; {
      description = "Multi-tenant Nix binary cache system";
      homepage = "https://github.com/matteo-pacini/atticus";
      license = licenses.asl20;
      maintainers = with maintainers; [ zhaofengli ];
      platforms = platforms.linux ++ platforms.darwin;
      mainProgram = "atticus";
    };

    passthru = {
      inherit nix;
    };
  } // staticNixStoreArgs // staticPackageArgs // extraArgs);

  attic = mkAttic {
    packages = ["attic-client" "attic-server"];
  };

  # Client-only package.
  attic-client = mkAttic {
    packages = ["attic-client"];
  };

  # Server-only package with fat LTO enabled.
  #
  # Because of Cargo's feature unification, the common `attic` crate always
  # has the `nix_store` feature enabled if the client and server are built
  # together, leading to `atticusd` linking against `libnixstore` as well. This
  # package is slimmer with more optimization.
  #
  # We don't enable fat LTO in the default `attic` package since it
  # dramatically increases build time.
  attic-server = craneLib.buildPackage ({
    pname = "atticus-server";

    # We don't pull in the common cargoArtifacts because the feature flags
    # and LTO configs are different
    inherit src version nativeBuildInputs buildInputs;

    # See comment in `attic-tests`
    doCheck = false;

    cargoExtraArgs = "-p attic-server";

    CARGO_PROFILE_RELEASE_LTO = "fat";
    CARGO_PROFILE_RELEASE_CODEGEN_UNITS = "1";

    meta = {
      license = lib.licenses.asl20;
      mainProgram = "atticusd";
    };
  } // staticPackageArgs // extraArgs);

  # Atticus interacts with Nix directly and its tests require trusted-user access
  # to nix-daemon to import NARs, which is not possible in the build sandbox.
  # In the CI pipeline, we build the test executable inside the sandbox, then
  # run it outside.
  attic-tests = craneLib.mkCargoDerivation ({
    pname = "attic-tests";

    inherit src version buildInputs cargoArtifacts;

    nativeBuildInputs = nativeBuildInputs ++ [ jq ];

    doCheck = true;

    buildPhaseCargoCommand = "";
    checkPhaseCargoCommand = "cargoWithProfile test --no-run --message-format=json >cargo-test.json";
    doInstallCargoArtifacts = false;

    installPhase = ''
      runHook preInstall

      mkdir -p $out/bin
      jq -r 'select(.reason == "compiler-artifact" and .profile.test and .executable) | .executable' <cargo-test.json | \
        xargs -I _ cp _ $out/bin

      runHook postInstall
    '';
  } // extraArgs);
in {
  inherit cargoArtifacts attic attic-client attic-server attic-tests;
}
