# Development shells

{ lib, pkgs, packages, toolchain, nixVersionsManifest, agenix }:

let
  packageSets = with pkgs; {
    rustc = if toolchain == null then [
      rustc
    ] else [
      (toolchain pkgs)
    ];

    rust = [
      cargo-audit
      cargo-expand
      cargo-outdated
      cargo-edit
      cargo-udeps
      tokio-console
    ];

    linters = lib.optionals (toolchain == null) [
      clippy
      rustfmt
    ] ++ [
      editorconfig-checker
    ];

    utils = [
      jq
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
    ] ++ lib.optionals pkgs.stdenv.hostPlatform.isLinux [
      perf
    ];
  };
in
{
  default = pkgs.mkShell {
    inputsFrom = [
      packages.atticus
    ];

    packages = lib.flatten (lib.attrValues packageSets);

    env = {
      ATTICUS_DISTRIBUTOR = "dev";

      RUST_SRC_PATH = if toolchain == null
        then pkgs.rustPlatform.rustLibSrc
        else "${toolchain pkgs}/lib/rustlib/src/rust/library";

      NIX_PATH = "nixpkgs=${pkgs.path}";

      # Used to build/test with alternative Nix versions (see AGENTS.md).
      NIX_VERSIONS = nixVersionsManifest;
    };
  };

  # Provisioning and bootstrap of the public cache (infra/)
  infra = pkgs.mkShell {
    packages = with pkgs; [
      opentofu
      tflint
      hcloud
      awscli2
      nixos-anywhere
      age
      agenix
      openssl
      sqlite-interactive
      zstd
      jq
    ];

    env = {
      # agenix and age refuse to encrypt to, or decrypt from, recipients that
      # are not post-quantum.
      AGE_PQC_REQUIRED = "YES";
    };
  };

  demo = pkgs.mkShell {
    packages = [ packages.default ];

    shellHook = ''
      >&2 echo
      >&2 echo '🚀 Run `atticusd` to get started!'
      >&2 echo
    '';
  };
}
