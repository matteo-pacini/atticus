{ lib, makeCranePkgs }:

let
  makePackages = pkgs: let
    cranePkgs = makeCranePkgs pkgs;
    cranePkgsStatic = makeCranePkgs pkgs.pkgsStatic;

    packages = {
      default = packages.atticus;

      atticus = cranePkgs.attic;
      atticus-client = cranePkgs.attic-client;
      atticus-server = cranePkgs.attic-server;

      atticus-static = cranePkgsStatic.attic;
      atticus-client-static = cranePkgsStatic.attic-client;
      atticus-server-static = cranePkgsStatic.attic-server;

      # Deprecated aliases
      attic = packages.atticus;
      attic-client = packages.atticus-client;
      attic-server = packages.atticus-server;
      attic-static = packages.atticus-static;
      attic-client-static = packages.atticus-client-static;
      attic-server-static = packages.atticus-server-static;
    }
    // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
      atticus-server-image = pkgs.dockerTools.buildImage {
        name = "atticus-server";
        tag = "main";
        copyToRoot = [
          packages.atticus-server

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
      attic-server-image = packages.atticus-server-image;
    }
    # Keyed on the host system, so the cross package set doesn't recurse.
    // lib.optionalAttrs (pkgs.stdenv.hostPlatform.system == "x86_64-linux") {
      atticus-server-image-aarch64 =
        (makePackages pkgs.pkgsCross.aarch64-multiplatform).atticus-server-image;

      # Deprecated alias
      attic-server-image-aarch64 = packages.atticus-server-image-aarch64;
    };
  in packages;
in
makePackages
