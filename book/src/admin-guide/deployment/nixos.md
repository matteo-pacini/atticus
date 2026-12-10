# Deploying to NixOS

Atticus provides [a NixOS module](https://github.com/matteo-pacini/atticus/blob/main/nixos/atticusd.nix) that allows you to deploy the Atticus Server on a NixOS machine.

## Prerequisites

1. A machine running NixOS
1. _(Optional)_ A dedicated bucket on S3 or a S3-compatible storage service
    - You can either [set up Minio](https://search.nixos.org/options?query=services.minio) or use a hosted service like [Backblaze B2](https://www.backblaze.com/b2/docs) and [Cloudflare R2](https://developers.cloudflare.com/r2).
1. _(Optional)_ A PostgreSQL database

## Generating the Credentials File

The RS256 JWT secret can be generated with the `openssl` utility:

```bash
nix run nixpkgs#openssl -- genrsa -traditional 4096 | base64 -w0
```

Create a file on the server containing the following contents:

```
ATTICUS_SERVER_TOKEN_RS256_SECRET_BASE64="output from above"
```

The older `ATTIC_SERVER_*` variable names are still accepted but deprecated: `atticusd` prints a deprecation warning when it reads one.

Ensure the file is only accessible by root.

## Importing the Module

You can import the module in one of two ways:

- Ad-hoc: Import the `nixos/atticusd.nix` from [the repository](https://github.com/matteo-pacini/atticus).
- Flakes: Add `github:matteo-pacini/atticus` as an input, then import `atticus.nixosModules.atticusd`.

Importing `nixosModules.atticusd` (or the deprecated `nixosModules.atticd`, or `nixos/atticusd.nix` by path) disables the `services.atticd` module that ships with nixpkgs.
You cannot use both.
Existing `services.atticd.*` settings are redirected to `services.atticusd.*` with a rename warning.
To keep using nixpkgs' own module instead, do not import this module.
Applying this flake's overlay together with nixpkgs' module is unsupported: its `attic-server` no longer has `bin/atticadm`, so nixpkgs' `atticd-atticadm` breaks.

## Configuration

> Note: These options are subject to change.

```nix
{
  services.atticusd = {
    enable = true;

    # Replace with absolute path to your environment file
    environmentFile = "/etc/atticusd.env";

    settings = {
      listen = "[::]:8080";

      jwt = { };

      # Data chunking
      #
      # Warning: If you change any of the values here, it will be
      # difficult to reuse existing chunks for newly-uploaded NARs
      # since the cutpoints will be different. As a result, the
      # deduplication ratio will suffer for a while after the change.
      chunking = {
        # The minimum NAR size to trigger chunking
        #
        # If 0, chunking is disabled entirely for newly-uploaded NARs.
        # If 1, all NARs are chunked.
        nar-size-threshold = 64 * 1024; # 64 KiB

        # The preferred minimum size of a chunk, in bytes
        min-size = 16 * 1024; # 16 KiB

        # The preferred average size of a chunk, in bytes
        avg-size = 64 * 1024; # 64 KiB

        # The preferred maximum size of a chunk, in bytes
        max-size = 256 * 1024; # 256 KiB
      };
    };
  };
}
```

After the new configuration is deployed, the Atticus Server will be accessible on port 8080.
It's highly recommended to place it behind a reverse proxy like [NGINX](https://nixos.wiki/wiki/Nginx) to provide HTTPS.

## Operations

The NixOS module installs the `atticusd-atticusadm` wrapper which runs the `atticusadm` command as the `atticd` user.
Use this command to [generate new tokens](../../reference/atticusadm-cli.md#atticusadm-make-token) to be distributed to users.
The `atticd-atticadm` wrapper is still installed, but it is deprecated: it prints a warning and runs `atticusd-atticusadm`.

The service keeps the `atticd` names, so existing deployments keep their data: the systemd unit is `atticd.service`, it runs as the `atticd` user and group, and its default state lives in `/var/lib/atticd`.
Use `systemctl status atticd` and `journalctl -u atticd` to inspect it.
