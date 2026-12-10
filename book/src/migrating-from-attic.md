# Migrating from Attic

Atticus is a fork of [Attic](https://github.com/zhaofengli/attic).
This page lists everything that changes when you switch an existing Attic client or server to Atticus.

Nothing is moved or rewritten for you.
Old configuration paths, environment variables, flake attributes and NixOS options keep working, with a deprecation warning, so you can migrate at your own pace.
The binaries are the exception: they are renamed with no fallback.

## Binaries

| Attic | Atticus |
|---|---|
| `attic` (client) | `atticus` |
| `atticd` (server) | `atticusd` |
| `atticadm` (admin) | `atticusadm` |

The old names are not installed, not even as symlinks.
Anything that calls them by name must be updated:

- Scripts and CI jobs that run `attic push`, `atticd --mode …` or `atticadm make-token` must call `atticus`, `atticusd` and `atticusadm`.
- The server container image's entrypoint is `/bin/atticusd`.
  `docker run <image> <args>` keeps working, but `--entrypoint /bin/atticd` or `exec atticadm` inside the container fails.
- This flake's overlay also replaces nixpkgs' `attic-client` and `attic-server` packages with Atticus, which have only the new binary names.
  If you use nixpkgs' own `services.atticd` module together with this overlay, the server still starts, but nixpkgs' `atticd-atticadm` wrapper fails because it runs `bin/atticadm`.
  Use this flake's NixOS module instead (see [below](#nixos-module)).

## Configuration files

| | Atticus | Deprecated fallback |
|---|---|---|
| Client | `$XDG_CONFIG_HOME/atticus/config.toml` | `$XDG_CONFIG_HOME/attic/config.toml` |
| Server | `$XDG_CONFIG_HOME/atticus/server.toml` | `$XDG_CONFIG_HOME/attic/server.toml` |

`$XDG_CONFIG_HOME` defaults to `~/.config`.
The same rules apply to the client and the server:

- If the new file exists, it is used.
  If the old file exists too, it is ignored with a warning.
- If only the old file exists, it is used with a warning.
- If neither exists, the new path is used.

The client writes changes (for example from `atticus login`) back to the file it loaded, so a client that loaded the old file keeps updating the old file.
To migrate, move the file to the new path yourself.

For the server, a config file passed with `-f`/`--config` or through `ATTICUS_SERVER_CONFIG_BASE64` takes precedence over both XDG paths, as before.

When `atticusd` runs without any configuration, it creates a new setup with its data in `$XDG_DATA_HOME/atticus` (default `~/.local/share/atticus`).
If `$XDG_DATA_HOME/attic/server.db` exists at that point, it prints a warning that the old data is not being used.
An existing `~/.config/attic/server.toml` is picked up by the fallback above, so the first-run setup does not run, and the server keeps using the database and storage paths written in that file.

## Server environment variables

Every `ATTIC_SERVER_*` variable has an `ATTICUS_SERVER_*` replacement:

| Atticus | Deprecated |
|---|---|
| `ATTICUS_SERVER_CONFIG_BASE64` | `ATTIC_SERVER_CONFIG_BASE64` |
| `ATTICUS_SERVER_DATABASE_URL` | `ATTIC_SERVER_DATABASE_URL` |
| `ATTICUS_SERVER_TOKEN_RS256_PUBKEY_BASE64` | `ATTIC_SERVER_TOKEN_RS256_PUBKEY_BASE64` |
| `ATTICUS_SERVER_TOKEN_RS256_SECRET_BASE64` | `ATTIC_SERVER_TOKEN_RS256_SECRET_BASE64` |
| `ATTICUS_SERVER_TOKEN_HS256_SECRET_BASE64` | `ATTIC_SERVER_TOKEN_HS256_SECRET_BASE64` |

Each variable is resolved on its own:

- If the new name is set, it is used.
  If the old name is set too, it is ignored with a warning.
- If only the old name is set, it is used with a warning.

For the three `TOKEN_*` variables, a variable set to the empty string counts as unset.
For `CONFIG_BASE64` and `DATABASE_URL`, an empty value counts as set.

The JWT signing key is taken from the configuration file first.
If the file does not configure one, the environment is tried in this order: RS256 public key, RS256 secret, HS256 secret.
Old and new names are resolved per variable before this order applies.
For example, with `ATTICUS_SERVER_TOKEN_HS256_SECRET_BASE64` and `ATTIC_SERVER_TOKEN_RS256_SECRET_BASE64` both set, the server uses the RS256 secret from the old name and warns about it.
Variables after the first one found are not read, so they produce no warning.

The warnings are printed to stderr (and so end up in the journal under systemd):

```
warning: ATTIC_SERVER_DATABASE_URL is deprecated and will be removed in a future version; use ATTICUS_SERVER_DATABASE_URL instead
warning: ignoring ATTIC_SERVER_DATABASE_URL because ATTICUS_SERVER_DATABASE_URL is set; ATTIC_SERVER_DATABASE_URL is deprecated and will be removed in a future version
```

The configuration file warnings have the same wording, with the full file paths in place of the variable names.

## Build-time distributor

When building the client yourself, set `ATTICUS_DISTRIBUTOR` to name your distribution.
`ATTIC_DISTRIBUTOR` is still accepted, without a warning.
The value appears in the client's User-Agent, which is now `Atticus/attic-client (<distributor>)` instead of `Attic/attic-client (<distributor>)`.
Update any proxy or firewall rule that matches on `Attic/`.

## Flake packages

| Atticus | Alias |
|---|---|
| `atticus` (also `default`) | `attic` |
| `atticus-client` | `attic-client` |
| `atticus-server` | `attic-server` |
| `atticus-static` | `attic-static` |
| `atticus-client-static` | `attic-client-static` |
| `atticus-server-static` | `attic-server-static` |
| `atticus-server-image` | `attic-server-image` |
| `atticus-server-image-aarch64` | `attic-server-image-aarch64` |

The aliases point to the same packages and print no warning.
The overlay provides `atticus`, `atticus-client` and `atticus-server`, and also overrides `attic`, `attic-client` and `attic-server`.

## NixOS module

| Atticus | Deprecated |
|---|---|
| `nixosModules.atticusd` | `nixosModules.atticd` |
| `nixos/atticusd.nix` | `nixos/atticd.nix` |
| `services.atticusd.*` | `services.atticd.*` |
| `atticusd-atticusadm` | `atticd-atticadm` |

Each deprecated name still works and produces a NixOS evaluation warning.
Every `services.atticd.<option>` is renamed to `services.atticusd.<option>`, and old and new definitions are merged.
`atticd-atticadm` prints a warning and runs `atticusd-atticusadm`.

nixpkgs ships its own `services.atticd` module.
Importing this flake's module, under either name or by path, disables nixpkgs' module, so you cannot use both.
To keep using nixpkgs' module, do not import this one.

## What keeps the `atticd` name

The NixOS module keeps these, because they hold existing data:

- the systemd unit `atticd.service`, so `systemctl … atticd` and `journalctl -u atticd` work as before;
- `StateDirectory = "atticd"` and the default paths `/var/lib/atticd/server.db` and `/var/lib/atticd/storage`;
- the default user and group `atticd`, which owns the local storage and is the PostgreSQL role name under peer authentication.

Renaming any of them would make the server start on an empty database, or fail to reach its storage or PostgreSQL, while the old data stays where it was.

## Compatibility with Attic

Atticus speaks the same protocol as Attic.
Atticus clients work with Attic servers, and Attic clients work with Atticus servers.
These are unchanged:

- the JWT permission claim `https://jwt.attic.rs/v1`, so existing tokens stay valid;
- the `X-Attic-*` HTTP headers;
- the API paths under `/_api/v1/` and `/<cache>/attic-cache-info`.

The Rust crates keep their names (`attic`, `attic-client`, `attic-server`, `attic-token`).
