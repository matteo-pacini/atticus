# Atticus

**Atticus** is a self-hostable, multi-tenant Nix binary cache server.
It stores data on local disk, in S3-compatible storage or in Google Cloud Storage, keeps its metadata in SQLite or PostgreSQL, and has support for global deduplication and garbage collection.

Atticus is a fork of [Attic](https://github.com/zhaofengli/attic) by Zhaofeng Li.

Atticus is an early prototype.

```
⚙️ Pushing 5 paths to "demo" on "local" (566 already cached, 2001 in upstream)...
✅ gnvi1x7r8kl3clzx0d266wi82fgyzidv-steam-run-fhs (29.69 MiB/s)
✅ rw7bx7ak2p02ljm3z4hhpkjlr8rzg6xz-steam-fhs (30.56 MiB/s)
✅ y92f9y7qhkpcvrqhzvf6k40j6iaxddq8-0p36ammvgyr55q9w75845kw4fw1c65ln-source (19.96 MiB/s)
🕒 vscode-1.74.2        ███████████████████████████████████████  345.66 MiB (41.32 MiB/s)
🕓 zoom-5.12.9.367      ███████████████████████████              329.36 MiB (39.47 MiB/s)
```

## Goals

- **Multi-Tenancy**: Create a private cache for yourself, and one for friends and co-workers. Tenants are mutually untrusting and cannot pollute the views of other caches.
- **Global Deduplication**: Individual caches (tenants) are simply restricted views of the content-addressed NAR Store and Chunk Store. When paths are uploaded, a mapping is created to grant the local cache access to the global NAR.
- **Managed Signing**: Signing is done on-the-fly by the server when store paths are fetched. The user pushing store paths does not have access to the signing key.
- **Scalability**: Atticus can be easily replicated. It's designed to be deployed to serverless platforms like fly.io but also works nicely in a single-machine setup.
- **Garbage Collection**: Unused store paths can be garbage-collected in an LRU manner.

## Quick start

### Try it locally

```sh
nix shell github:matteo-pacini/atticus
atticusd
```

On its first run, `atticusd` writes `~/.config/atticus/server.toml` (SQLite and local storage under `~/.local/share/atticus`) and prints an `atticus login` command with a root token.
In another shell:

```sh
atticus login local http://localhost:8080 <token>
atticus cache create hello
atticus push hello $(which atticus)
atticus use hello      # adds the cache to your Nix substituters
```

Give other people their own tokens with `atticusadm`, scoped by cache-name patterns:

```sh
atticusadm make-token --sub alice --validity '3 months' \
  --pull 'alice-*' --push 'alice-*' --create-cache 'alice-*'
```

The [Tutorial](https://github.com/matteo-pacini/atticus/wiki/Tutorial) walks through this in about 15 minutes, and it works on macOS too.

### NixOS

Add the flake input `atticus.url = "github:matteo-pacini/atticus";`, then:

```nix
{
  imports = [ atticus.nixosModules.atticusd ];

  services.atticusd = {
    enable = true;
    # Must not be in the Nix store.
    environmentFile = "/etc/atticusd.env";
    settings = {
      api-endpoint = "https://cache.example.com/";
      allowed-hosts = [ "cache.example.com" ];
      # Required: there are no built-in chunking defaults.
      chunking = {
        nar-size-threshold = 65536;
        min-size = 16384;
        avg-size = 65536;
        max-size = 262144;
      };
    };
  };
}
```

Create the environment file with the JWT signing key:

```sh
sudo sh -c 'umask 077; echo "ATTICUS_SERVER_TOKEN_RS256_SECRET_BASE64=\"$(openssl genrsa -traditional 4096 | base64 -w0)\"" > /etc/atticusd.env'
```

The module defaults to SQLite and local storage under `/var/lib/atticd`, runs the `atticd` systemd unit, and checks the configuration at build time.
Make tokens with `sudo atticusd-atticusadm make-token …`.
See [NixOS deployment](https://github.com/matteo-pacini/atticus/wiki/Admin-Guide-NixOS).

## Configuration

`atticusd` reads its configuration from `-f/--config`, else from the base64 in `ATTICUS_SERVER_CONFIG_BASE64`, else from `~/.config/atticus/server.toml`.
Unknown top-level keys are an error. Check a file with `atticusd -f server.toml --mode check-config`.
Every key is described in the [configuration reference](https://github.com/matteo-pacini/atticus/wiki/Admin-Guide-Configuration).

In production, set the public endpoint and the allowed `Host` headers ([details](https://github.com/matteo-pacini/atticus/wiki/Admin-Guide-Configuration#listening-and-endpoints)):

```toml
listen = "[::]:8080"
api-endpoint = "https://cache.example.com/"
allowed-hosts = ["cache.example.com"]
```

**Storage** ([details](https://github.com/matteo-pacini/atticus/wiki/Admin-Guide-Configuration#storage)): local disk, S3-compatible storage, or Google Cloud Storage.
Without `[storage.credentials]`, S3 credentials come from the AWS SDK's default chain, for example `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`.

```toml
[storage]
type = "local"
path = "/var/lib/atticd/storage"
```

```toml
[storage]
type = "s3"
region = "us-east-1"
bucket = "my-cache"
endpoint = "https://s3.example.com"  # optional, for R2, MinIO, Garage, …

[storage.credentials]
access_key_id = "…"
secret_access_key = "…"
```

```toml
[storage]
type = "gcs"
bucket = "my-cache"
credentials-file = "…"  # optional; Application Default Credentials otherwise
```

**Database** ([details](https://github.com/matteo-pacini/atticus/wiki/Admin-Guide-Configuration#database)): SQLite, or PostgreSQL for production.
If `url` is omitted, it is read from `ATTICUS_SERVER_DATABASE_URL`.

```toml
[database]
url = "sqlite:///var/lib/atticd/server.db?mode=rwc"
# url = "postgresql:///atticd?host=/run/postgresql"
```

**Chunking** ([details](https://github.com/matteo-pacini/atticus/wiki/Admin-Guide-Configuration#chunking), [tuning](https://github.com/matteo-pacini/atticus/wiki/Admin-Guide-Chunking)): the table is required. These are the values `atticusd` writes on first run.
Changing them later lowers deduplication for a while, because new chunks no longer line up with old ones.

```toml
[chunking]
nar-size-threshold = 65536  # 0 disables chunking
min-size = 16384
avg-size = 65536
max-size = 262144
```

**Compression** ([details](https://github.com/matteo-pacini/atticus/wiki/Admin-Guide-Configuration#compression)): `none`, `brotli`, `zstd` (the default) or `xz`.

```toml
[compression]
type = "zstd"
# level = 8
```

**Garbage collection** ([details](https://github.com/matteo-pacini/atticus/wiki/Admin-Guide-Configuration#garbage-collection)): runs every 12 hours by default; `interval = "0"` turns the periodic run off.
Time-based retention is off unless you set a default, or one per cache with `atticus cache configure <cache> --retention-period '1 month'`.
Run it once by hand with `atticusd --mode garbage-collector-once`.

```toml
[garbage-collection]
interval = "12 hours"
default-retention-period = "6 months"
```

**JWT** ([details](https://github.com/matteo-pacini/atticus/wiki/Admin-Guide-Configuration#jwt-signing)): set one of `token-rs256-secret-base64`, `token-rs256-pubkey-base64` (verify only) or `token-hs256-secret-base64`, either here or through the matching `ATTICUS_SERVER_TOKEN_*_BASE64` environment variable.
Use an RSA key of at least 3072 bits, or an HS256 secret of at least 32 random bytes. RSA keys under 3072 bits and HS256 secrets under 32 bytes print a warning; RSA keys under 2048 or over 4096 bits, or with a public exponent other than 65537, and HS256 secrets under 12 bytes are refused.
Changing anything in `[jwt]` invalidates existing tokens.

```toml
[jwt]
# token-bound-issuer = "my-issuer"
# token-bound-audiences = ["my-audience"]

[jwt.signing]
token-rs256-secret-base64 = "…"  # openssl genrsa -traditional 4096 | base64 -w0
```

## Running in production

- Put `atticusd` behind a reverse proxy that terminates HTTPS: see [Reverse proxy](https://github.com/matteo-pacini/atticus/wiki/Admin-Guide-Reverse-Proxy) for nginx and Caddy.
- Set `api-endpoint` and `allowed-hosts`.
- To scale out, run `atticusd --mode db-migrations` on each upgrade, then any number of `atticusd --mode api-server` instances and a single `atticusd --mode garbage-collector`, sharing one PostgreSQL database and one S3 or Google Cloud Storage bucket.

## Documentation

The documentation lives in the [wiki](https://github.com/matteo-pacini/atticus/wiki):

- [Tutorial](https://github.com/matteo-pacini/atticus/wiki/Tutorial), [User Guide](https://github.com/matteo-pacini/atticus/wiki/User-Guide) and [FAQs](https://github.com/matteo-pacini/atticus/wiki/FAQs)
- [Admin Guide](https://github.com/matteo-pacini/atticus/wiki/Admin-Guide): [configuration](https://github.com/matteo-pacini/atticus/wiki/Admin-Guide-Configuration), [NixOS](https://github.com/matteo-pacini/atticus/wiki/Admin-Guide-NixOS), [chunking](https://github.com/matteo-pacini/atticus/wiki/Admin-Guide-Chunking), [reverse proxy](https://github.com/matteo-pacini/atticus/wiki/Admin-Guide-Reverse-Proxy)
- CLI reference: [`atticus`](https://github.com/matteo-pacini/atticus/wiki/CLI-atticus), [`atticusd`](https://github.com/matteo-pacini/atticus/wiki/CLI-atticusd), [`atticusadm`](https://github.com/matteo-pacini/atticus/wiki/CLI-atticusadm)

## Coming from Attic

Atticus keeps Attic's protocol, so clients and servers of both can be mixed.
It differs in naming, security defaults, performance fixes and supported platforms.
See [Differences from Attic](https://github.com/matteo-pacini/atticus/wiki/Differences-from-Attic) for a summary by theme.
To move an existing deployment, follow [Migrating from Attic](https://github.com/matteo-pacini/atticus/wiki/Migrating-from-Attic).

## Development

See [`AGENTS.md`](AGENTS.md) for building and testing.

## Licensing

Atticus is a fork of [Attic](https://github.com/zhaofengli/attic) by Zhaofeng Li.

Copyright 2022 Zhaofeng Li and the Attic contributors\
Copyright 2026 Matteo Pacini and the Atticus contributors

This program is free software: you can redistribute it and/or modify it under
the terms of the GNU Affero General Public License as published by the Free
Software Foundation, either version 3 of the License, or (at your option) any
later version. See `LICENSE`.

This program is distributed in the hope that it will be useful, but WITHOUT ANY
WARRANTY; without even the implied warranty of MERCHANTABILITY or FITNESS FOR A
PARTICULAR PURPOSE. See the GNU Affero General Public License for more details.

Code derived from upstream Attic is also available under the Apache License,
Version 2.0. See `LICENSE-APACHE`.

By contributing, you agree that your contributions are licensed under AGPL-3.0-or-later.
