# User Guide

## Logging in

You should have received an `atticus login` command from an admin like the following:

```
atticus login central https://atticus.domain.tld/ eyJ...
```

The `atticus` client can work with multiple servers at the same time.
To select the `foo` cache from server `central`, use one of the following:

- `foo`, if the `central` server is configured as the default
- `central:foo`

To configure the default server, set `default-server` in `~/.config/atticus/config.toml`.
If that file does not exist but `~/.config/attic/config.toml` does, `atticus` reads the latter, prints a deprecation warning, and writes any changes back to it (see [Migrating from Attic](../migrating-from-attic.md)).

Use `NIX_SSL_CERT_FILE` to select a PEM CA bundle for HTTPS, overriding the
default trust roots and `SSL_CERT_FILE`.
When it is set and non-empty, `atticus` trusts only the certificates in that bundle.
If the file cannot be read, contains no certificates, or contains an invalid certificate, `atticus` fails with an error and does not fall back to other roots.
An empty value is treated as unset.

When `NIX_SSL_CERT_FILE` is unset, `atticus` uses the operating system's trust roots:

- On Linux, the files named by `SSL_CERT_FILE` or `SSL_CERT_DIR`, or else the system bundle. On NixOS, that bundle follows `security.pki`.
- On macOS, the Keychain.

On macOS, Nix's shell profile and nix-darwin set `NIX_SSL_CERT_FILE`, so `atticus` uses the same bundle as `nix` rather than the Keychain.
A CA that exists only in the Keychain, such as one installed by MDM, must be added to that bundle, for example with nix-darwin's `security.pki.certificateFiles`.

`atticus` does not read the `ssl-cert-file` setting from `nix.conf`.
`NIX_SSL_CERT_FILE` affects only the `atticus` client, not `atticusd`.

## Enabling a cache

To configure Nix to automatically use cache `foo`:

```
atticus use foo
```

This adds the binary cache to your `~/.config/nix/nix.conf` and configures the credentials required to access it.

If you wish to configure Nix manually, you can view the binary cache endpoint and the cache public key:

```console
$ atticus cache info foo
               Public: true
           Public Key: foo:WcnO6s4aVkB6CKRaPPpKvHLZykWXASV6c+/Ssg8uQEY=
Binary Cache Endpoint: https://atticus.domain.tld/foo
      Store Directory: /nix/store
             Priority: 41
  Upstream Cache Keys: ["cache.nixos.org-1"]
     Retention Period: Global Default
```

On NixOS, you can configure the cache declaratively in your system configuration with the above information:

```nix
{
  nix.settings = {
    substituters = [
      "https://atticus.domain.tld/foo"
    ];
    trusted-public-keys = [
      "foo:WcnO6s4aVkB6CKRaPPpKvHLZykWXASV6c+/Ssg8uQEY="
    ];
  };
}
```

## Disabling a cache

To configure Nix to no longer use a cache, remove the corresponding entries from the list of `substituters` and `trusted-public-keys` in `~/.config/nix/nix.conf`

## Pushing to the cache

To push a store path to cache `foo`:

```bash
atticus push foo /nix/store/...
```

Other examples include:

```bash
atticus push foo ./result
atticus push foo /run/current-system
```
