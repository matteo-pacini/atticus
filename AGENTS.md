# AGENTS.md

Atticus is a fork of [zhaofengli/attic](https://github.com/zhaofengli/attic), a
self-hostable Nix binary cache. It is a Rust workspace (edition 2024) that is
built and packaged with Nix (flake-parts + crane).

## Environment

- Run every `cargo`/`just` command inside the dev shell (`direnv allow`, or
  `nix develop -c <cmd>`). The `attic` crate links libnixstore through a `cxx`
  bridge found via pkg-config (Nix >= 2.24, C++23). Outside the shell the build
  fails in `attic/build.rs`.
- The toolchain is nixpkgs `rustc`. There is no rustup and no
  `rust-toolchain.toml`. To pin another one for the packages and the dev shell,
  set `perSystem.attic.toolchain` to a function of the package set (contract in
  `flake/packages.nix`): normally built from nixpkgs' `rust_1_XX`, or, when a
  Rust newer than nixpkgs is needed, from a `rust-toolchain.toml` through
  rust-overlay, which adds a flake input.
- The MSRV is `rust-version` in the root `[workspace.package]`. It equals the
  rustc of the flake's `nixpkgs-stable` input; raise both together.
- `.cargo/config.toml` sets `--cfg tokio_unstable`. Do not export `RUSTFLAGS`:
  it replaces that setting and forces a full rebuild.
- The `nix_store` unit tests talk to the real nix-daemon. They need
  `/nix/store`, `nix-store`/`nix-instantiate` on `PATH`, and the current user in
  `trusted-users`, because they `nix-store --import` unsigned paths.

## Layout

| Crate | Path | Produces | Notes |
|---|---|---|---|
| `attic` | `attic/` | library | Shared types (`api/`), chunking, hashing, signing, Nix store FFI (`nix_store/`). |
| `attic-client` | `client/` | `atticus` | CLI: login, use, push, cache, watch-store. |
| `attic-server` | `server/` | `atticusd`, `atticusadm` | axum 0.8, SeaORM 2.0 (SQLite/PostgreSQL), storage `local`/`s3`. |
| `attic-token` | `token/` | library | JWT tokens. |

Other directories:

- `integration-tests/`: NixOS VM tests.
- `nixos/atticusd.nix`: the NixOS module (`nixos/atticd.nix` is a deprecated shim that imports it).
- Docs: the GitHub wiki, not the repo (see **User docs**).
- `flake/` and `crane.nix`: Nix packaging.

## Verifying a change

Run these from the repo root, in order. Warm times on a 72-core machine; a first run in a fresh target dir takes a few minutes.

| # | Command | When | Time | CI gate? |
|---|---|---|---|---|
| 1 | `cargo fmt --check` | always | <1s | yes (`lint.yml`) |
| 2 | `cargo clippy --workspace --all-targets -- -D warnings` | always | ~1s | no, but keep it green |
| 3 | `cargo test --workspace` | always | ~35s | yes, as a release build in Nix |
| 4 | `cargo check --workspace --tests --release` | always | ~1s | yes, implicitly (see below) |
| 5 | `cargo doc --workspace --no-deps` | when touching doc comments; add no new warnings | ~1s | no |

Step 4 exists because CI compiles everything in release. Every crate root has
`#![cfg_attr(not(debug_assertions), deny(unused_imports, unused_mut, unused_variables))]`,
so an unused import that is only a warning in a debug build fails CI. Treat
every compiler and clippy warning as an error.

Always use `--workspace`. `-p <crate>` changes feature unification and rebuilds
dependencies, which makes it slower.

Slower checks, for changes that warrant them:

- Build the packages exactly as CI does:
  `nix build -L .#atticus .#atticus-client .#atticus-server`.
- Run the unit tests against one Nix version, the way CI does:
  `just ci-unit-tests default`. On a cold Nix store this takes 10-20 min. The
  recipe exits non-zero if any test binary fails.
  Matrix keys are `default`, `2.28`, `2.30`, `2.31` and `2.34`.
- If you touched `attic/src/nix_store/bindings/` (C++ version shims), also run
  `just with-nix 2.28 cargo test --workspace`, the oldest version in the matrix.
  C++ warnings from its older Nix headers are expected.
- NixOS VM tests: `nix build -L .#checks.x86_64-linux.basic-sqlite-local`.
  - The other variants are `basic-{sqlite,postgres}-{local,garage}`, plus
    `stable-*` built from nixpkgs-stable.
  - They need Linux with KVM.
  - Run them when changing server API handlers, the database, storage, GC,
    `client` push/pull, or `nixos/atticusd.nix`. These areas have no unit tests
    (see Coverage).

## Tests

- Tests live inline: `#[cfg(test)] mod tests;` with a sibling `tests.rs` or
  `tests/mod.rs`. No crate has a top-level `tests/` dir. Async tests use
  `#[tokio::test]`.
- Shared helpers are in `attic::testing` (`get_runtime`, `get_fake_data`).
- Test NAR fixtures in `attic/src/nix_store/tests/nar/` and
  `attic/src/hash/tests/blob` are binary and embedded with `include_bytes!`.
  Never reformat or regenerate them: their hashes are hard-coded in
  `test_nar.rs`, `hash/tests/mod.rs` and `nix_store/tests/mod.rs`.
- `server/src/access/tests.rs` is dead code: it is not declared as a module and
  does not compile. Don't model new tests on it.

### Coverage

The repo has no coverage tooling. To measure coverage ad hoc, use the
`llvmPackages_<N>` that matches `rustc -vV | grep LLVM` (currently 21):

```sh
nix shell --inputs-from . nixpkgs#cargo-llvm-cov nixpkgs#llvmPackages_21.llvm -c \
  bash -c 'LLVM_COV=$(command -v llvm-cov) LLVM_PROFDATA=$(command -v llvm-profdata) \
           cargo llvm-cov --workspace --summary-only'
```

Baseline line coverage:

| Crate | Line coverage |
|---|---|
| `attic` | 80% |
| `token` | 55% |
| `client` | 13% |
| `server` | 8% |

The server's API handlers, database, storage, GC, config and middleware have no
unit tests. Neither do the client's API, push and commands. When you change
behaviour there, add a unit test where you can, and otherwise run the relevant
VM test.

## Conventions

- **Errors.** Use hand-written enums whose messages come from
  `displaydoc::Display` doc comments. Do not use `thiserror`. The server returns
  `ServerResult<T>`, built with `ErrorKind::X.into()` or the
  `ServerError::{database,storage,request}_error` helpers. `anyhow` is only for
  binaries and the client.
- **Async.** Everything runs on tokio. Traits use native async fn. Public traits
  are declared as `fn …(…) -> impl Future<Output = …> + Send`, as in
  `AtticDatabase`. The only exception is SeaORM migrations, which keep
  `#[async_trait::async_trait]` because `MigrationTrait` requires it.
- **Logging.** Use `tracing` for runtime logs. Server hot paths use
  `#[instrument(skip_all, …)]`. Deprecation and insecure-configuration
  warnings use `eprintln!` so they are always visible: without `RUST_LOG`,
  `atticusd`'s filter shows only errors, and `atticusadm` installs no
  subscriber.
- **Crate-root lints.** Every crate root carries the same lint block. Note that
  it denies `deprecated`, so a dependency bump that deprecates an API breaks the
  build.
- **Docs.** Modules start with a `//!` doc comment. Struct fields and enum
  variants get `///` docs.
- **Imports.** Group them as std, then external crates, then
  `crate::`/`super::`, then `attic::`.
- **Commit subjects.** Prefix them with the area, e.g. `server: …`,
  `attic/nix_store: …`, `.github: …`.

## Lockstep changes and pitfalls

- **Migrations.**
  - Add them in `server/src/database/migration/` as
    `mYYYYMMDD_NNNNNN_description.rs`.
  - `MigrationName::name()` must return the file name.
  - Register each one in `migration/mod.rs`, both as a `mod` line and in
    `Migrator::migrations()`, in order.
  - Never change what an existing migration does. If you remove an entity
    column, switch old migrations that reference it to `Alias::new("…")`.
  - Keep sea-orm's `postgres-use-serial-pk` feature.
- **Persisted formats.** `storage::RemoteFile` and its variants are stored as
  JSON in the database. Changing their serde shape breaks existing data.
- **Server config.**
  - `Config` is `deny_unknown_fields`.
  - When you add or rename a key, update `server/src/config-template.toml` (the
    first-run output) and check `nixos/atticusd.nix`, which validates the config
    with `atticusd --mode check-config` at build time.
- **Shared API types.** Types in `attic/src/api/` are used by both client and
  server.
- **User docs.** User and admin documentation lives in the GitHub wiki
  (https://github.com/matteo-pacini/atticus/wiki), not in the repo. Do not add
  docs files to the repo, and never edit the wiki from a PR. A PR that changes
  documented behaviour (CLI, config keys, the NixOS module, deployment,
  migration from attic) ends its description with a `## Wiki` section of
  wiki-ready markdown: for each page touched, the page name and either its full
  new text or the exact section to replace. The maintainer applies it to the
  wiki after the merge.
- **Differences from attic.** When a change alters what Atticus does
  differently from upstream attic at a conceptual level (keys, protocols,
  ciphers, config, CLI, storage, the NixOS module, platforms), its `## Wiki`
  section updates the `Differences-from-Attic` page. Keep it high-level: themes
  and why, not a changelog.
- **CLI docs.** The wiki pages `CLI-atticus`, `CLI-atticusd` and
  `CLI-atticusadm` are the `--help` output of every command, generated by
  `scripts/wiki-cli-help.sh`, which builds `.#atticus` and prints one page to
  stdout. When a change adds, removes or renames a subcommand, flag or `--mode`,
  or edits a clap doc comment, regenerate the page for each binary it touches,
  e.g. `bash scripts/wiki-cli-help.sh atticusadm > "${TMPDIR:-/tmp}/CLI-atticusadm.md"`
  from the repo root, and put the full page in the PR's `## Wiki` section.
  Don't hand-edit those pages.
- **Cargo.lock.** It needs no Nix-side update: crane reads `Cargo.lock`
  directly, and there is no `cargoHash`.
