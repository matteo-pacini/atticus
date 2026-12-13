# AGENTS.md

Atticus is a fork of [zhaofengli/attic](https://github.com/zhaofengli/attic), a
self-hostable Nix binary cache. It is a Rust workspace (edition 2024) that is
built and packaged with Nix (a plain flake + crane).

## Environment

- Run every `cargo` command inside the dev shell (`direnv allow`, or
  `nix develop -c <cmd>`). The `attic` crate links libnixstore through a `cxx`
  bridge found via pkg-config (Nix >= 2.34, C++23). Outside the shell the build
  fails in `attic/build.rs`.
- The toolchain is nixpkgs `rustc`. There is no rustup and no
  `rust-toolchain.toml`. To pin another one for the packages and the dev shell,
  set `toolchain` in `flake.nix` to a function of the package set (contract
  there): normally built from nixpkgs' `rust_1_XX`, or, when a
  Rust newer than nixpkgs is needed, from a `rust-toolchain.toml` through
  rust-overlay, which adds a flake input.
- The MSRV is `rust-version` in the root `[workspace.package]`. It must be <=
  the rustc that CI builds and tests with, the only toolchain it uses: the
  flake's `nixpkgs` rustc, or `toolchain` in `flake.nix` when set. Raise it
  only when code needs a newer Rust. No older toolchain is tested, so the MSRV
  is declared but not CI-verified.
- `.cargo/config.toml` sets `--cfg tokio_unstable`. Do not export `RUSTFLAGS`:
  it replaces that setting and forces a full rebuild.
- The `nix_store` unit tests use the real Nix store. They need `/nix/store` and
  `nix-store`/`nix-instantiate` on `PATH`. They `nix-store --import` unsigned
  paths, so on a multi-user install the current user must be in
  `trusted-users`. A single-user install, as in CI, has no daemon: the user owns
  the store and no trust check applies.

## Layout

| Crate | Path | Produces | Notes |
|---|---|---|---|
| `attic` | `attic/` | library | Shared types (`api/`), chunking, hashing, signing, Nix store FFI (`nix_store/`). |
| `attic-client` | `client/` | `atticus` | CLI: login, use, push, cache, watch-store. |
| `attic-server` | `server/` | `atticusd`, `atticusadm` | axum 0.8, SeaORM 2.0 (SQLite/PostgreSQL), storage `local`/`s3`/`gcs`/`azure`. |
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
| 1 | `cargo fmt --check` | always | <1s | yes (`lint`) |
| 2 | `cargo clippy --workspace --all-targets -- -D warnings` | always | ~1s | yes (`rust`) |
| 3 | `cargo test --workspace` | always | ~42s | yes (`rust`, and release builds per Nix version in `unit-tests`) |
| 4 | `cargo check --workspace --tests --release` | always | ~1s | yes (`rust`) |
| 5 | `cargo doc --workspace --no-deps` | when touching doc comments; no warnings | ~1s | yes, with `-D warnings` (`rust`) |

Step 4 exists because CI also compiles in release. Every crate root has
`#![cfg_attr(not(debug_assertions), deny(unused_imports, unused_mut, unused_variables))]`,
so an unused import that is only a warning in a debug build fails CI. Treat
every compiler and clippy warning as an error.

Always use `--workspace`. `-p <crate>` changes feature unification and rebuilds
dependencies, which makes it slower.

Slower checks, for changes that warrant them:

- Build the packages exactly as CI does:
  `nix build -L .#atticus .#atticus-client .#atticus-server`.
- Run the unit tests against one Nix version, the way CI does: run the script
  of the `Run unit tests` step in `.github/workflows/ci.yml` with `NIX_KEY`
  set, e.g. `NIX_KEY=2.34`. It builds
  `.#internalMatrix.<system>."<key>".attic-tests` and runs every binary in its
  `bin/`. It is slow on a cold Nix store. It exits non-zero if any test binary
  fails.
  Matrix keys are `default` and `2.34`.
- If you touched `attic/src/nix_store/bindings/` (C++ version shims), also run
  the tests against Nix 2.34, the oldest version in the matrix, from the dev
  shell:
  `(eval "$(jq -er '.["2.34"].shellHook' "$NIX_VERSIONS")" && CARGO_TARGET_DIR=target/nix-2.34 cargo test --workspace)`.
  The subshell keeps the hook's variables out of your shell, and the separate
  target dir avoids rebuilding the default one. C++ warnings from its older Nix
  headers are expected.
- NixOS VM tests: `nix build -L .#checks.x86_64-linux.<name>`, e.g.
  `basic-sqlite-local`. CI doesn't run them, so they **must be run locally**
  when a change touches server API handlers, the database or migrations,
  storage, GC, `client` push/pull, the NixOS module (`nixos/atticusd.nix`) or
  the VM test harness (`integration-tests/`). Record which checks ran, with
  PASS or FAIL, in the PR's Test plan. Pure docs changes, CI-only changes and
  client changes covered by unit tests don't need them.
  - The other variants are `basic-{sqlite,postgres}-{local,garage,gcs,azure}`,
    `basic-sqlite-versitygw`, `basic-{sqlite,postgres}-local-encrypted`
    (cache key encryption), `https`, `otel`, `jwt-ml-dsa-44` (a verify-only
    ML-DSA-44 server), `jwt-rotation` (RS256 to ML-DSA-44 key rotation with
    `[[jwt.also-verify]]`), and the evaluation-only `module-aliases` and
    `module-cache-kek`.
  - They need Linux with KVM, and are much heavier than the unit tests (CPU,
    memory, disk): run them one at a time, only those for the area you
    changed.
  - Unit tests cover the areas above in-process, but only the VM tests
    exercise PostgreSQL, S3 (garage, versitygw), real Nix substitution and
    multi-process deployments.

## CI

CI is `.github/workflows/ci.yml`. The only required check is `ci-ok`, a job
that aggregates every other job. Never rename it: the ruleset on `main`
requires it by name.

It runs in one of two modes:

- **Draft** (a draft PR): the light set. The aggregate check is named
  `ci-draft`, which is never required.
- **Full** (a ready PR, or a push to `main` or a `v*` tag): everything. The
  aggregate check is `ci-ok`.

Marking a PR ready starts a full run on the same head SHA. A draft run never
produces a check named `ci-ok`, so it can't satisfy the requirement before
the full run has passed.

A pull request that touches only Markdown files (`*.md`, at any depth),
`LICENSE` or files under `.github/ISSUE_TEMPLATE/` is docs-only. Both modes
then run only `changes` and `lint`. Detection fails safe: an error or an
unexpected range runs everything. A push is never docs-only: on pushes to
`main`, every job runs, because a push cancels the superseded run on `main`
and must test the commits that run would have. `.md` files must never become
build or test inputs (no `include_str!` of a `.md`, no `readme =` in a
`Cargo.toml`), or docs-only would skip jobs that need to run.

The macOS jobs, `build (aarch64-darwin)` and
`unit-tests (macos-latest, nix 2.34)`, are informational: they are not in
`ci-ok`'s `needs`, because hosted macOS runners can stay unassigned for hours.
They run on every push to `main` or a `v*` tag. In a pull request they run only
in full mode, and only if it changes a path that can break macOS alone:
`attic/src/nix_store/bindings/`, `attic/build.rs`, `flake.nix`, `flake.lock`,
`crane.nix`, `flake/` or `.github/`, and is not docs-only. Detection fails
safe: an error runs them. A macOS failure on `main` gets a prompt fix PR.

| Job | Runs | Draft | Full |
|---|---|---|---|
| `changes` | docs-only, macOS-path and dependency-change detection | yes | yes |
| `lint` | step 1, actionlint | yes | yes |
| `rust` | steps 2-5 on x86_64-linux, rustdoc with `-D warnings` | yes, unless docs-only | yes, unless docs-only |
| `build (x86_64-linux)` | the packages | yes, unless docs-only | yes, unless docs-only |
| `build (<system>)` | the packages on aarch64-linux and riscv64-linux | no | yes, unless docs-only |
| `build (aarch64-darwin)` | the packages | no | on a push; in a PR only for macOS paths, unless docs-only; not in `ci-ok`'s `needs`, informational |
| `unit-tests (<runner>, nix <key>)` | builds `attic-tests` for `<key>` and runs every test binary, on the Linux runners | no | yes, unless docs-only |
| `unit-tests (macos-latest, nix 2.34)` | the same on macOS | no | on a push; in a PR only for macOS paths, unless docs-only; not in `ci-ok`'s `needs`, informational |
| `build-static (<system>)` | the static client and server on x86_64-linux and aarch64-linux, then checks for no INTERP or NEEDED and runs `--version` (`.ci/check-static.sh`, shared with the release workflow) | no | on a push to `main` or a `v*` tag only; not in `ci-ok`'s `needs`, informational |
| `deny` | `cargo deny check advisories bans licenses sources` | yes, if deps changed | yes, if deps changed |

| System | Coverage |
|---|---|
| x86_64-linux | everything: lint, rust, build, unit tests for Nix 2.34 and `default` (nixpkgs' `nix`) |
| aarch64-linux | build, unit tests for Nix 2.34 |
| aarch64-darwin | build, unit tests for Nix 2.34. Informational: on every push to `main` or a tag, and in a full PR only for macOS paths. |
| riscv64-linux | cross build only, of `legacyPackages.x86_64-linux.cross.riscv64-linux.*` |

x86_64-darwin is not supported.

The aggregator is fail-closed. `ci-ok` passes only if `changes` and `lint`
succeeded, `rust`, `build (x86_64-linux)`, `build` on every system and
`unit-tests` succeeded (or were skipped because the change is docs-only),
and `deny` succeeded (or was skipped because no dependency file changed).
`ci-draft` mirrors this for the draft set. Any other result fails it,
including a matrix cell that was cancelled or never got a runner. The macOS
jobs are not in either aggregate.

Every Nix job sets up Nix with `.github/actions/setup-nix`: nothing-but-nix
frees disk for `/nix`, then nix-quick-install-action installs single-user Nix,
with no daemon. The `nix_store` tests pass there because the runner user owns
the store (see Environment). The `rust` job uses nothing-but-nix's `holster`
protocol, because the others delete `~/.cargo` in a background purge that
races cargo.

Runner limits:

- The account runs at most 20 jobs at once, 5 of them on macOS. A full PR run
  needs 10 to 13 (a push to `main` or a tag starts 15), so several ready PRs
  queue.
- macOS arm64 capacity is intermittent. A job that fails with "not acquired by
  Runner of type hosted even after multiple attempts" never ran: re-run the
  failed jobs. A re-run joins the PR's concurrency group, so a new push cancels
  it.

Locally, run steps 1-5 plus the VM tests for the area you changed (see
**Verifying a change**), and leave the other systems and Nix versions to CI.

Lockstep changes:

- **Nix versions.** The keys of `flake/nix-versions.nix`, the `unit-tests` and
  `unit-tests-darwin` matrices in `ci.yml` and their `quick-install` versions
  move together. A `quick-install` version must be a release that
  nix-quick-install-action ships; setup-nix's default `nix-version` is one too.
  `default` has its own cell only while it is a different derivation from
  `2.34`.
- **Action pins.** Actions are pinned to full commit SHAs, with the version as
  a comment (`@<sha> # v7.0.0`). Update both together. The repo requires
  full-SHA pins: an action referenced by tag fails the run.
- **Dependabot.** `.github/dependabot.yml` opens up to two grouped PRs a week:
  `.github: Bump …` for the actions in the workflows and `.github/actions/*`,
  updating each SHA and its version comment, and `cargo: Bump …` for every
  minor and patch Cargo update. Each major Cargo update gets its own PR.
  Security updates are enabled: they arrive when an alert fires, one PR per
  dependency, outside the schedule. A new composite action outside
  `.github/actions/` needs its own `directories` entry. `flake.lock` is not
  covered: bump it by hand.
- **Workflow edits.** Run
  `nix shell --inputs-from . nixpkgs#actionlint nixpkgs#shellcheck -c actionlint`.
- **Advisory ignores.** Every entry in `deny.toml`'s `ignore` list names the
  crate and version, why it can't be fixed yet, and what would unblock it.
  Remove an ignore when its fix lands.

### cargo-deny

`deny` runs when a change touches a `Cargo.lock`, a `Cargo.toml` (any depth)
or `deny.toml`; detection fails safe to running it. It fails on any
vulnerability that `deny.toml` doesn't ignore, and on any dependency licence
outside `deny.toml`'s `[licenses]` allowlist (permissive licences only);
unmaintained and unsound advisories are warnings. Run it locally with
`nix shell --inputs-from . nixpkgs#cargo nixpkgs#cargo-deny -c cargo deny check -W unmaintained -W unsound advisories bans licenses sources`.

`.github/workflows/deny-scheduled.yml` runs the advisories check on `main` daily. It
isn't a PR check. On failure it opens an issue labelled `cargo-deny`, or
comments on the open one. It never closes the issue. GitHub disables
scheduled workflows after 60 days without repository activity.

## Releases

Only the maintainer cuts a release, by pushing a `v<YYYY>.<MM>.<DD>` tag on
a commit on `main`. A tag ruleset restricts creating, moving and deleting
`v*` tags to repository admins. Agents never create tags or releases.

`.github/workflows/release.yml` runs on the tag push. It refuses to go on
unless `.github/release-notes/<tag>.md` exists and is non-empty at the tagged
commit, the commit is on `main`, and no release or draft for the tag exists.
It then builds the static client and server on x86_64-linux and
aarch64-linux, checks them with `.ci/check-static.sh`, packages each system
with `.ci/release-package.sh` into `atticus-<tag>-<system>.tar.gz`
(`atticus`, `atticusd`, `atticusadm` and `LICENSE`), writes `SHA256SUMS`
with `.ci/release-checksums.sh` and attests each tarball's build provenance
(Sigstore, `gh attestation verify`). Last, it creates a draft release with
the notes file as its body and every asset attached, checks the assets
(`.ci/release-verify-assets.sh`) and that the tag has not moved, publishes the
draft, and checks again. It uses only `GITHUB_TOKEN`, and only the release
job can write.

Releases are immutable (a repository setting): publishing locks the tag and
the assets, though the title and notes stay editable. A published release
can be deleted, but its tag name can never be used again. A run that fails
before publishing leaves at most a draft. Delete it with
`gh release delete <tag>` (never `--cleanup-tag`) and re-run the workflow. A
mistake found after publishing costs the tag: fix it on `main` and tag a new
version.

A manual run (`workflow_dispatch`, with a `tag` input) is a dry run: it does
everything up to the release on the selected ref, and uploads the tarballs and
`SHA256SUMS` as one workflow artifact instead. It is read-only, so the
draft, publish and attestation steps run only on the real tag push. Run a
dry run on `main` before tagging. To dry-run the packaging locally, run
`.ci/release-package.sh <tag> x86_64-linux <dir>`, then
`.ci/release-checksums.sh <dir> <tag> x86_64-linux`.

## Pull requests

- `main` is protected: no direct pushes, PRs only, squash merges only, so its
  history is linear. A PR merges only with a green `ci-ok`.
- Agents push their own feature branches and open **draft** PRs
  (`gh pr create --draft`). Iterate until `ci-draft` is green and the local
  checks pass, then hand the PR to the coordinator. Only the coordinator marks a
  PR ready, which starts the full run, and only the maintainer merges.
- Read failures with `gh pr checks <n>` and `gh run view <id> --log-failed`.
- The PR title becomes the squash commit's subject, so it follows the
  `area: Subject` convention. The commit messages become its body, so trailers
  such as `Upstream-Issue:` and `Co-Authored-By:` survive. Write commit messages
  that read well concatenated.
- Head branches are deleted on merge. Before deleting the local branch,
  confirm the merge on GitHub: `git cherry` can't, because a squash combines the
  patches. `gh pr list --state merged --head <branch>` must show the PR, and the
  local tip must equal its `headRefOid` (`gh pr view <n> --json headRefOid`).

### Stacks

Stacked PRs use GitHub's native stacks (`gh stack`). With squash merges:

- Every layer is checked against `main`'s rules, so every layer needs its own
  green `ci-ok`. A layer can merge only if every layer below it can too.
- Merging a layer merges it and every layer below it in one operation, one
  squash commit per PR (`gh stack merge <pr> --squash`, or the merge button on
  that layer). The cheapest route is to get every layer to a green `ci-ok`, then
  merge the whole stack at once.
- Merging only the bottom layer makes GitHub rebase the next one onto `main`,
  dropping the merged layer's commits. The rebased layer has a new head SHA, so
  it needs a new full run before it can merge.
- A stack must be linear to merge. If `main` moved or a lower layer changed,
  rebase it (`gh stack rebase`, then `gh stack push`). Every rebased layer then
  needs a fresh `ci-ok`.
- After GitHub has rebased a layer, reset the local branch to
  `origin/<branch>` rather than pushing a local rebase: a push gives a new SHA
  and restarts the full run.
- Verify on the first squash-merged stack that a whole-stack merge goes through
  with `ci-ok` required.

## Tests

- Tests live inline: `#[cfg(test)] mod tests;` with a sibling `tests.rs` or
  `tests/mod.rs`. Async tests use `#[tokio::test]`.
- Shared helpers are in `attic::testing` (`get_runtime`, `get_fake_data`).
- Test NAR fixtures are in `attic/src/testing/test_nar/nar/`, described in
  `attic/src/testing/test_nar/mod.rs` and exported as `attic::testing::test_nar`
  (the client's push tests use them too). They and `attic/src/hash/tests/blob`
  are binary and embedded with `include_bytes!`. Never reformat or regenerate
  them: their hashes are hard-coded in `test_nar/mod.rs`, `hash/tests/mod.rs`
  and `nix_store/tests/mod.rs`.
- Server tests use the in-process harness in `server/src/testing/`. `TestServer`
  builds the real router on an in-memory SQLite database, local storage in a
  temporary directory and HS256 tokens; a TOML overlay changes the config. It
  has token helpers, seed builders for cache, NAR, chunk and object rows,
  `spawn_tcp` for HTTP clients, and `eventually` for state settled by background
  tasks. Use `file_db()` for code that opens its own connection from the config
  (the `run_*_once(config)` entry points). Every request needs a `Host` header.
  Other crates' tests use it through the `testing` feature.
- Client tests use `FakeServer` in `client/src/testing.rs`: canned responses
  per route, recorded requests and an in-flight count. The client is a bin
  crate, so a test helper that no test uses fails clippy as dead code.

Rules:

- Tests are inline, in-process `#[cfg(test)]` modules. No top-level `tests/`
  dirs and no subprocess tests: crane would install plain binaries into the
  `attic-tests` output, and `CARGO_BIN_EXE_*` paths don't exist where CI runs
  the test binaries, outside the sandbox.
- Embed fixtures with `include_bytes!`/`include_str!`: the source tree isn't
  there at runtime either.
- Never call `std::env::set_var`: it is `unsafe` in edition 2024 and every
  crate denies `unsafe_code`. To vary the environment, re-exec the test binary
  with the variables set on the child `Command`, as
  `server/src/storage/s3/tests.rs` does.
- Parse RSA keys once and never generate them in tests: RSA is slow in debug
  builds.
- Poll with `eventually` instead of sleeping: sleeps are slow and flaky.
- For a known defect, write the test for the correct behaviour and mark it
  `#[ignore = "<the defect in plain words>"]`, so it fails once run with
  `--ignored` until the fix lands.

### Coverage

The repo has no coverage tooling. To measure line coverage ad hoc, run this
from the dev shell. It uses the `llvmPackages_<N>` that matches rustc's LLVM,
so llvm-profdata can read the raw profiles. The regex leaves the test harness
modules out of the report (`test.rs`, `tests.rs` and `testing.rs` files, and
everything under `tests/` or `testing/`), so it measures product code only:

```sh
LLVM_MAJOR=$(rustc -vV | sed -n 's/^LLVM version: \([0-9]*\).*/\1/p')
nix shell --inputs-from . nixpkgs#cargo-llvm-cov "nixpkgs#llvmPackages_${LLVM_MAJOR}.llvm" -c \
  bash -c 'LLVM_COV=$(command -v llvm-cov) LLVM_PROFDATA=$(command -v llvm-profdata) \
           cargo llvm-cov --workspace --summary-only \
             --ignore-filename-regex "(/tests?\.rs$|/tests/|/testing/|/testing\.rs$)"'
```

When you change behaviour, add or extend a unit test, and run the relevant VM
tests locally for what unit tests can't reach.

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

## Tracking issues

Two pinned issues track long-running areas: #112 cryptography and #165 storage
backends. Each has a 2-3 sentence summary, a grouped checklist with one short
outcome and its PR per line, and short Decisions and Open questions lists. No
code, function names, file paths, version tables or advisory IDs: it should
read in a minute or two. A PR that changes crypto or storage adds a short
`## Crypto tracking` or `## Storage tracking` section to its description, in
the same style, and the issue is updated from it after merge.

## Lockstep changes and pitfalls

- **Migrations.**
  - Add them in `server/src/database/migration/` as
    `mYYYYMMDD_NNNNNN_description.rs`.
  - `MigrationName::name()` must return the file name. Two historic
    migrations have their numbers swapped:
    `m20221227_000002_create_nar_table.rs` returns
    `m20221227_000003_create_nar_table`, and
    `m20221227_000003_create_object_table.rs` returns
    `m20221227_000002_create_object_table`. Leave them as they are: applied
    migrations are tracked by this name in `seaql_migrations`.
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
  docs files to the repo, and never edit the wiki from a PR. The one exception
  is `.github/release-notes/<tag>.md`, the body of each release (see
  **Releases**). A PR that changes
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
- **Crypto tracking.** A PR that adds, removes or bumps a crypto crate (one for
  TLS, signing, verifying, hashing, encryption or key generation, e.g. `rustls`,
  `rustls-webpki`, `webpki-roots`, `aws-lc-rs`, `ring`, `rsa`, `jwt-simple`,
  `ed25519-compact`, `sha2`, `hkdf`, `rand`/`getrandom`), or that changes an
  algorithm, a key size or a TLS setting (provider, groups, roots, versions,
  `sslmode` handling), has a `## Crypto tracking` section in its description:
  what changed, for which layer. The maintainer updates the pinned tracking
  issue #112 after the merge. Dependabot PRs need no section; the maintainer
  works from their diff.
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
- **Issue forms.** `.github/ISSUE_TEMPLATE/bug_report.yml` lists the storage
  backends, flake systems, install routes and secret config keys. When you add
  or rename one, update its dropdown or the redaction list there.
