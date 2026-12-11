# Security policy

## Supported versions

Atticus has no releases yet. Only the latest commit on `main` is supported:
security fixes land on `main` and are not backported to older commits. If you
run an older commit, update to the latest `main` before reporting, if you can.

## Reporting a vulnerability

**Do not report vulnerabilities in public issues, discussions or pull
requests.**

Report them privately through GitHub's private vulnerability reporting: open
the repository's **Security** tab and click **Report a vulnerability**, or go
straight to
<https://github.com/matteo-pacini/atticus/security/advisories/new>. Only you
and the maintainers can see the report.

## What to include

- The affected commit (`git rev-parse HEAD`, or the `rev` in your
  `flake.lock`) and component: `atticus`, `atticusd`, `atticusadm`, the NixOS
  module or the packaging.
- What an attacker can do, and what access they need (none, a token with
  given permissions, access to the server host, …).
- Steps to reproduce, ideally a minimal configuration and the exact requests
  or commands.
- The relevant configuration: storage backend, database, token signing
  algorithm, reverse proxy.
- Whether the issue is already public anywhere, and whether it also affects
  upstream attic.

Redact every secret, as you would in a public issue: JWT signing keys, database
passwords, storage credentials, cache signing keys, access tokens and signed
URLs. A private report does not need real secrets.

## What not to post publicly

Until a fix is on `main` and the advisory is published, keep the details out
of public issues, discussions, pull requests and commit messages. That
includes proofs of concept and descriptions detailed enough to reproduce the
issue.
