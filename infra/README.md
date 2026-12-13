# A public Atticus cache on Hetzner, Cloudflare R2 and Route 53

This directory deploys a public Atticus cache:

- OpenTofu creates the server and its firewall on Hetzner, the R2 buckets on Cloudflare, and the host's DNS records in an existing Route 53 zone.
- `nixosConfigurations.cache` in the flake is the server's NixOS system: the host-independent module `nixos/module/` on the Hetzner host `nixos/hetzner/`. Another host can import `nixos/module/` the same way.
- agenix delivers the secrets, encrypted to post-quantum age recipients only.

The maintainer runs every step below by hand. CI only checks the files.

## Architecture

```
                 Route 53 (existing zone matteopacini.me)
                 atticus.matteopacini.me  A / AAAA / CAA ──┐
                                                           ▼
 nix, atticus ──HTTPS (h1/h2; X25519MLKEM768 preferred)──▶ Hetzner CAX11, NixOS
                                                   ┌────────────────────────────┐
                                                   │ Caddy :443/tcp only        │
                                                   │  Let's Encrypt, rate limits│
                                                   │   │                        │
                                                   │   ▼ 127.0.0.1:8080         │
                                                   │ atticusd ── SQLite          │
                                                   │   │        /var/lib/atticd  │
                                                   │   │           │ nightly     │
                                                   └───┼───────────┼────────────┘
                     uploads (S3 API, from the VM)     │           │ .backup, zstd,
                                                       ▼           ▼ age to the PCs
                                   R2 bucket atticus-cache   R2 bucket atticus-backups
                                            ▲                 (30-day object lock)
 nix ── GET /atticus/nar/… ──▶ Caddy ──▶ atticusd: 307 to a presigned R2 URL (600 s)
 nix ── GET <account>.r2.cloudflarestorage.com/atticus-cache/…?X-Amz-… ──┘
```

- A narinfo request reads only the database.
- A NAR request gets a 307 redirect to a presigned R2 URL. The NAR's bytes go from R2 to the client and never pass through the VM. R2 doesn't charge for egress, but each read is a billed operation (see Costs).
- Pushes go through Caddy to atticusd, which uploads to R2.
- The R2 buckets are private, with no custom domain and no r2.dev URL. Cloudflare serves only R2 here, not DNS.
- Caddy listens on 443/tcp only: HTTP/1.1 and HTTP/2, no HTTP/3, and nothing on port 80. A client configured with `http://` fails to connect instead of sending its token in clear. Caddy sends HSTS.
- Caddy gets its certificate from Let's Encrypt by TLS-ALPN-01 on port 443. The host has no DNS credentials. The CAA record allows Let's Encrypt only, and no wildcard certificates; Caddy uses no other CA.
- The cache's signing keys are in the database, encrypted with a key-encryption key (KEK). The KEK is an agenix secret, never in a backup.

## TLS

Caddy prefers X25519MLKEM768, the hybrid post-quantum key exchange: a client that offers it gets it, even when it offers classical groups too (the VM test checks both cases). TLS 1.2 and classical groups are still accepted, for clients without it. So post-quantum key exchange is preferred, not enforced.

To enforce it, set these two lines in the `tls` block of `nixos/module/caddy.nix`:

```caddyfile
protocols tls1.3
curves x25519mlkem768
```

Clients whose TLS library lacks X25519MLKEM768 then can't connect: for example Nix or curl built against OpenSSL older than 3.5.

The certificate is classical (P-384, from Let's Encrypt) either way: authentication is not post-quantum.

### Other TLS hops

- **Clients → R2** (presigned downloads): `r2.cloudflarestorage.com` negotiated X25519MLKEM768 with TLS 1.3, checked on 2026-12-13 with OpenSSL 3.5.9. The account's own host name is unconfirmed until the account exists; check it in bootstrap step 1. Cloudflare decides this hop: it can't be made post-quantum-only from here.
- **atticusd → R2** (uploads): the AWS SDK uses rustls 0.23.48 with aws-lc-rs, built with rustls's `prefer-post-quantum` feature, so it offers X25519MLKEM768 first.
- **Backups → R2**: rclone is built with Go 1.27.4, whose TLS client offers X25519MLKEM768 by default. The backups are age-encrypted anyway.
- **Caddy → Let's Encrypt**: Go 1.27.4 also offers X25519MLKEM768. Whether Let's Encrypt picks it is unverified.

## Files

| Path | What it is |
|---|---|
| `*.tf`, `.terraform.lock.hcl` | OpenTofu configuration |
| `terraform.tfvars.example` | The template for `terraform.tfvars`, which git ignores |
| `tofu.sh` | Runs `tofu` with its credentials decrypted into its environment |
| `recipients.nix` | The age recipients: the operator's machines (the PCs, by host name) and the VM (`cache`). Evaluating it fails on a recipient that isn't post-quantum. |
| `agenix-rules.nix` | The recipients of each file in `secrets/` |
| `secrets/*.age` | The encrypted secrets |
| `check-secrets.sh` | Checks that every tracked `*.age` file in the repository is post-quantum only, and that `recipients.nix` evaluates (CI runs it) |
| `nixos/module/` | The cache, independent of the host: atticusd on R2, Caddy, rate limits, backups, the agenix secrets, and how agenix decrypts; options under `services.atticusCache` |
| `nixos/hetzner/` | The Hetzner host: disk layout, boot, networking, SSH; `settings.nix` holds its values (domain, IPv6 address, SSH keys, account ID) |
| `nixos/vm-test.nix` | The VM test of the module's Caddy, agenix and backup parts |

## Secrets

Every secret is a file in `secrets/`, encrypted with agenix. The VM's runtime secrets are encrypted to the PCs and the VM. The OpenTofu credentials are encrypted to the PCs only.

| File | Contents | Recipients |
|---|---|---|
| `atticusd.env.age` | `ATTICUS_SERVER_TOKEN_ALGORITHM=hs256`, `ATTICUS_SERVER_TOKEN_SECRET_BASE64`, and `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` of an R2 token for `atticus-cache` | PCs, VM |
| `cache-kek.age` | The KEK: base64 of 32 random bytes | PCs, VM |
| `backup-r2.env.age` | `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` of an R2 token for `atticus-backups` | PCs, VM |
| `hcloud-token.age` | The Hetzner Cloud API token (`HCLOUD_TOKEN`) | PCs |
| `cloudflare-api-token.age` | The Cloudflare API token for R2 (`CLOUDFLARE_API_TOKEN`) | PCs |
| `tofu-state-access-key-id.age` | `AWS_ACCESS_KEY_ID` of the R2 token for the state bucket | PCs |
| `tofu-state-secret-access-key.age` | `AWS_SECRET_ACCESS_KEY` of that token | PCs |
| `tofu-state-passphrase.age` | The passphrase that encrypts the OpenTofu state (`TF_VAR_state_passphrase`) | PCs |

The OpenTofu Cloudflare token can edit every R2 bucket in the account, and delete them. That is why it stays on the PCs and never reaches the VM.

Each PC has its age identity at `/etc/agenix/host-pq.key`, readable by root only. The VM has its own at the same path.

### Post-quantum only

- `recipients.nix` throws on a recipient that doesn't start with `age1pq1`, so agenix and the host's build refuse it, in any shell.
- The infra dev shell sets `AGE_PQC_REQUIRED=YES`, so age and agenix refuse to encrypt to, or decrypt from, anything that isn't post-quantum. sudo drops that variable, so every `sudo age -d` here passes it again with `sudo env AGE_PQC_REQUIRED=YES`.
- On the VM, agenix decrypts with an age wrapper that sets `AGE_PQC_REQUIRED=YES`.
- `check-secrets.sh`, in CI, rejects any tracked `*.age` file with a passphrase, X25519 or SSH stanza.

Post-quantum stanzas name no recipient, so nothing checks that a file's recipients match `agenix-rules.nix`. Create and re-key files only with the commands below.

### Editing secrets

Run agenix from `infra/`, inside `nix develop .#infra`, on a Linux PC.

agenix writes the plaintext to a temporary directory before it encrypts it, piped input included. Point `TMPDIR` at `$XDG_RUNTIME_DIR`, which is tmpfs on Linux, so the plaintext never reaches a disk:

```sh
read -rs value && printf %s "$value" | TMPDIR="$XDG_RUNTIME_DIR" agenix -e secrets/hcloud-token.age; unset value
```

Piping keeps the value out of the shell history. agenix needs no identity to create a file.

macOS has no tmpfs `XDG_RUNTIME_DIR`: its temporary directory is on the disk, encrypted by FileVault if that is on. Create and re-key secrets from a Linux PC.

The flake only sees files that git tracks, so `git add` each new `.age` file.

If a `.age` file the host needs is missing, the configuration still evaluates, but building the system fails and names the missing file. The same happens while a placeholder is left in `nixos/hetzner/settings.nix` or in `recipients.nix`.

Route 53 needs no secret here: OpenTofu uses an AWS profile (bootstrap step 1).

### OpenTofu's credentials

| Credential | Read by | How `tofu.sh` sets it |
|---|---|---|
| Hetzner token | hcloud provider | `HCLOUD_TOKEN`, from `hcloud-token.age` |
| Cloudflare token (R2 only) | cloudflare provider | `CLOUDFLARE_API_TOKEN`, from `cloudflare-api-token.age` |
| R2 key pair of the state bucket | S3 backend | `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, from the two `tofu-state-*` files |
| State passphrase | state encryption | `TF_VAR_state_passphrase`, from `tofu-state-passphrase.age` |
| AWS credentials for Route 53 | aws provider | none: the profile named by `aws_profile` in `terraform.tfvars` |

The S3 backend and the aws provider both read the `AWS_*` variables, so the two are kept apart:

- The aws provider always gets an explicit `profile`. With one, the AWS SDK ignores `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`, so the R2 keys never go to AWS. OpenTofu prints a "Configuration conflict detected" warning about it; that is expected.
- The backend has its R2 endpoint in `backend.tf` and no profile. The SDK prefers the environment's keys over `AWS_PROFILE`, and `tofu.sh` also unsets `AWS_PROFILE`, `AWS_DEFAULT_PROFILE`, `AWS_SESSION_TOKEN` and the `AWS_ENDPOINT_URL*` variables, so no AWS credential goes to R2.

## Bootstrap

Run these steps in order, from the repository root unless a step says otherwise, inside `nix develop .#infra`. 💰 marks a step that costs money.

### 1. Accounts and tokens, by hand

1. 💰 Create a Hetzner Cloud project. Create an API token with Read & Write access.
2. 💰 Enable R2 in Cloudflare. It needs a payment method, even within the free tier.
3. **Required:** in Cloudflare, set a billing notification (a budget alert) at a low amount, such as $5. R2 has no hard spending cap, and the rate limits don't cap R2 reads (see Costs).
4. Create a Cloudflare API token with only Account → Workers R2 Storage → Edit, for the account. Cloudflare holds no DNS for the cache.
5. In AWS IAM, create the policy below, with the zone ID of `matteopacini.me` in place of `<ZONE_ID>`. Attach it to the role behind the AWS profile that OpenTofu will use. Use an IAM Identity Center (SSO) permission set or a role, so that no long-lived AWS key exists, and run `aws sso login --profile <name>` before OpenTofu. If you must use an IAM user's access key instead, keep it out of `~/.aws`: encrypt it with agenix to the PCs only, as for the other OpenTofu credentials. Put the profile's name in `terraform.tfvars` as `aws_profile`.
6. Create the R2 bucket `atticus-tofu-state` by hand. OpenTofu can't create the bucket that holds its own state.
7. Create an R2 API token with Object Read & Write, for the bucket `atticus-tofu-state` only. Note its Access Key ID and Secret Access Key.
8. Check that the account's R2 host negotiates post-quantum key exchange:

   ```sh
   openssl s_client -connect <account id>.r2.cloudflarestorage.com:443 \
     -servername <account id>.r2.cloudflarestorage.com -groups X25519MLKEM768 </dev/null 2>&1 \
     | grep 'Negotiated TLS1.3 group'
   ```

The policy allows exactly what the aws provider calls for this configuration, checked in its source (v6.75):

- the zone data source, looked up by ID: `GetHostedZone` and `ListTagsForResource` on the zone. A lookup by name would need `ListHostedZones` on every zone, so the configuration takes the zone ID instead;
- the records: `ChangeResourceRecordSets`, `ListResourceRecordSets` and `GetHostedZone` on the zone, and `GetChange` to wait for a change. The conditions limit changes to the cache's name and to A, AAAA and CAA records. The `Null` conditions make sure both keys are present, since `ForAllValues` alone would also match a request without them.

The provider also calls `sts:GetCallerIdentity`, which needs no permission.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadTheZone",
      "Effect": "Allow",
      "Action": [
        "route53:GetHostedZone",
        "route53:ListResourceRecordSets",
        "route53:ListTagsForResource"
      ],
      "Resource": "arn:aws:route53:::hostedzone/<ZONE_ID>"
    },
    {
      "Sid": "ChangeTheCacheRecordsOnly",
      "Effect": "Allow",
      "Action": "route53:ChangeResourceRecordSets",
      "Resource": "arn:aws:route53:::hostedzone/<ZONE_ID>",
      "Condition": {
        "ForAllValues:StringEquals": {
          "route53:ChangeResourceRecordSetsNormalizedRecordNames": ["atticus.matteopacini.me"],
          "route53:ChangeResourceRecordSetsRecordTypes": ["A", "AAAA", "CAA"]
        },
        "Null": {
          "route53:ChangeResourceRecordSetsNormalizedRecordNames": "false",
          "route53:ChangeResourceRecordSetsRecordTypes": "false"
        }
      }
    },
    {
      "Sid": "WaitForChanges",
      "Effect": "Allow",
      "Action": "route53:GetChange",
      "Resource": "arn:aws:route53:::change/*"
    }
  ]
}
```

OpenTofu never manages the zone itself. Each record is created with `allow_overwrite = false`, so `apply` fails, instead of replacing anything, if the name already has a record of that type.

### 2. The OpenTofu credentials

From `infra/`:

```sh
export TMPDIR="$XDG_RUNTIME_DIR"
read -rs v && printf %s "$v" | agenix -e secrets/hcloud-token.age; unset v
read -rs v && printf %s "$v" | agenix -e secrets/cloudflare-api-token.age; unset v
read -rs v && printf %s "$v" | agenix -e secrets/tofu-state-access-key-id.age; unset v
read -rs v && printf %s "$v" | agenix -e secrets/tofu-state-secret-access-key.age; unset v
openssl rand -base64 32 | tr -d '\n' | agenix -e secrets/tofu-state-passphrase.age
git add secrets/
```

Losing the passphrase loses the state. The PCs can all decrypt it.

### 3. 💰 OpenTofu

From `infra/`:

```sh
cp terraform.tfvars.example terraform.tfvars   # then fill it in
./tofu.sh init
./tofu.sh plan -out=cache.tfplan
./tofu.sh apply cache.tfplan
./tofu.sh output
```

`tofu.sh` asks for the sudo password once. It decrypts the credentials into the environment of `tofu` only, never to disk. The state and plan files are encrypted with the passphrase.

The server is billed from here on. It starts with Ubuntu, which nixos-anywhere replaces in step 6.

`prevent_destroy` protects the server, the buckets and the backups bucket's lock. Hetzner's delete and rebuild protection is also on for the server.

**Required:** add a lifecycle rule that deletes old backups, by hand, since the provider's lifecycle resource still shows a change on every plan. In the Cloudflare dashboard, open R2 → `atticus-backups` → Settings → Object lifecycle rules, and add a rule for the prefix `atticusd/` that deletes objects 90 days after upload. The bucket lock keeps each backup for its first 30 days whatever this rule says.

### 4. The host's settings

Edit `nixos/hetzner/settings.nix`:

- `ipv6Address`: the `server_ipv6` output, plus `/64`;
- `adminSshKeys`: the SSH public keys that may deploy, as root. Remove each key's comment (usually `user@host`) first: the file is public;
- `cloudflareAccountId`: the same as in `terraform.tfvars`.

`domain` is `atticus.matteopacini.me`, the default of `cache_hostname`; change both together. Caddy registers with Let's Encrypt without a contact address. Commit the file.

### 5. The VM's identities and runtime secrets

On a Linux PC, generate the VM's age identity and its SSH host key on tmpfs, so that they never reach a disk there:

```sh
umask 077
export TMPDIR="$XDG_RUNTIME_DIR"
stage=$(mktemp -d "$XDG_RUNTIME_DIR/cache-install.XXXXXX")
install -d -m 0755 "$stage/etc" "$stage/etc/ssh"
install -d -m 0700 "$stage/etc/agenix"
age-keygen -o "$stage/etc/agenix/host-pq.key"
chmod 0400 "$stage/etc/agenix/host-pq.key"
age-keygen -y "$stage/etc/agenix/host-pq.key"   # the VM's recipient
ssh-keygen -q -t ed25519 -N '' -C '' -f "$stage/etc/ssh/ssh_host_ed25519_key"
echo "atticus.matteopacini.me $(cut -d' ' -f1,2 "$stage/etc/ssh/ssh_host_ed25519_key.pub")" >> ~/.ssh/known_hosts
```

The last line pins the NixOS host's SSH key, so that every later `ssh`, `scp` and `nixos-rebuild` to it checks it. Add the same line, with the server's IPv4 address in place of the name, if you connect by address.

Put the printed age recipient in `recipients.nix` as `cache`, replacing the placeholder.

Create two more R2 API tokens with Object Read & Write: one for `atticus-cache` only, one for `atticus-backups` only. Then, from `infra/`:

```sh
{
  echo ATTICUS_SERVER_TOKEN_ALGORITHM=hs256
  echo "ATTICUS_SERVER_TOKEN_SECRET_BASE64=$(openssl rand -base64 32)"
  read -rp 'atticus-cache Access Key ID: ' id; echo "AWS_ACCESS_KEY_ID=$id"
  read -rsp 'atticus-cache Secret Access Key: ' key; echo "AWS_SECRET_ACCESS_KEY=$key"
} | agenix -e secrets/atticusd.env.age

openssl rand -base64 32 | agenix -e secrets/cache-kek.age

{
  read -rp 'atticus-backups Access Key ID: ' id; echo "AWS_ACCESS_KEY_ID=$id"
  read -rsp 'atticus-backups Secret Access Key: ' key; echo "AWS_SECRET_ACCESS_KEY=$key"
} | agenix -e secrets/backup-r2.env.age

git add recipients.nix secrets/
```

Commit. Keep `$stage` for the next step.

### 6. Install NixOS

nixos-anywhere boots an installer on the server with kexec, partitions the disk with disko, installs `nixosConfigurations.cache` and copies the VM's identities:

```sh
nixos-anywhere --flake .#cache \
  --extra-files "$stage" --chown /etc/agenix 0:0 \
  root@<server_ipv4>
rm -rf -- "$stage"
```

It logs in as root with the SSH key from `terraform.tfvars`.

nixos-anywhere doesn't check the server's SSH host key: it passes `StrictHostKeyChecking=no` to ssh, and ssh keeps the first value given for an option, so `--ssh-option` can't turn the check back on. Reduce the exposure:

- Just before the install, open the server's console in the Hetzner Cloud dashboard and find the host key fingerprints that cloud-init prints at boot. Compare them with what the network shows you, and run nixos-anywhere right away only if they match:

  ```sh
  ssh-keyscan -t ed25519 <server_ipv4> 2>/dev/null | ssh-keygen -lf -
  ```
- After the install, the host presents the pinned key from step 5.

The remaining risk: an attacker on the network path during the install itself could take the VM's age identity and SSH host key. If that is a concern, reinstall with fresh identities and rotate the runtime secrets.

The system is aarch64-linux. Build it on one of these:

- an aarch64-linux machine: run nixos-anywhere there, or set it as a remote builder in `nix.conf` (`builders`);
- an x86_64-linux machine with `boot.binfmt.emulatedSystems = [ "aarch64-linux" ]`: this works but is slow, since atticusd is compiled from source;
- the server itself, with `--build-on remote`: it has 2 vCPUs and 4 GB of RAM, so it is slow too.

The identity is on the disk before the first boot, so agenix decrypts every secret then, and atticusd starts.

Check the result:

```sh
ssh root@atticus.matteopacini.me systemctl --failed
curl -sI https://atticus.matteopacini.me/
```

The host's SSH server accepts only hybrid post-quantum key exchange (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`), which OpenSSH 9.0 and later support. The nixos-anywhere installer is unaffected.

### 7. Updates

```sh
nixos-rebuild switch --flake .#cache --target-host root@atticus.matteopacini.me --build-host <aarch64 builder>
```

Omit `--build-host` on an aarch64-linux machine.

## The two caches

`atticus` is the public cache. Only CI on `main` pushes to it. `atticus-pr` is private, with a short retention, and only CI on pull requests from branches of this repository pushes to it.

Never publish `atticus-pr`'s public key in a `nix.conf` snippet, and never trust it outside CI. Pull requests push code that no one has reviewed yet. CI trusts that key only for pull request jobs: a `main` run must never use `atticus-pr` as a substituter, or it would copy pull request content into `atticus`.

### Create them

Mint a short-lived bootstrap token on the server, then create the caches with it from a PC. `atticus` reads the server and the token from the environment, so nothing is saved to disk:

```sh
ATTICUS_TOKEN=$(ssh root@atticus.matteopacini.me atticusd-atticusadm make-token --sub bootstrap --validity 1h \
  --create-cache atticus --create-cache atticus-pr \
  --configure-cache atticus --configure-cache atticus-pr \
  --configure-cache-retention atticus --configure-cache-retention atticus-pr)
export ATTICUS_TOKEN ATTICUS_ENDPOINT=https://atticus.matteopacini.me/

nix shell .#atticus-client -c sh -c '
  atticus cache create atticus --public
  atticus cache create atticus-pr
  atticus cache configure atticus --retention-period 1y
  atticus cache configure atticus-pr --retention-period 14d
  atticus cache info atticus
  atticus cache info atticus-pr
'
unset ATTICUS_TOKEN
ssh root@atticus.matteopacini.me atticusd-atticusadm revoke-token --sub bootstrap --reason "bootstrap done"
```

`atticus cache info` prints each cache's public key. Users add `atticus`'s to `trusted-public-keys`; `atticus-pr`'s goes only into CI (below).

The server's default retention is 6 months, for any cache without its own. Retention counts from a store path's last access: every NAR request, anonymous ones included, marks the path accessed (at most once a minute per path). So anyone who fetches a public path keeps it from being garbage-collected. Storage still grows only through CI's pushes.

### CI configuration

CI reads two secrets and three variables. Mint the tokens first (below), then set them in this order:

1. Create the GitHub environment `atticus-main`, with a deployment branch rule that allows `main` only and no required reviewers. Store `ATTICUS_PUSH_TOKEN` as a secret of that environment: a token that pushes to `atticus` only.
2. Store `ATTICUS_PR_PUSH_TOKEN` as a repository secret: a token that pushes to `atticus-pr` only.
3. Set the repository variable `ATTICUS_CACHE_PUBKEY`: `atticus`'s public key, from `atticus cache info atticus`.
4. Set the repository variable `ATTICUS_PR_CACHE_PUBKEY`: `atticus-pr`'s public key, from `atticus cache info atticus-pr`. CI trusts it; it is never published elsewhere.
5. Last, set the repository variable `ATTICUS_CACHE_URL` to `https://atticus.matteopacini.me/`. Setting it switches CI's use of the cache on, so set it only when the others are in place.

GitHub gives every repository secret to workflow runs for pull requests from branches of this repository. That is why `ATTICUS_PUSH_TOKEN` is an environment secret: only a job that declares `environment: atticus-main` and runs on `main` can read it, so a pull request that edits the workflow can't. `ATTICUS_PR_PUSH_TOKEN` can stay a repository secret: it can push only to `atticus-pr`.

Mint the two tokens on the server:

```sh
ssh root@atticus.matteopacini.me atticusd-atticusadm make-token --sub ci-main --validity 90d \
  --push atticus --pull atticus --note "ATTICUS_PUSH_TOKEN"
ssh root@atticus.matteopacini.me atticusd-atticusadm make-token --sub ci-pr --validity 90d \
  --push atticus-pr --pull atticus-pr --note "ATTICUS_PR_PUSH_TOKEN"
```

Each token can push to exactly one cache. It can also pull from that cache, because `atticus push` first reads the cache's configuration, which needs the pull permission. It has no other permission and matches no other cache: the names have no wildcards.

Pull requests from forks get no secrets, so they can only pull from `atticus`, anonymously.

To rotate a token, mint a new one, update the secret, then revoke the old one by its ID:

```sh
ssh root@atticus.matteopacini.me atticusd-atticusadm list-tokens
ssh root@atticus.matteopacini.me atticusd-atticusadm revoke-token --jti <id prefix>
```

Running servers apply a revocation within about 10 seconds. To revoke every token of a subject at once, use `revoke-token --sub <subject>`.

### The KEK

The cache's signing keys are sealed in the database with AES-256-GCM, under a key derived from the KEK with HKDF-SHA256. The KEK is 32 random bytes. A 256-bit symmetric key stays post-quantum safe: Grover's algorithm leaves about 128 bits of security. So the KEK is post-quantum as long as it is delivered post-quantum:

- it is generated as 32 bytes from the system's random number generator: `openssl rand -base64 32` in step 5, or `head -c 32 /dev/urandom | base64`;
- it reaches the host only through agenix, encrypted to post-quantum age recipients only, never to a classical one;
- it never enters the Nix store: atticusd reads it as a systemd credential from `/run/agenix/cache-kek`;
- backups contain the database, with the sealed signing keys, but never the KEK. A restore takes the KEK from agenix, not from the backup.

### The KEK and `atticusadm cache-keys`

atticusd gets the KEK as the systemd credential `atticus-cache-kek`. `atticusd-atticusadm` runs atticusadm with atticd.service's settings, but not with that credential. So token commands work through it, but `atticusd-atticusadm cache-keys …` (status, encrypt, rewrap, decrypt: what a KEK rotation needs) doesn't see the KEK. Pull request #103 adds `services.atticusd.cacheKekFile`, which passes the KEK as a credential to atticd.service and to the wrapper's transient unit; once it merges, `nixos/module/atticusd.nix` can set that option instead of its own `LoadCredential`. Until then, run those commands in a transient unit with the same settings plus `LoadCredential=atticus-cache-kek:/run/agenix/cache-kek`.

## Post-quantum keys

### Add a PC

On the new PC, generate its identity in a root-only path, and print its recipient:

```sh
sudo install -d -m 0700 /etc/agenix
sudo sh -c 'umask 077 && "$1" -o /etc/agenix/host-pq.key' _ "$(command -v age-keygen)"
sudo "$(command -v age-keygen)" -y /etc/agenix/host-pq.key
```

Add the recipient to `recipients.nix` under `pcs`, named after the PC's host name. Then re-key every secret from a PC that can already decrypt them, and deploy the VM so that new backups include the new PC.

### Re-key

`agenix -r` can't read a root-only identity: the identity has to go through a pipe, which agenix can read only once. Re-key one file at a time instead, from `infra/`, on a Linux PC:

```sh
export TMPDIR="$XDG_RUNTIME_DIR"
sudo -v
for f in $(nix-instantiate --eval --json -E 'builtins.attrNames (import ./agenix-rules.nix)' | jq -r '.[]'); do
  [ -e "$f" ] || continue
  EDITOR=: agenix -e "$f" -i <(sudo cat /etc/agenix/host-pq.key)
done
./check-secrets.sh
```

agenix decrypts each file into `TMPDIR` before it re-encrypts it, hence tmpfs.

Re-key after any change to `recipients.nix`, then commit the files. Removing a recipient stops it from reading new versions, but it may have kept the old ones: rotate the secrets it could read.

Backups taken before a change stay encrypted to the old recipients.

### A new VM

A reinstalled VM needs new identities: repeat steps 5 and 6, and replace the old `known_hosts` line. Generating a new age identity and re-keying replaces the old one.

## Backups

Every night (03:00 UTC plus up to an hour), `atticusd-backup.service`:

1. copies the database with SQLite's `.backup`, which is consistent while atticusd writes;
2. checks the copy with `PRAGMA integrity_check`;
3. compresses it with zstd;
4. encrypts it with age to the PCs' post-quantum recipients;
5. uploads it with rclone to `atticus-backups/atticusd/server-<UTC time>.db.zst.age`.

The VM holds no key that decrypts a backup: only the PCs can.

A backup is the whole database: the caches, their store paths, the records of issued tokens and revocations, and the caches' signing keys. The signing keys in it are encrypted with the KEK (`require-encrypted` is set), and the KEK isn't in the backup. So a backup alone doesn't reveal the signing keys, and a restored database needs the same KEK, `secrets/cache-kek.age`. A server reinstalled from this repository gets that KEK from agenix. If the KEK is lost, the restored caches can't sign until their keys are regenerated with `atticus cache configure --regenerate-keypair`, which changes their public keys.

The bucket lock (in `main.tf`) keeps each backup from being deleted or overwritten for 30 days, even with the VM's backup token, which has Object Read & Write: R2 has no write-only tokens. The lifecycle rule from step 3 deletes backups after 90 days.

To back up now: `ssh root@atticus.matteopacini.me systemctl start atticusd-backup.service`.

### Restore

On a Linux PC, from `infra/`, work in a private directory on tmpfs, and remove it at the end. The backup token stays in a subshell, out of your shell:

```sh
umask 077
work=$(mktemp -d "$XDG_RUNTIME_DIR/atticus-restore.XXXXXX")
age=$(command -v age)
(
  set -a
  . <(sudo env AGE_PQC_REQUIRED=YES "$age" -d -i /etc/agenix/host-pq.key secrets/backup-r2.env.age)
  aws s3 ls s3://atticus-backups/atticusd/ \
    --endpoint-url https://<account id>.r2.cloudflarestorage.com --region auto
  aws s3 cp s3://atticus-backups/atticusd/<file> "$work/" \
    --endpoint-url https://<account id>.r2.cloudflarestorage.com --region auto
)
sudo env AGE_PQC_REQUIRED=YES "$age" -d -i /etc/agenix/host-pq.key "$work/<file>" | zstd -d > "$work/server.db"
sqlite3 "$work/server.db" 'PRAGMA integrity_check'
```

Then put it on the server, and clean up:

```sh
ssh root@atticus.matteopacini.me systemctl stop atticd
ssh root@atticus.matteopacini.me rm -f /var/lib/private/atticd/server.db-wal /var/lib/private/atticd/server.db-shm
scp "$work/server.db" root@atticus.matteopacini.me:/var/lib/private/atticd/server.db
ssh root@atticus.matteopacini.me systemctl start atticd
rm -rf -- "$work"
```

systemd gives the file back to atticusd's dynamic user when the service starts. atticusd decrypts the restored signing keys with the KEK from `secrets/cache-kek.age`, which must be the KEK that was current when the backup was taken.

`infra/.gitignore` ignores `*.db`, `*.db-*` and `*.db.zst*` files, in case one ends up in the repository anyway.

### Restore drill

Every few months, run the restore's first part on a PC and check the copy, without touching the server:

```sh
sqlite3 "$work/server.db" 'PRAGMA integrity_check'   # ok
sqlite3 "$work/server.db" 'select name from cache'   # atticus, atticus-pr
```

Then keep the newest encrypted backup, `$work/<file>`, outside Cloudflare, for example on another PC's disk: it is encrypted to the PCs, and every copy of the cache is otherwise in one Cloudflare account. Then `rm -rf -- "$work"`.

Decrypting the backup proves that a PC's identity still works. That the KEK still matches shows only on a server. After a real restore, atticusd checks the stored keys when it starts (`journalctl -u atticd`), and a narinfo, `curl https://atticus.matteopacini.me/atticus/<hash>.narinfo`, comes back with a `Sig:` line only if atticusd could decrypt the signing key.

## Monitoring

- **An external probe.** Point any uptime checker at `https://atticus.matteopacini.me/atticus/nix-cache-info`. It should get 200 and a body with `StoreDir: /nix/store`. It gets 502 if atticusd is down.
- **A dropped secret.** If agenix can't decrypt a secret at boot, the deploy still succeeds and the secret is missing. The service that needs it then fails to start: atticd.service with "Failed to load environment files" or a credential error, which the probe sees as 502. After a deploy, run `systemctl --failed` and `journalctl -b | grep agenix`.
- **Backups.** `systemctl status atticusd-backup.service` shows the last run, and the newest object in `atticus-backups` shows the last upload.
- **Costs.** The billing notification from step 1. See Costs.

## Costs

A NAR request returns a presigned R2 URL that stays valid for 600 seconds. Anyone who has it can fetch it from R2 directly, as often as R2 answers, without going through Caddy, and get a new one every 10 minutes. Each fetch is a billed R2 read (Class B operation). So Caddy's rate limits don't cap R2 reads, and nothing here does: the billing notification is what warns you.

The alternative is one line in `nixos/module/atticusd.nix`, `services.atticusd.settings.storage.prefer-stream = true;`. atticusd then streams every NAR through the VM instead of redirecting:

- Caddy's limits apply to every download, and R2 reads happen only on atticusd's behalf;
- the client's TLS hop is Caddy's, so enforcing post-quantum key exchange (see TLS) covers downloads too;
- every NAR byte passes through the VM, so its traffic allowance and CPU become the cost and the limit.

A shorter presign lifetime would narrow the window, but the server has no option for it yet (a follow-up).

## Rate limits

Caddy limits each client by IP address, and each IPv6 client by its /64:

- 100 NAR requests per 5 seconds (1200 a minute), each of which makes atticusd presign an R2 URL;
- 500 requests per 5 seconds (6000 a minute) in all, narinfo lookups and pushes included.

Over a limit, Caddy answers 429 with `Retry-After`. Change the limits in `nixos/module/caddy.nix`.

The limiter keeps a timestamp for every allowed event of every client it has seen recently, so its memory grows with `events` and with the number of clients: short windows keep it at about 14 KB per client. caddy.service is capped at 1 GB of memory, and the kernel's out-of-memory killer picks Caddy before atticusd.

## Tests

`nixos/vm-test.nix` tests the Caddy, agenix and backup modules in VMs:

- Caddy picks X25519MLKEM768 over TLS 1.3 for a client that offers it alone and for one that also offers classical groups; serves no HTTP/3 and nothing on port 80; sends HSTS; passes a 300 MiB streamed upload; and rate-limits NAR requests;
- agenix decrypts a secret at boot, with its post-quantum-only age, using only a post-quantum identity;
- the backup job uploads to a local S3 server, and an operator key restores the copy.

It runs as `checks.x86_64-linux.cache-host`:

```sh
nix build -L .#checks.x86_64-linux.cache-host
```
