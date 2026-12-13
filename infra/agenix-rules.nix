# Recipients of each encrypted file under infra/secrets/. Run agenix from
# infra/ (or below), with AGE_PQC_REQUIRED=YES as the infra dev shell sets.
let
  recipients = import ./recipients.nix;
  pcs = builtins.attrValues recipients.pcs;
  vm = pcs ++ [ recipients.cache ];
in
{
  # Runtime secrets of the cache VM.
  "secrets/atticusd.env.age".publicKeys = vm;
  "secrets/cache-kek.age".publicKeys = vm;
  "secrets/backup-r2.env.age".publicKeys = vm;

  # OpenTofu credentials, read by infra/tofu.sh. Never on the VM.
  "secrets/hcloud-token.age".publicKeys = pcs;
  "secrets/cloudflare-api-token.age".publicKeys = pcs;
  "secrets/tofu-state-access-key-id.age".publicKeys = pcs;
  "secrets/tofu-state-secret-access-key.age".publicKeys = pcs;
  "secrets/tofu-state-passphrase.age".publicKeys = pcs;
}
