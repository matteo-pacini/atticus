# Host-specific values of nixosConfigurations.cache. Replace every
# placeholder and commit the file before the first deploy: building the
# system fails while one is left.
{
  # Public host name of the cache. Must equal cache_hostname in
  # infra/variables.tf (or its override in terraform.tfvars).
  domain = "atticus.matteopacini.me";

  # The server's IPv6 address with its prefix length. Hetzner routes a /64 to
  # the server; use the address `tofu output server_ipv6` prints, plus "/64".
  ipv6Address = "2001:db8::1/64";

  # OpenSSH public keys that may log in as root, for nixos-rebuild.
  adminSshKeys = [ "ssh-ed25519 REPLACE-WITH-YOUR-PUBLIC-KEY" ];

  # Cloudflare account ID. Must equal cloudflare_account_id in
  # infra/terraform.tfvars.
  cloudflareAccountId = "0123456789abcdef0123456789abcdef";

  # R2 bucket names. Must match infra/main.tf.
  cacheBucket = "atticus-cache";
  backupsBucket = "atticus-backups";
}
