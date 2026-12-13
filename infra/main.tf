resource "hcloud_ssh_key" "install" {
  name       = "atticus-cache-install"
  public_key = var.ssh_public_key
}

resource "hcloud_firewall" "cache" {
  name = "atticus-cache"

  rule {
    description = "SSH"
    direction   = "in"
    protocol    = "tcp"
    port        = "22"
    source_ips  = ["0.0.0.0/0", "::/0"]
  }

  rule {
    # HTTPS, and ACME by TLS-ALPN-01. No port 80 and no HTTP/3: see
    # infra/nixos/module/caddy.nix.
    description = "HTTPS"
    direction   = "in"
    protocol    = "tcp"
    port        = "443"
    source_ips  = ["0.0.0.0/0", "::/0"]
  }

  rule {
    description = "ICMP"
    direction   = "in"
    protocol    = "icmp"
    source_ips  = ["0.0.0.0/0", "::/0"]
  }
}

resource "hcloud_server" "cache" {
  name        = "atticus-cache"
  server_type = "cax11"
  location    = var.hcloud_location
  # Only the launchpad for nixos-anywhere, which replaces it with NixOS.
  image        = "ubuntu-24.04"
  ssh_keys     = [hcloud_ssh_key.install.id]
  firewall_ids = [hcloud_firewall.cache.id]

  delete_protection  = true
  rebuild_protection = true

  public_net {
    ipv4_enabled = true
    ipv6_enabled = true
  }

  lifecycle {
    prevent_destroy = true
    # Both apply only at creation and would force a new server, but the
    # server runs NixOS, which manages its own SSH keys, from the first
    # install on.
    ignore_changes = [image, ssh_keys]
  }
}

# Looked up by ID, which needs no permission on every hosted zone (a lookup
# by name lists them all).
data "aws_route53_zone" "main" {
  zone_id = var.route53_zone_id

  lifecycle {
    postcondition {
      condition     = self.name == var.dns_zone_name
      error_message = "route53_zone_id is not the zone dns_zone_name."
    }
  }
}

# allow_overwrite = false: creating a record fails if the name already has
# one of that type, instead of replacing it.
resource "aws_route53_record" "cache_a" {
  zone_id         = data.aws_route53_zone.main.zone_id
  name            = var.cache_hostname
  type            = "A"
  ttl             = 300
  records         = [hcloud_server.cache.ipv4_address]
  allow_overwrite = false
}

resource "aws_route53_record" "cache_aaaa" {
  zone_id         = data.aws_route53_zone.main.zone_id
  name            = var.cache_hostname
  type            = "AAAA"
  ttl             = 300
  records         = [hcloud_server.cache.ipv6_address]
  allow_overwrite = false
}

# Only Let's Encrypt may issue for this name, the one CA Caddy is set to use
# (infra/nixos/module/caddy.nix), and no CA may issue a wildcard. It applies
# to this name only, not to the zone.
resource "aws_route53_record" "cache_caa" {
  zone_id         = data.aws_route53_zone.main.zone_id
  name            = var.cache_hostname
  type            = "CAA"
  ttl             = 300
  records         = ["0 issue \"letsencrypt.org\"", "0 issuewild \";\""]
  allow_overwrite = false
}

# Private: atticusd hands out presigned URLs on the account's S3 endpoint.
# No lifecycle rules: atticusd's GC deletes objects.
resource "cloudflare_r2_bucket" "cache" {
  account_id = var.cloudflare_account_id
  name       = "atticus-cache"
  location   = var.r2_location

  lifecycle {
    prevent_destroy = true
  }
}

resource "cloudflare_r2_bucket" "backups" {
  account_id = var.cloudflare_account_id
  name       = "atticus-backups"
  location   = var.r2_location

  lifecycle {
    prevent_destroy = true
  }
}

# Objects in the backups bucket can't be deleted or overwritten for 30 days,
# even with the host's Object Read & Write token. Only an account-wide R2
# token, like OpenTofu's, can remove the rule.
resource "cloudflare_r2_bucket_lock" "backups" {
  account_id  = var.cloudflare_account_id
  bucket_name = cloudflare_r2_bucket.backups.name
  rules = [{
    id      = "keep-backups-30-days"
    enabled = true
    prefix  = ""
    condition = {
      type            = "Age"
      max_age_seconds = 30 * 24 * 60 * 60
    }
  }]

  lifecycle {
    prevent_destroy = true
  }
}
