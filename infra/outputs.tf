output "server_ipv4" {
  description = "Public IPv4 address of the server."
  value       = hcloud_server.cache.ipv4_address
}

output "server_ipv6" {
  description = "Public IPv6 address of the server."
  value       = hcloud_server.cache.ipv6_address
}

output "cache_hostname" {
  description = "Host name that the DNS records point at the server."
  value       = var.cache_hostname
}

output "r2_endpoint" {
  description = "R2 S3 API endpoint of the account, for atticusd's storage.endpoint and the backups."
  value       = "https://${var.cloudflare_account_id}.r2.cloudflarestorage.com"
}

output "cache_bucket" {
  description = "Name of the R2 bucket that holds the cache's NARs and chunks."
  value       = cloudflare_r2_bucket.cache.name
}

output "backups_bucket" {
  description = "Name of the R2 bucket that holds the encrypted database backups."
  value       = cloudflare_r2_bucket.backups.name
}
