variable "state_passphrase" {
  description = "Passphrase that encrypts the state and plan files, at least 16 characters. Pass it as TF_VAR_state_passphrase; it is never stored."
  type        = string
  sensitive   = true
  ephemeral   = true
}

variable "cloudflare_account_id" {
  description = "Cloudflare account ID that owns the R2 buckets, the state bucket included."
  type        = string
}

variable "aws_profile" {
  description = "AWS profile (in ~/.aws/config) whose credentials may edit the records in route53_zone_id, e.g. an SSO profile. Required, so that the AWS provider never falls back to the environment's keys."
  type        = string

  validation {
    condition     = length(var.aws_profile) > 0
    error_message = "aws_profile must name a profile."
  }
}

variable "route53_zone_id" {
  description = "ID of the existing Route 53 hosted zone named dns_zone_name. The zone is looked up, never managed."
  type        = string
}

variable "dns_zone_name" {
  description = "Name of the Route 53 hosted zone that holds cache_hostname."
  type        = string
  default     = "matteopacini.me"
}

variable "cache_hostname" {
  description = "Fully qualified host name of the cache, in dns_zone_name."
  type        = string
  default     = "atticus.matteopacini.me"

  validation {
    condition     = endswith(var.cache_hostname, ".${var.dns_zone_name}")
    error_message = "cache_hostname must be a name in dns_zone_name."
  }
}

variable "ssh_public_key" {
  description = "OpenSSH public key installed on the server at creation, for the first nixos-anywhere install."
  type        = string
}

variable "hcloud_location" {
  description = "Hetzner location of the server. CAX (Arm) servers are offered in fsn1, nbg1 and hel1."
  type        = string
  default     = "fsn1"
}

variable "r2_location" {
  description = "Location hint for the R2 buckets, honoured only when a bucket is first created."
  type        = string
  default     = "weur"
}
