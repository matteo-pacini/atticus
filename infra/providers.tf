# Hetzner and Cloudflare (R2 only) take their credentials from the
# environment: HCLOUD_TOKEN and CLOUDFLARE_API_TOKEN.
provider "hcloud" {}

provider "cloudflare" {}

# Route 53, for DNS. The profile is always explicit: the SDK then ignores
# AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, which hold the R2 state
# bucket's keys (backend.tf), so those are never sent to AWS.
provider "aws" {
  # Route 53 is global; the region only sets the API endpoint.
  region  = "us-east-1"
  profile = var.aws_profile
}
