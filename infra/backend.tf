terraform {
  # The state bucket is created by hand, before the first `tofu init`: it
  # can't be managed by the configuration whose state it holds.
  # Credentials: AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, an R2 key pair
  # scoped to this bucket.
  backend "s3" {
    bucket = "atticus-tofu-state"
    key    = "cache/terraform.tfstate"
    region = "auto"
    endpoints = {
      s3 = "https://${var.cloudflare_account_id}.r2.cloudflarestorage.com"
    }
    use_lockfile = true

    # R2 is not AWS: https://developers.cloudflare.com/terraform/advanced-topics/remote-backend/
    skip_credentials_validation = true
    skip_metadata_api_check     = true
    skip_region_validation      = true
    skip_requesting_account_id  = true
    skip_s3_checksum            = true
    use_path_style              = true
  }

  # Do not rename the key provider or the method: the encrypted state refers
  # to them by name. Change keys through a `fallback` block instead.
  encryption {
    key_provider "pbkdf2" "state" {
      passphrase = var.state_passphrase
    }
    method "aes_gcm" "state" {
      keys = key_provider.pbkdf2.state
    }
    state {
      method   = method.aes_gcm.state
      enforced = true
    }
    plan {
      method   = method.aes_gcm.state
      enforced = true
    }
  }
}
