#!/usr/bin/env bash
# Runs tofu in infra/ with the OpenTofu credentials decrypted from
# infra/secrets/ into its environment only. Usage: infra/tofu.sh <tofu args>
# Needs sudo to read this machine's age identity, /etc/agenix/host-pq.key.
set -euo pipefail

cd "$(dirname "$0")"
# sudo resets PATH, so age is called by its absolute path.
age=$(command -v age)
identity=/etc/agenix/host-pq.key

# sudo resets the environment, so AGE_PQC_REQUIRED is passed explicitly.
decrypt() {
  sudo env AGE_PQC_REQUIRED=YES "$age" -d -i "$identity" "secrets/$1.age"
}

# AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY below are the R2 state
# bucket's keys, for the S3 backend. The AWS provider uses only the profile
# named by aws_profile, so nothing from the shell may select other AWS
# credentials or endpoints.
unset AWS_PROFILE AWS_DEFAULT_PROFILE AWS_SESSION_TOKEN \
  AWS_ENDPOINT_URL AWS_ENDPOINT_URL_S3 AWS_ENDPOINT_URL_ROUTE_53

sudo -v
# Assignment and export are separate: `export X=$(…)` would hide a failed
# decryption from set -e.
HCLOUD_TOKEN=$(decrypt hcloud-token)
CLOUDFLARE_API_TOKEN=$(decrypt cloudflare-api-token)
AWS_ACCESS_KEY_ID=$(decrypt tofu-state-access-key-id)
AWS_SECRET_ACCESS_KEY=$(decrypt tofu-state-secret-access-key)
TF_VAR_state_passphrase=$(decrypt tofu-state-passphrase)
export HCLOUD_TOKEN CLOUDFLARE_API_TOKEN AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY TF_VAR_state_passphrase

exec tofu "$@"
