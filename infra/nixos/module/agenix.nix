# How agenix decrypts on the host: with the host's post-quantum identity, by
# age in post-quantum-only mode.
{ pkgs, ... }:

{
  # A string, so it is never copied into the Nix store, and no fallback to
  # the SSH host keys.
  age.identityPaths = [ "/etc/agenix/host-pq.key" ];

  # agenix decrypts at activation with this age, which then refuses any file
  # that is not encrypted to post-quantum recipients only.
  age.ageBin = "${pkgs.writeShellScript "age-pqc-required" ''
    AGE_PQC_REQUIRED=YES exec ${pkgs.age}/bin/age "$@"
  ''}";
}
