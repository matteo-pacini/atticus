# nixosConfigurations.cache: the public cache (../module) on a Hetzner Cloud
# CAX11 (aarch64-linux, UEFI). Host-specific values are in settings.nix.
{ lib, pkgs, modulesPath, ... }:

let
  cacheSettings = import ./settings.nix;

  # The values settings.nix ships with.
  placeholders = {
    ipv6Address = lib.hasPrefix "2001:db8:" cacheSettings.ipv6Address;
    adminSshKeys = lib.any (lib.hasInfix "REPLACE") cacheSettings.adminSshKeys;
    cloudflareAccountId = cacheSettings.cloudflareAccountId == "0123456789abcdef0123456789abcdef";
  };
  leftPlaceholders = lib.attrNames (lib.filterAttrs (_: isPlaceholder: isPlaceholder) placeholders);
in
{
  imports = [
    (modulesPath + "/profiles/qemu-guest.nix")
    ./disko.nix
    ../module
  ];

  services.atticusCache = {
    inherit (cacheSettings)
      domain
      cloudflareAccountId
      cacheBucket
      backupsBucket
      ;
  };

  nixpkgs.hostPlatform = "aarch64-linux";
  system.stateVersion = "26.11";

  boot.loader.systemd-boot.enable = true;
  # bootctl also installs the removable-media path, which the firmware boots.
  boot.loader.efi.canTouchEfiVariables = false;
  boot.initrd.availableKernelModules = [
    "xhci_pci"
    "virtio_scsi"
    "sd_mod"
  ];
  # The Hetzner console on Arm is a virtio GPU.
  boot.initrd.kernelModules = [ "virtio_gpu" ];
  boot.kernelParams = [ "console=tty" ];

  networking.hostName = "atticus-cache";
  networking.useNetworkd = true;
  systemd.network.networks."10-uplink" = {
    matchConfig.Name = "en*";
    networkConfig.DHCP = "ipv4";
    # Hetzner Cloud routes the server's /64 to it with a static gateway; it
    # offers no DHCPv6 or router advertisements for it.
    address = [ cacheSettings.ipv6Address ];
    routes = [ { Gateway = "fe80::1"; } ];
  };

  services.openssh = {
    enable = true;
    settings = {
      PasswordAuthentication = false;
      KbdInteractiveAuthentication = false;
      PermitRootLogin = "prohibit-password";
      # Hybrid post-quantum key exchange only. Admin access comes only from
      # the operator's machines, with OpenSSH 9.0 or later.
      KexAlgorithms = [
        "mlkem768x25519-sha256"
        "sntrup761x25519-sha512"
        "sntrup761x25519-sha512@openssh.com"
      ];
    };
    # One key, pre-generated and pinned by the operator (infra/README.md).
    hostKeys = [
      {
        type = "ed25519";
        path = "/etc/ssh/ssh_host_ed25519_key";
      }
    ];
  };
  users.users.root.openssh.authorizedKeys.keys = cacheSettings.adminSshKeys;
  users.mutableUsers = false;

  nix.gc = {
    automatic = true;
    options = "--delete-older-than 30d";
  };

  # Fails the build, not the evaluation, so CI can evaluate this
  # configuration with the placeholders in place.
  system.checks = [
    (pkgs.runCommand "cache-settings-check" { } ''
      fail=0
      ${lib.concatMapStrings (name: ''
        echo "infra/nixos/hetzner/settings.nix: ${name} is still the placeholder" >&2
        fail=1
      '') leftPlaceholders}
      ${lib.optionalString (lib.hasInfix "REPLACE" (import ../../recipients.nix).cache) ''
        echo "infra/recipients.nix: cache is still the placeholder" >&2
        fail=1
      ''}
      [ "$fail" = 0 ] || exit 1
      touch $out
    '')
  ];
}
