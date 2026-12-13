# Caddy in front of atticusd: automatic ACME, hybrid post-quantum TLS key
# exchange, and per-client rate limits.
{ config, pkgs, ... }:

let
  cfg = config.services.atticusCache;

  caddy = pkgs.caddy.withPlugins {
    plugins = [ "github.com/mholt/caddy-ratelimit@v0.1.1-0.20260612195517-5625512f24f6" ];
    hash = "sha256-yGAm17xLjyGVPXuxHfFmaEBsYZf+BxPEF/YVSGAaDy0=";
  };
in
{
  imports = [ ./options.nix ];

  services.caddy = {
    enable = true;
    package = caddy;
    # Let's Encrypt only, with no fallback to ZeroSSL: the CAA record
    # (infra/main.tf) allows no other CA. HTTP-01 and TLS-ALPN-01 only; the
    # host has no DNS credentials. No ACME contact address.
    globalConfig = ''
      cert_issuer acme https://acme-v02.api.letsencrypt.org/directory
      key_type p384
    '';

    virtualHosts.${cfg.domain}.extraConfig = ''
      tls {
        # X25519MLKEM768 is also Caddy's default; listing it keeps it if the
        # default changes. secp384r1 is a classical fallback.
        curves x25519mlkem768 secp384r1 x25519 secp256r1
      }

      # Keyed by client address, with IPv6 clients grouped by /64. A request
      # counts in every zone it matches. Over the limit: 429 with Retry-After.
      rate_limit {
        # A NAR download makes atticusd presign an R2 URL, and each fetch of
        # that URL is a billed R2 read.
        zone nar {
          match {
            path_regexp ^/[^/]+/nar/
          }
          key {remote_host}
          ipv6_prefix 64
          events 1200
          window 1m
        }
        # Everything, narinfo lookups and pushes (one PUT per NAR) included.
        zone all {
          key {remote_host}
          ipv6_prefix 64
          events 6000
          window 1m
        }
      }

      # Caddy streams request bodies and sets no size limit: atticus push
      # sends each NAR as one PUT. It forwards Host unchanged and sets
      # X-Forwarded-Proto. Must match atticusd's listen address.
      reverse_proxy 127.0.0.1:8080
    '';
  };

  networking.firewall = {
    allowedTCPPorts = [ 80 443 ];
    # HTTP/3
    allowedUDPPorts = [ 443 ];
  };
}
