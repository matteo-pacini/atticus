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

    # - HTTP/1.1 and HTTP/2 only. HTTP/3's 0-RTT requests have no client
    #   address yet, so the rate limiter would put them all in one bucket.
    # - No listener on port 80: no redirect, and ACME by TLS-ALPN-01 only, so
    #   a client configured with http:// fails instead of sending its token
    #   in clear. The host has no DNS credentials (no DNS-01).
    globalConfig = ''
      servers {
        protocols h1 h2
      }
      auto_https disable_redirects
      cert_issuer ${cfg.certIssuer}
      key_type p384
    '';

    virtualHosts.${cfg.domain}.extraConfig = ''
      tls {
        # X25519MLKEM768 is preferred whenever the client offers it (Go puts
        # post-quantum groups first whatever this order). The classical
        # groups and TLS 1.2 are still accepted, for clients without it.
        curves x25519mlkem768 secp384r1 x25519 secp256r1
      }

      header Strict-Transport-Security "max-age=31536000"

      # Keyed by client address, with IPv6 clients grouped by /64. A request
      # counts in every zone it matches. Over the limit: 429 with Retry-After.
      # The limiter keeps one timestamp per allowed event for every client
      # (24 bytes each), so the windows are short: 600 events, about 14 KB
      # per client, at the same sustained rates as 1200 and 6000 a minute.
      rate_limit {
        # NAR requests, each of which makes atticusd presign an R2 URL.
        zone nar {
          match {
            path_regexp ^/[^/]+/nar/
          }
          key {remote_host}
          ipv6_prefix 64
          events 100
          window 5s
        }
        # Everything, narinfo lookups and pushes (one PUT per NAR) included.
        zone all {
          key {remote_host}
          ipv6_prefix 64
          events 500
          window 5s
        }
      }

      # Caddy streams request bodies and sets no size limit: atticus push
      # sends each NAR as one PUT. It forwards Host unchanged and sets
      # X-Forwarded-Proto. Must match atticusd's listen address.
      reverse_proxy 127.0.0.1:8080
    '';
  };

  # The limiter's memory grows with the number of distinct clients: keep it
  # from starving atticusd, and let the kernel pick Caddy first.
  systemd.services.caddy.serviceConfig = {
    MemoryHigh = "768M";
    MemoryMax = "1G";
    OOMScoreAdjust = 500;
  };

  networking.firewall.allowedTCPPorts = [ 443 ];
}
