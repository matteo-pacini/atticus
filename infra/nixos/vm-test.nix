# A NixOS VM test of the cache host's Caddy, agenix and backup modules:
#
# - Caddy prefers X25519MLKEM768 over TLS 1.3, serves no HTTP/3 and nothing
#   on port 80, proxies to the upstream, passes a large streamed request
#   body, and rate-limits NAR requests;
# - agenix decrypts a secret at boot, in post-quantum-only mode, with only a
#   post-quantum identity that was on disk before the boot;
# - the backup job uploads an encrypted copy of the database to S3, which an
#   operator key decrypts and restores.
#
# atticusd is replaced by a stub, R2 by versitygw, and ACME by Caddy's
# internal CA. Every key is generated at build time; none is committed.
# agenix is the flake input.
{ pkgs, agenix }:

let
  inherit (pkgs) lib;

  domain = "cache.test";
  s3AccessKey = "backupaccesskey";
  s3SecretKey = "backupsecretkeybackupsecretkeybackupsecretkey";

  # Throwaway post-quantum identities for the VM and for an operator machine,
  # and the VM's backup secret encrypted to the VM.
  testKeys = pkgs.runCommand "cache-vm-test-keys" { nativeBuildInputs = [ pkgs.age ]; } ''
    mkdir $out
    age-keygen -o $out/host.key 2>/dev/null
    age-keygen -o $out/pc.key 2>/dev/null
    age-keygen -y $out/pc.key > $out/pc.recipient
    printf 'AWS_ACCESS_KEY_ID=${s3AccessKey}\nAWS_SECRET_ACCESS_KEY=${s3SecretKey}\n' \
      | AGE_PQC_REQUIRED=YES age -r "$(age-keygen -y $out/host.key)" -o $out/backup-r2.env.age
  '';

  # Answers every request with 200 and, for a request with a body, the
  # number of body bytes it read.
  upstream = pkgs.writers.writePython3 "upstream" { } ''
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def read_exactly(self, size):
            while size:
                size -= len(self.rfile.read(min(size, 1 << 20)))

        def read_body(self):
            if self.headers.get("Transfer-Encoding") != "chunked":
                length = int(self.headers.get("Content-Length", 0))
                self.read_exactly(length)
                return length
            n = 0
            while True:
                size = int(self.rfile.readline().split(b";")[0], 16)
                if size == 0:
                    # The empty trailer section
                    self.rfile.readline()
                    return n
                self.read_exactly(size)
                self.rfile.readline()
                n += size

        def reply(self, body):
            data = body.encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            self.reply("host=" + self.headers.get("Host", "") + "\n")

        def do_PUT(self):
            self.reply(str(self.read_body()) + "\n")

        def log_message(self, *args):
            pass


    ThreadingHTTPServer(("127.0.0.1", 8080), Handler).serve_forever()
  '';
in
pkgs.testers.runNixOSTest {
  name = "cache-host";

  nodes.server = { nodes, ... }: {
    imports = [
      agenix.nixosModules.default
      ./module/caddy.nix
      ./module/backup.nix
      ./module/agenix.nix
      # Disabled; backup.nix reads its user and group options.
      ../../nixos/atticusd.nix
    ];

    services.atticusCache = {
      inherit domain;
      # Caddy's internal CA instead of Let's Encrypt.
      certIssuer = "internal";
      cloudflareAccountId = "unused";
      backupsBucket = "backups";
    };

    virtualisation.memorySize = 2048;

    age.secrets.backup-r2-env.file = lib.mkForce "${testKeys}/backup-r2.env.age";

    # Consumes the secret at boot, as atticd.service does on the host.
    systemd.services.uses-secret = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        EnvironmentFile = "/run/agenix/backup-r2-env";
        ExecStart = "${pkgs.runtimeShell} -c 'test \"$AWS_ACCESS_KEY_ID\" = ${s3AccessKey}'";
      };
    };

    systemd.services.upstream = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig.ExecStart = upstream;
    };

    systemd.services.versitygw = {
      wantedBy = [ "multi-user.target" ];
      environment = {
        ROOT_ACCESS_KEY = s3AccessKey;
        ROOT_SECRET_KEY = s3SecretKey;
      };
      serviceConfig = {
        ExecStart = "${pkgs.versitygw}/bin/versitygw --port 127.0.0.1:9000 posix /var/lib/versitygw";
        StateDirectory = "versitygw";
      };
    };

    systemd.services.atticusd-backup.environment = {
      RCLONE_CONFIG_R2_PROVIDER = lib.mkForce "Other";
      RCLONE_CONFIG_R2_ENDPOINT = lib.mkForce "http://127.0.0.1:9000";
      BACKUP_RECIPIENTS = lib.mkForce "${testKeys}/pc.recipient";
    };

    environment.systemPackages = [
      pkgs.age
      pkgs.iproute2
      pkgs.sqlite
      pkgs.zstd
    ];
  };

  nodes.client = { nodes, ... }: {
    networking.extraHosts = "${nodes.server.networking.primaryIPAddress} ${domain}";
    environment.systemPackages = [
      pkgs.curl
      pkgs.openssl
    ];
  };

  testScript = ''
    start_all()

    with subtest("agenix decrypts at boot with a pre-installed post-quantum identity"):
        server.wait_for_unit("multi-user.target")
        # First boot: no identity yet, so the secret is missing.
        server.fail("test -e /run/agenix/backup-r2-env")
        server.succeed("install -D -m 0400 ${testKeys}/host.key /etc/agenix/host-pq.key")
        server.shutdown()
        server.start()
        server.wait_for_unit("multi-user.target")
        print(server.succeed("journalctl -b -o cat | grep -F agenix"))
        server.succeed("journalctl -b -o cat | grep -F \"decrypting '\" | grep -F backup-r2-env")
        server.succeed("grep -qx 'AWS_ACCESS_KEY_ID=${s3AccessKey}' /run/agenix/backup-r2-env")
        server.succeed("test \"$(stat -c %a:%U /run/agenix/backup-r2-env)\" = 400:root")
        server.succeed("systemctl is-active uses-secret.service")
        # Decrypted by the post-quantum-only age wrapper.
        server.succeed("grep -q age-pqc-required /run/current-system/activate")

    with subtest("Caddy prefers X25519MLKEM768 over TLS 1.3"):
        server.wait_for_unit("caddy.service")
        server.wait_for_unit("upstream.service")
        server.wait_for_open_port(443)
        server.wait_for_open_port(8080)
        client.wait_for_unit("multi-user.target")
        client.wait_until_succeeds("curl -sfk https://${domain}/ >&2", timeout=60)
        for groups in ["", " -groups X25519MLKEM768"]:
            out = client.succeed(
                "openssl s_client -connect ${domain}:443 -servername ${domain}"
                f"{groups} </dev/null 2>&1"
            )
            print(out)
            assert "Negotiated TLS1.3 group: X25519MLKEM768" in out, f"group not negotiated ({groups or 'default groups'})"
            assert "New, TLSv1.3," in out, "not TLS 1.3"

    with subtest("Caddy serves no HTTP/3 and nothing on port 80, and sends HSTS"):
        server.fail("ss -Hlun 'sport = :443' | grep -q .")
        server.fail("ss -Hltn 'sport = :80' | grep -q .")
        client.fail("curl -s --max-time 5 http://${domain}/")
        headers = client.succeed("curl -sfk -D - -o /dev/null https://${domain}/").lower()
        print(headers)
        assert "alt-svc" not in headers, "HTTP/3 advertised"
        assert "strict-transport-security: max-age=31536000" in headers, "no HSTS"

    with subtest("Caddy proxies to the upstream with the Host header"):
        body = client.succeed("curl -sfk https://${domain}/atticus/nix-cache-info")
        assert body.strip() == "host=${domain}", body

    with subtest("Caddy passes a large streamed request body"):
        n = client.succeed(
            "head -c 300M /dev/zero"
            " | curl -sfk -T - https://${domain}/_api/v1/upload-path"
        )
        assert n.strip() == str(300 * 1024 * 1024), n

    with subtest("Caddy rate-limits NAR requests"):
        # 100 NAR requests per 5 seconds: 300 in parallel overrun it.
        codes = client.succeed(
            "curl -sk --parallel --parallel-max 50 -o /dev/null -w '%{http_code}\\n'"
            " 'https://${domain}/atticus/nar/[1-300].nar'"
        ).split()
        print("NAR requests: 200:", codes.count("200"), "429:", codes.count("429"))
        assert len(codes) == 300, len(codes)
        assert codes.count("200") >= 100, "limited too early"
        assert codes.count("429") > 0, "not limited"
        assert codes.count("200") + codes.count("429") == 300, "other status codes"
        # The window is short: the client gets through again soon.
        client.wait_until_succeeds("curl -sfk -o /dev/null https://${domain}/atticus/nar/again.nar", timeout=30)

    with subtest("The backup job uploads an encrypted copy that an operator key restores"):
        server.wait_for_unit("versitygw.service")
        server.wait_for_open_port(9000)
        server.succeed(
            "curl -sf --aws-sigv4 aws:amz:us-east-1:s3"
            " --user ${s3AccessKey}:${s3SecretKey} -X PUT http://127.0.0.1:9000/backups"
        )
        server.succeed(
            "systemd-run --wait -p DynamicUser=yes -p User=atticd -p Group=atticd"
            " -p StateDirectory=atticd ${pkgs.sqlite}/bin/sqlite3 /var/lib/atticd/server.db"
            " 'create table t (x); insert into t values (42);'"
        )
        server.succeed("systemctl start atticusd-backup.service")
        print(server.succeed("journalctl -u atticusd-backup.service -o cat"))
        backup = server.succeed("ls /var/lib/versitygw/backups/atticusd/").strip()
        assert backup.endswith(".db.zst.age"), backup
        server.succeed(
            f"age-inspect --json /var/lib/versitygw/backups/atticusd/{backup}"
            " | grep -F '\"postquantum\": \"yes\"'"
        )
        server.fail(f"age -d -i ${testKeys}/host.key /var/lib/versitygw/backups/atticusd/{backup}")
        server.succeed(
            f"age -d -i ${testKeys}/pc.key /var/lib/versitygw/backups/atticusd/{backup}"
            " | zstd -d > /tmp/restored.db"
        )
        assert server.succeed("sqlite3 /tmp/restored.db 'select x from t'").strip() == "42"
  '';
}
