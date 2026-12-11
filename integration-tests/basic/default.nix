{ pkgs, lib, config, flake, attic, ... }:
let
  inherit (lib) types;

  serverConfigFile = config.nodes.server.services.atticusd.configFile;

  cmd = {
    atticusadm = ". /etc/atticusd.env && export ATTICUS_SERVER_TOKEN_RS256_SECRET_BASE64 && atticusd-atticusadm";
    atticusd = ". /etc/atticusd.env && export ATTICUS_SERVER_TOKEN_RS256_SECRET_BASE64 && atticusd -f ${serverConfigFile}";
  };

  makeTestDerivation = pkgs.writeShellScript "make-drv" ''
    name=$1
    base=$(basename $name)

    cat >$name <<EOF
    #!/bin/sh
    /*/sh -c "echo hello > \$out"; exit 0; */
    derivation {
      name = "$base";
      builder = ./$name;
      system = builtins.currentSystem;
      preferLocalBuild = true;
      allowSubstitutes = false;
    }
    EOF

    chmod +x $name
  '';

  databaseModules = {
    sqlite = {
      testScriptPost = ''
        from pathlib import Path
        import os

        schema = server.succeed("${pkgs.sqlite}/bin/sqlite3 /var/lib/atticd/server.db '.schema --indent'")

        schema_path = Path(os.environ.get("out", os.getcwd())) / "schema.sql"
        with open(schema_path, 'w') as f:
            f.write(schema)
      '';
    };
    postgres = {
      server = {
        services.postgresql = {
          enable = true;
          ensureDatabases = [ "attic" ];
          ensureUsers = [
            {
              name = "atticd";
            }

            # For testing only - Don't actually do this
            {
              name = "root";
              ensureClauses = {
                superuser = true;
              };
            }
          ];
        };

        systemd.services.postgresql-setup.postStart = lib.mkAfter ''
          psql -tAc 'ALTER DATABASE "attic" OWNER TO "atticd"'
        '';

        services.atticusd.settings = {
          database.url = "postgresql:///attic?host=/run/postgresql";
        };
      };
      testScriptPost = ''
        from pathlib import Path
        import os

        schema = server.succeed("pg_dump --schema-only attic")

        schema_path = Path(os.environ.get("out", os.getcwd())) / "schema.sql"
        with open(schema_path, 'w') as f:
            f.write(schema)
      '';
    };
  };

  serverSettings = config.nodes.server.services.atticusd.settings;

  # For atticusd runs by hand next to the service, which listens on 8080.
  handRunConfig = extra: (pkgs.formats.toml { }).generate "server.toml"
    (lib.recursiveUpdate serverSettings ({ listen = "127.0.0.1:8081"; } // extra));

  dumpDatabase = {
    sqlite = "${pkgs.sqlite}/bin/sqlite3 /var/lib/atticd/server.db .dump";
    postgres = "pg_dump attic";
  }.${config.database};

  encryptionModule = {
    # For testing only: a real deployment gets the key from a secret manager.
    systemd.services.atticus-cache-kek = {
      wantedBy = [ "atticd.service" ];
      before = [ "atticd.service" ];
      path = [ pkgs.openssl ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
      };
      script = ''
        if [ ! -e /etc/atticus-cache-kek ]; then
          (umask 0377; openssl rand -base64 32 >/etc/atticus-cache-kek)
        fi
      '';
    };

    services.atticusd.cacheKekFile = "/etc/atticus-cache-kek";

    specialisation.decrypt-only.configuration = {
      services.atticusd.cacheKekFile = lib.mkForce null;
      services.atticusd.previousCacheKekFiles = [ "/etc/atticus-cache-kek" ];
    };
  };

  storageModules = {
    local = {};
    garage = let
      accessKey = "GKaaaaaaaaaaaaaaaaaaaaaaaa";
      secretKey = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    in {
      server = {
        services.garage = {
          enable = true;
          package = pkgs.garage_2;
          settings = {
            rpc_bind_addr = "127.0.0.1:3901";
            rpc_public_addr = "127.0.0.1:3901";
            rpc_secret = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
            replication_factor = 1;

            s3_api = {
              s3_region = "garage";
              api_bind_addr = "0.0.0.0:9000";
            };
          };
        };

        networking.firewall.allowedTCPPorts = [ 9000 ];

        services.atticusd.settings = {
          storage = {
            type = "s3";
            endpoint = "http://server:9000";
            region = "garage";
            bucket = "attic";
            credentials = {
              access_key_id = accessKey;
              secret_access_key = secretKey;
            };
          };
        };
      };
      testScript = ''
        server.wait_for_unit("garage.service")
        server.wait_for_open_port(3901)
        garage_node_id = server.succeed("garage status | tail -n1 | awk '{ print $1 }'")
        server.succeed(
            f"garage layout assign -c 100MB -z garage {garage_node_id}",
            "garage layout apply --version 1",
            "garage key import ${accessKey} ${secretKey} --yes",
            "garage bucket create attic",
            "garage bucket allow --read --write --owner attic --key ${accessKey}"
        )

        server.wait_for_unit("atticd.service")
        server.wait_for_open_port(9000)
      '';
    };
  };
in {
  options = {
    database = lib.mkOption {
      type = types.enum [ "sqlite" "postgres" ];
      default = "sqlite";
    };
    storage = lib.mkOption {
      type = types.enum [ "local" "garage" ];
      default = "local";
    };
    cacheKeyEncryption = lib.mkOption {
      type = types.bool;
      default = false;
    };
  };

  config = {
    name = "basic-${config.database}-${config.storage}${lib.optionalString config.cacheKeyEncryption "-encrypted"}";

    nodes = {
      server = {
        imports = [
          flake.nixosModules.atticusd
          (databaseModules.${config.database}.server or {})
          (storageModules.${config.storage}.server or {})
          (lib.optionalAttrs config.cacheKeyEncryption encryptionModule)
        ];

        # For testing only - Don't actually do this
        environment.etc."atticusd.env".text = ''
          ATTICUS_SERVER_TOKEN_RS256_SECRET_BASE64='LS0tLS1CRUdJTiBSU0EgUFJJVkFURSBLRVktLS0tLQpNSUlFcEFJQkFBS0NBUUVBekhqUzFGKzlRaFFUdlJZYjZ0UGhxS09FME5VYkIraTJMOTByWVBNQVVoYVBUMmlKCmVUNk9vWFlmZWszZlZ1dXIrYks1VWFVRjhUbEx2Y1FHa1Arckd0WDRiQUpGTWJBcTF3Y25FQ3R6ZGVERHJnSlIKMGUvNWJhdXQwSS9YS0ticG9oYjNvWVhtUmR5eG9WVGE3akY1bk11ajBsd25kUTcwYTF1ZGkzMGNpYkdTWHZMagpVeGltL3ByYjUrV3ZPdjN4UnhlbDZHYmptUW1RMVBHeHVLcmx3b1ZKRnlWTjl3QmExajBDelJDcURnTFRwQWw0CjhLVWlDY2V1VUZQcmdZaW9vSVhyVExlWmxVbFVVV3FHSDBJbGFKeVUyQ05iNWJtZWM1TnZ4RDlaakFoYytucmgKRS80VzkxajdQMFVyQnp4am9NUTRlKzBPZDhmQnBvSDAwbm4xUXdJREFRQUJBb0lCQUE2RmxEK21Ed3gyM1pJRAoxSGJBbHBuQ0IwaEhvbFJVK0Q5OC96d3k5ZlplaU00VWVCTUcyTjFweE1HTWIweStqeWU4UkVJaXJNSGRsbDRECllvNEF3bmUwODZCRUp3TG81cG4vOVl2RjhqelFla1ZNLzkrZm9nRGlmUVUvZWdIMm5NZzR4bHlQNUhOWXdicmEKQ25SNVNoQlRQQzdRQWJOa0hRTFU3bUwrUHowZUlXaG9KWVRoUUpkU0g3RDB0K1QwZzVVNDdPam5qbXJaTWwxaApHOE1IUHhKMk5WU1l2N0dobnpjblZvcVVxYzlxeldXRDZXZERtV1BPNGJ1K2p0b2E2U2o4cjJtb0RRZ1A5YXNhCm93RUFJbHBmbVkxYUx2dENwWG4rejRTTWJKcHRXMlVvaktGa2dkYm9jZmtXYWdtSGZRa2xmS0dBQ0hibU9ZV24KeDRCbTU3a0NnWUVBN1dXaXJDZnBRR01hR3A2WWxMQlVUc1VJSXJOclF4UmtuRlc3dFVYd0NqWFZ5SDlTR3FqNgphTkNhYzZpaks3QVNBYXlxY1JQRjFPY2gyNmxpVmRKUHNuRGxwUjhEVXB2TzRVOVRzSTJyZ1lZYzNrSWkzVGFKClgzV0Vic1Z6Nk45WXFPSXlnVnZiTEhLS0F4Uyt4b1Z2SjkzQmdWRHN5SkxRdmhrM3VubXk3M2tDZ1lFQTNINnYKeUhOKzllOVAyOS9zMVY1eWZxSjdvdVdKV0lBTHFDYm9zOTRRSVdPSG5HRUtSSGkydWIzR0d6U2tRSzN1eTUrdQo4M0txaFJOejRVMkdOK1pLaFE0NHhNVmV4TUVvZzJVU3lTaVZ0cFdqWXBwT2Q1NnVaMzRWaFU2TWRNZS9zT0JnCnNoei84MUxUSis2cHdFZE9wV2tPVlRaMXJISlZXQmdtVk5qWjc1c0NnWUVBNVd5YjBaU2dyMEVYTVRLa2NzNFcKTENudXV0cDZodEZtaWsrd29IZCtpOStMUThFSU1BdXVOUzJrbHJJYlAxVmhrWXkxQzZMNFJkRTV2M2ZyT05XUApmL3ZyYzdDTkhZREdacWlyVUswWldvdXB5b0pQLzBsOWFXdkJHT3hxSUZ2NDZ2M3ZvV1NNWkdBdFVOenpvaGZDClhOeks3WmF2dndka0JOT0tNQVQ5RU1FQ2dZRUF3NEhaWDRWNUo1d2dWVGVDQ2RjSzhsb2tBbFpBcUNZeEw5SUEKTjZ4STVUSVpSb0dNMXhXcC81dlRrci9rZkMwOU5YUExiclZYbVZPY1JrTzFKTStmZDhjYWN1OEdqck11dHdMaAoyMWVQR0N3cWlQMkZZZTlqZVFTRkZJU0hhZXpMZll3V2NSZmhvdURudGRxYXpaRHNuU0kvd1RMZXVCOVFxU0lRCnF0NzByczBDZ1lCQ2lzV0VKdXpQUUlJNzVTVkU4UnJFZGtUeUdhOEVBOHltcStMdDVLRDhPYk80Q2JHYVFlWXkKWFpjSHVyOFg2cW1lWHZVU3MwMHBMMUdnTlJ3WCtSUjNMVDhXTm9vc0NqVDlEUW9GOFZveEtseDROVTRoUGlrTQpBc0w1RS9wYnVLeXkvSU5LTnQyT3ZPZmJYVitlTXZQdGs5c1dORjNyRTBYcU15TW9maG9NaVE9PQotLS0tLUVORCBSU0EgUFJJVkFURSBLRVktLS0tLQo='
        '';

        services.atticusd = {
          enable = true;
          environmentFile = "/etc/atticusd.env";
          settings = {
            listen = "[::]:8080";

            jwt = { };

            chunking = {
              nar-size-threshold = 1;
              min-size = 64 * 1024;
              avg-size = 128 * 1024;
              max-size = 256 * 1024;
            };
          };
        };

        environment.systemPackages = [ pkgs.openssl pkgs.atticus-server ];

        networking.firewall.allowedTCPPorts = [ 8080 ];
      };

      client = {
        environment.systemPackages = [ pkgs.atticus ];
      };
    };

    testScript = ''
      import time

      start_all()

      ${databaseModules.${config.database}.testScript or ""}
      ${storageModules.${config.storage}.testScript or ""}

      server.wait_for_unit('atticd.service')

      ${lib.optionalString (config.database == "postgres") ''
      with subtest("Check that atticd started on first boot without a restart"):
          # The unit is active as soon as the process starts; the port opens only
          # after the database connection succeeded, so a failed first attempt
          # has crashed and been logged by then.
          server.wait_for_open_port(8080)
          restarts = server.succeed("systemctl show -p NRestarts --value atticd.service").strip()
          journal = server.succeed("journalctl -b -u atticd.service --no-pager")
          assert restarts == "0", f"atticd.service restarted {restarts} time(s):\n{journal}"
          assert "does not exist" not in journal, f"atticd.service logged a missing database object:\n{journal}"
      ''}

      client.wait_until_succeeds("curl -sL http://server:8080", timeout=40)

      ${lib.optionalString (config.database == "sqlite") ''
      with subtest("Check that the atticusadm unit can read and write the database"):
          server.succeed("systemd-run --quiet --pipe --wait --collect --service-type=exec ${
            lib.concatMapStringsSep " " (p: lib.escapeShellArg "--property=${p}") config.nodes.server.services.atticusd.adminUnitProperties
          } -- ${pkgs.sqlite}/bin/sqlite3 /var/lib/atticd/server.db 'PRAGMA journal_mode=WAL; SELECT count(*) FROM seaql_migrations; CREATE TABLE atticusadm_probe (x); DROP TABLE atticusadm_probe;'")
      ''}

      root_token = server.succeed("${cmd.atticusadm} make-token --sub 'e2e-root' --validity '1 month' --push '*' --pull '*' --delete '*' --create-cache '*' --destroy-cache '*' --configure-cache '*' --configure-cache-retention '*' </dev/null").strip()
      readonly_token = server.succeed("${cmd.atticusadm} make-token --sub 'e2e-root' --validity '1 month' --pull 'test' </dev/null").strip()

      client.succeed(f"atticus login --set-default root http://server:8080 {root_token}")
      client.succeed(f"atticus login readonly http://server:8080 {readonly_token}")
      client.succeed("atticus login anon http://server:8080")

      # TODO: Make sure the correct status codes are returned
      # (i.e., 500s shouldn't pass the "should fail" tests)

      with subtest("Check that we can create a cache"):
          client.succeed("atticus cache create test")

      with subtest("Check that we can push a path"):
          client.succeed("${makeTestDerivation} test.nix")
          test_file = client.succeed("nix-build --no-out-link test.nix").strip()
          test_file_hash = test_file.removeprefix("/nix/store/")[:32]

          client.succeed(f"atticus push test {test_file}")
          client.succeed(f"nix-store --delete {test_file}")
          client.fail(f"ls {test_file}")

      with subtest("Check that Nix requires signatures"):
          require_sigs = client.succeed("nix --extra-experimental-features nix-command show-config | grep '^require-sigs '").strip()
          assert require_sigs == "require-sigs = true", require_sigs

      with subtest("Check that we can pull a path"):
          client.succeed("atticus use readonly:test")
          client.succeed(f"nix-store -r {test_file}")
          client.succeed(f"grep hello {test_file}")

      with subtest("Check that we cannot push without required permissions"):
          client.fail(f"atticus push readonly:test {test_file}")
          client.fail(f"atticus push anon:test {test_file} 2>&1")

      with subtest("Check that we can push a list of paths from stdin"):
          paths = []
          for i in range(10):
              client.succeed(f"${makeTestDerivation} seq{i}.nix")
              path = client.succeed(f"nix-build --no-out-link seq{i}.nix").strip()
              client.succeed(f"echo {path} >>paths.txt")
              paths.append(path)

          client.succeed("atticus push test --stdin <paths.txt 2>&1")

          for path in paths:
              client.succeed(f"nix-store --delete {path}")

      with subtest("Check that we can pull the paths back"):
          for path in paths:
              client.fail(f"ls {path}")
              client.succeed(f"nix-store -r {path}")
              client.succeed(f"grep hello {path}")

      with subtest("Check that we can make the cache public"):
          client.fail("curl -sL --fail-with-body http://server:8080/test/nix-cache-info")
          client.fail(f"curl -sL --fail-with-body http://server:8080/test/{test_file_hash}.narinfo")
          client.succeed("atticus cache configure test --public")
          client.succeed("curl -sL --fail-with-body http://server:8080/test/nix-cache-info")
          client.succeed(f"curl -sL --fail-with-body http://server:8080/test/{test_file_hash}.narinfo")

      with subtest("Check that we can trigger garbage collection"):
          test_file_hash = test_file.removeprefix("/nix/store/")[:32]
          client.succeed(f"curl -sL --fail-with-body http://server:8080/test/{test_file_hash}.narinfo")
          client.succeed("atticus cache configure test --retention-period 1s")
          time.sleep(2)
          server.succeed("${cmd.atticusd} --mode garbage-collector-once")
          client.fail(f"curl -sL --fail-with-body http://server:8080/test/{test_file_hash}.narinfo")

      ${lib.optionalString (config.storage == "local") ''
      with subtest("Check that all chunks are actually deleted after GC"):
          files = server.succeed("find /var/lib/atticd/storage -type f ! -name 'VERSION'")
          print(f"Remaining files: {files}")
          assert files.strip() == "", "Some files remain after GC: " + files
      ''}

      with subtest("Check that we can include the upload info in the payload"):
          client.succeed("${makeTestDerivation} test2.nix")
          test2_file = client.succeed("nix-build --no-out-link test2.nix")
          client.succeed(f"atticus push --force-preamble test {test2_file}")
          client.succeed(f"nix-store --delete {test2_file}")
          client.succeed(f"nix-store -r {test2_file}")

      with subtest("Check that we can destroy the cache"):
          client.succeed("atticus cache info test")
          client.succeed("atticus cache destroy --no-confirm test")
          client.fail("atticus cache info test")
          client.fail("curl -sL --fail-with-body http://server:8080/test/nix-cache-info")

      ${lib.optionalString config.cacheKeyEncryption ''
      import json

      toplevel = "${config.nodes.server.system.build.toplevel}"

      # Everything cache-keys and atticusd print, to check that no secret key appears in it.
      outputs = []

      def adm(args):
          out = server.succeed(f"${cmd.atticusadm} cache-keys {args} </dev/null 2>&1")
          print(out)
          outputs.append(out)
          return out

      def key_status():
          out = adm("status")
          rows = {}
          for line in out.splitlines():
              fields = line.split()
              if len(fields) == 5 and fields[0] in ("plaintext", "encrypted"):
                  rows[(fields[0], fields[1], fields[2])] = (int(fields[3]), int(fields[4]))
          return rows, out

      def hand_run(config_file, env):
          status, out = server.execute(f". /etc/atticusd.env && export ATTICUS_SERVER_TOKEN_RS256_SECRET_BASE64 && {env} timeout 20 atticusd -f {config_file} --mode api-server 2>&1")
          print(f"exit status {status}:\n{out}")
          outputs.append(out)
          return status, out

      def switch(configuration):
          before = server.succeed("systemctl show -p InvocationID --value atticd.service").strip()
          server.succeed(f"{configuration}/bin/switch-to-configuration test")
          after = server.succeed("systemctl show -p InvocationID --value atticd.service").strip()
          assert before != after, "atticd.service was not restarted"
          server.wait_for_open_port(8080)
          return server.succeed(f"journalctl --no-pager -o cat _SYSTEMD_INVOCATION_ID={after}")

      def roundtrip(cache, tag):
          client.succeed(f"${makeTestDerivation} kek-{tag}.nix")
          path = client.succeed(f"nix-build --no-out-link kek-{tag}.nix").strip()
          client.succeed(f"atticus push {cache} {path}")
          client.succeed(f"nix-store --delete {path}")
          client.succeed(f"nix-store -r {path} --option substituters http://server:8080/{cache}")
          client.succeed(f"grep hello {path}")

      def create_cache_with_key(name):
          client.succeed(f"nix-store --generate-binary-cache-key {name}-1 /root/{name}.sk /root/{name}.pk")
          keypair = client.succeed(f"cat /root/{name}.sk").strip()
          body = json.dumps({
              "keypair": {"Keypair": keypair},
              "is_public": False,
              "store_dir": "/nix/store",
              "priority": 41,
              "upstream_cache_key_names": [],
          })
          client.succeed(f"curl -sf -X POST -H 'Authorization: Bearer {root_token}' -H 'Content-Type: application/json' --data '{body}' http://server:8080/_api/v1/cache-config/{name}")
          public = client.succeed(f"cat /root/{name}.pk").strip()
          assert public in client.succeed(f"atticus cache info {name} 2>&1")
          secret = keypair.split(":", 1)[1]
          needles.extend([secret, secret[:20]])

      # The secret keys of the caches created by create_cache_with_key, and
      # their prefixes.
      needles = []

      def secret_in_database():
          dump = server.succeed("${dumpDatabase}")
          in_dump = any(needle in dump for needle in needles)
          if ${if config.database == "sqlite" then "True" else "False"}:
              patterns = " ".join(f"-e '{needle}'" for needle in needles)
              in_file = server.execute(f"grep -a -q -F {patterns} /var/lib/atticd/server.db*")[0] == 0
              print(f"secret in the dump: {in_dump}, in the database files: {in_file}")
              assert in_dump == in_file, f"secret in the dump: {in_dump}, in the database files: {in_file}"
          return in_dump, dump

      with subtest("Check that the cache key encryption key is root's"):
          server.succeed("test \"$(stat -c '%a %U' /etc/atticus-cache-kek)\" = '400 root'")
          server.succeed("test \"$(systemctl show -p LoadCredential --value atticd.service)\" != \"\"")

      with subtest("Check that caches get encrypted keys"):
          create_cache_with_key("known")
          # Enough keys to span several database pages.
          for i in range(40):
              create_cache_with_key(f"filler{i}")

          client.succeed("atticus cache create generated")
          client.succeed("atticus use known")
          client.succeed("atticus use generated")
          roundtrip("known", "a1")
          roundtrip("generated", "a2")

          rows, _ = key_status()
          assert not any(form == "plaintext" for form, _, _ in rows), rows
          current = [kid for form, kid, role in rows if role == "current"]
          assert len(current) == 1, rows
          kid = current[0]
          assert rows[("encrypted", kid, "current")][0] >= 2, rows

          in_db, dump = secret_in_database()
          assert not in_db, "the client-supplied secret key is stored unencrypted"
          assert dump.count("atticus-enc-v1.") >= 2, "expected at least two encrypted keys in the dump"

      with subtest("Check the downgrade: previous key only, then decrypt"):
          journal = switch(f"{toplevel}/specialisation/decrypt-only")
          assert "only previous ones" in journal, journal
          roundtrip("known", "b1")

          server.fail("${cmd.atticusadm} cache-keys decrypt </dev/null")
          adm("decrypt --yes-store-plaintext --dry-run")
          assert not secret_in_database()[0], "decrypt --dry-run wrote to the database"
          adm("decrypt --yes-store-plaintext")

          rows, _ = key_status()
          assert not any(form == "encrypted" for form, _, _ in rows), rows
          assert rows[("plaintext", "-", "-")][0] >= 2, rows
          assert secret_in_database()[0], "decrypt did not store the secret key unencrypted"
          roundtrip("known", "b2")

      with subtest("Check the enablement: previous key, then current key, then encrypt"):
          # The decrypt-only step is the specialisation the downgrade left running.
          journal = switch(toplevel)
          assert "cache signing keys are stored unencrypted; " in journal, journal
          roundtrip("known", "c1")

      with subtest("Check that require-encrypted refuses unencrypted keys"):
          status, out = hand_run("${handRunConfig { cache-key-encryption.require-encrypted = true; }}", "ATTICUS_SERVER_CACHE_KEK_FILE=/etc/atticus-cache-kek")
          assert status not in (0, 124), out
          assert "require-encrypted is set" in out, out

      with subtest("Check that encrypt leaves no unencrypted key in the database"):
          adm("encrypt --dry-run")
          assert secret_in_database()[0], "encrypt --dry-run wrote to the database"
          adm("encrypt")

          rows, out = key_status()
          assert not any(form == "plaintext" for form, _, _ in rows), rows
          assert "require-encrypted = true" in out, out

          in_db, dump = secret_in_database()
          assert not in_db, "the secret key is still in the database after encrypt"
          assert dump.count("atticus-enc-v1.") >= 2, "expected at least two encrypted keys in the dump"
          roundtrip("known", "c2")
          roundtrip("generated", "c3")

      with subtest("Check that require-encrypted accepts encrypted keys"):
          status, out = hand_run("${handRunConfig { cache-key-encryption.require-encrypted = true; }}", "ATTICUS_SERVER_CACHE_KEK_FILE=/etc/atticus-cache-kek")
          assert status == 124 and "Listening on" in out, out

      with subtest("Check that an unknown key id refuses startup"):
          status, out = hand_run("${handRunConfig { }}", "ATTICUS_SERVER_CACHE_KEK_BASE64=$(openssl rand -base64 32)")
          assert status not in (0, 124), out
          assert f"encrypted with key id(s) {kid}, which are not configured" in out, out

      with subtest("Check that no command printed a secret key"):
          outputs.append(server.succeed("journalctl --no-pager -o cat -u atticd.service"))
          for out in outputs:
              assert not any(needle in out for needle in needles), out
      ''}

      ${databaseModules.${config.database}.testScriptPost or ""}
      ${storageModules.${config.storage}.testScriptPost or ""}
    '';
  };
}
