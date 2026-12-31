{ pkgs, lib, config, flake, attic, ... }:
let
  inherit (lib) types;

  serverConfigFile = config.nodes.server.services.atticusd.configFile;

  cmd = {
    atticusadm = ". /etc/atticusd.env && export ATTICUS_SERVER_TOKEN_RS256_SECRET_BASE64 && atticusd-atticusadm";
    atticusd = ". /etc/atticusd.env && export ATTICUS_SERVER_TOKEN_RS256_SECRET_BASE64 && atticusd -f ${serverConfigFile}";
  };

  # A command prefix that runs a command in a transient unit with atticd.service's view, the
  # atticusd-atticusadm unit's, as `server`'s configuration `serverConfig` defines it.
  adminCommand = serverConfig: "systemd-run --quiet --pipe --wait --collect --service-type=exec ${
    lib.concatMapStringsSep " " (p: lib.escapeShellArg "--property=${p}") serverConfig.services.atticusd.adminUnitProperties
  }";

  # adminCommand of the base configuration (key "") and of each specialisation.
  adminCommands = { "" = adminCommand config.nodes.server; }
    // lib.mapAttrs (_: spec: adminCommand spec.configuration) config.nodes.server.specialisation;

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

  # `root` references `dep`; `absent` is never pushed.
  pinClosure = pkgs.writeText "pin-closure.nix" ''
    let
      mk = name: script: derivation {
        inherit name;
        builder = "/bin/sh";
        args = [ "-c" script ];
        system = builtins.currentSystem;
        preferLocalBuild = true;
        allowSubstitutes = false;
      };
    in rec {
      dep = mk "pin-dep" "echo dep > $out";
      root = mk "pin-root" "echo ''${dep} > $out";
      absent = mk "pin-absent" "echo absent > $out";
    }
  '';

  databaseModules = {
    sqlite = {
      query = "${pkgs.sqlite}/bin/sqlite3 /var/lib/atticd/server.db";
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
      query = "psql -tA attic -c";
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
          database.max-connections = 20;
          database.acquire-timeout = "1m";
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

  s3AccessKey = "GKaaaaaaaaaaaaaaaaaaaaaaaa";
  s3SecretKey = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

  # A curl command that signs its request for the S3 server of `region`.
  s3Curl = region: "${pkgs.curl}/bin/curl -sf --aws-sigv4 aws:amz:${region}:s3 --user ${s3AccessKey}:${s3SecretKey}";

  # The parts of an S3 storage module that only depend on the server's region.
  s3Storage = region: {
    settings = {
      type = "s3";
      # The client cannot reach 127.0.0.1:9000, so a NAR served by redirect
      # only downloads if the URL was presigned for `public-endpoint`.
      endpoint = "http://127.0.0.1:9000";
      public-endpoint = "http://server:9000";
      inherit region;
      bucket = "attic";
      credentials = {
        access_key_id = s3AccessKey;
        secret_access_key = s3SecretKey;
      };
    };
    testScript = ''
      def delete_storage_object(remote_file):
          key = remote_file["S3"]["key"]
          server.succeed(f"${s3Curl region} -X DELETE http://127.0.0.1:9000/attic/{key}")
    '';
    listBucket = "${s3Curl region} 'http://127.0.0.1:9000/attic?list-type=2'";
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

  # A fixed id for the specialisations that own directories outside the state directory, so the
  # test can create them before switching.
  staticUser = {
    users.users.atticd = { isSystemUser = true; group = "atticd"; uid = 400; };
    users.groups.atticd.gid = 400;
  };

  # Specialisations of the local-storage variants, each one a confined setup whose view differs.
  # `confinementTests` checks them in turn.
  confinementSpecialisations = lib.mapAttrs (_: lib.mapAttrs (_: spec: {
    configuration = {
      imports = [ spec.configuration ];
      services.atticusd.confinement.enable = true;
    };
  })) {
    sqlite = {
      # Storage on its own filesystem, the database outside the state directory.
      external-mount.configuration = staticUser // {
        services.atticusd.settings = {
          storage = lib.mkForce { type = "local"; path = "/mnt/disk8/atticus"; };
          database.url = lib.mkForce "sqlite:///srv/atticus-db/server.db?mode=rwc";
        };
      };
      # Storage elsewhere on the root filesystem, the database URL without // and ?mode=rwc, a
      # settings file outside the Nix store, and grants set on the unit directly.
      external-path.configuration = staticUser // {
        services.atticusd.settings = {
          storage = lib.mkForce { type = "local"; path = "/srv/atticus-storage"; };
          database.url = lib.mkForce "sqlite:/srv/atticus-db2/server.db";
          cache-key-encryption.kek-file = "/srv/atticus-kek/kek";
        };
        systemd.services.atticd.serviceConfig = {
          ReadWritePaths = [ "/srv/atticus-extra" ];
          InaccessiblePaths = [ "/srv/decoy" ];
        };
      };
      loopback.configuration.services.atticusd.settings.listen = lib.mkForce "127.0.0.1:8080";
      # A server that only verifies tokens needs no environmentFile.
      verify-only.configuration.services.atticusd = {
        environmentFile = lib.mkForce null;
        # The public half of the RS256 key in /etc/atticusd.env.
        settings.jwt.signing.token-rs256-pubkey-base64 = "LS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS0KTUlJQklqQU5CZ2txaGtpRzl3MEJBUUVGQUFPQ0FROEFNSUlCQ2dLQ0FRRUF6SGpTMUYrOVFoUVR2UlliNnRQaApxS09FME5VYkIraTJMOTByWVBNQVVoYVBUMmlKZVQ2T29YWWZlazNmVnV1citiSzVVYVVGOFRsTHZjUUdrUCtyCkd0WDRiQUpGTWJBcTF3Y25FQ3R6ZGVERHJnSlIwZS81YmF1dDBJL1hLS2Jwb2hiM29ZWG1SZHl4b1ZUYTdqRjUKbk11ajBsd25kUTcwYTF1ZGkzMGNpYkdTWHZMalV4aW0vcHJiNStXdk92M3hSeGVsNkdiam1RbVExUEd4dUtybAp3b1ZKRnlWTjl3QmExajBDelJDcURnTFRwQWw0OEtVaUNjZXVVRlByZ1lpb29JWHJUTGVabFVsVVVXcUdIMElsCmFKeVUyQ05iNWJtZWM1TnZ4RDlaakFoYytucmhFLzRXOTFqN1AwVXJCenhqb01RNGUrME9kOGZCcG9IMDBubjEKUXdJREFRQUIKLS0tLS1FTkQgUFVCTElDIEtFWS0tLS0tCg==";
      };
    };
    postgres = {
      # The Nexus deployment: storage on its own filesystem, PostgreSQL over /run/postgresql.
      nexus.configuration = staticUser // {
        services.atticusd.settings.storage = lib.mkForce { type = "local"; path = "/mnt/disk8/atticus"; };
      };
      hostless-loopback.configuration.services.atticusd.settings = {
        database.url = lib.mkForce "postgresql:///attic";
        listen = lib.mkForce "127.0.0.1:8080";
      };
      tcp-loopback.configuration = {
        # For testing only: trust instead of a password.
        services.postgresql.authentication = lib.mkBefore ''
          host attic atticd 127.0.0.1/32 trust
          host attic atticd ::1/128 trust
        '';
        services.atticusd.settings = {
          database.url = lib.mkForce "postgresql://atticd@localhost/attic";
          listen = lib.mkForce "127.0.0.1:8080";
        };
      };
    };
  };

  # Checks a configuration whose view differs from the base one, then returns to the base.
  # Each spec's `test` runs with the spec active.
  confinementTests = {
    sqlite = ''
      with subtest("Check SQLite and storage outside the state directory, on their own filesystem"):
          server.succeed("install -d -o 400 -g 400 -m 0700 /mnt/disk8/atticus /srv/atticus-db")
          switch_spec("external-mount")
          server.wait_for_open_port(8080)
          check_view("external-mount")
          assert "/mnt/disk8/atticus" in server.succeed("systemctl show -p RequiresMountsFor --value atticd.service")
          roundtrip_spec("external-mount")
          server.succeed("find /mnt/disk8/atticus -type f | grep -q .", "test -s /srv/atticus-db/server.db")
          admin_works()

      with subtest("Check storage elsewhere on the root filesystem, a sqlite: URL, a KEK file and unit grants"):
          server.succeed(
              "install -d -o 400 -g 400 -m 0700 /srv/atticus-storage /srv/atticus-db2 /srv/atticus-kek /srv/atticus-extra",
              "install -o 400 -g 400 -m 0600 /dev/null /srv/atticus-db2/server.db",
              "(umask 0377; openssl rand -base64 32 >/srv/atticus-kek/kek) && chown 400:400 /srv/atticus-kek/kek",
              "echo decoy >/srv/atticus-kek/other",
          )
          switch_spec("external-path")
          server.wait_for_open_port(8080)
          # ReadWritePaths set on the unit becomes a writable bind in atticd.service's own mount
          # namespace, before any atticusd-atticusadm unit leaves its mount point in the shared root.
          pid = main_pid()
          assert "/srv/atticus-extra" in server.succeed("systemctl show -p BindPaths --value atticd.service")
          server.succeed(f"grep -q ' /srv/atticus-extra ' /proc/{pid}/mountinfo")
          server.succeed(f"nsenter -t {pid} -m -r -S 400 -G 400 ${pkgs.coreutils}/bin/touch /srv/atticus-extra/from-atticd")
          server.succeed("test -f /srv/atticus-extra/from-atticd")
          check_view("external-path")
          root = f"/proc/{main_pid()}/root"
          # The KEK file is bound by itself, not its directory; atticd read it to start.
          server.succeed(f"test -f {root}/srv/atticus-kek/kek")
          server.fail(f"test -e {root}/srv/atticus-kek/other")
          roundtrip_spec("external-path")
          server.succeed("find /srv/atticus-storage -type f | grep -q .")
          assert "encrypted" in server.succeed("${cmd.atticusadm} cache-keys status </dev/null"), "the cache key was not encrypted with the KEK file"
          # And in the atticusd-atticusadm unit.
          server.succeed(f"{admin_commands['external-path']} -- ${pkgs.coreutils}/bin/touch /srv/atticus-extra/probe")
          server.succeed("test -f /srv/atticus-extra/probe")
          admin_works()

      with subtest("Check that a server without environmentFile verifies tokens"):
          switch_spec("verify-only")
          server.wait_for_open_port(8080)
          check_view("verify-only")
          assert "EnvironmentFile" not in server.succeed("systemctl cat atticd.service")
          client.succeed("atticus cache create verify-only")
          server.succeed("atticusd-atticusadm list-tokens </dev/null")

      with subtest("Check that a loopback-only server cannot connect out"):
          switch_spec("loopback")
          check_lockdown("loopback")
          admin_works()

      switch_spec(None)
      server.wait_for_open_port(8080)
    '';
    postgres = ''
      with subtest("Check the Nexus layout: storage on its own filesystem, PostgreSQL over /run/postgresql"):
          server.succeed("install -d -o 400 -g 400 -m 0700 /mnt/disk8/atticus")
          switch_spec("nexus")
          server.wait_for_open_port(8080)
          check_view("nexus")
          assert "/mnt/disk8/atticus" in server.succeed("systemctl show -p RequiresMountsFor --value atticd.service")
          server.fail(f"test -e /proc/{main_pid()}/root/mnt/other")
          roundtrip_spec("nexus")
          server.succeed("find /mnt/disk8/atticus -type f | grep -q .")
          admin_works()
          server.succeed("${cmd.atticusadm} cache-keys status </dev/null")

      with subtest("Check that atticd reaches PostgreSQL and nscd after they restart"):
          def invocation():
              return server.succeed("systemctl show -p InvocationID --value atticd.service").strip()

          in_view = lambda command: server.succeed(f"nsenter -t {main_pid()} -m -r ${pkgs.runtimeShell} -c '{command}'")
          in_view("test -S /run/postgresql/.s.PGSQL.5432")
          before = invocation()
          server.succeed("systemctl restart postgresql.service")
          # atticd requires postgresql.target, so it restarts too, and binds the new socket directory.
          server.wait_until_succeeds(f"systemctl is-active atticd.service && test \"$(systemctl show -p InvocationID --value atticd.service)\" != {before}", timeout=60)
          server.wait_for_open_port(8080)
          in_view("test -S /run/postgresql/.s.PGSQL.5432")
          client.wait_until_succeeds("atticus cache info nexus", timeout=60)
          roundtrip_spec("nexus", create=False)

          # nscd's restart does not restart atticd: the bind must survive it.
          before = invocation()
          getent = server.succeed("readlink -f $(command -v getent)").strip()
          print(in_view(f"{getent} passwd atticd && {getent} hosts client"))
          server.succeed("systemctl restart nscd.service")
          server.wait_for_unit("nscd.service")
          print(in_view(f"test -S /var/run/nscd/socket && {getent} passwd atticd && {getent} hosts client"))
          assert invocation() == before, "atticd.service was restarted"

      with subtest("Check a host-less PostgreSQL URL on a loopback-only server"):
          switch_spec("hostless-loopback")
          check_lockdown("hostless-loopback")
          admin_works()
          server.succeed(f"nsenter -t {main_pid()} -m -r ${pkgs.runtimeShell} -c 'test -S /var/run/postgresql/.s.PGSQL.5432'")

      with subtest("Check PostgreSQL over localhost TCP on a loopback-only server"):
          switch_spec("tcp-loopback")
          check_lockdown("tcp-loopback")
          admin_works()

      switch_spec(None)
      server.wait_for_open_port(8080)
    '';
  };

  # Each storage module's testScript defines `delete_storage_object(remote_file)`,
  # which removes the object behind a chunk's `remote_file` JSON from storage.
  # `missingChunkStatus` is the status of a NAR whose first chunk is gone.
  # S3 modules (see `s3Storages`) also set `listBucket`, a command that prints
  # the bucket's ListObjectsV2 XML.
  storageModules = {
    local = {
      missingChunkStatus = 503;
      testScript = ''
        def delete_storage_object(remote_file):
            name = remote_file["Local"]["name"]
            server.succeed(f"rm /var/lib/atticd/storage/{name[0]}/{name[:2]}/{name}")
      '';
    };
    garage = let
      # Garage accepts only signatures that name this region. The AWS SDK refuses
      # `eu_west_1`, so with PostgreSQL this covers how atticusd signs with such a region.
      region = if config.database == "postgres" then "eu_west_1" else "garage";
      s3 = s3Storage region;
    in {
      missingChunkStatus = 503;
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
              s3_region = region;
              api_bind_addr = "0.0.0.0:9000";
            };
          };
        };

        networking.firewall.allowedTCPPorts = [ 9000 ];

        services.atticusd.settings.storage = s3.settings;
      };
      testScript = ''
        server.wait_for_unit("garage.service")
        server.wait_for_open_port(3901)
        garage_node_id = server.succeed("garage status | tail -n1 | awk '{ print $1 }'")
        server.succeed(
            f"garage layout assign -c 100MB -z garage {garage_node_id}",
            "garage layout apply --version 1",
            "garage key import ${s3AccessKey} ${s3SecretKey} --yes",
            "garage bucket create attic",
            "garage bucket allow --read --write --owner attic --key ${s3AccessKey}"
        )

        server.wait_for_unit("atticd.service")
        server.wait_for_open_port(9000)

        ${s3.testScript}
      '';
      inherit (s3) listBucket;
    };
    # Unlike Garage, versitygw enforces S3's 5 MiB minimum for every part but
    # the last.
    versitygw = let
      s3 = s3Storage "us-east-1";
    in {
      missingChunkStatus = 503;
      server = {
        systemd.services.versitygw = {
          wantedBy = [ "multi-user.target" ];
          environment = {
            ROOT_ACCESS_KEY = s3AccessKey;
            ROOT_SECRET_KEY = s3SecretKey;
          };
          serviceConfig = {
            ExecStart = "${pkgs.versitygw}/bin/versitygw --port :9000 posix /var/lib/versitygw";
            StateDirectory = "versitygw";
          };
        };

        networking.firewall.allowedTCPPorts = [ 9000 ];

        services.atticusd.settings.storage = s3.settings;
      };
      testScript = ''
        server.wait_for_unit("versitygw.service")
        server.wait_for_open_port(9000)
        server.succeed("${s3Curl "us-east-1"} -X PUT http://127.0.0.1:9000/attic")

        server.wait_for_unit("atticd.service")

        ${s3.testScript}
      '';
      inherit (s3) listBucket;
    };
    gcs = let
      testbench = pkgs.callPackage ../gcs-testbench.nix { };

      # A throwaway service account key, generated at build time so that no key
      # is committed. The testbench accepts any token and does not verify
      # signed URL signatures, so the key only has to be well-formed.
      serviceAccountKey = pkgs.runCommand "attic-test-gcs-key.json" {
        nativeBuildInputs = [ pkgs.openssl pkgs.jq ];
      } ''
        openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out key.pem
        jq -n --rawfile key key.pem '{
          type: "service_account",
          project_id: "test",
          private_key_id: "0000000000000000000000000000000000000000",
          private_key: $key,
          client_email: "atticd@test.iam.gserviceaccount.com",
          client_id: "000000000000000000000",
          token_uri: "https://oauth2.googleapis.com/token",
          universe_domain: "googleapis.com"
        }' >$out
      '';
    in {
      # The backend maps only real GCS's "No such object" 404 to IncompleteNar (503),
      # which the unit tests cover. The testbench words a missing object as
      # "Live version of object ... does not exist.", which does not match, so it
      # stays a storage error.
      missingChunkStatus = 500;
      server = {
        systemd.services.gcs-testbench = {
          wantedBy = [ "multi-user.target" ];
          serviceConfig = {
            # The SDK sends a `Host` header without the port for custom
            # endpoints, and the testbench builds resumable upload URLs from
            # it, so the JSON API has to listen on port 80.
            ExecStart = "${lib.getExe testbench} --bind=0.0.0.0:80";
            DynamicUser = true;
            AmbientCapabilities = [ "CAP_NET_BIND_SERVICE" ];
          };
        };

        networking.firewall.allowedTCPPorts = [ 80 8888 ];

        services.atticusd.settings = {
          storage = {
            type = "gcs";
            # Signed download URLs point here too, so the client must reach it.
            endpoint = "http://server";
            grpc-endpoint = "http://server:8888";
            bucket = "attic";
            credentials-file = "${serviceAccountKey}";
          };
        };
      };
      testScript = ''
        server.wait_for_unit("gcs-testbench.service")
        server.wait_for_open_port(80)
        server.succeed(
            "curl -sf 'http://127.0.0.1/start_grpc?port=8888'",
            "curl -sf -X POST -H 'Content-Type: application/json' -d '{\"name\": \"attic\"}' 'http://127.0.0.1/storage/v1/b?project=test'"
        )
        server.wait_for_open_port(8888)

        server.wait_for_unit("atticd.service")

        import urllib.parse

        def delete_storage_object(remote_file):
            name = urllib.parse.quote(remote_file["GCS"]["name"], safe="")
            server.succeed(f"curl -sf -X DELETE http://127.0.0.1/storage/v1/b/attic/o/{name}")
      '';
    };
    azure = let
      # The well-known Azurite development account. It protects nothing.
      account = "devstoreaccount1";
      accountKey = "Eby8vdM02xNOcqFlqUwJPLlmEtlCDXJ1OUzFT50uSRZ6IFsuFq2UVErCz4I6tq/K1SZFPTOtr/KBHBeksoGMGw==";
      accountKeyFile = pkgs.writeText "azurite-account-key" accountKey;

      # atticusd only talks to HTTPS endpoints, so Azurite gets a certificate
      # for `server` from a throwaway CA that both nodes trust.
      tls = pkgs.runCommand "azurite-test-tls" {
        nativeBuildInputs = [ pkgs.openssl ];
      } ''
        mkdir $out
        openssl req -x509 -newkey rsa:2048 -nodes -days 3650 -subj '/CN=Atticus test CA' \
          -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
          -keyout ca.key -out $out/ca.pem
        openssl req -new -newkey rsa:2048 -nodes -subj '/CN=server' -keyout $out/server.key -out server.csr
        printf '%s\n' 'subjectAltName=DNS:server' 'basicConstraints=critical,CA:FALSE' \
          'keyUsage=critical,digitalSignature,keyEncipherment' 'extendedKeyUsage=serverAuth' >server.ext
        openssl x509 -req -in server.csr -CA $out/ca.pem -CAkey ca.key -CAcreateserial -days 3650 \
          -extfile server.ext -out $out/server.pem
      '';

      # Creates or lists the `attic` container, or deletes a blob in it,
      # authorized by an account SAS.
      azureContainer = pkgs.writeShellApplication {
        name = "azure-container";
        runtimeInputs = with pkgs; [ coreutils curl gnugrep gnused openssl ];
        text = ''
          key=${accountKey}
          se=$(date -u -d '+1 hour' +%Y-%m-%dT%H:%M:%SZ)
          sv=2022-11-02
          hexkey=$(printf %s "$key" | base64 -d | od -An -tx1 | tr -d ' \n')
          sig=$(printf '%s\nrwdlc\nb\nsco\n\n%s\n\nhttps,http\n%s\n\n' ${account} "$se" "$sv" \
            | openssl dgst -sha256 -mac HMAC -macopt hexkey:"$hexkey" -binary | base64 \
            | sed 's/+/%2B/g;s/\//%2F/g;s/=/%3D/g')
          sas="sv=$sv&ss=b&srt=sco&sp=rwdlc&se=''${se//:/%3A}&spr=https%2Chttp&sig=$sig"
          url="https://server:10000/${account}/attic?restype=container"

          case $1 in
            create) curl -sSf -X PUT "$url&$sas" ;;
            list)
              listing=$(curl -sSf "$url&comp=list&$sas")
              { grep -o '<Name>[^<]*</Name>' <<<"$listing" || true; } | sed 's/<[^>]*>//g'
              ;;
            delete) curl -sSf -X DELETE "https://server:10000/${account}/attic/$2?$sas" ;;
          esac
        '';
      };
    in {
      missingChunkStatus = 503;
      server = {
        systemd.services.azurite = {
          wantedBy = [ "multi-user.target" ];
          serviceConfig = {
            ExecStart = lib.escapeShellArgs [
              "${pkgs.azurite}/bin/azurite-blob"
              "--blobHost" "0.0.0.0"
              "--blobPort" "10000"
              "--location" "/var/lib/azurite"
              "--cert" "${tls}/server.pem"
              "--key" "${tls}/server.key"
              "--disableTelemetry"
            ];
            DynamicUser = true;
            StateDirectory = "azurite";
          };
        };

        security.pki.certificateFiles = [ "${tls}/ca.pem" ];

        networking.firewall.allowedTCPPorts = [ 10000 ];

        environment.systemPackages = [ azureContainer ];

        services.atticusd.settings = {
          storage = {
            type = "azure";
            inherit account;
            container = "attic";
            # SAS download URLs point here too, so the client must reach it.
            endpoint = "https://server:10000/${account}";
            account-key-file = "${accountKeyFile}";
          };
        };
      };
      client = {
        security.pki.certificateFiles = [ "${tls}/ca.pem" ];
      };
      testScript = ''
        server.wait_for_unit("azurite.service")
        server.wait_for_open_port(10000)
        server.succeed("azure-container create")

        server.wait_for_unit("atticd.service")

        def delete_storage_object(remote_file):
            server.succeed(f"azure-container delete {remote_file['Azure']['key']}")
      '';
    };
  };

  hasConfinementSpecialisations = config.storage == "local" && !config.cacheKeyEncryption;

  # The storage modules that are S3 servers.
  s3Storages = [ "garage" "versitygw" ];
  isS3 = lib.elem config.storage s3Storages;

  # The server config with chunking disabled: a NAR is stored as one object, so
  # one larger than the S3 part size (8 MiB) is uploaded in parts.
  unchunkedConfigFile = (pkgs.formats.toml { }).generate "server-unchunked.toml"
    (lib.recursiveUpdate config.nodes.server.services.atticusd.settings { chunking.nar-size-threshold = 0; });
in {
  options = {
    database = lib.mkOption {
      type = types.enum [ "sqlite" "postgres" ];
      default = "sqlite";
    };
    storage = lib.mkOption {
      type = types.enum [ "local" "garage" "gcs" "azure" "versitygw" ];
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
          { specialisation.confined.configuration.services.atticusd.confinement.enable = true; }
          (lib.optionalAttrs hasConfinementSpecialisations {
            specialisation = confinementSpecialisations.${config.database};
            virtualisation.fileSystems."/mnt/disk8" = {
              device = "tmpfs";
              fsType = "tmpfs";
            };
          })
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

        networking.firewall.allowedTCPPorts = [ 8080 9999 ];
      };

      client = {
        imports = [
          (storageModules.${config.storage}.client or {})
        ];

        environment.systemPackages = [ pkgs.atticus ];
      };
    };

    testScript = ''
      import base64
      import json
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

      toplevel = "${config.nodes.server.system.build.toplevel}"

      def main_pid():
          return server.succeed("systemctl show -p MainPID --value atticd.service").strip()

      admin_commands = json.loads(${builtins.toJSON (builtins.toJSON adminCommands)})
      base_admin = admin_commands[""]

      def switch_spec(name):
          path = toplevel if name is None else f"{toplevel}/specialisation/{name}"
          status, output = server.execute(f"{path}/bin/switch-to-configuration test 2>&1")
          # Confinement adds an nscd override, so a switch across it restarts nscd too. atticd
          # can start while nscd is down, when PostgreSQL's peer authentication cannot resolve
          # its dynamic user, fail once and restart.
          if status != 0:
              assert "the following units failed: atticd.service\n" in output, output
          server.wait_for_unit("atticd.service")

      def check_view(spec):
          """Checks that atticd and the atticusd-atticusadm unit of the confined `spec` see their state but no decoy."""
          confined = admin_commands[spec]
          root = f"/proc/{main_pid()}/root"
          print(server.succeed(f"ls -la {root}/ {root}/etc {root}/run {root}/var/lib"))
          for path in ["/srv/decoy", "/mnt/other/decoy", "/etc/atticusd.env", "/etc/shadow"]:
              server.fail(f"test -e {root}{path}")
              server.fail(f"{confined} -- ${pkgs.coreutils}/bin/test -e {path}")
          # ProtectHome leaves empty, inaccessible mount points.
          server.fail(f"find {root}/root {root}/home -mindepth 1 | grep -q .")
          server.succeed(f"test -d {root}/var/lib/atticd -a -d {root}/nix/store")
          server.succeed(f"{confined} -- ${pkgs.coreutils}/bin/test -d /var/lib/atticd")

      spec_paths = 0

      def roundtrip_spec(cache, create=True):
          """Pushes a path to `cache` and substitutes it back, creating the cache first if `create`."""
          global spec_paths
          spec_paths += 1
          if create:
              client.succeed(f"atticus cache create {cache}")
              client.succeed(f"atticus use {cache}")
              # As in "Check that we can pull a path": the VMs have no network.
              client.succeed("sed -i 's| https://cache.nixos.org$||' ~/.config/nix/nix.conf")
          client.succeed(f"${makeTestDerivation} spec{spec_paths}.nix")
          path = client.succeed(f"nix-build --no-out-link spec{spec_paths}.nix").strip()
          client.succeed(f"atticus push {cache} {path}")
          client.succeed(f"nix-store --delete {path}")
          client.succeed(f"nix-store --option narinfo-cache-negative-ttl 0 -r {path}")
          client.succeed(f"grep hello {path}")
          return path

      def admin_works():
          token = server.succeed("${cmd.atticusadm} make-token --sub 'e2e-spec' --validity '1 day' --pull 'x' </dev/null").strip()
          assert token.count(".") == 2, token
          output = server.succeed("cd '/srv/with space' && ${cmd.atticusadm} list-tokens --json </dev/null 2>&1")
          assert "Failed to change directory" not in output, output

      def create_cache_locally(name):
          body = json.dumps({
              "keypair": "Generate",
              "is_public": False,
              "store_dir": "/nix/store",
              "priority": 41,
              "upstream_cache_key_names": [],
          })
          server.succeed(f"curl -sf -X POST -H 'Authorization: Bearer {root_token}' -H 'Content-Type: application/json' --data '{body}' http://127.0.0.1:8080/_api/v1/cache-config/{name}")

      def check_lockdown(spec):
          """Checks that the loopback-only server of `spec` serves local requests but cannot connect out."""
          server.wait_for_open_port(8080, "127.0.0.1")
          check_view(spec)
          shown = server.succeed("systemctl show -p IPAddressDeny -p IPAddressAllow atticd.service")
          deny, allow = (dict(line.split("=", 1) for line in shown.splitlines())[k].split() for k in ["IPAddressDeny", "IPAddressAllow"])
          assert sorted(deny) == ["0.0.0.0/0", "::/0"] and sorted(allow) == ["127.0.0.0/8", "::1/128"], shown
          create_cache_locally(spec)

          address = server.succeed("ip -4 -o addr show dev eth1 | awk '{print $4}' | cut -d/ -f1").strip()
          server.succeed("systemd-run --unit probe-listener ${pkgs.python3}/bin/python3 -m http.server 9999 --bind 0.0.0.0 --directory /var/empty")
          server.wait_for_open_port(9999)
          outbound = f"curl -sf -m 5 -o /dev/null http://{address}:9999/"
          # A shell that moves itself into atticd.service's cgroup, where its IP filter applies.
          in_atticd = lambda command: f"${pkgs.runtimeShell} -c 'echo $$ >/sys/fs/cgroup/system.slice/atticd.service/cgroup.procs && exec {command}'"
          server.succeed(outbound)
          server.succeed(in_atticd("curl -sf -m 5 -o /dev/null http://127.0.0.1:8080/"))
          server.fail(in_atticd(outbound))
          server.fail(f"{admin_commands[spec]} -- ${pkgs.curl}/bin/{outbound}")
          server.succeed(f"{admin_commands[spec]} -- ${pkgs.curl}/bin/curl -sf -m 5 -o /dev/null http://127.0.0.1:8080/")
          server.succeed("systemctl stop probe-listener")

      with subtest("Check that atticd is not confined by default"):
          # The decoys stay for the confined specialisations, which must not see them.
          server.succeed(
              "mkdir -p /srv /mnt/other",
              "echo decoy >/srv/decoy && chmod 0644 /srv/decoy",
              "echo decoy >/mnt/other/decoy && chmod 0644 /mnt/other/decoy",
              "systemd-run --quiet --pipe --wait --collect -p DynamicUser=yes -- ${pkgs.coreutils}/bin/cat /srv/decoy /mnt/other/decoy",
          )
          shown = server.succeed("systemctl show -p RootDirectory -p BindReadOnlyPaths -p IPAddressDeny atticd.service")
          assert all(line.endswith("=") for line in shown.splitlines()), shown
          root = f"/proc/{main_pid()}/root"
          server.succeed(f"test -f {root}/srv/decoy -a -f {root}/mnt/other/decoy")
          server.succeed(f"{base_admin} -- ${pkgs.coreutils}/bin/cat /srv/decoy /mnt/other/decoy")
          address = server.succeed("ip -4 -o addr show dev eth1 | awk '{print $4}' | cut -d/ -f1").strip()
          server.succeed(f"{base_admin} -- ${pkgs.curl}/bin/curl -sf -m 5 -o /dev/null http://{address}:8080/")

      ${lib.optionalString (config.database == "sqlite") ''
      with subtest("Check that the atticusadm unit can read and write the database"):
          server.succeed(f"{base_admin} -- ${pkgs.sqlite}/bin/sqlite3 /var/lib/atticd/server.db 'PRAGMA journal_mode=WAL; SELECT count(*) FROM seaql_migrations; CREATE TABLE atticusadm_probe (x); DROP TABLE atticusadm_probe;'")
      ''}

      root_token = server.succeed("${cmd.atticusadm} make-token --sub 'e2e-root' --validity '1 month' --push '*' --pull '*' --delete '*' --create-cache '*' --destroy-cache '*' --configure-cache '*' --configure-cache-retention '*' </dev/null").strip()
      readonly_token = server.succeed("${cmd.atticusadm} make-token --sub 'e2e-readonly' --validity '1 month' --pull 'test' --pull 'private-cache' </dev/null").strip()
      pushonly_token = server.succeed("${cmd.atticusadm} make-token --sub 'e2e-push' --validity '1 month' --pull 'test' --push 'test' </dev/null").strip()

      with subtest("Check that atticusd-atticusadm runs in a working directory whose name has a space"):
          # Not under /root or /tmp: the unit's dynamic user can't enter /root, and has its own /tmp.
          server.succeed("mkdir -p '/srv/with space'")
          output = server.succeed("cd '/srv/with space' && ${cmd.atticusadm} list-tokens --json </dev/null 2>&1")
          assert "Failed to change directory" not in output, f"atticusadm did not run in its caller's working directory:\n{output}"
          server.succeed("mkdir -p '/srv/with:colon'")
          output = server.succeed("cd '/srv/with:colon' && ${cmd.atticusadm} list-tokens --json </dev/null 2>&1")
          assert "Failed to change directory" not in output, f"atticusadm did not run in its caller's working directory:\n{output}"

      with subtest("Check that atticusd-atticusadm works on a terminal"):
          # Every other call has no terminal, so systemd-run falls back from --pty to --pipe.
          output = server.succeed("cd '/srv/with space' && script -qec 'atticusd-atticusadm list-tokens --json' /dev/null")
          assert "e2e-root" in output, output

      client.succeed(f"atticus login --set-default root http://server:8080 {root_token}")
      client.succeed(f"atticus login readonly http://server:8080 {readonly_token}")
      client.succeed(f"atticus login pushonly http://server:8080 {pushonly_token}")
      client.succeed("atticus login anon http://server:8080")

      with subtest("Check that we can list configured servers"):
          servers = "anon\npushonly\nreadonly\nroot\n"
          assert client.succeed("atticus server list") == servers
          assert client.succeed("atticus server ls") == servers

      # TODO: Make sure the correct status codes are returned
      # (i.e., 500s shouldn't pass the "should fail" tests)

      with subtest("Check that we can create caches"):
          client.succeed("atticus cache create test")
          client.succeed("atticus cache create public-cache --public")
          client.succeed("atticus cache create private-cache")
          client.succeed("atticus cache create hidden-cache")

      with subtest("Check that we can list visible caches"):
          root_caches = "hidden-cache\nprivate-cache\npublic-cache\ntest\n"
          assert client.succeed("atticus cache list") == root_caches
          assert client.succeed("atticus cache list root") == root_caches
          assert client.succeed("atticus cache ls root") == root_caches
          assert client.succeed("atticus cache list readonly") == "private-cache\npublic-cache\ntest\n"
          assert client.succeed("atticus cache list anon") == "public-cache\n"

      with subtest("Check that destroyed caches are not listed"):
          client.succeed("atticus cache destroy --no-confirm public-cache")
          assert client.succeed("atticus cache list root") == "hidden-cache\nprivate-cache\ntest\n"
          assert client.succeed("atticus cache list anon") == ""

      with subtest("Check that we can push a path"):
          client.succeed("${makeTestDerivation} test.nix")
          test_file = client.succeed("nix-build --no-out-link test.nix").strip()
          test_file_hash = test_file.removeprefix("/nix/store/")[:32]

          client.succeed(f"atticus push test {test_file}")
          client.succeed(f"nix-store --delete {test_file}")
          client.fail(f"ls {test_file}")

      with subtest("Check that we can push with only environment variables"):
          client.succeed("${makeTestDerivation} env.nix")
          env_file = client.succeed("nix-build --no-out-link env.nix").strip()
          env_file_hash = env_file.removeprefix("/nix/store/")[:32]

          client.succeed(f"printf '%s\\n' {root_token} >/tmp/env-token")
          client.succeed("mkdir /tmp/env-xdg")
          client.succeed(
              "XDG_CONFIG_HOME=/tmp/env-xdg ATTICUS_ENDPOINT=http://server:8080 ATTICUS_TOKEN_FILE=/tmp/env-token "
              f"atticus push test {env_file}"
          )
          client.succeed(f"curl -sL --fail-with-body -H 'Authorization: Bearer {root_token}' http://server:8080/test/{env_file_hash}.narinfo")
          client.succeed("test -z \"$(ls -A /tmp/env-xdg)\"")

      with subtest("Check that we can push after an ephemeral login"):
          client.succeed("${makeTestDerivation} ephemeral.nix")
          ephemeral_file = client.succeed("nix-build --no-out-link ephemeral.nix").strip()
          ephemeral_file_hash = ephemeral_file.removeprefix("/nix/store/")[:32]

          client.succeed("mkdir /tmp/ephemeral-xdg")
          client.succeed(
              "export XDG_CONFIG_HOME=/tmp/ephemeral-xdg && "
              "eval \"$(atticus login --ephemeral ephemeral http://server:8080 --token-file /tmp/env-token)\" && "
              f"atticus push test {ephemeral_file} && "
              "test -f \"$ATTICUS_EPHEMERAL_DIR/netrc\" && "
              "rm -rf \"$ATTICUS_EPHEMERAL_DIR\""
          )
          client.succeed(f"curl -sL --fail-with-body -H 'Authorization: Bearer {root_token}' http://server:8080/test/{ephemeral_file_hash}.narinfo")
          client.succeed("test -z \"$(ls -A /tmp/ephemeral-xdg)\"")

      with subtest("Check that Nix requires signatures"):
          require_sigs = client.succeed("nix --extra-experimental-features nix-command show-config | grep '^require-sigs '").strip()
          assert require_sigs == "require-sigs = true", require_sigs

      with subtest("Check that we can pull a path"):
          client.succeed("atticus use readonly:test")
          # `atticus use` keeps cache.nixos.org in the substituters it writes.
          # The VMs have no network, and Nix would retry it for seconds on
          # every substitution.
          client.succeed("sed -i 's| https://cache.nixos.org$||' ~/.config/nix/nix.conf")
          client.succeed(f"nix-store -r {test_file}")
          client.succeed(f"grep hello {test_file}")

      with subtest("Check that we can pull a path split into several chunks"):
          # 1 MiB of random data is at least four chunks with max-size 256 KiB.
          client.succeed("head -c 1048576 /dev/urandom > big")
          big_file = client.succeed("nix-store --add big").strip()

          client.succeed(f"atticus push test {big_file}")
          client.succeed(f"nix-store --delete {big_file}")
          client.fail(f"ls {big_file}")

          client.succeed(f"nix-store -r {big_file}")
          client.succeed(f"cmp {big_file} big")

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

      with subtest("Check that a push names a path whose local copy has changed"):
          client.succeed("${makeTestDerivation} changed.nix")
          changed_file = client.succeed("nix-build --no-out-link changed.nix").strip()
          # In a mount namespace of its own, so that the store stays read-only.
          client.succeed(
              "unshare --mount sh -c 'mount -o remount,bind,rw /nix/store && "
              f"chmod u+w {changed_file} && echo jello >{changed_file} && chmod u-w {changed_file}'"
          )

          output = client.fail(f"atticus push test {changed_file} 2>&1")
          assert "the local copy doesn't match the hash in the Nix database" in output, output
          repair = f"sudo nix-store --repair-path {changed_file}"
          assert f"Repair it, then push again: {repair}\n" in output, output

          client.succeed(repair)
          client.succeed(f"grep hello {changed_file}")
          client.succeed(f"atticus push test {changed_file}")

      with subtest("Check that we can pull the paths back"):
          for path in paths:
              client.fail(f"ls {path}")
              client.succeed(f"nix-store -r {path}")
              client.succeed(f"grep hello {path}")

      def chunk_remote_files(store_path_hash):
          return server.succeed(
              f"${databaseModules.${config.database}.query} \"SELECT chunk.remote_file FROM object JOIN chunkref ON chunkref.nar_id = object.nar_id JOIN chunk ON chunk.id = chunkref.chunk_id WHERE object.store_path_hash = '{store_path_hash}' ORDER BY chunkref.seq\""
          ).strip().splitlines()

      ${lib.optionalString isS3 ''
      with subtest("Check that a single-chunk NAR redirects to the public S3 endpoint"):
          assert len(chunk_remote_files(test_file_hash)) == 1, "expected one chunk"
          redirect = client.succeed(
              f"curl -sf -o /dev/null -w '%{{redirect_url}}' -H 'Authorization: Bearer {root_token}' http://server:8080/test/nar/{test_file_hash}.nar"
          )
          assert redirect.startswith("http://server:9000/"), f"unexpected redirect: {redirect!r}"

      with subtest("Check that a multi-chunk NAR round-trips through S3"):
          client.succeed("head -c 3M /dev/urandom >chunked.bin")
          chunked_path = client.succeed("nix-store --add chunked.bin").strip()
          client.succeed(f"atticus push test {chunked_path}")
          chunked_hash = chunked_path.removeprefix("/nix/store/")[:32]
          assert len(chunk_remote_files(chunked_hash)) > 1, "expected several chunks"

          client.succeed(f"nix-store --delete {chunked_path}")
          client.fail(f"ls {chunked_path}")
          client.succeed(f"nix-store -r {chunked_path}")
          client.succeed(f"cmp chunked.bin {chunked_path}")
      ''}

      with subtest("Check that a NAR whose first chunk is missing from storage is not served"):
          client.succeed("head -c 3M /dev/urandom > big.bin")
          big_path = client.succeed("nix-store --add big.bin").strip()
          big_hash = big_path.removeprefix("/nix/store/")[:32]
          client.succeed(f"atticus push test {big_path}")

          remote_files = chunk_remote_files(big_hash)
          assert len(remote_files) > 1, f"expected several chunks, got {remote_files}"
          delete_storage_object(json.loads(remote_files[0]))

          status = client.succeed(
              f"curl -s -o /dev/null -w '%{{http_code}}' -H 'Authorization: Bearer {root_token}' http://server:8080/test/nar/{big_hash}.nar"
          )
          expected = "${toString storageModules.${config.storage}.missingChunkStatus}"
          assert status == expected, f"expected {expected}, got {status}"

      ${lib.optionalString isS3 ''
      import re

      with subtest("Check that a NAR above the S3 part size round-trips as a multipart upload"):
          server.succeed(
              "mkdir -p /run/systemd/system/atticd.service.d",
              "printf '[Service]\\nExecStart=\\nExecStart=${lib.getExe config.nodes.server.services.atticusd.package} -f ${unchunkedConfigFile} --mode ${config.nodes.server.services.atticusd.mode}\\n' >/run/systemd/system/atticd.service.d/unchunked.conf",
              "systemctl daemon-reload",
              "systemctl restart atticd.service",
          )
          server.wait_for_open_port(8080)

          client.succeed("head -c 12M /dev/urandom >multipart.bin")
          multipart_path = client.succeed("nix-store --add multipart.bin").strip()
          client.succeed(f"atticus push test {multipart_path}")

          # A multipart object's ETag ends in -<number of parts>. Every other
          # object in the bucket is a chunk far below the part size.
          listing = server.succeed("${storageModules.${config.storage}.listBucket}")
          etags = re.findall(r"<ETag>(.*?)</ETag>", listing)
          assert any(re.search(r"-2(&quot;|&#34;|\")$", e) for e in etags), f"no 2-part object in the bucket: {etags}"

          client.succeed(f"nix-store --delete {multipart_path}")
          client.fail(f"ls {multipart_path}")
          client.succeed(f"nix-store -r {multipart_path}")
          client.succeed(f"cmp multipart.bin {multipart_path}")

          server.succeed(
              "rm -r /run/systemd/system/atticd.service.d",
              "systemctl daemon-reload",
              "systemctl restart atticd.service",
          )
          server.wait_for_open_port(8080)
      ''}

      def bearer_curl(jwt, url):
          return f"curl -sL --fail-with-body -H 'Authorization: Bearer {jwt}' {url}"

      def make_victim_token(note):
          return server.succeed(f"${cmd.atticusadm} make-token --sub 'e2e-victim' --validity '1 month' --pull 'test' --push 'test' --note '{note}' </dev/null").strip()

      def list_tokens(args):
          return json.loads(server.succeed(f"${cmd.atticusadm} list-tokens --json {args} </dev/null"))

      def jwt_claims(jwt):
          payload = jwt.split(".")[1]
          return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))

      cache_info_url = "http://server:8080/test/nix-cache-info"

      with subtest("Check that a revoked subject loses access to a private cache"):
          victim_old_jwt = make_victim_token("victim-old")
          victim_old_jti = jwt_claims(victim_old_jwt)["jti"]
          client.succeed(f"atticus login victim-old http://server:8080 {victim_old_jwt}")
          client.succeed(bearer_curl(victim_old_jwt, cache_info_url))

          active = list_tokens("--sub e2e-victim")
          assert [t["jti"] for t in active] == [victim_old_jti], f"unexpected active tokens: {active}"

          client.succeed("${makeTestDerivation} victim.nix")
          victim_file = client.succeed("nix-build --no-out-link victim.nix").strip()
          client.succeed("${makeTestDerivation} victim-pull.nix")
          victim_pull_file = client.succeed("nix-build --no-out-link victim-pull.nix").strip()
          client.succeed(f"atticus push test {victim_pull_file}")
          client.succeed(f"nix-store --delete {victim_pull_file}")

          # Before the revocation: `atticus use` fetches the cache config,
          # which the revoked token could no longer do.
          client.succeed("atticus use victim-old:test")

          server.succeed("${cmd.atticusadm} revoke-token --sub 'e2e-victim' --reason 'e2e' </dev/null")
          client.wait_until_fails(bearer_curl(victim_old_jwt, cache_info_url), timeout=30)

          push_output = client.fail(f"atticus push victim-old:test {victim_file} 2>&1")
          assert "Unauthorized" in push_output, f"push with a revoked token did not fail as unauthorized: {push_output}"

          # A zero negative TTL keeps Nix from caching the failed lookup as a
          # miss, which would also fail the pull with the readonly token.
          client.fail(f"nix-store --option narinfo-cache-negative-ttl 0 -r {victim_pull_file}")
          client.succeed("atticus use readonly:test")
          client.succeed(f"nix-store --option narinfo-cache-negative-ttl 0 -r {victim_pull_file}")

          client.succeed(bearer_curl(readonly_token, cache_info_url))

          revoked = list_tokens("--status revoked")
          assert [(t["jti"], t["revoked_via"]["scope"]) for t in revoked] == [(victim_old_jti, "sub")], f"unexpected revoked tokens: {revoked}"

      with subtest("Check that a re-issued token for a revoked subject works"):
          victim_jwt = make_victim_token("victim")
          victim_jti = jwt_claims(victim_jwt)["jti"]
          client.succeed(f"atticus login victim http://server:8080 {victim_jwt}")
          client.succeed(f"atticus push victim:test {victim_file}")

          statuses = {t["jti"]: t["status"] for t in list_tokens("--sub e2e-victim --status all")}
          assert statuses == {victim_old_jti: "revoked", victim_jti: "active"}, f"unexpected statuses: {statuses}"

      with subtest("Check that a token can be revoked by its JWT ID"):
          victim3_jwt = make_victim_token("victim3")
          client.succeed(f"atticus login victim3 http://server:8080 {victim3_jwt}")
          client.succeed(bearer_curl(victim3_jwt, cache_info_url))

          victim3_jti = [t["jti"] for t in list_tokens("--sub e2e-victim") if t["note"] == "victim3"]
          assert victim3_jti == [jwt_claims(victim3_jwt)["jti"]], f"unexpected victim3 JWT IDs: {victim3_jti}"
          server.succeed(f"${cmd.atticusadm} revoke-token --jti {victim3_jti[0][:8]} </dev/null")

          client.wait_until_fails(bearer_curl(victim3_jwt, cache_info_url), timeout=30)
          client.succeed(bearer_curl(victim_jwt, cache_info_url))

          revoked = {t["jti"]: t["revoked_via"]["scope"] for t in list_tokens("--sub e2e-victim --status revoked")}
          assert revoked == {victim_old_jti: "sub", victim3_jti[0]: "jti"}, f"unexpected revoked tokens: {revoked}"

      with subtest("Check that the deprecated atticd-atticadm wrapper still works and warns"):
          output = server.succeed(". /etc/atticusd.env && export ATTICUS_SERVER_TOKEN_RS256_SECRET_BASE64 && atticd-atticadm revoke-token --dry-run --sub 'e2e-victim' </dev/null 2>&1")
          assert "atticd-atticadm is deprecated" in output, f"no deprecation warning: {output}"

      with subtest("Check that we can make the cache public"):
          client.fail("curl -sL --fail-with-body http://server:8080/test/nix-cache-info")
          client.fail(f"curl -sL --fail-with-body http://server:8080/test/{test_file_hash}.narinfo")
          client.succeed("atticus cache configure test --public")
          client.succeed("curl -sL --fail-with-body http://server:8080/test/nix-cache-info")
          client.succeed(f"curl -sL --fail-with-body http://server:8080/test/{test_file_hash}.narinfo")

      ${lib.optionalString (config.storage == "gcs") ''
      with subtest("Check that the chunks are stored in the bucket"):
          import json
          listing = json.loads(server.succeed("curl -sf http://127.0.0.1/storage/v1/b/attic/o"))
          assert listing.get("items"), f"The bucket is empty: {listing}"

      with subtest("Check that a single-chunk NAR is served by a signed URL redirect"):
          status, location = client.succeed(
              f"curl -s -o /dev/null -w '%{{http_code}} %{{redirect_url}}' http://server:8080/test/nar/{test_file_hash}.nar"
          ).split(" ", 1)
          assert status == "307", f"Expected a redirect, got {status}"
          assert location.startswith("http://server/attic/") and "X-Goog-Signature=" in location, f"Unexpected redirect: {location}"
          client.succeed(f"curl -sfL -o /dev/null http://server:8080/test/nar/{test_file_hash}.nar")
      ''}

      ${lib.optionalString (config.storage == "azure") ''
      with subtest("Check that the chunks are stored in the container"):
          blobs = server.succeed("azure-container list").split()
          assert blobs, "The container is empty"

      with subtest("Check that a single-chunk NAR is served by a SAS URL redirect"):
          status, location = client.succeed(
              f"curl -s -o /dev/null -w '%{{http_code}} %{{redirect_url}}' http://server:8080/test/nar/{test_file_hash}.nar"
          ).split(" ", 1)
          assert status == "307", f"Expected a redirect, got {status}"
          assert location.startswith("https://server:10000/devstoreaccount1/attic/") and "sig=" in location, f"Unexpected redirect: {location}"

          narinfo_text = client.succeed(f"curl -sf http://server:8080/test/{test_file_hash}.narinfo")
          fields = dict(line.split(": ", 1) for line in narinfo_text.splitlines() if ": " in line)
          assert fields["Compression"] == "zstd", f"Unexpected compression: {narinfo_text}"
          client.succeed(f"curl -sfL -o nar.zst http://server:8080/test/nar/{test_file_hash}.nar")
          nar_hash = client.succeed("${pkgs.zstd}/bin/zstd -dc nar.zst >nar && nix-hash --type sha256 --flat nar").strip()
          assert fields["NarHash"] == f"sha256:{nar_hash}", f"NarHash mismatch: {fields['NarHash']} != sha256:{nar_hash}"
      ''}

      with subtest("Check that we can push derivers and outputs"):
          def narinfo(path):
              return f"curl -sL --fail-with-body http://server:8080/test/{path.removeprefix('/nix/store/')[:32]}.narinfo"

          client.succeed("${makeTestDerivation} deriver.nix")
          deriver_out = client.succeed("nix-build --no-out-link deriver.nix").strip()
          deriver_drv = client.succeed(f"nix-store -q --deriver {deriver_out}").strip()
          client.succeed(f"atticus push test {deriver_out}")
          client.fail(narinfo(deriver_drv))
          client.succeed(f"atticus push --include-derivers test {deriver_out}")
          client.succeed(narinfo(deriver_drv))

          client.succeed("${makeTestDerivation} outputs.nix")
          outputs_out = client.succeed("nix-build --no-out-link outputs.nix").strip()
          outputs_drv = client.succeed(f"nix-store -q --deriver {outputs_out}").strip()
          client.succeed(f"atticus push test {outputs_drv}")
          client.fail(narinfo(outputs_out))
          client.succeed(f"atticus push --include-outputs test {outputs_drv}")
          client.succeed(narinfo(outputs_out))

          client.succeed("${makeTestDerivation} stdin-deriver.nix")
          stdin_out = client.succeed("nix-build --no-out-link stdin-deriver.nix").strip()
          stdin_drv = client.succeed(f"nix-store -q --deriver {stdin_out}").strip()
          client.succeed(f"echo {stdin_out} | atticus push --stdin --include-derivers test")
          client.succeed(narinfo(stdin_drv))

          # Only the cache has the .drv now, so realising it must substitute it.
          client.succeed(f"nix-store --delete {stdin_out} {stdin_drv}")
          client.fail(f"ls {stdin_drv}")
          client.succeed(f"nix-store -r {stdin_drv}")
          client.succeed(f"ls {stdin_drv}")
          client.succeed(f"grep hello {stdin_out}")

      with subtest("Check that we can pin a path with its closure"):
          pinned_root = client.succeed("nix-build --no-out-link ${pinClosure} -A root").strip()
          pinned_dep = client.succeed("nix-build --no-out-link ${pinClosure} -A dep").strip()
          absent = client.succeed("nix-build --no-out-link ${pinClosure} -A absent").strip()
          assert pinned_dep in client.succeed(f"nix-store -q --references {pinned_root}")
          client.succeed(f"atticus push test {pinned_root}")

          assert client.succeed("atticus pin --list test").strip() == ""
          client.succeed(f"atticus pin test keep {pinned_root}")
          assert client.succeed("atticus pin --list test").strip() == f"keep -> {pinned_root}"

          # Pinning the same path again needs no delete permission.
          client.succeed(f"atticus pin pushonly:test keep {pinned_root}")
          client.succeed("atticus pin pushonly:test --list")

      with subtest("Check that we cannot pin or unpin without required permissions"):
          for remote in ["readonly:test", "anon:test"]:
              client.fail(f"atticus pin --list {remote}")
              client.fail(f"atticus pin {remote} other {pinned_root}")
              client.fail(f"atticus unpin {remote} keep")

          # Re-pointing a pin and unpinning need the delete permission.
          for command in [f"atticus pin pushonly:test keep {test_file}", "atticus unpin pushonly:test keep"]:
              output = client.fail(f"{command} 2>&1")
              assert "User does not have permission" in output, output

          output = client.fail(f"atticus pin test other {absent} 2>&1")
          assert "NoSuchObject" in output, output
          assert client.succeed("atticus pin --list test").strip() == f"keep -> {pinned_root}"

      with subtest("Check that a revoked token is anonymous on a public cache"):
          client.succeed(bearer_curl(victim_old_jwt, cache_info_url))
          client.succeed(bearer_curl(victim_old_jwt, f"http://server:8080/test/{test_file_hash}.narinfo"))
          # A valid token would also get both 200s above. The 403 is the
          # decisive check: the token has lost its push permission, and the
          # request was served as anonymous rather than refused.
          missing_paths_body = json.dumps({"cache": "test", "store_path_hashes": [test_file_hash]})
          status = client.succeed(
              f"curl -sL -o /dev/null -w '%{{http_code}}' -X POST -H 'Content-Type: application/json' "
              f"-H 'Authorization: Bearer {victim_old_jwt}' -d '{missing_paths_body}' "
              "http://server:8080/_api/v1/get-missing-paths"
          ).strip()
          assert status == "403", f"get-missing-paths with a revoked token returned {status}"

      with subtest("Check that watch-store survives removals that are not new valid paths"):
          client.succeed("systemd-run --unit=atticus-watch-store --setenv=HOME=/root $(command -v atticus) watch-store test")
          client.wait_until_succeeds("journalctl --unit=atticus-watch-store | grep 'Pushing new store paths'", timeout=40)

          # Deleting a store path named `*.lock` looks like a lock file
          # being removed, for a path that was never valid
          client.succeed("echo decoy >decoy.lock")
          decoy_file = client.succeed("nix-store --add decoy.lock").strip()
          client.succeed(f"nix-store --delete {decoy_file}")

          # Let the session submit that batch on its own
          time.sleep(5)

          client.succeed("${makeTestDerivation} watched.nix")
          watched_file = client.succeed("nix-build --no-out-link watched.nix").strip()
          watched_file_hash = watched_file.removeprefix("/nix/store/")[:32]

          client.wait_until_succeeds(f"curl -sL --fail-with-body http://server:8080/test/{watched_file_hash}.narinfo", timeout=60)
          client.succeed("systemctl is-active atticus-watch-store")
          client.succeed("systemctl stop atticus-watch-store")

      with subtest("Check that garbage collection keeps pinned closures"):
          test_file_hash = test_file.removeprefix("/nix/store/")[:32]
          pinned_hashes = [p.removeprefix("/nix/store/")[:32] for p in [pinned_root, pinned_dep]]
          for h in [test_file_hash, *pinned_hashes]:
              client.succeed(f"curl -sL --fail-with-body http://server:8080/test/{h}.narinfo")
          client.succeed("atticus cache configure test --retention-period 1s")
          time.sleep(2)
          gc_log = server.succeed("export RUST_LOG=info && ${cmd.atticusd} --mode garbage-collector-once 2>&1")
          assert "Not deleting 2 pinned objects" in gc_log, gc_log
          client.fail(f"curl -sL --fail-with-body http://server:8080/test/{test_file_hash}.narinfo")
          for h in pinned_hashes:
              client.succeed(f"curl -sL --fail-with-body http://server:8080/test/{h}.narinfo")

      with subtest("Check that garbage collection collects paths once unpinned"):
          client.succeed("atticus unpin test keep")
          client.succeed("atticus unpin test keep")
          assert client.succeed("atticus pin --list test").strip() == ""
          time.sleep(2)
          server.succeed("${cmd.atticusd} --mode garbage-collector-once")
          for h in pinned_hashes:
              client.fail(f"curl -sL --fail-with-body http://server:8080/test/{h}.narinfo")

      ${lib.optionalString (config.storage == "local") ''
      with subtest("Check that all chunks are actually deleted after GC"):
          files = server.succeed("find /var/lib/atticd/storage -type f ! -name 'VERSION'")
          print(f"Remaining files: {files}")
          assert files.strip() == "", "Some files remain after GC: " + files
      ''}

      ${lib.optionalString (config.storage == "gcs") ''
      with subtest("Check that all chunks are actually deleted after GC"):
          listing = json.loads(server.succeed("curl -sf http://127.0.0.1/storage/v1/b/attic/o"))
          names = [o["name"] for o in listing.get("items", [])]
          print(f"Remaining objects: {names}")
          assert names == [], f"Some objects remain after GC: {names}"
      ''}

      ${lib.optionalString (config.storage == "azure") ''
      with subtest("Check that all blobs are actually deleted after GC"):
          blobs = server.succeed("azure-container list").split()
          print(f"Remaining blobs: {blobs}")
          assert blobs == [], f"Some blobs remain after GC: {blobs}"
      ''}

      ${lib.optionalString isS3 ''
      with subtest("Check that all objects are actually deleted from the bucket after GC"):
          listing = server.succeed("${storageModules.${config.storage}.listBucket}")
          keys = re.findall(r"<Key>(.*?)</Key>", listing)
          assert keys == [], f"Some objects remain after GC: {keys}"
      ''}

      ${lib.optionalString (config.database == "postgres") ''
      with subtest("Check that garbage collection keeps a chunk that a push has just reused"):
          def sql(statement):
              return server.succeed(f"psql -tA attic -v ON_ERROR_STOP=1 -c \"{statement}\"").strip()

          # The same contents under two names share one chunk.
          client.succeed("head -c 10000 /dev/urandom >reused.bin && cp reused.bin reused2.bin")
          first_path, second_path = client.succeed("nix-store --add reused.bin; nix-store --add reused2.bin").split()
          client.succeed(f"atticus push test {first_path}")
          time.sleep(2)

          # The policy stops the marking of unused chunks between its snapshot and its row locks, for
          # as long as another session holds the advisory lock. Policies don't apply to superusers,
          # so the garbage collector runs as atticd.
          sql("""CREATE FUNCTION gc_gate() RETURNS boolean LANGUAGE plpgsql AS '
              BEGIN
                IF current_query() LIKE '''UPDATE%chunkref%SKIP LOCKED%''' THEN
                  PERFORM pg_advisory_xact_lock_shared(1);
                END IF;
                RETURN true;
              END'""")
          sql("CREATE POLICY gc_gate ON chunk USING (gc_gate()); ALTER TABLE chunk ENABLE ROW LEVEL SECURITY, FORCE ROW LEVEL SECURITY")
          server.succeed("systemd-run --collect --unit=gc-gate psql attic -c 'SELECT pg_advisory_lock(1), pg_sleep(3600)'")
          gate = "FROM pg_locks WHERE locktype = 'advisory' AND granted"
          server.wait_until_succeeds(f"psql -tA attic -c \"SELECT count(*) {gate}\" | grep -qx 1", timeout=60)

          server.succeed(f"({base_admin} -- ${lib.getExe config.nodes.server.services.atticusd.package} -f ${serverConfigFile} --mode garbage-collector-once; echo $? >/tmp/gc.status) >/tmp/gc.log 2>&1 &")
          server.wait_until_succeeds(f"psql -tA attic -c \"SELECT count(*) {gate.replace('granted', 'NOT granted')}\" | grep -qx 1", timeout=60)
          # The collector stops at the gate for any chunk, so check that the only one is unused, and
          # that the push then reuses it: its state, holds and references.
          chunks = "SELECT state || ' ' || holders_count || ' ' || (SELECT count(*) FROM chunkref WHERE chunk_id = chunk.id) FROM chunk"
          assert sql(chunks) == "V 0 0", sql(chunks)
          client.succeed(f"timeout 60 atticus push test {second_path}")
          server.wait_until_succeeds(f"test \"$(psql -tA attic -c \"{chunks}\")\" = 'V 0 1'", timeout=60)
          sql(f"SELECT pg_terminate_backend(pid) {gate}")
          server.wait_until_succeeds("test -s /tmp/gc.status", timeout=60)
          print(server.succeed("cat /tmp/gc.log; grep -qx 0 /tmp/gc.status"))
          server.fail("systemctl is-failed gc-gate.service")
          sql("ALTER TABLE chunk DISABLE ROW LEVEL SECURITY, NO FORCE ROW LEVEL SECURITY; DROP POLICY gc_gate ON chunk; DROP FUNCTION gc_gate")

          client.succeed(f"nix-store --delete {second_path}")
          client.succeed(f"nix-store -r {second_path}")
          client.succeed(f"cmp reused.bin {second_path}")
      ''}

      with subtest("Check that we can include the upload info in the payload"):
          client.succeed("${makeTestDerivation} test2.nix")
          test2_file = client.succeed("nix-build --no-out-link test2.nix")
          client.succeed(f"atticus push --force-preamble test {test2_file}")
          client.succeed(f"nix-store --delete {test2_file}")
          client.succeed(f"nix-store -r {test2_file}")

      ${lib.optionalString (config.storage == "local" && !config.cacheKeyEncryption) ''
      with subtest("Check that a push survives atticd being killed"):
          # atticd collects garbage when it starts, and would delete what `test` holds after 1 s.
          client.succeed("atticus cache configure test --reset-retention-period")

          client.succeed("head -c 16M /dev/urandom >outage.bin")
          outage_path = client.succeed("nix-store --add outage.bin").strip()
          before = server.succeed("systemctl show -p InvocationID --value atticd.service").strip()

          # At this rate the upload takes over 30 s, so the kill lands in the middle of it.
          client.succeed("${pkgs.iproute2}/bin/tc qdisc add dev eth1 root tbf rate 4mbit burst 32k latency 400ms")
          client.succeed(f"(atticus push test {outage_path} >outage.log 2>&1 && echo 0 >outage.status || echo $? >outage.status) >/dev/null 2>&1 &")

          # The upload is pending, and holds chunks that are already stored.
          held_chunks = "SELECT count(*) FROM chunk WHERE state = 'V' AND holders_count > 0 AND EXISTS (SELECT 1 FROM nar WHERE state = 'P' AND nar_size > 16777216)"
          server.wait_until_succeeds(f"test \"$(${databaseModules.${config.database}.query} \"{held_chunks}\")\" -ge 2", timeout=30)
          server.succeed("systemctl kill --signal=KILL atticd.service")

          server.wait_until_succeeds(f"systemctl is-active atticd.service && test \"$(systemctl show -p InvocationID --value atticd.service)\" != {before}", timeout=60)
          server.wait_for_open_port(8080)
          client.succeed("${pkgs.iproute2}/bin/tc qdisc del dev eth1 root")

          client.wait_until_succeeds("grep -q . outage.status", timeout=240)
          status = client.succeed("cat outage.status").strip()
          output = client.succeed("cat outage.log")
          print(output)
          assert status == "0", f"the push exited with status {status}:\n{output}"
          assert "trying again in" in output, f"the push did not report a retry:\n{output}"

          client.succeed(f"nix-store --delete {outage_path}")
          client.fail(f"ls {outage_path}")
          client.succeed(f"nix-store -r {outage_path}")
          client.succeed(f"cmp {outage_path} outage.bin")
      ''}

      with subtest("Check that we can destroy the cache"):
          client.succeed(f"atticus pin test last {test2_file}")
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
          # As above: drop the cache.nixos.org that `atticus use` adds back.
          client.succeed("sed -i 's| https://cache.nixos.org$||' ~/.config/nix/nix.conf")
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

      with subtest("Check a confined atticd"):
          switch_spec("confined")
          server.wait_for_open_port(8080)
          assert server.succeed("systemctl show -p RootDirectory --value atticd.service").strip() == "/run/atticd-root"
          check_view("confined")
          confined_path = roundtrip_spec("confined")
          admin_works()
          output = server.succeed("cd '/srv/with:colon' && ${cmd.atticusadm} list-tokens --json </dev/null 2>&1")
          assert "Failed to change directory" not in output, output
          output = server.succeed("cd '/srv/with space' && script -qec 'atticusd-atticusadm list-tokens --json' /dev/null")
          assert "e2e-root" in output, output
          server.succeed("${cmd.atticusadm} cache-keys status </dev/null")
          ${lib.optionalString (config.database == "sqlite") ''
          server.succeed(f"{admin_commands['confined']} -- ${pkgs.sqlite}/bin/sqlite3 /var/lib/atticd/server.db 'PRAGMA journal_mode=WAL; SELECT count(*) FROM seaql_migrations; CREATE TABLE atticusadm_probe (x); DROP TABLE atticusadm_probe;'")
          ''}

      with subtest("Check that garbage collection works in a confined atticd's view"):
          confined_hash = confined_path.removeprefix("/nix/store/")[:32]
          client.succeed("atticus cache configure confined --public")
          client.succeed(f"curl -sL --fail-with-body http://server:8080/confined/{confined_hash}.narinfo")
          client.succeed("atticus cache configure confined --retention-period 1s")
          time.sleep(2)
          gc_log = server.succeed(f"{admin_commands['confined']} --setenv=RUST_LOG=info -- ${lib.getExe config.nodes.server.services.atticusd.package} -f ${serverConfigFile} --mode garbage-collector-once 2>&1")
          print(gc_log)
          client.fail(f"curl -sL --fail-with-body http://server:8080/confined/{confined_hash}.narinfo")

      switch_spec(None)
      server.wait_for_open_port(8080)

      ${lib.optionalString hasConfinementSpecialisations confinementTests.${config.database}}

      ${databaseModules.${config.database}.testScriptPost or ""}
      ${storageModules.${config.storage}.testScriptPost or ""}
    '';
  };
}
