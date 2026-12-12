{ pkgs, lib, config, flake, ... }:
let
  serverConfigFile = config.nodes.machine.services.atticusd.configFile;

  collectorEndpoint = "http://127.0.0.1:4318";
  traces = "/var/lib/opentelemetry-collector/traces.jsonl";

  cmd = {
    atticusadm = ". /etc/atticusd.env && export ATTICUS_SERVER_TOKEN_RS256_SECRET_BASE64 && atticusd-atticusadm";
    # A schedule delay longer than the test: only the flush on exit can export.
    gcOnce = ". /etc/atticusd.env && export ATTICUS_SERVER_TOKEN_RS256_SECRET_BASE64 && OTEL_EXPORTER_OTLP_ENDPOINT=${collectorEndpoint} OTEL_BSP_SCHEDULE_DELAY=600000 atticusd -f ${serverConfigFile} --mode garbage-collector-once";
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
in {
  name = "otel";

  nodes.machine = {
    imports = [ flake.nixosModules.atticusd ];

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

    # No RUST_LOG: the export filter does not depend on it.
    systemd.services.atticd = {
      environment = {
        OTEL_EXPORTER_OTLP_ENDPOINT = collectorEndpoint;
        OTEL_BSP_SCHEDULE_DELAY = "500";
      };
      wants = [ "opentelemetry-collector.service" ];
      after = [ "opentelemetry-collector.service" ];
    };

    services.opentelemetry-collector = {
      enable = true;
      settings = {
        receivers.otlp.protocols.http.endpoint = "127.0.0.1:4318";
        exporters.file = {
          path = traces;
          flush_interval = "200ms";
        };
        service = {
          telemetry.metrics.level = "none";
          pipelines.traces = {
            receivers = [ "otlp" ];
            exporters = [ "file" ];
          };
        };
      };
    };

    environment.systemPackages = [ pkgs.atticus ];
  };

  testScript = ''
    import json
    import time

    def spans():
        result = []
        for line in machine.succeed("cat ${traces} 2>/dev/null || true").splitlines():
            if not line.strip():
                continue
            for resource_spans in json.loads(line).get("resourceSpans", []):
                service = None
                for a in resource_spans.get("resource", {}).get("attributes", []):
                    if a["key"] == "service.name":
                        service = a["value"].get("stringValue")
                for scope_spans in resource_spans.get("scopeSpans", []):
                    scope = scope_spans.get("scope", {}).get("name")
                    for span in scope_spans.get("spans", []):
                        result.append({"id": span["spanId"], "name": span["name"], "service": service, "scope": scope})
        return result

    def span_ids():
        return frozenset(span["id"] for span in spans())

    def wait_for_spans(expected, since=frozenset()):
        def check(last_try):
            names = {span["name"] for span in spans() if span["id"] not in since}
            if last_try:
                print(f"missing spans: {expected - names}; exported: {sorted(names)}")
            return expected <= names
        retry(check, timeout_seconds=60)

    start_all()
    machine.wait_for_unit("opentelemetry-collector.service")
    machine.wait_for_open_port(4318)
    machine.wait_for_unit("atticd.service")
    machine.wait_for_open_port(8080)

    root_token = machine.succeed("${cmd.atticusadm} make-token --sub 'e2e-root' --validity '1 month' --push '*' --pull '*' --create-cache '*' --configure-cache '*' </dev/null").strip()
    machine.succeed(f"atticus login --set-default root http://localhost:8080 {root_token}")
    machine.succeed("atticus cache create test")

    with subtest("Pushing and fetching export spans while the server runs"):
        machine.succeed("${makeTestDerivation} test.nix")
        path = machine.succeed("nix-build --no-out-link test.nix").strip()
        path_hash = path.removeprefix("/nix/store/")[:32]
        machine.succeed(f"atticus push test {path}")
        machine.succeed("atticus cache configure test --public")
        narinfo = machine.succeed(f"curl -sf http://localhost:8080/test/{path_hash}.narinfo")
        nar_url = next(l.split(": ", 1)[1] for l in narinfo.splitlines() if l.startswith("URL: "))
        machine.succeed(f"curl -sf -o /dev/null http://localhost:8080/test/{nar_url}")
        wait_for_spans({
            "get_missing_paths", "upload_path", "get_store_path_info", "get_nar",
            "POST /_api/v1/get-missing-paths", "PUT /_api/v1/upload-path",
            "GET /{cache}/{path}", "GET /{cache}/nar/{path}",
        })

    with subtest("Spans carry the service and scope names, and bounded span names"):
        exported = spans()
        assert {s["service"] for s in exported} == {"atticusd"}, {s["service"] for s in exported}
        assert {s["scope"] for s in exported} == {"atticusd"}, {s["scope"] for s in exported}
        names = {s["name"] for s in exported}
        assert not any(path_hash in name or "/test/" in name for name in names), names

    with subtest("Stopping the server exports its last spans"):
        # Only the flush on shutdown can export from now on.
        machine.succeed(
            "mkdir -p /run/systemd/system/atticd.service.d",
            "printf '[Service]\\nEnvironment=OTEL_BSP_SCHEDULE_DELAY=600000\\n' > /run/systemd/system/atticd.service.d/otel.conf",
            "systemctl daemon-reload",
            "systemctl restart atticd.service",
        )
        machine.wait_for_open_port(8080)
        machine.succeed("curl -sf -o /dev/null http://localhost:8080/test/nix-cache-info")
        time.sleep(3)
        assert "get_nix_cache_info" not in {s["name"] for s in spans()}, "exported before the shutdown"
        machine.succeed("systemctl stop atticd.service")
        wait_for_spans({"get_nix_cache_info", "GET /{cache}/nix-cache-info"})

    with subtest("A one-shot garbage collection exports its spans on exit"):
        before = span_ids()
        machine.succeed("${cmd.gcOnce}")
        wait_for_spans({
            "run_garbage_collection_once", "run_time_based_garbage_collection",
            "run_reap_orphan_nars", "run_reap_orphan_chunks",
        }, since=before)

    with subtest("No secret reaches the collector"):
        dump = machine.succeed("cat ${traces}")
        assert root_token not in dump, "the bearer token was exported"
        assert "Bearer" not in dump, "an Authorization header was exported"
        secret = machine.succeed(". /etc/atticusd.env && printf %s \"$ATTICUS_SERVER_TOKEN_RS256_SECRET_BASE64\"")
        assert secret and secret not in dump, "the JWT signing secret was exported"
  '';
}
