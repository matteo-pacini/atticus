# Moving off RS256 as an operator would, by the wiki's recipe: start on the
# legacy RS256 key, switch to ML-DSA-44 signing while [[jwt.also-verify]] keeps
# accepting the old RS256 tokens and an old HS256 secret's tokens, then drop the
# old keys.
{ pkgs, lib, flake, ... }:
let
  common = import ./common.nix { inherit pkgs lib; };

  envFile = "/var/lib/atticus-secrets/atticusd.env";

  # The public key of server/src/testing/rs256-private.pem, as
  # `atticusadm show-jwt-public-key --key-file … --algorithm rs256` prints it.
  # The test checks that atticusadm prints this value on the RS256 server.
  rs256PublicKey = "LS0tLS1CRUdJTiBQVUJMSUMgS0VZLS0tLS0KTUlJQklqQU5CZ2txaGtpRzl3MEJBUUVGQUFPQ0FROEFNSUlCQ2dLQ0FRRUF2dEY1S2IxODJBSG9VUi8vc2QwWQpNVnNETG0xaC9IN1NNNDBZRjNqdk9yakFGZGlpNWxNazI3WFBhWDAzcUpQS2lzTEpqalR5di9HWXVSWVJzUlY0CjBwRjBEWGFreWNkeGRTMGhJRDFJTUFBOThWekJxeHVFbDlaenZGbVlJVy9GUXhnODFEZk00OExjVnhQWlNxTEgKWGw2MmRaNEt2RVdmYVd6R3V6UG5vdTROUnhER0h4QTRMWXBQaXBvTVhyQzZJbFI3MjM5dVZFL1pOd0h5N2FOdAp2TVUrYVY2SHMyZzU1ZGI2NHBwb2MvV1FYTHlPam5VdlNzcVRaSGQzK0oxbm1yMko2bUJIM3UzZlQzQkRTb1MrCndvc0xKTE5ZTnRLWXlqd2xLWWtkTjBobk1NQ3R5Mk92Uk5YUFp4bkluQ29TSmpKZ3h3bE1zSTdEVHhzVXhYTW8KZlFJREFRQUIKLS0tLS1FTkQgUFVCTElDIEtFWS0tLS0tCg==";

  # Prints the ATTICUS_SERVER_TOKEN_ALSO_VERIFY_BASE64 line that accepts the
  # HS256 secret in the env file $1, without echoing the secret.
  alsoVerifyLine = pkgs.writeShellScript "also-verify-line" ''
    set -eu
    . "$1"
    entry=$(printf '[[also-verify]]\ntoken-algorithm = "hs256"\ntoken-secret-base64 = "%s"\n' "$ATTICUS_SERVER_TOKEN_SECRET_BASE64")
    printf 'ATTICUS_SERVER_TOKEN_ALSO_VERIFY_BASE64=%s\n' "$(printf '%s\n' "$entry" | base64 -w0)"
  '';

  deprecation = "warning: RS256 JWT keys are deprecated and will be refused in a future version:";
in
{
  name = "jwt-rotation";

  nodes.machine = {
    imports = [ flake.nixosModules.atticusd ];

    services.atticusd = {
      enable = true;
      environmentFile = envFile;
      settings = {
        listen = "[::]:8080";
        jwt = { };
        inherit (common) chunking;
      };
    };

    # The test writes the environment file, then starts the server.
    systemd.services.atticd.wantedBy = lib.mkForce [ ];

    # Step 4 of the recipe: the old RS256 public key as an also-verify entry.
    specialisation.rotated.configuration = {
      services.atticusd.settings.jwt.also-verify = [
        {
          token-algorithm = "rs256";
          token-pubkey-base64 = rs256PublicKey;
        }
      ];
    };

    environment.etc."atticus-test/rs256-private.pem".source = ../../server/src/testing/rs256-private.pem;
    environment.systemPackages = [ pkgs.atticus pkgs.atticus-server ];
  };

  testScript = ''
    ${common.testHelpers}

    def switch_to(system):
        machine.succeed(f"{system}/bin/switch-to-configuration test")
        machine.wait_for_open_port(8080)

    def rendered_config_has_also_verify():
        return "\n[[jwt.also-verify]]\n" in running_config()

    start_all()
    machine.wait_for_unit("multi-user.target")

    with subtest("Step 1: the legacy RS256 key works and prints the deprecation warning"):
        machine.succeed(
            "install -d -m 0700 /var/lib/atticus-secrets",
            "(umask 077 && printf 'ATTICUS_SERVER_TOKEN_RS256_SECRET_BASE64=%s\\n' \"$(base64 -w0 /etc/atticus-test/rs256-private.pem)\" >/var/lib/atticus-secrets/legacy.env)",
            "cp /var/lib/atticus-secrets/legacy.env ${envFile}",
            "systemctl start atticd.service",
        )
        machine.wait_for_open_port(8080)
        journal = current_journal()
        assert "${deprecation} [jwt.signing].\n" in journal, journal
        assert not rendered_config_has_also_verify()

        rs256_token = machine.succeed(
            "atticusd-atticusadm make-token --sub e2e-rs256 --validity '1 day' --pull '*' --create-cache '*' </dev/null"
        ).strip()
        assert jwt_header(rs256_token) == {"alg": "RS256", "typ": "JWT"}, jwt_header(rs256_token)
        machine.succeed(f"atticus login --set-default rs256 http://127.0.0.1:8080 {rs256_token}")
        machine.succeed("atticus cache create private")
        assert_status(rs256_token, "200")

    with subtest("An old HS256 secret, from generate-jwt-key, is not accepted yet"):
        machine.succeed("atticusadm generate-jwt-key --algorithm hs256 --secret-file /var/lib/atticus-secrets/old-hs256.env")
        hs256_token = mint("/var/lib/atticus-secrets/old-hs256.env", "--sub e2e-hs256", "--pull '*'")
        assert jwt_header(hs256_token)["alg"] == "HS256"
        assert_status(hs256_token, "401")

    with subtest("Step 2: show-jwt-public-key prints the RS256 entry used below"):
        shown = machine.succeed("atticusd-atticusadm show-jwt-public-key </dev/null").replace("\r", "")
        assert '[[jwt.also-verify]]\ntoken-algorithm = "rs256"\ntoken-pubkey-base64 = "${rs256PublicKey}"\n' in shown, shown

    with subtest("Step 3: generate the ML-DSA-44 key"):
        generated = machine.succeed("atticusadm generate-jwt-key --algorithm ml-dsa-44 --secret-file /var/lib/atticus-secrets/ml-dsa-44.env")
        kid = generated.split("# kid (RFC 7638 thumbprint): ")[1].split("\n")[0]

    with subtest("Step 4: a leftover legacy variable next to token-algorithm is refused"):
        code, output = machine.execute(
            "set -a && . /var/lib/atticus-secrets/legacy.env && . /var/lib/atticus-secrets/ml-dsa-44.env && set +a"
            f" && atticusd -f {running_config_path()} --mode check-config 2>&1"
        )
        assert code != 0, output
        assert "JWT signing is configured in two forms" in output, output
        assert "ATTICUS_SERVER_TOKEN_RS256_SECRET_BASE64" in output, output

    with subtest("Step 4: sign with ML-DSA-44, verify RS256 (settings) and HS256 (environment)"):
        machine.succeed(
            "(umask 077 && { cat /var/lib/atticus-secrets/ml-dsa-44.env && ${alsoVerifyLine} /var/lib/atticus-secrets/old-hs256.env; } >${envFile})"
        )
        switch_to("/run/booted-system/specialisation/rotated")
        # settings.jwt.also-verify renders as an array of tables.
        assert rendered_config_has_also_verify(), running_config()
        journal = current_journal()
        assert "${deprecation} [[jwt.also-verify]] #1.\n" in journal, journal
        assert "[jwt.signing]." not in journal, journal

    with subtest("Step 5: old and new tokens all work"):
        ml_dsa_token = machine.succeed(
            "atticusd-atticusadm make-token --sub e2e-ml-dsa --validity '1 day' --pull '*' </dev/null"
        ).strip()
        assert jwt_header(ml_dsa_token) == {"alg": "ML-DSA-44", "kid": kid, "typ": "JWT"}, jwt_header(ml_dsa_token)
        assert_status(ml_dsa_token, "200")
        assert_status(rs256_token, "200")
        assert_status(hs256_token, "200")

    with subtest("Step 8: drop the old keys; their tokens are refused, the warning is gone"):
        machine.succeed("(umask 077 && cp /var/lib/atticus-secrets/ml-dsa-44.env ${envFile})")
        switch_to("/run/booted-system")
        assert not rendered_config_has_also_verify(), running_config()
        journal = current_journal()
        assert "deprecated" not in journal, journal
        assert_status(ml_dsa_token, "200")
        assert_status(rs256_token, "401")
        assert_status(hs256_token, "401")
  '';
}
