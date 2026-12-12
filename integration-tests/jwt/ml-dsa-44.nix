# A verify-only ML-DSA-44 server: its public key is in settings, and tokens are
# minted elsewhere, from the seed. Nix pulls from a private cache through nginx
# with its default header buffers, sending the token by netrc (Basic).
{ pkgs, lib, flake, ... }:
let
  common = import ./common.nix { inherit pkgs lib; };

  # Repository fixtures: test keys only.
  seedFile = ../../token/src/test-keys/ml-dsa-44.seed.b64;
  publicKey = lib.fileContents ../../token/src/test-keys/ml-dsa-44.pub.b64;
  kid = "pCNbnL_OUtox6nVBuW4Bb-yYpiYM0bgqOJKu7zl3OSg";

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
in
{
  name = "jwt-ml-dsa-44";

  nodes.machine = {
    imports = [ flake.nixosModules.atticusd ];

    services.atticusd = {
      enable = true;
      # No environmentFile: a verify-only server holds no secret.
      settings = {
        listen = "[::]:8080";
        # Substituter URLs must point at nginx, not at the Host nginx sends.
        api-endpoint = "http://machine/";
        jwt.signing = {
          token-algorithm = "ml-dsa-44";
          token-pubkey-base64 = publicKey;
        };
        inherit (common) chunking;
        # No cache key encryption: this silences the unencrypted-keys start-up
        # warning, so the no-warning check covers the JWT configuration alone.
        cache-key-encryption.allow-plaintext = true;
      };
    };

    # Default proxy and header buffer settings, on purpose: an ML-DSA-44 token
    # in a Basic header must fit nginx's default 8k header line.
    services.nginx = {
      enable = true;
      virtualHosts.machine.locations."/".proxyPass = "http://127.0.0.1:8080";
    };

    environment.systemPackages = [ pkgs.atticus pkgs.atticus-server ];
  };

  testScript = ''
    ${common.testHelpers}

    start_all()
    machine.wait_for_unit("atticd.service")
    machine.wait_for_unit("nginx.service")
    machine.wait_for_open_port(8080)

    with subtest("The verify-only server runs without an environment file or warnings"):
        assert machine.succeed("systemctl show -P EnvironmentFiles atticd.service").strip() == ""
        journal = current_journal()
        assert "warning:" not in journal, journal

    with subtest("show-jwt-public-key prints the configured key and its entry"):
        shown = machine.succeed("atticusd-atticusadm show-jwt-public-key </dev/null").replace("\r", "")
        assert "# kid (RFC 7638 thumbprint): ${kid}\n" in shown, shown
        assert '[jwt.signing]\ntoken-algorithm = "ml-dsa-44"\ntoken-pubkey-base64 = "${publicKey}"\n' in shown, shown
        assert '[[jwt.also-verify]]\ntoken-algorithm = "ml-dsa-44"\ntoken-pubkey-base64 = "${publicKey}"\n' in shown, shown
        # The same key, from the seed and no configuration.
        from_seed = machine.succeed("atticusadm show-jwt-public-key --key-file ${seedFile} --algorithm ml-dsa-44")
        assert from_seed == shown, from_seed

    with subtest("The verify-only server cannot mint"):
        code, output = machine.execute("atticusd-atticusadm make-token --sub nobody --validity '1 day' --pull '*' </dev/null 2>&1")
        assert code != 0, output
        assert "verify-only server" in output, output

    machine.succeed(
        "install -d -m 0700 /root/keys",
        "printf 'ATTICUS_SERVER_TOKEN_ALGORITHM=ml-dsa-44\\nATTICUS_SERVER_TOKEN_SECRET_BASE64=%s\\n' \"$(cat ${seedFile})\" >/root/keys/fixture.env",
    )

    with subtest("Tokens minted from the seed carry the kid and fit in netrc"):
        root_token = mint("/root/keys/fixture.env", "--sub e2e-root", "--pull '*'", "--push '*'", "--create-cache '*'", "--configure-cache '*'")
        pull_token = mint("/root/keys/fixture.env", "--sub e2e-pull", "--pull private")
        for token in [root_token, pull_token]:
            assert jwt_header(token) == {"alg": "ML-DSA-44", "kid": "${kid}", "typ": "JWT"}, jwt_header(token)
            # Nix ignores a netrc password of 4096 bytes or more.
            assert 3000 < len(token) < 4096, len(token)

    with subtest("Keys generated with generate-jwt-key are private and refused here"):
        machine.succeed("atticusadm generate-jwt-key --algorithm ml-dsa-44 --secret-file /root/keys/other.env")
        machine.succeed("atticusadm generate-jwt-key --algorithm hs256 --secret-file /root/keys/hs256.env")
        for name in ["other", "hs256"]:
            assert machine.succeed(f"stat -c %a /root/keys/{name}.env").strip() == "600"
        other_token = mint("/root/keys/other.env", "--sub other", "--pull '*'")
        assert jwt_header(other_token)["kid"] != "${kid}"
        hs256_token = mint("/root/keys/hs256.env", "--sub hs256", "--pull '*'")
        assert jwt_header(hs256_token)["alg"] == "HS256"

    with subtest("Push with the ML-DSA-44 token (Bearer)"):
        machine.succeed(f"atticus login --set-default direct http://127.0.0.1:8080 {root_token}")
        machine.succeed("atticus cache create private")
        machine.succeed("${makeTestDerivation} test.nix")
        test_file = machine.succeed("nix-build --no-out-link test.nix").strip()
        machine.succeed(f"atticus push private {test_file}")

    with subtest("Only the fixture key's tokens are accepted"):
        assert_status(root_token, "200")
        assert_status(pull_token, "200")
        assert_status(other_token, "401")
        assert_status(hs256_token, "401")

    with subtest("Nix pulls through nginx with the token in netrc (Basic)"):
        machine.succeed(f"atticus login proxied http://machine {pull_token}")
        machine.succeed("atticus use proxied:private")
        machine.fail("curl -sf http://machine/private/nix-cache-info")
        machine.succeed(f"nix-store --delete {test_file}")
        machine.fail(f"ls {test_file}")
        machine.succeed(f"nix-store -r {test_file}")
        machine.succeed(f"grep hello {test_file}")
        test_file_hash = test_file.removeprefix("/nix/store/")[:32]
        machine.succeed(f"grep -E 'GET /private/{test_file_hash}.narinfo HTTP/[0-9.]+\" 200 ' /var/log/nginx/access.log")
  '';
}
