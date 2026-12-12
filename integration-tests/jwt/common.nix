# Shared by the JWT tests.
{ pkgs, lib }:
rec {
  chunking = {
    nar-size-threshold = 1;
    min-size = 64 * 1024;
    avg-size = 128 * 1024;
    max-size = 256 * 1024;
  };

  # A configuration with no [jwt.signing]: `atticusadm -f mintConfig make-token`
  # takes the key from the environment, i.e. from an env file written by
  # `atticusadm generate-jwt-key`. mint() passes --no-record, so make-token opens
  # neither the database nor the storage.
  mintConfig = (pkgs.formats.toml { }).generate "mint.toml" {
    database.url = "sqlite://:memory:";
    storage = {
      type = "local";
      path = "/tmp/mint-storage";
    };
    inherit chunking;
  };

  # Python helpers for the test scripts. `machine` is the node's name.
  testHelpers = ''
    import base64
    import json

    def jwt_header(token):
        header = token.split(".")[0]
        return json.loads(base64.urlsafe_b64decode(header + "=" * (-len(header) % 4)))

    def mint(env_file, *args):
        """Mints a token with the key in env_file, an env file of generate-jwt-key's format."""
        return machine.succeed(
            f"set -a && . {env_file} && set +a && atticusadm -f ${mintConfig} make-token --no-record --validity '1 day' {' '.join(args)} </dev/null"
        ).strip()

    def assert_status(token, expected):
        """Asserts the HTTP status of a request for the private cache's nix-cache-info with token."""
        actual = machine.succeed(
            f"curl -s -o /dev/null -w '%{{http_code}}' -H 'Authorization: Bearer {token}' http://127.0.0.1:8080/private/nix-cache-info"
        ).strip()
        assert actual == expected, f"HTTP {actual}, not {expected}, for the token with header {jwt_header(token)}"

    def current_journal():
        """The log of atticd.service's current run, once it listens."""
        invocation = machine.succeed("systemctl show -P InvocationID atticd.service").strip()
        command = f"journalctl --no-pager -o cat _SYSTEMD_INVOCATION_ID={invocation}"
        machine.wait_until_succeeds(f"{command} | grep -q 'Listening on'", timeout=60)
        return machine.succeed(command)

    def running_config_path():
        """The path of the configuration file that atticd.service runs with."""
        pid = machine.succeed("systemctl show -P MainPID atticd.service").strip()
        argv = machine.succeed(f"tr '\\0' '\\n' </proc/{pid}/cmdline").split("\n")
        return argv[argv.index("-f") + 1]

    def running_config():
        """The configuration file that atticd.service runs with."""
        return machine.succeed(f"cat {running_config_path()}")
  '';
}
