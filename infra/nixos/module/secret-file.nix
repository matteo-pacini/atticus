# secretFile pkgs "<name>.age" is infra/secrets/<name>.age if it is in the
# flake's source, and otherwise a derivation whose build fails and names the
# missing file. The configuration therefore evaluates without the secrets,
# but a deployable system can't be built without them.
pkgs: name:
let
  file = ../../secrets + "/${name}";
in
if builtins.pathExists file then
  file
else
  pkgs.runCommand "missing-secret-${name}" { } ''
    echo "infra/secrets/${name} is missing. Create it with agenix (see infra/README.md) and git add it: the flake sees only tracked files." >&2
    exit 1
  ''
