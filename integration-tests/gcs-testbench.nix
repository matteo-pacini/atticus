# googleapis/storage-testbench, a Google Cloud Storage emulator that serves
# both the JSON API and the gRPC v2 API.
#
# `bin/gcs-testbench` runs it under gunicorn with a single worker, since all
# state is held in memory. Pass `--bind=HOST:PORT`. The gRPC server starts
# only after a request to `/start_grpc?port=PORT`.
{ lib, python3, fetchFromGitHub }:

let
  scalpl = python3.pkgs.buildPythonPackage rec {
    pname = "scalpl";
    version = "0.4.2";
    pyproject = true;

    build-system = [ python3.pkgs.setuptools ];

    src = python3.pkgs.fetchPypi {
      inherit pname version;
      hash = "sha256-h3OhyR4FGkuqJVrPGAT+Mx+uajZQHJlRlBVRFFa4p0U=";
    };

    pythonImportsCheck = [ "scalpl" ];
  };
in python3.pkgs.buildPythonApplication {
  pname = "storage-testbench";
  version = "0.67.0";
  pyproject = true;

  src = fetchFromGitHub {
    owner = "googleapis";
    repo = "storage-testbench";
    rev = "v0.67.0";
    hash = "sha256-+FcZCsvVfWy1uPRUllvbpsU/2+5XEgLTAL8xLA4OzWg=";
  };

  # The gRPC request logging uses `FieldDescriptor.label`, which protobuf 7
  # removed.
  patches = [ ./gcs-testbench-protobuf7.patch ];

  build-system = [ python3.pkgs.setuptools ];

  dependencies = with python3.pkgs; [
    crc32c
    flask
    googleapis-common-protos
    grpcio
    grpcio-status
    gunicorn
    protobuf
    requests-toolbelt
    scalpl
    waitress
    werkzeug
  ];

  # setup.py pins every dependency exactly; grpcio-tools is only needed to
  # regenerate the protos.
  pythonRelaxDeps = true;
  pythonRemoveDeps = [ "grpcio-tools" ];

  postInstall = ''
    cat > $out/bin/gcs-testbench <<'PY'
    #!/usr/bin/env python3
    import sys
    from gunicorn.app.wsgiapp import run
    sys.argv = ["gunicorn", "--worker-class=sync", "--workers=1", "--threads=10", *sys.argv[1:], "testbench:run()"]
    sys.exit(run())
    PY
    chmod +x $out/bin/gcs-testbench
  '';

  pythonImportsCheck = [ "testbench" ];

  # setup.py calls the project googleapis-storage-testbench, and says 0.45.0 in
  # every release since that one.
  dontCheckPythonMetadata = true;

  meta = {
    description = "Google Cloud Storage emulator for client library tests";
    homepage = "https://github.com/googleapis/storage-testbench";
    license = lib.licenses.asl20;
    mainProgram = "gcs-testbench";
  };
}
