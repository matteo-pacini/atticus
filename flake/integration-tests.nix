{ system, nixpkgs, self }:

let
  vmPkgs = import nixpkgs {
    inherit system;
    overlays = [ self.overlays.default ];
  };
in
import ../integration-tests {
  pkgs = vmPkgs;
  flake = self;
}
