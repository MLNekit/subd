{ lib, rustPlatform, fetchFromGitHub }:

rustPlatform.buildRustPackage {
  pname = "subd";
  version = "0.3.0";

  src = fetchFromGitHub {
    owner = "MLNekit";
    repo = "subd";
    rev = "v0.3.0";
    hash = "sha256-TODO";
  };

  cargoHash = "sha256-TODO";

  meta = {
    description = "Self-hosted subscription service for VPN proxy pools";
    homepage = "https://github.com/MLNekit/subd";
    license = lib.licenses.mit;
    mainProgram = "subd";
  };
}
