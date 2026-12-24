{ lib, rustPlatform, fetchFromGitHub }:

rustPlatform.buildRustPackage {
  pname = "subd";
  version = "1.1.0";

  src = fetchFromGitHub {
    owner = "MLNekit";
    repo = "subd";
    rev = "v1.1.0";
    # fill with the source hash of the v1.1.0 tag (docs/RELEASING.md)
    hash = "TODO";
  };

  cargoHash = "sha256-MKSjX83FKImUsGkGbhh+pxaCor3pVDcdPf0TJrGL7/k=";

  meta = {
    description = "Self-hosted subscription service for VPN proxy pools";
    homepage = "https://github.com/MLNekit/subd";
    license = lib.licenses.mit;
    mainProgram = "subd";
  };
}
