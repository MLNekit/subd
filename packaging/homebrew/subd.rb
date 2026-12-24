class Subd < Formula
  desc "Self-hosted subscription service for VPN proxy pools"
  homepage "https://github.com/MLNekit/subd"
  url "https://github.com/MLNekit/subd/archive/refs/tags/v1.1.0.tar.gz"
  # fill with the sha256 of the v1.1.0 source tarball (docs/RELEASING.md)
  sha256 "TODO"
  license "MIT"

  depends_on "rust" => :build
  depends_on "curl"

  def install
    system "cargo", "install", "--locked", "--root", prefix, "--path", "."
    # etc survives upgrades: never overwrite a config the user edited
    (etc/"subd").install "config.example.json" => "config.json" unless (etc/"subd/config.json").exist?
    # the example config has a relative data_dir, and `brew services` would
    # otherwise start the service in / (the systemd unit has WorkingDirectory)
    (var/"subd").mkpath
  end

  service do
    run [opt_bin/"subd", "run", etc/"subd/config.json"]
    working_dir var/"subd"
    keep_alive true
  end

  test do
    assert_match "subd", shell_output("#{bin}/subd 2>&1", 2)
  end
end
