class Subd < Formula
  desc "Self-hosted subscription service for VPN proxy pools"
  homepage "https://github.com/MLNekit/subd"
  url "https://github.com/MLNekit/subd/archive/refs/tags/v0.3.0.tar.gz"
  sha256 "TODO"
  license "MIT"

  depends_on "rust" => :build
  depends_on "curl"

  def install
    system "cargo", "install", "--locked", "--root", prefix, "--path", "."
    (etc/"subd").install "config.example.json" => "config.json"
  end

  service do
    run [opt_bin/"subd", "run", etc/"subd/config.json"]
    keep_alive true
  end

  test do
    assert_match "subd", shell_output("#{bin}/subd 2>&1", 2)
  end
end
