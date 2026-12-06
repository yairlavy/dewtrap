# Homebrew formula template for the yairlavy/homebrew-tap repository (Formula/dewtrap.rb).
# Installs the release archive for the platform. Fill version and checksums per release with
# packaging/homebrew/update.sh X.Y.Z (see RELEASING.md).
class Dewtrap < Formula
  desc "Fast, fully local security and code-quality scanner for AI-era codebases"
  homepage "https://github.com/yairlavy/dewtrap"
  version "0.0.0"
  license any_of: ["MIT", "Apache-2.0"]

  on_macos do
    on_arm do
      url "https://github.com/yairlavy/dewtrap/releases/download/v#{version}/dewtrap-aarch64-apple-darwin.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000" # aarch64-apple-darwin
    end
    on_intel do
      url "https://github.com/yairlavy/dewtrap/releases/download/v#{version}/dewtrap-x86_64-apple-darwin.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000" # x86_64-apple-darwin
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/yairlavy/dewtrap/releases/download/v#{version}/dewtrap-aarch64-unknown-linux-musl.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000" # aarch64-unknown-linux-musl
    end
    on_intel do
      url "https://github.com/yairlavy/dewtrap/releases/download/v#{version}/dewtrap-x86_64-unknown-linux-musl.tar.gz"
      sha256 "0000000000000000000000000000000000000000000000000000000000000000" # x86_64-unknown-linux-musl
    end
  end

  def install
    bin.install "dewtrap"
  end

  test do
    assert_equal "dewtrap #{version}", shell_output("#{bin}/dewtrap --version").strip
    (testpath/"app.py").write "result = eval(user_input)\n"
    assert_match "INJ-005", shell_output("#{bin}/dewtrap scan #{testpath}", 1)
  end
end
