# typed: strict
# frozen_string_literal: true

# Official Homebrew Formula for ShellMind Guard (`smg` / `shellmind-guard`)
# Verify release provenance with:
#   gh attestation verify <archive> --repo qira-dev/ShellMind-Guard
class ShellmindGuard < Formula
  desc "Multi-file cross-language SAST, sandbox exploit prover, and read-only MCP security engine"
  homepage "https://github.com/qira-dev/ShellMind-Guard"
  version "4.0.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/qira-dev/ShellMind-Guard/releases/download/v#{version}/shellmind-guard-macos-aarch64.tar.gz"
      sha256 "d07d807b6697144c5e3655815975945fbc67ee6758854bc5b9abfec075fc10f9"
    else
      url "https://github.com/qira-dev/ShellMind-Guard/releases/download/v#{version}/shellmind-guard-macos-x86_64.tar.gz"
      sha256 "6899c76caca752e7baae07dd270f9fd4511505aca11f3fb2f569cb585b3af1a7"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/qira-dev/ShellMind-Guard/releases/download/v#{version}/shellmind-guard-linux-aarch64.tar.gz"
      sha256 "75e8af052b78216599bcea345a138a95ae4cb08bdbf1c054fe05a9a8780602e4"
    else
      url "https://github.com/qira-dev/ShellMind-Guard/releases/download/v#{version}/shellmind-guard-linux-x86_64.tar.gz"
      sha256 "a2874e3b76b816e2c01be11ed78127e81ec9cf6415a365c8a3418c9929d8f16d"
    end
  end

  def install
    bin.install "smg"
    bin.install "shellmind-guard"
    generate_completions_from_executable(bin/"smg", "completions")
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/smg --version")
    assert_match "SMG-SQLI-001", shell_output("#{bin}/smg explain SMG-SQLI-001")
  end
end
