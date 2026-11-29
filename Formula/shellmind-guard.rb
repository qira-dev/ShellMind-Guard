# typed: strict
# frozen_string_literal: true

# Official Homebrew Formula for ShellMind Guard (`smg` / `shellmind-guard`)
# Verify release provenance with:
#   gh attestation verify <archive> --repo qira-dev/ShellMind-Guard
class ShellmindGuard < Formula
  desc "Multi-file cross-language SAST, sandbox exploit prover, and read-only MCP security engine"
  homepage "https://github.com/qira-dev/ShellMind-Guard"
  version "1.6.0"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/qira-dev/ShellMind-Guard/releases/download/v#{version}/shellmind-guard-macos-aarch64.tar.gz"
      sha256 "ed959c0bdad87fac7ca92cb0972fc1e614dad436a05e6d5e3be0d2ed4ba6decc"
    else
      url "https://github.com/qira-dev/ShellMind-Guard/releases/download/v#{version}/shellmind-guard-macos-x86_64.tar.gz"
      sha256 "e42a9a36b1655e35e3b0c157b19a2cf3d28cdc42f39322e632cb7c3792559867"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/qira-dev/ShellMind-Guard/releases/download/v#{version}/shellmind-guard-linux-aarch64.tar.gz"
      sha256 "5a79311d0f20348de1b71963d87c1cda55919b801d7bef9c2869ae52a9af4f3e"
    else
      url "https://github.com/qira-dev/ShellMind-Guard/releases/download/v#{version}/shellmind-guard-linux-x86_64.tar.gz"
      sha256 "b2b3b84ec8a07fe5aa676fd74f5441fd7a493e73d8a47b26e0e8f54b209f58d0"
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
