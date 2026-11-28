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
      sha256 "REPLACE_WITH_MACOS_AARCH64_SHA256_FROM_RELEASE_SHA256SUMS"
    else
      url "https://github.com/qira-dev/ShellMind-Guard/releases/download/v#{version}/shellmind-guard-macos-x86_64.tar.gz"
      sha256 "REPLACE_WITH_MACOS_X86_64_SHA256_FROM_RELEASE_SHA256SUMS"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/qira-dev/ShellMind-Guard/releases/download/v#{version}/shellmind-guard-linux-aarch64.tar.gz"
      sha256 "REPLACE_WITH_LINUX_AARCH64_SHA256_FROM_RELEASE_SHA256SUMS"
    else
      url "https://github.com/qira-dev/ShellMind-Guard/releases/download/v#{version}/shellmind-guard-linux-x86_64.tar.gz"
      sha256 "REPLACE_WITH_LINUX_X86_64_SHA256_FROM_RELEASE_SHA256SUMS"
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
