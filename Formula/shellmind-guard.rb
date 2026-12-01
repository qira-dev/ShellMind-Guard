# typed: strict
# frozen_string_literal: true

# Official Homebrew Formula for ShellMind Guard (`smg` / `shellmind-guard`)
# Verify release provenance with:
#   gh attestation verify <archive> --repo qira-dev/ShellMind-Guard
class ShellmindGuard < Formula
  desc "Multi-file cross-language SAST, sandbox exploit prover, and read-only MCP security engine"
  homepage "https://github.com/qira-dev/ShellMind-Guard"
  version "1.8.3"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/qira-dev/ShellMind-Guard/releases/download/v#{version}/shellmind-guard-macos-aarch64.tar.gz"
      sha256 "2b447d07f45e869067c35a05f65d20eac6425e845b9041879fd53289f169f238"
    else
      url "https://github.com/qira-dev/ShellMind-Guard/releases/download/v#{version}/shellmind-guard-macos-x86_64.tar.gz"
      sha256 "e5dc2404ff8d330a16044fd7b73b0314cb23c192e8ae640095ef9d54fb84e5f3"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/qira-dev/ShellMind-Guard/releases/download/v#{version}/shellmind-guard-linux-aarch64.tar.gz"
      sha256 "b56ccd041088fddae9b6e2c67d08b98652c1c12eaa0e27afd2eadb27d437d0f0"
    else
      url "https://github.com/qira-dev/ShellMind-Guard/releases/download/v#{version}/shellmind-guard-linux-x86_64.tar.gz"
      sha256 "26442dfc3fac9684f45db3f8b622281c74c288657fc763c6ca5129b8fa09d629"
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
