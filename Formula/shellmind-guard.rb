# typed: strict
# frozen_string_literal: true

# Official Homebrew Formula for ShellMind Guard (`smg` / `shellmind-guard`)
# Verify release provenance with:
#   gh attestation verify <archive> --repo qira-dev/ShellMind-Guard
class ShellmindGuard < Formula
  desc "Multi-file cross-language SAST, sandbox exploit prover, and read-only MCP security engine"
  homepage "https://github.com/qira-dev/ShellMind-Guard"
  version "1.7.5"
  license "Apache-2.0"

  on_macos do
    if Hardware::CPU.arm?
      url "https://github.com/qira-dev/ShellMind-Guard/releases/download/v#{version}/shellmind-guard-macos-aarch64.tar.gz"
      sha256 "d0d8280dd8cfc2637861e7cc94ff49abc49a298100f2860eb3af8c629b708ab8"
    else
      url "https://github.com/qira-dev/ShellMind-Guard/releases/download/v#{version}/shellmind-guard-macos-x86_64.tar.gz"
      sha256 "15e64246dc0d7d1abfc128386d5dc42d0af5862810646f3151789b24ef80adbd"
    end
  end

  on_linux do
    if Hardware::CPU.arm?
      url "https://github.com/qira-dev/ShellMind-Guard/releases/download/v#{version}/shellmind-guard-linux-aarch64.tar.gz"
      sha256 "8899c6dc467a967b4e1b134b631ee8773de28ff769db7afe7f2b9cab1c58c482"
    else
      url "https://github.com/qira-dev/ShellMind-Guard/releases/download/v#{version}/shellmind-guard-linux-x86_64.tar.gz"
      sha256 "d0dd915d10bdce187918899504cc60b4d83be29506ac97ab9accde7bc3edb684"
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
