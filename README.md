<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/wordmark-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/wordmark-light.svg">
    <img alt="ShellMind Guard" src="assets/wordmark-dark.svg" width="420">
  </picture>
</p>

<p align="center">
  <strong>Apache-2.0 cross-file SAST, executable OS-sandbox proofs, and Read-Only stdio MCP in one self-contained Rust binary.</strong><br>
  Zero cloud, zero telemetry, zero paywall — deterministic <code>1T == 16T</code> verification across 18 languages.
</p>

<p align="center">
  <a href="https://github.com/qira-dev/ShellMind-Guard/actions/workflows/ci.yml"><img src="https://github.com/qira-dev/ShellMind-Guard/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/qira-dev/ShellMind-Guard/actions/workflows/benchmarks.yml"><img src="https://github.com/qira-dev/ShellMind-Guard/actions/workflows/benchmarks.yml/badge.svg" alt="Benchmarks"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache--2.0-blue.svg" alt="Apache-2.0"></a>
</p>

ShellMind Guard (`smg`) combines cross-file Tree-sitter AST call graphs, pure-Rust SMT/CDCL path feasibility, OS-isolated sandbox race/exploit provers (`bwrap` on Linux, Seatbelt on macOS, Job Objects on Windows), and a Read-Only MCP server into a single offline binary. AI/LLM patch synthesis is strictly opt-in (`--patch`) and never runs by default.

## Quickstart

### 1. Install `smg` (`v1.6.0`)

```bash
# Linux / macOS (pinned release tag)
curl -fsSL https://raw.githubusercontent.com/qira-dev/ShellMind-Guard/v1.6.0/install.sh | bash

# Windows PowerShell (pinned release tag)
irm https://raw.githubusercontent.com/qira-dev/ShellMind-Guard/v1.6.0/install.ps1 | iex

# Cargo binstall / from source
cargo binstall shellmind-guard
```

### 2. Run a deterministic local or CI scan

```bash
# High-signal scan (Confirmed+ / Proven prioritized; pass --all for heuristics)
smg scan .

# CI gate (exits 1 on HIGH/CRITICAL Confirmed+ or Proven; writes SARIF 2.1.0 & PR Markdown)
smg scan . --ci --format sarif --sarif shellmind-guard.sarif --pr-markdown pr-summary.md --github-annotations

# Baseline existing debt (v2 symbol + normalized sink-line BLAKE3 fingerprint survives line shifts)
smg scan . --write-baseline .smg-baseline.json
smg scan . --baseline .smg-baseline.json --ci
```

### 3. Connect Read-Only MCP to Claude Code / Cursor / Windsurf

`smg mcp` is **strictly Read-Only by default** (`shellmind_guard_scan` + `shellmind_guard_explain_finding`, with `<untrusted_source_snippet>` framing and live-token redaction). Print a copy-paste config snippet without touching your home directory:

```bash
smg mcp --print-config claude
smg mcp --print-config cursor
smg mcp --print-config windsurf
smg mcp --print-config antigravity
```

## GitHub Actions

```yaml
- uses: qira-dev/ShellMind-Guard@v1
  with:
    path: "."
    sarif-file: "shellmind-guard.sarif"
    pr-summary: "true"
```

## 10-Repo Reproducible Benchmarks & Honest Limitations

Measured offline on real open-source repositories using `smg scan <repo> --profile-phases` (details and reproduction commands in [docs/benchmarks.md](docs/benchmarks.md)):

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/benchmarks-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/benchmarks-light.png">
    <img alt="ShellMind Guard 10-Repo Benchmark Chart" src="assets/benchmarks-dark.png" width="760">
  </picture>
</p>

| Repository | Domain | Cold Scan Time | Verified Signal |
|---|---|---|---|
| `OWASP/crAPI` | Web / Auth / API | `2.25s` | `30/30` tracked baseline findings (`100%` recall) |
| `wormhole` | Web3 (Solana / Move / Solidity) | `29.29s` | `0` same-line CPI duplicates |
| `vllm` | Python / C++ / AI | `188.87s` | `smg-hw=97ms`, `0` `.pre-commit`/Unicode FPs, runtime `torch.load` kept `CRITICAL` |
| `zephyr` | Embedded RTOS (`71,953` files) | `141.32s` | `smg-hw=14.94s`, `991.7 MB` peak RSS |

**Honest limitations:**
- Cold scans on massive Python/C++ monorepos (like `vllm`) still take ~3 minutes; warm incremental scans use the compact binary `SMG2` `postcard` SQLite cache.
- Active/dynamic subcommands (`dast`, `sqli`, `templates`, `proxy`, `oob`, `http-audit`, `idor`, `tls`) are opt-in active-testing engines scoped to loopback/RFC1918 unless `--allow-remote` is passed.
- External `z3` solving is strictly opt-in (`--smt-z3`); default solving uses pure-Rust `QF_IDL` + `CdclSolver` + `Tnum`/`SparseOctagon`.

## Rule Layers (172 Canonical Rules)

Full rule catalog with SARIF anchors: [docs/rules.md](docs/rules.md). Every rule is enforced by `tests/rule_registry_contract.rs` and `tests/readme_catalog_sync.rs`.

| Domain | Layers & Representative Rule IDs |
|---|---|
| **Auth, Business Logic & Concurrency** | `auth` (`SMG-AUTH-001`), `race` (`SMG-RACE-001`, `SMG-RACE-002`), `idor` (`SMG-IDOR-001`), `oauth` (`SMG-AUTH-PKCE`), `state` (`SMG-STATE-001`), `engine` (`SMG-ENG-DEADLOCK`), `memory` (`SMG-ENG-INT`, `SMG-MEM-BOUNDS`) |
| **Cross-File Taint & Web** | `sqli` (`SMG-SQLI-001`), `cmdi` (`SMG-CMDI-001`), `path` (`SMG-PATH-001`), `ssrf` (`SMG-SSRF-001`), `xss` (`SMG-XSS-001`), `csrf` (`SMG-CSRF-001`), `smuggle` (`SMG-HTTP-SMUGGLE`), `frontend` (`SMG-FE-404`), `api` (`SMG-API-001`), `deep` (`SMG-FUZZ-SCHEMA`, `SMG-FUZZ-001`), `dast` (`SMG-DAST-SQLI`) |
| **Secrets, Supply Chain & Infra** | `secrets` (`SMG-SEC-APIKEY`, `SMG-SEC-CUSTOM`), `deps` (`SMG-DEP-001`), `config` (`SMG-CFG-JWT-LOGIC`), `cicd` (`SMG-CICD-001`), `k8s` (`SMG-K8S-001`), `crypto` (`SMG-CRYPTO-001`), `dos` (`SMG-DOS-001`), `zip` (`SMG-ZIP-001`), `queue` (`SMG-QUEUE-001`), `mobile` (`SMG-MOB-STORAGE`) |
| **AI / MCP & Frontier Crates** | `ai` (`SMG-AI-001`, `SMG-AI-TORCH-PICKLE`, `SMG-MCP-UNICODE-STEGO`), `hw` (`SMG-HW-MMIO`, `SMG-HW-LINKER`), `web3` (`SMG-WEB3-REENTRANCY`, `SMG-WEB3-SOLANA`), `pqc` (`SMG-PQC-HNDL`) |

## CLI Subcommands

| Category | Subcommands |
|---|---|
| **Core Static & CI** | `init`, `index`, `scan`, `replay`, `ui`, `rules`, `explain`, `completions`, `hook`, `deps`, `image`, `doctor` |
| **Agent & MCP** | `mcp` (Read-Only by default; `--allow-write` opt-in; `--print-config <client>`) |
| **Active / Dynamic Testing (Opt-In Beta)** | `tls`, `idor`, `templates`, `sqli`, `dast`, `proxy`, `oob`, `http-audit` |
| **Attestation & Enterprise** | `verify-attestation`, `enterprise` |

## Documentation

- [docs/rules.md](docs/rules.md) — Complete 172-rule catalog & SARIF `helpUri` anchors
- [docs/mcp.md](docs/mcp.md) — Read-Only MCP server setup & prompt-injection framing
- [docs/sandbox.md](docs/sandbox.md) — OS sandbox isolation (`bwrap` / Seatbelt / Win32 JobObject) & race prover
- [docs/frontier.md](docs/frontier.md) — `smg-hw`, `smg-web3`, `smg-pqc`, and `smg-enterprise` deep reference
- [docs/security-model.md](docs/security-model.md) — Untrusted repo invariants, `SafeHttpClient`, and supply-chain guarantees
- [docs/benchmarks.md](docs/benchmarks.md) — 10-repo benchmark reproduction & precision contracts
- [SECURITY.md](SECURITY.md) — Private vulnerability reporting & 48h / 14d response SLAs
- [CONTRIBUTING.md](CONTRIBUTING.md) — Development, testing, and determinism guidelines

## License

Apache-2.0 — see [LICENSE](LICENSE).
