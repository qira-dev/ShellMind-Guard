# Frontier Verification Domains (`v4.0.0`)

All 4 frontier crates are compiled in by default (and individually toggleable via Cargo features) with **zero-overhead pre-gates** on pure web/backend repositories:

## 1. Embedded & Hardware Security (`smg-hw`, `--features hw`)
- Inter-procedural worst-case stack depth (WCSD) with depth-valid memoization (`min_valid_depth` + `500k` step budget).
- IRQ/spinlock ABBA deadlock detection ($O(P)$ pair index), DMA cache-coherency checks, and `.ld`/`.lds` RWX linker-script audits (`SMG-HW-LINKER`, `SMG-HW-STACK`, `SMG-HW-DMA`, `SMG-HW-IRQ`).
- Shares unified `Tnum`, `SparseOctagon`, and `PointerAliasUnionFind` with `smg-graph::formal`.

## 2. Web3 Smart Contracts (`smg-web3`, `--features web3`)
- **Solidity / EVM:** Reentrancy, flash-loan solvency, zero-storage drain, and view-reentrancy probes backed by embedded `revm` v43.0.3 (`SMG-WEB3-REENTRANCY`, `SMG-WEB3-ORACLE`).
- **Solana / Anchor & Move:** Field-specific CPI program-ID validation, Anchor `Interface<'info, TokenInterface>` & PDA/pinned-address checks, canonical defect-family deduplication, and Sui/Aptos Move capability/ability checks (`SMG-WEB3-SOLANA`, `SMG-MOVE-ABILITY-LEAK`).

## 3. Post-Quantum Cryptography & CBOM (`smg-pqc`, `--features pqc`)
- Static & binary (`.der`, `.elf`, `.so`) crypto inventory, TLS 1.3 hybrid `X25519MLKEM768` / FIPS 203/204/205 awareness, and CycloneDX CBOM JSON export (`--compliance pqc --cbom`).

## 4. Confidential Computing & TEE Attestation (`smg-enterprise`, `--features enterprise`)
- Fail-closed verification for AWS Nitro COSE Sign1, Intel TDX Quote v4, and AMD SEV-SNP reports, plus Merkle inclusion audit logs (`smg verify-attestation`, `smg enterprise`).
