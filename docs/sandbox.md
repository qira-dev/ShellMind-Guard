# Executable Sandbox & Race Prover (`smg-sandbox`)

ShellMind Guard can optionally boot a target service inside an isolated OS sandbox and execute non-destructive differential proofs before marking a finding **`PROVEN`**:

## OS Isolation Backends
- **Linux / WSL2:** Bubblewrap (`bwrap --unshare-all --unshare-net`) with cgroups v2 memory/PID limits, `/app/.git` & `/app/.env*` masking, and `RLIMIT_AS` caps.
- **macOS:** Seatbelt (`sandbox-exec`) profiles scoped strictly to per-run `TMPDIR`.
- **Windows:** Win32 Job Objects (`KILL_ON_JOB_CLOSE` + process memory limits).
- **Unsafe Isolation (`v4.0.0`):** Every `unsafe` OS syscall in `smg-sandbox` is isolated inside `crates/smg-sandbox/src/sys_sandbox.rs` (`#![deny(unsafe_op_in_unsafe_fn)]`), while `bwrap.rs`, `verifier.rs`, `h2_race_snapshot.rs`, and `wire_oracle.rs` enforce `#![forbid(unsafe_code)]`.

## Zero-Flake Proof Invariants
- **HTTP/2 Single-Packet Race Prover:** Coalesces final `END_STREAM` frames to test TOCTOU / double-spend / ledger conservation invariants (`DbStateSnapshot`).
- **SPA `200 OK` & HTTP 5xx Guard:** `is_spa_catchall_html` rejects generic React/Next/Vite HTML catchall responses and 5xx server errors so they never produce false `Sandbox: PROVEN` verdicts.
- **Bounded Output:** Stdout/stderr pipe drains are hard-capped at `1 MiB` to prevent OOM on noisy targets.
