//! Phase 3 (`Wave 3`) — All 28 Wave 3/4 Specialist Rules (`d1.3-ultra` certified)
//! across 12 specialist layers (`sqli`, `memory`, `engine`, `xss`, `pqc`, `hw`,
//! `zip`, `queue`, `state`, `dos`, `crypto`, `race`) plus Pillar 3 specialist
//! zero-FP exemptions (`SPC-013`, `SPC-014`, `SPC-017`, `SPC-018`, `SPC-021`, `SPC-022`).

use crate::ast::{Confidence, GuardKind, LocalStaticFinding, SinkKind};
use crate::v4_engine::{is_minified_or_vendored_file, strip_comments_for_prefilter};
use smg_core::Language;
use std::collections::HashSet;

fn is_excluded_path(rel_path: &str) -> bool {
    let low = rel_path.replace('\\', "/").to_ascii_lowercase();
    low.contains("/test/")
        || low.contains("/tests/")
        || low.contains("/__tests__/")
        || low.contains("/fixtures/")
        || low.contains("/mocks/")
        || low.contains("/examples/")
        || low.contains("/benches/")
        || low.contains("/evals/")
        || low.contains("/redteam/")
        || low.contains("/red_team/")
        || low.starts_with("tests/")
        || low.starts_with("test/")
        || low.contains("smg-graph/src/")
        || low.ends_with("_test.go")
        || low.ends_with("_test.rs")
        || low.ends_with(".test.ts")
        || low.ends_with(".test.js")
        || low.ends_with(".spec.ts")
        || low.ends_with(".spec.js")
}

#[allow(clippy::too_many_arguments)]
fn emit(
    out: &mut Vec<LocalStaticFinding>,
    seen: &mut HashSet<(&'static str, usize)>,
    rule_id: &'static str,
    severity: &'static str,
    title: &'static str,
    rel_path: &str,
    line: usize,
    symbol: &'static str,
    sink_kind: SinkKind,
    missing_guard: GuardKind,
    confidence: Confidence,
    remediation: &'static str,
) {
    if seen.insert((rule_id, line)) {
        out.push(LocalStaticFinding {
            rule_id: rule_id.to_string(),
            severity: severity.to_string(),
            title: title.to_string(),
            rel_path: rel_path.to_string(),
            line,
            symbol: symbol.to_string(),
            sink_kind,
            missing_guard,
            confidence,
            remediation: remediation.to_string(),
        });
    }
}

pub fn scan_wave3_specialist(
    rel_path: &str,
    lang: Language,
    content: &str,
) -> Vec<LocalStaticFinding> {
    if is_excluded_path(rel_path) || is_minified_or_vendored_file(rel_path, content) {
        return Vec::new();
    }
    let is_rust = matches!(lang, Language::Rust);
    if is_rust && rel_path.contains("smg-") {
        return Vec::new();
    }

    let stripped = strip_comments_for_prefilter(content, lang);
    let orig_lines: Vec<&str> = content.lines().collect();
    let lines: Vec<&str> = stripped.lines().collect();
    let full_low = stripped.to_ascii_lowercase();

    // Hoisted file-level prefilter booleans for strict O(n) linear-time scanning
    let is_c_cpp = matches!(lang, Language::C | Language::Cpp);
    let is_go = matches!(lang, Language::Go);
    let is_js_ts = matches!(lang, Language::JavaScript | Language::TypeScript);
    let is_py = matches!(lang, Language::Python);
    let has_sync_mutex =
        full_low.contains("std::sync::mutex") || full_low.contains("std::sync::rwlock");
    let has_async_fn = full_low.contains("async fn ");
    let has_tokio_sync =
        full_low.contains("tokio::sync::mutex") || full_low.contains("tokio::sync::rwlock");
    let has_zeroize = full_low.contains("zeroize")
        || full_low.contains("explicit_bzero")
        || full_low.contains("securezeromemory")
        || full_low.contains("memset_s")
        || full_low.contains("secrecy::secret");
    let has_mpu_nocache = full_low.contains("mpu_nocache")
        || full_low.contains("non_cacheable")
        || full_low.contains("__nocache")
        || full_low.contains("dma_alloc_coherent")
        || full_low.contains("scb_cleandcache")
        || full_low.contains("scb_invalidatedcache")
        || full_low.contains("dma_sync_single");
    let has_const_time = full_low.contains("constant_time")
        || full_low.contains("subtle::")
        || full_low.contains("ct_eq")
        || full_low.contains("crypto_verify");
    let has_pqc_telemetry = full_low.contains("metric")
        || full_low.contains("telemetry")
        || full_low.contains("audit_log")
        || full_low.contains("warn!")
        || full_low.contains("slog.");
    let has_idempotency = full_low.contains("idempotency")
        || full_low.contains("dedup")
        || full_low.contains("processed_events")
        || full_low.contains("on conflict do nothing");
    let has_pool_bounds = full_low.contains("setmaxopenconns")
        || full_low.contains("max_connections")
        || full_low.contains("max_size")
        || full_low.contains("pool_size")
        || full_low.contains("connectionlimit");
    let has_ctx_done = full_low.contains("ctx.done()") || full_low.contains("context.done()");
    let has_go_sync = full_low.contains("sync.mutex")
        || full_low.contains("sync.rwmutex")
        || full_low.contains("sync.map");
    let has_resp_close = full_low.contains("body.close()");
    let has_rust_sync_wrapper =
        full_low.contains("mutex<") || full_low.contains("rwlock<") || full_low.contains("atomic");
    let has_depth_limit = full_low.contains("max_depth")
        || full_low.contains("maxdepth")
        || full_low.contains("depth >")
        || full_low.contains("depth >=");
    let has_db_unique_or_lock = full_low.contains("on conflict")
        || full_low.contains("for update")
        || full_low.contains("unique_violation")
        || full_low.contains("serializable")
        || full_low.contains("transaction(");

    let mut out = Vec::new();
    let mut seen: HashSet<(&'static str, usize)> = HashSet::new();
    let mut cfg_test_skipper = super::RustCfgTestSkipper::default();

    for (idx, raw) in lines.iter().enumerate() {
        if is_rust && cfg_test_skipper.should_skip(raw) {
            continue;
        }
        let trimmed = raw.trim();
        if trimmed.is_empty()
            || ((lang == Language::Sql || rel_path.to_ascii_lowercase().ends_with(".sql"))
                && trimmed.starts_with("--"))
        {
            continue;
        }
        if is_rust
            && (trimmed.starts_with('"')
                || trimmed.starts_with("(\"")
                || trimmed.starts_with("r\"")
                || trimmed.starts_with("r#\"")
                || trimmed.contains(".contains(\"")
                || trimmed.contains(".starts_with(\"")
                || trimmed.contains(".ends_with(\""))
        {
            continue;
        }
        let low = trimmed.to_ascii_lowercase();
        let orig_low = orig_lines
            .get(idx)
            .map(|l| l.to_ascii_lowercase())
            .unwrap_or_default();
        if orig_low.contains("# nosec")
            || orig_low.contains("//nolint")
            || orig_low.contains("// nolint")
            || orig_low.contains("smg-ignore")
            || orig_low.contains("smg:ignore")
        {
            continue;
        }
        let ln = idx + 1;
        let has_dom_san =
            || crate::v4_engine::has_dominating_sanitizer_for_sink_line(&lines, idx, &[]);

        // 1. SMG-SQLI-014 (sqli): Stored procedure dynamic EXECUTE format() without %I/%L
        if (low.contains("execute format(")
            && low.contains("%s")
            && !low.contains("%i")
            && !low.contains("%l"))
            || (low.contains("prepare ") && low.contains("concat(") && low.contains("execute "))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-SQLI-014",
                "HIGH",
                "PostgreSQL/MySQL stored procedure dynamic EXECUTE format() without %I/%L quoting",
                rel_path,
                ln,
                "sqli_stored_proc_execute_format",
                SinkKind::SqlInjection,
                GuardKind::SqlSanitizer,
                Confidence::Confirmed,
                "Use PostgreSQL format('%I', ident) / format('%L', lit) or USING bind parameters in dynamic SQL procedures.",
            );
        }

        // 2. SMG-MEM-004 (memory): C/C++ Use-After-Free or Double-Free without NULLing
        if is_c_cpp && low.starts_with("free(") && low.ends_with(");") {
            let var = low
                .trim_start_matches("free(")
                .trim_end_matches(");")
                .trim();
            if !var.is_empty() && var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                let end = (idx + 8).min(lines.len());
                for next_line in &lines[(idx + 1)..end] {
                    let nl = next_line.trim().to_ascii_lowercase();
                    if nl.starts_with(&format!("{var} = null"))
                        || nl.starts_with(&format!("{var} = nullptr"))
                        || nl.starts_with(&format!("{var}=null"))
                    {
                        break;
                    }
                    if nl.contains(&format!("free({var})"))
                        || nl.contains(&format!("{var}->"))
                        || nl.contains(&format!("*{var}"))
                    {
                        emit(
                            &mut out,
                            &mut seen,
                            "SMG-MEM-004",
                            "CRITICAL",
                            "Use-After-Free or Double-Free: pointer dereferenced or freed twice without NULLing",
                            rel_path,
                            ln,
                            "mem_uaf_or_double_free",
                            SinkKind::MemorySafety,
                            GuardKind::MemoryBounds,
                            Confidence::Confirmed,
                            "Set freed pointers to NULL immediately and enforce single ownership before dereferencing or freeing.",
                        );
                        break;
                    }
                }
            }
        }

        // 3. SMG-MEM-009 (memory): Rust unsafe impl Send/Sync on raw pointer without synchronization
        if is_rust
            && (low.starts_with("unsafe impl send for ")
                || low.starts_with("unsafe impl sync for "))
            && (full_low.contains("*mut ")
                || full_low.contains("*const ")
                || full_low.contains("unsafecell<"))
            && !has_rust_sync_wrapper
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-MEM-009",
                "HIGH",
                "Rust unsafe Send/Sync impl on interior-mutable raw pointer type without synchronization",
                rel_path,
                ln,
                "mem_rust_unsafe_send_sync",
                SinkKind::MemorySafety,
                GuardKind::MemoryBounds,
                Confidence::Confirmed,
                "Wrap shared interior-mutable state in Mutex/RwLock/Atomic types and document Send/Sync safety invariants.",
            );
        }

        // 4. SMG-ENG-001 (engine): Sync std::sync::Mutex/RwLock guard held across .await
        if is_rust
            && has_async_fn
            && has_sync_mutex
            && !has_tokio_sync
            && low.contains(".lock().unwrap()")
        {
            let end = (idx + 12).min(lines.len());
            for next_line in &lines[(idx + 1)..end] {
                let nl = next_line.trim().to_ascii_lowercase();
                if nl.starts_with("drop(") || nl == "}" || nl.ends_with("};") {
                    break;
                }
                if nl.contains(".await") {
                    emit(
                        &mut out,
                        &mut seen,
                        "SMG-ENG-001",
                        "MEDIUM",
                        "Synchronous mutex/lock held across .await or blocking I/O inside async executor (deadlock/starvation)",
                        rel_path,
                        ln,
                        "eng_sync_mutex_across_await",
                        SinkKind::ConcurrencyHazard,
                        GuardKind::LockOrdering,
                        Confidence::Confirmed,
                        "Drop synchronous lock guards before .await or use tokio::sync::Mutex for async critical sections.",
                    );
                    break;
                }
            }
        }

        // 5. SMG-SQLI-018 (sqli): Second-order SQL injection (DB-loaded column interpolated into SQL)
        if (low.contains("select ") || low.contains("update ") || low.contains("delete from "))
            && (low.contains("row.")
                || low.contains("record.")
                || low.contains("db_user.")
                || low.contains("stored_name"))
            && (low.contains("format!(")
                || low.contains("f\"")
                || low.contains("f'")
                || low.contains("${")
                || low.contains(" + "))
            && !has_dom_san()
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-SQLI-018",
                "HIGH",
                "Second-order SQL injection: DB-loaded untrusted column interpolated into subsequent query",
                rel_path,
                ln,
                "sqli_second_order_db_interp",
                SinkKind::SqlInjection,
                GuardKind::SqlSanitizer,
                Confidence::Confirmed,
                "Treat database-loaded fields as untrusted and bind them via parameterized placeholders in all follow-up queries.",
            );
        }

        // 6. SMG-MEM-007 (memory): Rust unsafe mem::transmute / slice::from_raw_parts with unvalidated len/align
        if is_rust
            && (low.contains("slice::from_raw_parts(")
                || low.contains("slice::from_raw_parts_mut("))
            && (low.contains("user_")
                || low.contains("untrusted")
                || low.contains("raw_len")
                || low.contains("packet"))
            && !full_low.contains("is_aligned")
            && !full_low.contains("checked_mul")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-MEM-007",
                "CRITICAL",
                "Rust unsafe mem::transmute / slice::from_raw_parts with unvalidated pointer alignment/len",
                rel_path,
                ln,
                "mem_rust_unsafe_from_raw_parts",
                SinkKind::MemorySafety,
                GuardKind::MemoryBounds,
                Confidence::Confirmed,
                "Validate pointer non-null, alignment, and checked byte length bounds before calling slice::from_raw_parts.",
            );
        }

        // 7. SMG-ENG-002 (engine): ABBA lock-order inversion across two mutexes
        if (low.contains("lock_b.lock(")
            && idx > 0
            && lines[idx - 1].to_ascii_lowercase().contains("lock_a.lock("))
            && full_low.contains("lock_b.lock(")
            && full_low.contains("lock_a.lock(")
        {
            let has_reverse = lines.windows(2).any(|w| {
                w[0].to_ascii_lowercase().contains("lock_b.lock(")
                    && w[1].to_ascii_lowercase().contains("lock_a.lock(")
            });
            if has_reverse {
                emit(
                    &mut out,
                    &mut seen,
                    "SMG-ENG-002",
                    "MEDIUM",
                    "ABBA lock-order inversion across two mutexes/rwlocks (classic deadlock)",
                    rel_path,
                    ln,
                    "eng_abba_lock_order_inversion",
                    SinkKind::ConcurrencyHazard,
                    GuardKind::LockOrdering,
                    Confidence::Confirmed,
                    "Enforce a strict global lock acquisition order across all code paths or combine state under a single lock.",
                );
            }
        }

        // 8. SMG-SQLI-012 (sqli): XPath / XQuery expression constructed with unsanitized user input
        if (low.contains(".xpath(")
            || low.contains("selectnodes(")
            || low.contains("xpath.evaluate("))
            && (low.contains("req.")
                || low.contains("request.")
                || low.contains("user_")
                || low.contains("params"))
            && (low.contains("+")
                || low.contains("f\"")
                || low.contains("f'")
                || low.contains("${")
                || low.contains("format("))
            && !has_dom_san()
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-SQLI-012",
                "HIGH",
                "XPath / XQuery expression constructed with unsanitized user input",
                rel_path,
                ln,
                "sqli_xpath_xquery_injection",
                SinkKind::SqlInjection,
                GuardKind::SqlSanitizer,
                Confidence::Confirmed,
                "Use parameterized XPath variables or strict allowlist validation instead of string concatenation.",
            );
        }

        // 9. SMG-MEM-014 (memory): Uninitialized stack memory read or leaked over network/IPC
        if (is_rust
            && (low.contains("mem::uninitialized(")
                || (low.contains("maybeuninit::uninit(")
                    && full_low.contains("assume_init(")
                    && !full_low.contains(".write("))))
            || (is_c_cpp
                && low.contains("send(")
                && full_low.contains("struct ")
                && !full_low.contains("memset(")
                && !full_low.contains("= {0}"))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-MEM-014",
                "HIGH",
                "Uninitialized stack memory read or leaked over network/IPC struct padding",
                rel_path,
                ln,
                "mem_uninitialized_stack_leak",
                SinkKind::MemorySafety,
                GuardKind::MemoryBounds,
                Confidence::Confirmed,
                "Zero-initialize structs (memset / MaybeUninit::zeroed / explicit field writes) before reading or transmitting.",
            );
        }

        // 10. SMG-MEM-011 (memory): Go unsafe.Pointer arithmetic or reflect.SliceHeader/StringHeader mutation
        if is_go
            && (low.contains("uintptr(unsafe.pointer(")
                || low.contains("reflect.sliceheader")
                || low.contains("reflect.stringheader"))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-MEM-011",
                "HIGH",
                "Go unsafe.Pointer arithmetic or reflect.SliceHeader/StringHeader mutation",
                rel_path,
                ln,
                "mem_go_unsafe_pointer_header",
                SinkKind::MemorySafety,
                GuardKind::MemoryBounds,
                Confidence::Confirmed,
                "Replace reflect.SliceHeader/StringHeader with unsafe.Slice/unsafe.String or safe Go slice APIs.",
            );
        }

        // 11. SMG-XSS-015 (xss): setTimeout/setInterval with string argument from untrusted input
        if is_js_ts
            && (low.contains("settimeout(") || low.contains("setinterval("))
            && (low.contains("req.")
                || low.contains("location.")
                || low.contains("user")
                || low.contains("input"))
            && (low.contains("`") || low.contains("+") || low.contains("${"))
            && !low.contains("() =>")
            && !low.contains("function(")
            && !has_dom_san()
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-XSS-015",
                "HIGH",
                "setTimeout/setInterval with string argument constructed from untrusted input",
                rel_path,
                ln,
                "xss_timer_string_eval",
                SinkKind::Xss,
                GuardKind::XssSanitizer,
                Confidence::Confirmed,
                "Pass a function callback reference to setTimeout/setInterval instead of an evaluated string.",
            );
        }

        // 12. SMG-PQC-002 (pqc): Hybrid KEM/KDF drops classical or ML-KEM shared secret (SPC-013)
        if (low.contains("hkdf") || low.contains("kdf_combine") || low.contains("derive_key"))
            && ((full_low.contains("ml_kem") || full_low.contains("kyber"))
                && (full_low.contains("x25519") || full_low.contains("ecdh")))
            && ((low.contains("ml_kem_ss")
                && !low.contains("x25519")
                && !low.contains("classical"))
                || (low.contains("x25519_ss") && !low.contains("ml_kem") && !low.contains("pq_ss")))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-PQC-002",
                "HIGH",
                "Hybrid KEM/KDF drops classical or ML-KEM shared secret instead of domain-separated combiner",
                rel_path,
                ln,
                "pqc_hybrid_kem_dropped_secret",
                SinkKind::Misconfiguration,
                GuardKind::ConfigPolicy,
                Confidence::Confirmed,
                "Feed both classical and ML-KEM shared secrets plus domain separation context into HKDF/KMAC combiner.",
            );
        }

        // 13. SMG-ENG-005 (engine): Go concurrent map read/write without sync.Mutex or sync.Map
        if is_go && low.contains("go func(") && !has_go_sync {
            let end = (idx + 8).min(lines.len());
            for next_line in &lines[(idx + 1)..end] {
                let nl = next_line.trim().to_ascii_lowercase();
                if nl.contains("cache[") && nl.contains("] =")
                    || nl.contains("store[") && nl.contains("] =")
                    || nl.contains("sessions[") && nl.contains("] =")
                {
                    emit(
                        &mut out,
                        &mut seen,
                        "SMG-ENG-005",
                        "MEDIUM",
                        "Data race: concurrent map read/write without sync.Mutex or sync.Map",
                        rel_path,
                        ln,
                        "eng_go_concurrent_map_race",
                        SinkKind::ConcurrencyHazard,
                        GuardKind::LockOrdering,
                        Confidence::Confirmed,
                        "Guard shared Go maps with sync.Mutex/sync.RWMutex or use sync.Map for concurrent access.",
                    );
                    break;
                }
            }
        }

        // 14. SMG-HW-004 (hw): Secret-dependent branch or lookup table in embedded crypto (SPC-018)
        if (is_c_cpp || is_rust)
            && !has_const_time
            && ((low.contains("if (")
                && (low.contains("secret_key[")
                    || low.contains("priv_key[")
                    || low.contains("key_bit")))
                || (low.contains("sbox[") && (low.contains("secret") || low.contains("key["))))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-HW-004",
                "HIGH",
                "Secret-dependent branch or lookup table in embedded crypto (cache/power timing side-channel)",
                rel_path,
                ln,
                "hw_crypto_timing_side_channel",
                SinkKind::Misconfiguration,
                GuardKind::ConfigPolicy,
                Confidence::Confirmed,
                "Replace secret-dependent branches and table lookups with constant-time bitmask operations (e.g., subtle crate).",
            );
        }

        // 15. SMG-ENG-003 (engine): Unclosed HTTP response body in Go
        if is_go && (low.contains("http.get(") || low.contains("client.do(")) && !has_resp_close {
            emit(
                &mut out,
                &mut seen,
                "SMG-ENG-003",
                "MEDIUM",
                "Unclosed file/socket/HTTP response body/DB transaction on error or early return (resource leak)",
                rel_path,
                ln,
                "eng_unclosed_http_response_body",
                SinkKind::ResourceLeak,
                GuardKind::ResourceCleanup,
                Confidence::Confirmed,
                "Always schedule `defer resp.Body.Close()` immediately after checking the HTTP client error.",
            );
        }

        // 16. SMG-MEM-012 (memory): C/C++ unchecked malloc/calloc/realloc dereference
        if is_c_cpp
            && (low.contains("= malloc(")
                || low.contains("= calloc(")
                || low.contains("= realloc("))
            && let Some(lhs) = low.split('=').next()
        {
            let var = lhs
                .split_whitespace()
                .last()
                .unwrap_or("")
                .trim_start_matches('*');
            if !var.is_empty() && var.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                let end = (idx + 6).min(lines.len());
                for next_line in &lines[(idx + 1)..end] {
                    let nl = next_line.trim().to_ascii_lowercase();
                    if nl.contains(&format!("if (!{var})"))
                        || nl.contains(&format!("if ({var} == null"))
                        || nl.contains(&format!("if (null == {var}"))
                        || nl.contains(&format!("if ({var} == nullptr"))
                    {
                        break;
                    }
                    if nl.contains(&format!("memcpy({var}"))
                        || nl.contains(&format!("{var}[0]"))
                        || nl.contains(&format!("{var}->"))
                    {
                        emit(
                            &mut out,
                            &mut seen,
                            "SMG-MEM-012",
                            "MEDIUM",
                            "Null pointer dereference on unchecked malloc/calloc/realloc return value",
                            rel_path,
                            ln,
                            "mem_unchecked_alloc_deref",
                            SinkKind::MemorySafety,
                            GuardKind::MemoryBounds,
                            Confidence::Confirmed,
                            "Check allocation return values against NULL before writing to or dereferencing the buffer.",
                        );
                        break;
                    }
                }
            }
        }

        // 17. SMG-ENG-004 (engine): Go goroutine leak (channel send/receive without ctx.Done())
        if is_go && low.contains("go func(") && !has_ctx_done {
            let end = (idx + 8).min(lines.len());
            for next_line in &lines[(idx + 1)..end] {
                let nl = next_line.trim().to_ascii_lowercase();
                if nl.contains("ch <- ") || nl.contains("results <- ") || nl.contains("out <- ") {
                    emit(
                        &mut out,
                        &mut seen,
                        "SMG-ENG-004",
                        "MEDIUM",
                        "Goroutine leak: channel send/receive without context.Done() cancellation path",
                        rel_path,
                        ln,
                        "eng_goroutine_channel_leak",
                        SinkKind::ResourceLeak,
                        GuardKind::ResourceCleanup,
                        Confidence::Confirmed,
                        "Use `select { case ch <- v: case <-ctx.Done(): return }` to prevent goroutine leaks on cancellation.",
                    );
                    break;
                }
            }
        }

        // 18. SMG-HW-001 (hw, STRICT): Firmware MMIO register write lacks address range/alignment validation
        if (is_c_cpp || is_rust)
            && ((low.contains("write_volatile(")
                && (low.contains("mmio_addr") || low.contains("reg_offset")))
                || (low.contains("*(volatile uint32_t *)")
                    && (low.contains("offset") || low.contains("addr"))))
            && !full_low.contains("mmio_base")
            && !full_low.contains("align")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-HW-001",
                "HIGH",
                "Firmware MMIO register write lacks address range/alignment validation",
                rel_path,
                ln,
                "hw_mmio_unvalidated_write",
                SinkKind::MemorySafety,
                GuardKind::MemoryBounds,
                Confidence::Confirmed,
                "Validate MMIO register offsets against peripheral bounds and 4-byte alignment before volatile writes.",
            );
        }

        // 19. SMG-PQC-003 (pqc): Weak PQC parameter set (ML-KEM-512 / ML-DSA-44) for root/CA keys
        if (low.contains("ml-kem-512")
            || low.contains("ml_kem_512")
            || low.contains("kyber512")
            || low.contains("ml-dsa-44")
            || low.contains("ml_dsa_44")
            || low.contains("dilithium2"))
            && (full_low.contains("root_ca")
                || full_low.contains("rootca")
                || full_low.contains("ca_cert")
                || full_low.contains("trust_anchor"))
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-PQC-003",
                "HIGH",
                "Weak PQC parameter set (ML-KEM-512 / ML-DSA-44) used for high-assurance root/CA keys",
                rel_path,
                ln,
                "pqc_weak_param_set_root_ca",
                SinkKind::Misconfiguration,
                GuardKind::ConfigPolicy,
                Confidence::Confirmed,
                "Use NIST Level 3/5 parameter sets (ML-KEM-768/1024, ML-DSA-65/87) for root CA and long-lived trust anchors.",
            );
        }

        // 20. SMG-ZIP-006 (zip): Nested archive recursion without depth limit
        if (is_py || is_js_ts || is_go)
            && (low.contains("extract_nested(")
                || low.contains("unpack_recursive(")
                || (low.contains("extractall(")
                    && full_low.contains(".zip")
                    && full_low.contains("for ")))
            && !has_depth_limit
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-ZIP-006",
                "MEDIUM",
                "Nested archive recursion without depth limit",
                rel_path,
                ln,
                "zip_unbounded_nested_recursion",
                SinkKind::ResourceLeak,
                GuardKind::InputValidation,
                Confidence::Confirmed,
                "Enforce a strict max recursion depth (e.g., max_depth <= 3) and cumulative extracted byte cap.",
            );
        }

        // 21. SMG-QUEUE-004 (queue): Queue consumer lacks idempotency check on billing/mutation
        if (low.contains("charge_customer(")
            || low.contains("debit_account(")
            || low.contains("transfer_funds(")
            || low.contains("create_invoice("))
            && (full_low.contains("kafka")
                || full_low.contains("sqs")
                || full_low.contains("rabbitmq")
                || full_low.contains("consume(")
                || full_low.contains("on_message"))
            && !has_idempotency
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-QUEUE-004",
                "HIGH",
                "Queue consumer lacks idempotency check (at-least-once delivery causes duplicate billing/mutation)",
                rel_path,
                ln,
                "queue_missing_idempotency_check",
                SinkKind::PaymentMutation,
                GuardKind::TxLock,
                Confidence::Confirmed,
                "Persist and check unique event/message idempotency keys inside the same DB transaction before mutating state.",
            );
        }

        // 22. SMG-ENG-008 (engine): DB connection pool missing max open/idle/lifetime bounds
        if ((is_go && low.contains("sql.open("))
            || (is_rust && low.contains("pgpooloptions::new()"))
            || (is_js_ts && low.contains("mysql.createpool(")))
            && !has_pool_bounds
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-ENG-008",
                "MEDIUM",
                "DB connection pool missing max open/idle connections or max lifetime (connection exhaustion)",
                rel_path,
                ln,
                "eng_db_pool_unbounded",
                SinkKind::ResourceLeak,
                GuardKind::ResourceCleanup,
                Confidence::Heuristic,
                "Configure explicit max open connections, max idle connections, and connection lifetime caps on DB pools.",
            );
        }

        // 23. SMG-PQC-004 (pqc): Silent downgrade from hybrid PQ TLS to classical-only without telemetry (SPC-014)
        if (low.contains("fallback_classical")
            || low.contains("downgrade_to_classical")
            || (low.contains("x25519mlkem768")
                && full_low.contains("fallback")
                && !has_pqc_telemetry))
            && !has_pqc_telemetry
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-PQC-004",
                "HIGH",
                "Silent downgrade from hybrid PQ TLS (X25519MLKEM768) to classical-only without telemetry",
                rel_path,
                ln,
                "pqc_silent_tls_downgrade",
                SinkKind::Misconfiguration,
                GuardKind::ConfigPolicy,
                Confidence::Confirmed,
                "Emit structured security telemetry/metrics on any PQ-to-classical TLS downgrade and enforce policy alerts.",
            );
        }

        // 24. SMG-STATE-004 (state): Floating-point used for financial currency math
        if (low.contains("float(price")
            || low.contains("float(amount")
            || low.contains("parsefloat(amount")
            || low.contains("parsefloat(price")
            || (low.contains("double ")
                && (low.contains("balance") || low.contains("total_price"))))
            && !full_low.contains("decimal")
            && !full_low.contains("cents")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-STATE-004",
                "MEDIUM",
                "Floating-point (float/double/Number) used for financial currency math instead of integer cents/Decimal",
                rel_path,
                ln,
                "state_float_currency_math",
                SinkKind::PaymentMutation,
                GuardKind::InputValidation,
                Confidence::Confirmed,
                "Represent monetary amounts as integer minor units (cents) or fixed-point Decimal types.",
            );
        }

        // 25. SMG-HW-003 (hw, STRICT): DMA buffer shared with peripheral missing cache clean/invalidate barrier (SPC-017)
        if (is_c_cpp || is_rust)
            && (low.contains("dma_start(")
                || low.contains("hal_dma_start(")
                || low.contains("dma_transfer("))
            && !has_mpu_nocache
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-HW-003",
                "HIGH",
                "DMA buffer shared with peripheral missing volatile/cache clean-invalidate barrier",
                rel_path,
                ln,
                "hw_dma_missing_cache_barrier",
                SinkKind::MemorySafety,
                GuardKind::MemoryBounds,
                Confidence::Confirmed,
                "Clean/invalidate D-Cache (SCB_CleanDCache/SCB_InvalidateDCache) or place DMA buffers in MPU non-cacheable RAM.",
            );
        }

        // 26. SMG-DOS-014 (dos): Algorithmic complexity O(n^2) or unbounded split/replace on user input
        if (is_py || is_js_ts || is_go)
            && (low.contains(".split(") || low.contains(".replaceall("))
            && (low.contains("req.body")
                || low.contains("request.data")
                || low.contains("user_input"))
            && !full_low.contains(".len()")
            && !full_low.contains(".length")
            && !full_low.contains("max_len")
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-DOS-014",
                "MEDIUM",
                "Algorithmic complexity O(n^2) loop or unbounded string split/replace on user input",
                rel_path,
                ln,
                "dos_unbounded_input_complexity",
                SinkKind::ResourceLeak,
                GuardKind::InputValidation,
                Confidence::Heuristic,
                "Enforce an explicit byte/character length cap on untrusted input before splitting, replacing, or iterating.",
            );
        }

        // 27. SMG-CRYPTO-018 (crypto): Secret key bytes not zeroized in memory on drop
        if (is_rust || is_c_cpp || is_go)
            && (low.contains("let private_key")
                || low.contains("let master_key")
                || low.contains("uint8_t secret_key[")
                || low.contains("masterkey :="))
            && !has_zeroize
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-CRYPTO-018",
                "MEDIUM",
                "Secret key bytes not zeroized in memory on drop (missing zeroize / explicit_bzero)",
                rel_path,
                ln,
                "crypto_secret_not_zeroized",
                SinkKind::SecretLeak,
                GuardKind::SecretPolicy,
                Confidence::Heuristic,
                "Wrap key material in Zeroizing/Secret types or wipe buffers with explicit_bzero/SecureZeroMemory before free.",
            );
        }

        // 28. SMG-RACE-007 (race): User registration/email verification check-then-insert race
        if (low.contains("find_by_email(")
            || low.contains("finduserbyemail(")
            || low.contains("invite_code"))
            && (full_low.contains("create_user(")
                || full_low.contains("insert into users")
                || full_low.contains("redeem_invite("))
            && !has_db_unique_or_lock
        {
            emit(
                &mut out,
                &mut seen,
                "SMG-RACE-007",
                "HIGH",
                "User registration/email verification race allows duplicate accounts or parallel invite abuse",
                rel_path,
                ln,
                "race_registration_invite_toctou",
                SinkKind::AuthMutation,
                GuardKind::TxLock,
                Confidence::Confirmed,
                "Enforce a DB UNIQUE constraint + ON CONFLICT / serializable transaction around registration and invite redemption.",
            );
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_phase3_wave3_specialist_28_rules_tp_and_zero_fp() {
        let hit = |path: &str, lang: Language, src: &str| -> Vec<String> {
            scan_wave3_specialist(path, lang, src)
                .into_iter()
                .map(|f| f.rule_id)
                .collect()
        };

        // 1. SMG-SQLI-014
        assert!(
            hit(
                "db/proc.sql",
                Language::Sql,
                "EXECUTE format('SELECT * FROM %s', tbl);\n"
            )
            .contains(&"SMG-SQLI-014".to_string())
        );
        assert!(
            !hit(
                "db/proc.sql",
                Language::Sql,
                "EXECUTE format('SELECT * FROM %I', tbl);\n"
            )
            .contains(&"SMG-SQLI-014".to_string())
        );

        // 2. SMG-MEM-004
        assert!(
            hit("src/uaf.c", Language::C, "free(ptr);\nint x = ptr->val;\n")
                .contains(&"SMG-MEM-004".to_string())
        );
        assert!(
            !hit("src/uaf.c", Language::C, "free(ptr);\nptr = NULL;\n")
                .contains(&"SMG-MEM-004".to_string())
        );

        // 3. SMG-MEM-009
        assert!(
            hit(
                "src/ffi.rs",
                Language::Rust,
                "struct Holder { p: *mut u8 }\nunsafe impl Send for Holder {}\n"
            )
            .contains(&"SMG-MEM-009".to_string())
        );
        assert!(
            !hit(
                "src/ffi.rs",
                Language::Rust,
                "struct Holder { p: Mutex<u8> }\nunsafe impl Send for Holder {}\n"
            )
            .contains(&"SMG-MEM-009".to_string())
        );

        // 4. SMG-ENG-001
        assert!(hit("src/srv.rs", Language::Rust, "use std::sync::Mutex;\nasync fn run(m: &Mutex<u32>) {\n  let _g = m.lock().unwrap();\n  do_io().await;\n}\n").contains(&"SMG-ENG-001".to_string()));
        assert!(!hit("src/srv.rs", Language::Rust, "use std::sync::Mutex;\nasync fn run(m: &Mutex<u32>) {\n  let g = m.lock().unwrap();\n  drop(g);\n  do_io().await;\n}\n").contains(&"SMG-ENG-001".to_string()));

        // 5. SMG-SQLI-018
        assert!(
            hit(
                "app/orders.py",
                Language::Python,
                "q = f\"SELECT * FROM audit WHERE user = '{row.username}'\"\n"
            )
            .contains(&"SMG-SQLI-018".to_string())
        );

        // 6. SMG-MEM-007
        assert!(
            hit(
                "src/net.rs",
                Language::Rust,
                "unsafe { std::slice::from_raw_parts(ptr, user_len) }\n"
            )
            .contains(&"SMG-MEM-007".to_string())
        );

        // 7. SMG-ENG-002
        assert!(hit("src/locks.rs", Language::Rust, "fn a() {\n  lock_a.lock();\n  lock_b.lock();\n}\nfn b() {\n  lock_b.lock();\n  lock_a.lock();\n}\n").contains(&"SMG-ENG-002".to_string()));

        // 8. SMG-SQLI-012
        assert!(
            hit(
                "app/xml.py",
                Language::Python,
                "tree.xpath(f\"//user[@name='{request.args}']\")\n"
            )
            .contains(&"SMG-SQLI-012".to_string())
        );

        // 9. SMG-MEM-014
        assert!(
            hit(
                "src/ipc.rs",
                Language::Rust,
                "let x: [u8; 32] = unsafe { std::mem::uninitialized() };\n"
            )
            .contains(&"SMG-MEM-014".to_string())
        );

        // 10. SMG-MEM-011
        assert!(
            hit(
                "pkg/mem.go",
                Language::Go,
                "p := uintptr(unsafe.Pointer(buf)) + 8\n"
            )
            .contains(&"SMG-MEM-011".to_string())
        );

        // 11. SMG-XSS-015
        assert!(
            hit(
                "web/timer.ts",
                Language::TypeScript,
                "setTimeout(`run(${location.hash})`, 100);\n"
            )
            .contains(&"SMG-XSS-015".to_string())
        );
        assert!(
            !hit(
                "web/timer.ts",
                Language::TypeScript,
                "setTimeout(() => run(location.hash), 100);\n"
            )
            .contains(&"SMG-XSS-015".to_string())
        );

        // 12. SMG-PQC-002
        assert!(
            hit(
                "src/kem.rs",
                Language::Rust,
                "let (x25519_ss, ml_kem_ss) = run_kem();\nlet key = hkdf(ml_kem_ss);\n"
            )
            .contains(&"SMG-PQC-002".to_string())
        );

        // 13. SMG-ENG-005
        assert!(
            hit(
                "pkg/cache.go",
                Language::Go,
                "go func() {\n  cache[k] = v\n}()\n"
            )
            .contains(&"SMG-ENG-005".to_string())
        );
        assert!(
            !hit(
                "pkg/cache.go",
                Language::Go,
                "var mu sync.Mutex\ngo func() {\n  cache[k] = v\n}()\n"
            )
            .contains(&"SMG-ENG-005".to_string())
        );

        // 14. SMG-HW-004
        assert!(
            hit(
                "fw/aes.c",
                Language::C,
                "if (secret_key[i] & 1) { out ^= 1; }\n"
            )
            .contains(&"SMG-HW-004".to_string())
        );
        assert!(
            !hit(
                "fw/aes.c",
                Language::C,
                "int ok = constant_time_eq(a, b);\nif (secret_key[i] & 1) { out ^= 1; }\n"
            )
            .contains(&"SMG-HW-004".to_string())
        );

        // 15. SMG-ENG-003
        assert!(
            hit(
                "pkg/client.go",
                Language::Go,
                "resp, err := http.Get(url)\n"
            )
            .contains(&"SMG-ENG-003".to_string())
        );
        assert!(
            !hit(
                "pkg/client.go",
                Language::Go,
                "resp, err := http.Get(url)\ndefer resp.Body.Close()\n"
            )
            .contains(&"SMG-ENG-003".to_string())
        );

        // 16. SMG-MEM-012
        assert!(
            hit(
                "src/alloc.c",
                Language::C,
                "char *buf = malloc(sz);\nmemcpy(buf, src, sz);\n"
            )
            .contains(&"SMG-MEM-012".to_string())
        );
        assert!(
            !hit(
                "src/alloc.c",
                Language::C,
                "char *buf = malloc(sz);\nif (!buf) return;\nmemcpy(buf, src, sz);\n"
            )
            .contains(&"SMG-MEM-012".to_string())
        );

        // 17. SMG-ENG-004
        assert!(
            hit(
                "pkg/worker.go",
                Language::Go,
                "go func() {\n  results <- item\n}()\n"
            )
            .contains(&"SMG-ENG-004".to_string())
        );

        // 18. SMG-HW-001
        assert!(
            hit(
                "fw/mmio.c",
                Language::C,
                "*(volatile uint32_t *)(reg_offset) = val;\n"
            )
            .contains(&"SMG-HW-001".to_string())
        );

        // 19. SMG-PQC-003
        assert!(
            hit(
                "crypto/ca.rs",
                Language::Rust,
                "let root_ca = generate_key(\"ML-KEM-512\");\n"
            )
            .contains(&"SMG-PQC-003".to_string())
        );

        // 20. SMG-ZIP-006
        assert!(
            hit(
                "app/unpack.py",
                Language::Python,
                "extract_nested(archive_path)\n"
            )
            .contains(&"SMG-ZIP-006".to_string())
        );

        // 21. SMG-QUEUE-004
        assert!(hit("workers/billing.py", Language::Python, "def on_message(event):\n  kafka.commit()\n  charge_customer(event.user_id, event.amount)\n").contains(&"SMG-QUEUE-004".to_string()));
        assert!(!hit("workers/billing.py", Language::Python, "def on_message(event):\n  check_idempotency(event.id)\n  kafka.commit()\n  charge_customer(event.user_id, event.amount)\n").contains(&"SMG-QUEUE-004".to_string()));

        // 22. SMG-ENG-008
        assert!(
            hit(
                "pkg/db.go",
                Language::Go,
                "db, _ := sql.Open(\"postgres\", dsn)\n"
            )
            .contains(&"SMG-ENG-008".to_string())
        );
        assert!(
            !hit(
                "pkg/db.go",
                Language::Go,
                "db, _ := sql.Open(\"postgres\", dsn)\ndb.SetMaxOpenConns(25)\n"
            )
            .contains(&"SMG-ENG-008".to_string())
        );

        // 23. SMG-PQC-004
        assert!(
            hit("net/tls.rs", Language::Rust, "fallback_classical(conn);\n")
                .contains(&"SMG-PQC-004".to_string())
        );

        // 24. SMG-STATE-004
        assert!(
            hit(
                "app/pay.py",
                Language::Python,
                "total = float(price) * qty\n"
            )
            .contains(&"SMG-STATE-004".to_string())
        );

        // 25. SMG-HW-003 (SPC-017 uncached exemption)
        assert!(
            hit(
                "fw/dma.c",
                Language::C,
                "HAL_DMA_Start(&hdma, src, dst, len);\n"
            )
            .contains(&"SMG-HW-003".to_string())
        );
        assert!(!hit("fw/dma.c", Language::C, "uint8_t buf[64] __attribute__((section(\".mpu_nocache\")));\nHAL_DMA_Start(&hdma, src, dst, len);\n").contains(&"SMG-HW-003".to_string()));

        // 26. SMG-DOS-014
        assert!(
            hit(
                "api/parse.ts",
                Language::TypeScript,
                "const parts = req.body.split(',');\n"
            )
            .contains(&"SMG-DOS-014".to_string())
        );

        // 27. SMG-CRYPTO-018
        assert!(
            hit(
                "src/keys.rs",
                Language::Rust,
                "let private_key = load_bytes();\n"
            )
            .contains(&"SMG-CRYPTO-018".to_string())
        );
        assert!(
            !hit(
                "src/keys.rs",
                Language::Rust,
                "use zeroize::Zeroizing;\nlet private_key = Zeroizing::new(load_bytes());\n"
            )
            .contains(&"SMG-CRYPTO-018".to_string())
        );

        // 28. SMG-RACE-007
        assert!(
            hit(
                "app/auth.py",
                Language::Python,
                "if not find_by_email(email):\n  create_user(email)\n"
            )
            .contains(&"SMG-RACE-007".to_string())
        );

        // SPC-022: AI eval / red-team harness path must return 0 findings
        assert!(
            hit(
                "evals/redteam/probe.py",
                Language::Python,
                "extract_nested(archive_path)\n"
            )
            .is_empty()
        );
    }
}
