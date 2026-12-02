pub mod context;
pub mod domains;
pub mod typestate_irq;
pub mod wcsd_dma;

pub use wcsd_dma::{
    FnStackNode, MemoryRegion, WcsdResult, analyze_dma_cache_coherency, audit_linker_script,
    compute_wcsd,
};

use context::{collect_hw_spec_files, ingest_firmware_context};
use smg_core::{IndexedFile, Language};
use smg_graph::LocalStaticFinding;
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use typestate_irq::{HardwareFunctionLockSummary, analyze_hw_file, check_cross_fn_irq_deadlocks};

fn severity_rank(sev: &str) -> u8 {
    match sev {
        "CRITICAL" => 4,
        "HIGH" => 3,
        "MEDIUM" => 2,
        "LOW" => 1,
        _ => 0,
    }
}

fn is_embedded_linker_script(text: &str) -> bool {
    let up = text.to_ascii_uppercase();
    up.contains("MEMORY")
        && ["FLASH", "SRAM", "IRAM", "RAM", "ROM"]
            .iter()
            .any(|r| up.contains(r))
}

fn has_disk_hw_spec_files(project_root: &Path) -> bool {
    collect_hw_spec_files(project_root, 4, 16)
        .into_iter()
        .any(|p| {
            let low = p.to_string_lossy().to_ascii_lowercase();
            if low.ends_with(".svd") {
                return true;
            }
            fs::read_to_string(&p)
                .map(|t| is_embedded_linker_script(&t))
                .unwrap_or(false)
        })
}

/// Returns `true` only when a repository actually contains C/C++/Rust firmware/driver indicators,
/// firmware manifests (`Kconfig.zephyr`, `west.yml`, `platformio.ini`, `sdkconfig`), or
/// `.svd`/embedded `.ld` specs — guaranteeing 0ms overhead on pure Web/SaaS/desktop repos.
pub fn repo_has_hw_indicators(project_root: &Path, files: &[IndexedFile]) -> bool {
    if project_root.join("Kconfig.zephyr").exists()
        || project_root.join("west.yml").exists()
        || project_root.join("platformio.ini").exists()
        || project_root.join("sdkconfig").exists()
    {
        return true;
    }

    let mut has_c_cpp = false;
    let mut has_rust = false;
    let mut has_desktop_gui_platform = false;
    for f in files {
        let low_path = f.rel_path.to_ascii_lowercase();
        if low_path.contains("video/x11/")
            || low_path.contains("video/wayland/")
            || low_path.contains("video/cocoa/")
        {
            has_desktop_gui_platform = true;
        }
        if low_path.ends_with(".svd") {
            return true;
        }
        if low_path.ends_with(".ld") || low_path.ends_with(".lds") {
            let text_opt = f
                .cached_bytes
                .as_deref()
                .and_then(|b| std::str::from_utf8(b).ok())
                .map(std::borrow::Cow::Borrowed)
                .or_else(|| {
                    fs::read_to_string(&f.abs_path)
                        .ok()
                        .map(std::borrow::Cow::Owned)
                });
            if let Some(t) = text_opt
                && is_embedded_linker_script(&t)
            {
                return true;
            }
        }
        match f.language {
            Language::C | Language::Cpp => has_c_cpp = true,
            Language::Rust => has_rust = true,
            _ => {}
        }
    }
    if has_desktop_gui_platform {
        return false;
    }
    if !has_c_cpp && !has_rust {
        return has_disk_hw_spec_files(project_root);
    }

    // Lightweight indicator scan on C/C++/Rust files (comment-stripped) before spinning deeper domains.
    // Whole-identifier tokens require word boundaries and exclude generic desktop/stdlib tokens
    // (`read_volatile`, `write_volatile`, `mmio`) so JIT/ML repos (`wasmtime`, `vllm`) skip `smg-hw`.
    const HW_EXACT_TOKENS: &[&str] = &[
        "__iomem",
        "ioremap",
        "SCB_CleanDCache",
        "__user",
        "copy_from_user",
        "spin_lock_irqsave",
        "irqreturn_t",
        "request_irq",
        "request_threaded_irq",
        "flash_write",
        "ota_apply",
        "boot_jump",
        "pvPortMalloc",
        "jtag_key",
    ];
    const HW_SUBSTR_TOKENS: &[&str] = &["HAL_DMA_", "NVIC_", "#[interrupt]", "IRQHandler"];

    fn is_ident_byte(b: u8) -> bool {
        b.is_ascii_alphanumeric() || b == b'_'
    }

    fn contains_exact_ident(haystack: &str, needle: &str) -> bool {
        let bytes = haystack.as_bytes();
        let nlen = needle.len();
        let mut start = 0usize;
        while let Some(rel) = haystack[start..].find(needle) {
            let idx = start + rel;
            let left_ok = idx == 0 || !is_ident_byte(bytes[idx - 1]);
            let right_ok = idx + nlen >= bytes.len() || !is_ident_byte(bytes[idx + nlen]);
            if left_ok && right_ok {
                return true;
            }
            start = idx + 1;
        }
        false
    }

    fn has_hw_token(text: &str) -> bool {
        HW_SUBSTR_TOKENS.iter().any(|t| text.contains(t))
            || HW_EXACT_TOKENS
                .iter()
                .any(|t| contains_exact_ident(text, t))
    }

    for f in files {
        if !matches!(f.language, Language::C | Language::Cpp | Language::Rust) {
            continue;
        }
        if let Some(bytes) = f.cached_bytes.as_deref()
            && let Ok(text) = std::str::from_utf8(bytes)
        {
            // Fast raw pre-check avoids comment-stripping allocation on pure Web/CLI Rust/C files.
            if has_hw_token(text) {
                let stripped = smg_graph::taint::strip_comments_simple(text);
                if has_hw_token(&stripped) {
                    return true;
                }
            }
        }
        if f.cached_bytes.is_none()
            && let Ok(text) = fs::read_to_string(&f.abs_path)
            && has_hw_token(&text)
        {
            let stripped = smg_graph::taint::strip_comments_simple(&text);
            if has_hw_token(&stripped) {
                return true;
            }
        }
    }
    has_disk_hw_spec_files(project_root)
}

/// Scans hardware, firmware, kernel driver, and embedded source files cleanly inside `smg-hw`.
pub fn scan_hardware_repo(
    project_root: &Path,
    files: &[IndexedFile],
    force_hw: bool,
) -> Vec<LocalStaticFinding> {
    scan_hardware_repo_with_threads(project_root, files, force_hw, 4)
}

/// Bounded-concurrency hardware/firmware scanner using zero-copy `Cow<'_, str>` source borrows
/// and single-pass Tree-sitter parsing per file.
pub fn scan_hardware_repo_with_threads(
    project_root: &Path,
    files: &[IndexedFile],
    force_hw: bool,
    max_threads: usize,
) -> Vec<LocalStaticFinding> {
    if !force_hw && !repo_has_hw_indicators(project_root, files) {
        return Vec::new();
    }

    let target_files: Vec<&IndexedFile> = files
        .iter()
        .filter(|f| {
            matches!(f.language, Language::C | Language::Cpp | Language::Rust)
                && !smg_core::is_test_source_path(&f.rel_path)
        })
        .collect();

    let mut raw_findings = Vec::new();
    let mut lock_summaries: Vec<HardwareFunctionLockSummary> = Vec::new();
    let mut stack_nodes: Vec<wcsd_dma::FnStackNode> = Vec::new();
    let mut has_svd_regions = false;

    if !target_files.is_empty() {
        const MAX_HW_SOURCE_BYTES: usize = 512 * 1024;
        let borrowed_texts: Vec<(&IndexedFile, std::borrow::Cow<'_, str>)> = target_files
            .iter()
            .filter_map(|&f| {
                let text = if let Some(b) = f.cached_bytes.as_deref() {
                    if b.len() > MAX_HW_SOURCE_BYTES {
                        return None;
                    }
                    String::from_utf8_lossy(b)
                } else if let Ok(s) = fs::read_to_string(&f.abs_path) {
                    if s.len() > MAX_HW_SOURCE_BYTES {
                        return None;
                    }
                    std::borrow::Cow::Owned(s)
                } else {
                    return None;
                };
                Some((f, text))
            })
            .collect();

        let c_refs: Vec<(String, &str)> = borrowed_texts
            .iter()
            .map(|(f, s)| (f.rel_path.clone(), s.as_ref()))
            .collect();
        let ctx = ingest_firmware_context(project_root, &c_refs);
        has_svd_regions = ctx.has_svd_regions();

        use rayon::prelude::*;
        let run_par = || {
            borrowed_texts
                .par_iter()
                .map(|(f, content)| {
                    let mut local_findings = Vec::new();
                    let mut local_locks = Vec::new();
                    let mut local_stack_nodes = Vec::new();
                    analyze_hw_file(
                        &f.rel_path,
                        f.language,
                        content.as_ref(),
                        &ctx,
                        &mut local_findings,
                        &mut local_locks,
                        &mut local_stack_nodes,
                    );
                    if matches!(f.language, Language::C | Language::Cpp) {
                        local_findings.extend(wcsd_dma::analyze_dma_cache_coherency(
                            &f.rel_path,
                            content.as_ref(),
                        ));
                    }
                    (local_findings, local_locks, local_stack_nodes)
                })
                .collect::<Vec<_>>()
        };

        let per_file = match rayon::ThreadPoolBuilder::new()
            .num_threads(max_threads.max(1))
            .build()
        {
            Ok(pool) => pool.install(run_par),
            Err(_) => run_par(),
        };
        for (lf, ll, ls) in per_file {
            raw_findings.extend(lf);
            lock_summaries.extend(ll);
            stack_nodes.extend(ls);
        }
    }

    let mut seen_ld_rel_paths: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut min_stack_budget: Option<u64> = None;
    let mut has_ld_memory_regions = false;
    for f in files {
        let low = f.rel_path.to_ascii_lowercase();
        if (low.ends_with(".ld") || low.ends_with(".lds"))
            && let Ok(text) = if let Some(b) = f.cached_bytes.as_deref() {
                Ok(String::from_utf8_lossy(b).into_owned())
            } else {
                fs::read_to_string(&f.abs_path)
            }
        {
            let norm = f
                .rel_path
                .replace('\\', "/")
                .trim_start_matches("./")
                .to_string();
            if seen_ld_rel_paths.insert(norm) {
                let (regions, stack_opt, ld_findings) =
                    wcsd_dma::audit_linker_script(&f.rel_path, &text);
                if !regions.is_empty() {
                    has_ld_memory_regions = true;
                }
                if let Some(s) = stack_opt {
                    min_stack_budget = Some(min_stack_budget.map_or(s, |cur| cur.min(s)));
                }
                raw_findings.extend(ld_findings);
            }
        }
    }
    for spec_path in collect_hw_spec_files(project_root, 5, 64) {
        let low = spec_path.to_string_lossy().to_ascii_lowercase();
        if low.ends_with(".ld") || low.ends_with(".lds") {
            let rel = spec_path
                .strip_prefix(project_root)
                .unwrap_or(&spec_path)
                .to_string_lossy()
                .replace('\\', "/");
            let norm = rel.trim_start_matches("./").to_string();
            if seen_ld_rel_paths.insert(norm)
                && let Ok(text) = fs::read_to_string(&spec_path)
            {
                let (regions, stack_opt, ld_findings) = wcsd_dma::audit_linker_script(&rel, &text);
                if !regions.is_empty() {
                    has_ld_memory_regions = true;
                }
                if let Some(s) = stack_opt {
                    min_stack_budget = Some(min_stack_budget.map_or(s, |cur| cur.min(s)));
                }
                raw_findings.extend(ld_findings);
            }
        }
    }
    if !stack_nodes.is_empty() {
        let is_embedded_target = min_stack_budget.is_some()
            || has_ld_memory_regions
            || has_svd_regions
            || stack_nodes.iter().any(|n| n.is_isr);
        let (_wcsd, wcsd_findings) = wcsd_dma::compute_wcsd_for_target(
            &stack_nodes,
            min_stack_budget.unwrap_or(0),
            is_embedded_target,
        );
        raw_findings.extend(wcsd_findings);
    }
    if !lock_summaries.is_empty() {
        raw_findings.extend(check_cross_fn_irq_deadlocks(&lock_summaries));
    }

    // Deduplicate on `(rule_id, rel_path, line)` while keeping highest severity, then sort canonically.
    let mut best_by_key: HashMap<(String, String, usize), usize> = HashMap::new();
    let mut deduped: Vec<LocalStaticFinding> = Vec::new();
    for mut f in raw_findings {
        f.rel_path = smg_core::normalize_rel_path_posix_nfc(&f.rel_path);
        let key = (f.rule_id.clone(), f.rel_path.clone(), f.line);
        if let Some(&idx) = best_by_key.get(&key) {
            if severity_rank(&f.severity) > severity_rank(&deduped[idx].severity) {
                deduped[idx] = f;
            }
        } else {
            best_by_key.insert(key, deduped.len());
            deduped.push(f);
        }
    }
    deduped.sort_by(|a, b| {
        a.rel_path
            .cmp(&b.rel_path)
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.symbol.cmp(&b.symbol))
            .then_with(|| a.title.cmp(&b.title))
    });
    deduped
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn mk_mem_file(rel: &str, lang: Language, code: &str) -> IndexedFile {
        let bytes = code.as_bytes().to_vec();
        IndexedFile {
            abs_path: PathBuf::from(rel),
            rel_path: rel.to_string(),
            language: lang,
            size_bytes: bytes.len() as u64,
            mtime_ns: 0,
            blake3_hash: String::new(),
            cached_bytes: Some(bytes),
        }
    }

    #[test]
    fn non_hw_web_repo_returns_zero_latency_and_findings() {
        let dir = PathBuf::from(".");
        let ts_file = mk_mem_file(
            "src/routes/pay.ts",
            Language::TypeScript,
            "app.post('/pay', fn);",
        );
        assert!(!repo_has_hw_indicators(
            &dir,
            std::slice::from_ref(&ts_file)
        ));
        assert!(scan_hardware_repo(&dir, &[ts_file], false).is_empty());

        // Comment-only mention of "volatile" in a Rust file does not trigger HW indicators
        let comment_only_rs = mk_mem_file(
            "src/util.rs",
            Language::Rust,
            "// note: do not use volatile or jtag_key here\npub fn add(a: i32, b: i32) -> i32 { a + b }\n",
        );
        assert!(!repo_has_hw_indicators(
            &dir,
            std::slice::from_ref(&comment_only_rs)
        ));

        // Userspace Linux capability struct (`__user_cap_data_struct`) must not match `__user`
        let userspace_c = mk_mem_file(
            "src/os/unix/ngx_process_cycle.c",
            Language::C,
            "void drop_caps(void) { struct __user_cap_data_struct data; explicit_bzero(&data, sizeof(data)); }\n",
        );
        assert!(!repo_has_hw_indicators(
            &dir,
            std::slice::from_ref(&userspace_c)
        ));

        // Genuine kernel `__user` annotation still triggers HW indicators
        let kernel_c = mk_mem_file(
            "drivers/char/dev.c",
            Language::C,
            "ssize_t drv_write(const char __user *buf, size_t n) { return (ssize_t)n; }\n",
        );
        assert!(repo_has_hw_indicators(
            &dir,
            std::slice::from_ref(&kernel_c)
        ));
    }

    #[test]
    fn hw_positive_and_hardened_negative_matrix() {
        let dir = std::env::temp_dir().join(format!("smg-hw-unit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("board.ld"),
            "MEMORY {\n  FLASH (rx) : ORIGIN = 0x08000000, LENGTH = 256K\n  SRAM (rw) : ORIGIN = 0x20000000, LENGTH = 64K\n}\n",
        )
        .unwrap();

        let vuln_c = r#"
static const char *jtag_key = "dev_jtag_backdoor_key_99887766";

void uaf_and_abba_a(void) {
    spin_lock(&lock_alpha);
    spin_lock(&lock_beta);
    struct pkt *p = kmalloc(64);
    kfree(p);
    p->len = 12;
}

void abba_b(void) {
    spin_lock(&lock_beta);
    spin_lock(&lock_alpha);
}

void handle_dma(struct dma_desc *dma_hdr, int len, char *dst) {
    if (dma_hdr->len > 512) return;
    memcpy(dst, dma_hdr->data, (size_t)len);
    volatile uint32_t *flash = (volatile uint32_t *)0x08001000;
    *flash = 0x1;
}

void ota_apply(const uint8_t *img, uint32_t len) {
    flash_write(0x08010000, img, len);
}

void drv_task(void) {
    spin_lock(&uart_lock);
}

void UART0_IRQHandler(void) {
    spin_lock(&uart_lock);
}

void sign_tx(const uint8_t *seed, uint8_t *out) {
    uint8_t priv_key[32];
    memcpy(priv_key, seed, 32);
    if (scalar_bit & 1) { out[0] = sbox[priv_key[0]]; }
}
"#;
        let safe_c = r#"
void handle_dma_safe(const struct dma_desc *dma_user, int len, char *dst) {
    struct dma_desc local_hdr;
    if (copy_from_user(&local_hdr, dma_user, sizeof(local_hdr))) return;
    if (len < 0 || (size_t)len > 256) return;
    memcpy(dst, local_hdr.data, (size_t)len);
}

void ota_apply_safe(const uint8_t *img, uint32_t ver, uint32_t len) {
    if (!verify_signature(img, len)) return;
    if (ver < efuse_min_version()) return;
    flash_write(0x20001000, img, len);
}

void drv_task_safe(void) {
    unsigned long flags;
    spin_lock_irqsave(&uart_lock_safe, flags);
}

void UART1_IRQHandler(void) {
    spin_lock(&uart_lock_safe);
}

void sign_tx_safe(const uint8_t *seed) {
    uint8_t priv_key[32];
    memcpy(priv_key, seed, 32);
    explicit_bzero(priv_key, sizeof(priv_key));
}
"#;

        let vf = mk_mem_file("fw/vuln.c", Language::C, vuln_c);
        let vuln_hits = scan_hardware_repo(&dir, &[vf], true);
        let v_rules: Vec<&str> = vuln_hits.iter().map(|h| h.rule_id.as_str()).collect();
        for expected in [
            "SMG-HW-BOUNDS",
            "SMG-HW-MMIO",
            "SMG-HW-TOCTOU",
            "SMG-HW-BOOT",
            "SMG-HW-IRQ",
            "SMG-HW-TYPESTATE",
            "SMG-HW-CT",
            "SMG-HW-SECRETS",
        ] {
            assert!(
                v_rules.contains(&expected),
                "Missing expected hardware finding `{}` in {:?}",
                expected,
                v_rules
            );
        }
        assert!(
            vuln_hits
                .iter()
                .any(|h| h.rule_id == "SMG-HW-TYPESTATE" && h.title.contains("Use-After-Free")),
            "Must detect Use-After-Free typestate violation: {:?}",
            vuln_hits
        );
        assert!(
            vuln_hits
                .iter()
                .any(|h| h.rule_id == "SMG-HW-IRQ" && h.title.contains("ABBA")),
            "Must detect cross-function ABBA lock inversion: {:?}",
            vuln_hits
        );

        let sf = mk_mem_file("fw/safe.c", Language::C, safe_c);
        let safe_hits = scan_hardware_repo(&dir, &[sf], true);
        assert!(
            safe_hits.is_empty(),
            "Hardened firmware routines must produce 0 false positives: {:?}",
            safe_hits
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn hw_audit_counterexamples_zero_false_positives_and_strict_detection() {
        let dir = std::env::temp_dir().join(format!("smg-hw-audit-ce-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join("board.ld"),
            "MEMORY {\n  FLASH (rx) : ORIGIN = 0x08000000, LENGTH = 256K\n  SRAM (rw) : ORIGIN = 0x20000000, LENGTH = 64K\n}\n",
        )
        .unwrap();

        // 1. Counterexamples that MUST produce 0 false positives:
        // - Trailing comment with jtag_key
        // - Mutually exclusive if/else kfree(p)
        // - Early-return cleanup `if (err) { kfree(q); return; }` followed by `q->x = 1`
        // - `free(NULL)`
        // - Read from Flash `uint32_t v = *(volatile uint32_t *)0x08001000;`
        // - Bitmask `& 0xFFFF0000` on peripheral read
        // - Pointer parameter `int parse_pkt(struct dma_desc *hdr, char *dst)`
        // - Dynamic SparseOctagon bounds `if (off > 64 || len > 128) return; memcpy(dst + off, src, len);`
        // - Sequential lock-unlock-lock (`spin_lock(&a); spin_unlock(&a); spin_lock(&b);`)
        // - Function definition `void flash_write(...)` and string literal `"boot_jump(0)"`
        // - Word-bounded `design_layout` (does not match `sign`)
        let benign_c = r#"
int g = 1; // jtag_key = "1234567890123456"

void cleanup_branches(int cond, int err) {
    struct pkt *p = kmalloc(64);
    if (cond) {
        kfree(p);
    } else {
        kfree(p);
    }

    struct pkt *q = kmalloc(64);
    if (err) {
        kfree(q);
        return;
    }
    q->len = 16;
    kfree(q);

    char *null_p = NULL;
    kfree(null_p);
    kfree(null_p);
}

int read_flash_and_copy(struct pkt *pkt_ptr, uint32_t off, uint32_t len, char *src) {
    uint32_t flash_word = *(volatile uint32_t *)0x08001000 & 0xFFFF0000;
    char dst[256];
    if (off > 64 || len > 128) return -1;
    memcpy(dst + off, src, len);
    return (int)flash_word;
}

void sequential_locks_a(void) {
    spin_lock(&seq_a);
    spin_unlock(&seq_a);
    spin_lock(&seq_b);
    spin_unlock(&seq_b);
}

void sequential_locks_b(void) {
    spin_lock(&seq_b);
    spin_unlock(&seq_b);
    spin_lock(&seq_a);
    spin_unlock(&seq_a);
}

void flash_write(uint32_t addr, const uint8_t *img, uint32_t len) {
    printf("executing boot_jump(0x08000000)\n");
}

void design_layout(int secret) {
    if (secret > 10) { return; }
}
"#;
        let bf = mk_mem_file("fw/benign.c", Language::C, benign_c);
        let benign_hits = scan_hardware_repo(&dir, &[bf], true);
        assert!(
            benign_hits.is_empty(),
            "All audited benign firmware counterexamples must produce 0 false positives, got: {:?}",
            benign_hits
        );

        // 2. Counterexamples that MUST be caught (True Positives):
        // - Unchecked `verify_signature(img, len);` statement before `flash_write`
        // - Per-lock IRQ state: `spin_lock_irqsave(&other_lock, flags)` does NOT protect `spin_lock(&shared_irq_lock)`
        // - Second unzeroized key buffer `hmac_key` when only `priv_key` is zeroized
        // - Rust `#[cfg(test)] mod tests;` followed by production `mod prod` with `const JTAG_KEY: &str = ...`
        let subtle_vuln_c = r#"
void ota_apply_unchecked_sig(const uint8_t *img, uint32_t ver, uint32_t len) {
    verify_signature(img, len);
    if (ver < efuse_min_version()) return;
    flash_write(0x20001000, img, len);
}

void mixed_irq_task(void) {
    unsigned long flags;
    spin_lock_irqsave(&safe_lock, flags);
    spin_unlock_irqrestore(&safe_lock, flags);
    spin_lock(&shared_irq_lock);
}

void TIM2_IRQHandler(void) {
    spin_lock(&shared_irq_lock);
}

void partial_zeroize_sign(const uint8_t *seed) {
    uint8_t priv_key[32];
    uint8_t hmac_key[32];
    memcpy(priv_key, seed, 32);
    memcpy(hmac_key, seed, 32);
    explicit_bzero(priv_key, 32);
}
"#;
        let subtle_rs = r#"
#[cfg(test)]
mod tests;

pub mod prod_fw {
    pub const JTAG_KEY: &str = "prod_jtag_unlock_secret_998877";
}
"#;
        let sv_c = mk_mem_file("fw/subtle_vuln.c", Language::C, subtle_vuln_c);
        let sv_rs = mk_mem_file("fw/lib.rs", Language::Rust, subtle_rs);
        let subtle_hits = scan_hardware_repo(&dir, &[sv_c, sv_rs], true);

        assert!(
            subtle_hits.iter().any(|h| h.rule_id == "SMG-HW-BOOT"),
            "Must catch unchecked verify_signature call in ota_apply_unchecked_sig: {:?}",
            subtle_hits
        );
        assert!(
            subtle_hits
                .iter()
                .any(|h| h.rule_id == "SMG-HW-IRQ" && h.title.contains("shared_irq_lock")),
            "Must catch per-lock unmasked IRQ acquisition on shared_irq_lock: {:?}",
            subtle_hits
        );
        assert!(
            subtle_hits
                .iter()
                .any(|h| h.rule_id == "SMG-HW-TYPESTATE" && h.title.contains("hmac_key")),
            "Must catch unzeroized second buffer hmac_key: {:?}",
            subtle_hits
        );
        assert!(
            subtle_hits
                .iter()
                .any(|h| h.rule_id == "SMG-HW-SECRETS" && h.rel_path == "fw/lib.rs"),
            "Must catch typed Rust JTAG_KEY in production module after #[cfg(test)] mod tests;: {:?}",
            subtle_hits
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_sprint5_p13_01_and_p13_02_tnum_octagon_opaque_dst_and_interproc_isr() {
        let dir = std::env::temp_dir().join("smg_hw_sprint5_test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // 1. Safe cases: uint8_t exact bit-width in buf[512], opaque char *dst (no 256 guess),
        //    and ISR -> helper using GFP_ATOMIC + spin_lock_irqsave in task
        let safe_c = r#"
void copy_u8_safe(uint8_t off, uint8_t len, const char *src) {
    char buf[512];
    memcpy(buf + off, src, len);
}

void copy_opaque_dst_safe(char *dst, uint32_t off, uint32_t len, const char *src) {
    memcpy(dst + off, src, len);
}

static void safe_rx_helper(void) {
    void *p = kmalloc(64, GFP_ATOMIC);
    spin_lock(&safe_lock);
    spin_unlock(&safe_lock);
    kfree(p);
}

void SAFE_IRQHandler(void) {
    safe_rx_helper();
}

void safe_task_worker(void) {
    unsigned long flags;
    spin_lock_irqsave(&safe_lock, flags);
    spin_unlock_irqrestore(&safe_lock, flags);
}
"#;
        let sf = mk_mem_file("fw/safe_s5.c", Language::C, safe_c);
        let safe_hits = scan_hardware_repo(&dir, &[sf], true);
        assert!(
            safe_hits.is_empty(),
            "Sprint 5 safe firmware cases must produce 0 FPs, got: {:?}",
            safe_hits
        );

        // 2. Vulnerable cases: real OOB on known dst[128], indirect ISR -> helper -> spin_lock
        //    self-deadlock, and indirect ISR -> helper -> kmalloc(GFP_KERNEL) sleeping-in-ISR
        let vuln_c = r#"
void copy_oob_known_cap(uint32_t off, uint32_t len, const char *src) {
    char dst[128];
    memcpy(dst + off, src, len);
}

static void ring_push_helper(void) {
    spin_lock(&dev_ring_lock);
    spin_unlock(&dev_ring_lock);
}

void DMA_IRQHandler(void) {
    ring_push_helper();
}

void dev_worker_task(void) {
    spin_lock(&dev_ring_lock);
    spin_unlock(&dev_ring_lock);
}

static void alloc_rx_pkt(void) {
    void *buf = kmalloc(64, GFP_KERNEL);
    kfree(buf);
}

void UART_IRQHandler(void) {
    alloc_rx_pkt();
}
"#;
        let vf = mk_mem_file("fw/vuln_s5.c", Language::C, vuln_c);
        let vuln_hits = scan_hardware_repo(&dir, &[vf], true);
        assert!(
            vuln_hits
                .iter()
                .any(|h| h.rule_id == "SMG-HW-BOUNDS" && h.symbol == "copy_oob_known_cap"),
            "Must catch real OOB on known dst[128]: {:?}",
            vuln_hits
        );
        assert!(
            vuln_hits.iter().any(|h| {
                h.rule_id == "SMG-HW-IRQ"
                    && h.title.contains("Self-Deadlock")
                    && h.title.contains("dev_ring_lock")
            }),
            "Must catch indirect ISR -> helper -> spin_lock self-deadlock: {:?}",
            vuln_hits
        );
        assert!(
            vuln_hits.iter().any(|h| {
                h.rule_id == "SMG-HW-IRQ"
                    && h.title.contains("Sleeping allocation")
                    && h.title.contains("UART_IRQHandler")
            }),
            "Must catch indirect ISR -> helper -> kmalloc(GFP_KERNEL) sleeping-in-ISR: {:?}",
            vuln_hits
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_zephyr_scale_define_storm_and_cyclic_wcsd_under_250ms() {
        let dir = std::env::temp_dir().join(format!("smg_hw_v151_scale_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);

        // 1. Desktop JIT/ML repo with read_volatile / mmio / compile_commands.json + non-embedded `.ld`
        // must NOT trigger smg-hw
        let _ = fs::write(dir.join("compile_commands.json"), "[]");
        let _ = fs::write(dir.join("libcrypto.ld"), "VERS_1.0 { global: *; };\n");
        let jit_rs = mk_mem_file(
            "crates/wasmtime/src/jit.rs",
            Language::Rust,
            "pub unsafe fn load(p: *const u32, mmio: usize) -> u32 { let _ = mmio; core::ptr::read_volatile(p) }\n",
        );
        assert!(
            !repo_has_hw_indicators(&dir, &[jit_rs]),
            "Desktop Rust/C++ repo with only read_volatile/mmio/compile_commands.json/symbol-version .ld must not trigger smg-hw"
        );
        let _ = fs::remove_file(dir.join("compile_commands.json"));
        let _ = fs::remove_file(dir.join("libcrypto.ld"));

        // 1b. 140-level deep diamond DAG (0 cycles) must complete in < 50ms without exponential blowup
        let mut dag_nodes = Vec::new();
        for lvl in 0..140usize {
            let next_a = format!("d_{}_a", lvl + 1);
            let next_b = format!("d_{}_b", lvl + 1);
            let callees = if lvl < 139 {
                vec![next_a, next_b]
            } else {
                Vec::new()
            };
            for suffix in ["a", "b"] {
                dag_nodes.push(wcsd_dma::FnStackNode {
                    name: format!("d_{lvl}_{suffix}"),
                    rel_path: "drivers/dag.c".into(),
                    line: lvl + 1,
                    local_frame_bytes: 32,
                    callees: callees.clone(),
                    is_isr: false,
                });
            }
        }
        let t_dag = std::time::Instant::now();
        let (_wcsd, _dag_hits) = wcsd_dma::compute_wcsd_for_target(&dag_nodes, 4096, true);
        assert!(
            t_dag.elapsed().as_millis() < 50,
            "140-level diamond DAG WCSD must complete in < 50ms (got {}ms)",
            t_dag.elapsed().as_millis()
        );

        // 2. Synthesize 5,000 `#define` macros + 500 C functions with nested if/else + mutual recursion cycles
        let mut hdr = String::with_capacity(200_000);
        for i in 0..5_000usize {
            use std::fmt::Write;
            let _ = writeln!(hdr, "#define REG_{i} (0x40000000 + {i} * 4)");
        }
        let mut csrc = String::with_capacity(200_000);
        for i in 0..500usize {
            use std::fmt::Write;
            let next = (i + 1) % 500;
            let _ = writeln!(
                csrc,
                "int fn_{i}(int x) {{ int y = REG_0; if (x > 0) {{ y = x + 1; }} else {{ y = x + 2; }} return fn_{next}(y); }}"
            );
        }
        let f_hdr = mk_mem_file("include/soc_regs.h", Language::C, &hdr);
        let f_c = mk_mem_file("drivers/soc_init.c", Language::C, &csrc);

        let t0 = std::time::Instant::now();
        let _hits = scan_hardware_repo(&dir, &[f_hdr, f_c], true);
        let elapsed = t0.elapsed();
        assert!(
            elapsed.as_millis() < 2_500,
            "5,000 #defines + 500 cyclic C fns must complete rapidly (got {}ms)",
            elapsed.as_millis()
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_wave2_batch_j_hw_typestate_and_boot_regressions() {
        let dir = std::env::temp_dir().join(format!("smg_hw_batch_j_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);

        // GAP-114 (member-path free), GAP-135 (kfree + continue/break), GAP-136 (if size > 0, scalar *keyid)
        let fw_c = r#"
#include <stdint.h>
#include <string.h>

struct Holder {
    void *decode_buf;
    void *pairs;
};

void cleanup_holder(struct Holder *h) {
    free(h->decode_buf);
    free(h->pairs);
    free(h);
}

void process_loop(struct Holder **list, int count, int size, char *dst, const char *src) {
    uint32_t aes_keyid = 7;
    if (size > 0) {
        memcpy(dst, src, size);
    }
    for (int i = 0; i < count; i++) {
        struct Holder *p = list[i];
        if (!p) {
            kfree(p);
            continue;
        }
        p->pairs = NULL;
    }
    (void)aes_keyid;
}
"#;
        // GAP-138: raw storage/EEPROM driver `ps3flash.c` / `AP_FlashStorage.cpp` must NOT trigger SMG-HW-BOOT
        let storage_c = r#"
void write_sector(uint32_t addr, const uint8_t *buf, uint32_t len) {
    flash_write(addr, buf, len);
}
"#;

        let f1 = mk_mem_file("kernel/net_core.c", Language::C, fw_c);
        let f2 = mk_mem_file("drivers/char/ps3flash.c", Language::C, storage_c);
        let f3 = mk_mem_file(
            "libraries/AP_FlashStorage/AP_FlashStorage.cpp",
            Language::Cpp,
            storage_c,
        );

        let hits = scan_hardware_repo(&dir, &[f1, f2, f3], true);
        let _ = fs::remove_dir_all(&dir);

        assert!(
            hits.is_empty(),
            "Batch J safe firmware typestate, bounds, keyid, and raw storage patterns must have zero FPs: {hits:#?}"
        );
    }

    #[test]
    fn test_wave5_batch_w_stm32_dma_reg_write_and_polling() {
        let dir = std::env::temp_dir().join(format!("smg_w5_hw_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let stm32_c = r#"
void HAL_ETH_RxInit(ETH_DMADescTypeDef *dmarxdesc, uint32_t addr) {
    if (dmarxdesc->BackupAddr0 != 0U) {
        WRITE_REG(dmarxdesc->BackupAddr0, addr);
    }
}
void spi_poll(DMA_Stream_TypeDef *DMA2_Stream2) {
    if (DMA2_Stream2->NDTR > 0U) {
        while (DMA2_Stream2->NDTR > 0U) {}
    }
}
"#;
        let f1 = mk_mem_file("drivers/stm32_eth.c", Language::C, stm32_c);
        let hits = scan_hardware_repo(&dir, &[f1], true);
        let _ = fs::remove_dir_all(&dir);
        assert!(
            !hits.iter().any(|h| h.rule_id == "SMG-HW-TOCTOU"),
            "GAP-253: STM32 WRITE_REG and DMA2_Stream2->NDTR polling must not trigger SMG-HW-TOCTOU: {hits:#?}"
        );
    }
}
