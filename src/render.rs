#[allow(unused_imports)]
use crate::rules_catalog::{
    CompletionShell, RULE_CATALOG, find_rule_doc, render_shell_completions,
};
#[allow(unused_imports)]
use crate::*;
#[allow(unused_imports)]
use anyhow::{Context, Result};
#[allow(unused_imports)]
use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
#[allow(unused_imports)]
use smg_ai::{
    ApplyCheckParams, build_minimal_patch_prompt, export_regression_tests, generate_patch_plan,
    provider_from_config, run_cegis_patch_loop, synthesize_deterministic_codemod_diff,
    verify_patch_in_isolated_copy,
};
#[allow(unused_imports)]
use smg_core::{
    DeltaStats, ScanOptions, ShellMindGuardConfig, StateStore, scan_repository,
    scan_repository_with_options,
};
#[allow(unused_imports)]
use smg_graph::{
    Confidence, GraphAnalysisResult, GuardKind, LatticeFinding, analyze_codebase_cached,
    analyze_codebase_cached_changed_since, collect_deep_schema_findings, collect_git_changed_files,
    compute_rule_telemetry, deps::extract_resolved_dependencies, finding_matches_layer,
};
#[allow(unused_imports)]
use smg_report::{to_cyclonedx_vex_json, to_html_graph, to_sarif_json};
#[allow(unused_imports)]
use smg_sandbox::{
    SandboxProbeConfig, VerificationStatus, VerifiedFinding, detect_sandbox_backend,
    verify_deep_fuzz_blocking_with_config, verify_deep_fuzz_in_sandbox,
    verify_finding_blocking_with_config, verify_findings_batch_blocking_with_config,
    verify_findings_in_sandbox_with_config,
};
#[allow(unused_imports)]
use smg_tui::{TuiLaunchConfig, run_tui};
#[allow(unused_imports)]
use std::collections::{HashMap, HashSet};
#[allow(unused_imports)]
use std::fs;
#[allow(unused_imports)]
use std::io::{IsTerminal, Write};
#[allow(unused_imports)]
use std::net::SocketAddr;
#[allow(unused_imports)]
use std::path::{Path, PathBuf};
#[allow(unused_imports)]
use std::process::{Command, ExitCode};
#[allow(unused_imports)]
use std::sync::Arc;
#[allow(unused_imports)]
use std::sync::atomic::Ordering;
#[allow(unused_imports)]
use std::time::{Duration, Instant};

pub(crate) fn severity_rank(sev: &str) -> u8 {
    match sev.to_ascii_uppercase().as_str() {
        "CRITICAL" => 4,
        "HIGH" => 3,
        "MEDIUM" => 2,
        "LOW" => 1,
        _ => 0,
    }
}

pub(crate) fn verification_status_tag(st: &VerificationStatus) -> &'static str {
    match st {
        VerificationStatus::Proven => "PROVEN",
        VerificationStatus::Mitigated => "MITIGATED",
        VerificationStatus::SuspectUnverified => "SUSPECT",
        VerificationStatus::Unbootable => "UNBOOTABLE",
    }
}

pub(crate) fn should_fail_gate(
    findings: &[LatticeFinding],
    ci: bool,
    fail_on: Option<FailSeverity>,
) -> bool {
    if let Some(threshold) = fail_on {
        let min_rank = match threshold {
            FailSeverity::Critical => 4,
            FailSeverity::High => 3,
            FailSeverity::Medium => 2,
            FailSeverity::Low => 1,
        };
        return findings
            .iter()
            .any(|f| f.status != "MITIGATED" && severity_rank(&f.severity) >= min_rank);
    }
    if ci {
        return findings.iter().any(|f| {
            f.status == "PROVEN"
                || (f.status != "MITIGATED"
                    && f.confidence >= Confidence::Confirmed
                    && (f.severity == "CRITICAL" || f.severity == "HIGH"))
        });
    }
    false
}

fn escape_gha_property(val: &str) -> String {
    val.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
        .replace(':', "%3A")
        .replace(',', "%2C")
}

fn escape_gha_message(val: &str) -> String {
    val.replace('%', "%25")
        .replace('\r', "%0D")
        .replace('\n', "%0A")
}

/// Emits GitHub Actions `::error` workflow annotations for up to 25 high-signal
/// `Confirmed+` / `Proven` `HIGH` / `CRITICAL` findings with secret redaction & injection-safe escaping (`Q53`).
pub(crate) fn emit_github_actions_annotations(
    findings: &[LatticeFinding],
    verified: &[VerifiedFinding],
) {
    let ver_map: HashMap<&str, &VerifiedFinding> = verified
        .iter()
        .map(|v| (v.finding_id.as_str(), v))
        .collect();
    for f in findings
        .iter()
        .filter(|f| {
            f.status != "MITIGATED"
                && (f.status == "PROVEN" || f.confidence >= Confidence::Confirmed)
                && matches!(f.severity.as_str(), "CRITICAL" | "HIGH")
        })
        .take(25)
    {
        let file = escape_gha_property(&smg_core::normalize_rel_path_posix_nfc(&f.file));
        let line = f.line.max(1);
        let conf = if ver_map
            .get(f.id.as_str())
            .is_some_and(|v| matches!(v.status, VerificationStatus::Proven))
            || f.status == "PROVEN"
        {
            "PROVEN"
        } else {
            f.confidence.as_str()
        };
        let title = escape_gha_property(&format!("ShellMind Guard {} ({})", f.rule_id, conf));
        let msg = escape_gha_message(&smg_report::redact_secrets_in_text(&f.title));
        println!("::error file={file},line={line},title={title}::{msg}");
    }
}

pub(crate) struct RenderOptions<'a> {
    pub(crate) format: OutputFormat,
    pub(crate) sarif_payload: Option<&'a str>,
    pub(crate) patch: bool,
    pub(crate) color_mode: ColorMode,
    pub(crate) theme: Option<smg_core::ThemeName>,
    pub(crate) output: Option<&'a Path>,
}

pub(crate) fn read_source_snippet_lines(
    canon_root: Option<&Path>,
    rel_file: &str,
    line: usize,
    cache: &mut HashMap<String, Vec<String>>,
) -> Vec<(usize, String, bool)> {
    let Some(root) = canon_root else {
        return Vec::new();
    };
    if rel_file.is_empty() || line == 0 {
        return Vec::new();
    }
    if !cache.contains_key(rel_file) {
        let lines = fs::canonicalize(root.join(rel_file))
            .ok()
            .filter(|canon| canon.starts_with(root))
            .and_then(|canon| fs::read_to_string(canon).ok())
            .map(|raw| raw.lines().map(|s| s.to_string()).collect::<Vec<_>>())
            .unwrap_or_default();
        cache.insert(rel_file.to_string(), lines);
    }
    let Some(lines) = cache.get(rel_file) else {
        return Vec::new();
    };
    if line > lines.len() {
        return Vec::new();
    }
    let start = line.saturating_sub(1).max(1);
    let end = (line + 1).min(lines.len());
    (start..=end)
        .filter_map(|ln| lines.get(ln - 1).map(|text| (ln, text.clone(), ln == line)))
        .collect()
}

pub(crate) fn guard_category_tag(guard: GuardKind) -> &'static str {
    match guard {
        GuardKind::Auth | GuardKind::OwnershipCheck | GuardKind::CsrfProtection => "AUTH/IDOR",
        GuardKind::TxLock | GuardKind::LockOrdering => "RACE/LOCK",
        GuardKind::SqlSanitizer
        | GuardKind::CmdSanitizer
        | GuardKind::PathSanitizer
        | GuardKind::SsrfSanitizer
        | GuardKind::XssSanitizer => "INJECTION",
        GuardKind::SecretPolicy | GuardKind::ConfigPolicy => "SEC/CFG",
        GuardKind::DependencyPolicy => "DEPS",
        GuardKind::ResourceCleanup | GuardKind::MemoryBounds => "ENGINE/MEM",
        GuardKind::MobilePolicy => "MOBILE",
        GuardKind::FrontendContract | GuardKind::InputValidation => "FE/FUZZ",
    }
}

pub(crate) fn summarize_findings_counts(
    findings: &[LatticeFinding],
) -> (
    usize,
    usize,
    usize,
    usize,
    usize,
    Vec<(&'static str, usize)>,
) {
    let mut crit = 0usize;
    let mut high = 0usize;
    let mut med = 0usize;
    let mut low = 0usize;
    let mut proven = 0usize;
    let mut cat_counts: HashMap<&'static str, usize> = HashMap::new();
    for f in findings {
        match f.severity.as_str() {
            "CRITICAL" => crit += 1,
            "HIGH" => high += 1,
            "MEDIUM" => med += 1,
            _ => low += 1,
        }
        if f.status == "PROVEN" || f.confidence == Confidence::Proven {
            proven += 1;
        }
        *cat_counts
            .entry(guard_category_tag(f.missing_guard))
            .or_default() += 1;
    }
    let mut cats: Vec<(&'static str, usize)> = cat_counts.into_iter().collect();
    cats.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    (crit, high, med, low, proven, cats)
}

pub(crate) fn clip_str_with(s: &str, max_chars: usize, ellipsis: &str) -> String {
    let len = s.chars().count();
    if len <= max_chars || max_chars == 0 {
        return s.to_string();
    }
    let e_len = ellipsis.chars().count();
    if max_chars <= e_len {
        return ellipsis.chars().take(max_chars).collect();
    }
    let mut out: String = s.chars().take(max_chars - e_len).collect();
    out.push_str(ellipsis);
    out
}

pub(crate) fn write_rendered_output(output: Option<&Path>, text: &str) -> Result<()> {
    if let Some(out_path) = output {
        if let Some(parent) = out_path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent)?;
        }
        fs::write(out_path, text)?;
        eprintln!("[SMG] Wrote scan report -> {}", out_path.display());
    } else {
        let mut stdout = std::io::stdout().lock();
        if let Err(e) = stdout
            .write_all(text.as_bytes())
            .and_then(|_| stdout.flush())
        {
            if e.kind() == std::io::ErrorKind::BrokenPipe {
                return Ok(());
            }
            return Err(e.into());
        }
    }
    Ok(())
}

pub(crate) fn format_scan_output(
    path: &Path,
    outcome: &ScanOutcome,
    verified_list: &[VerifiedFinding],
    opts: &RenderOptions<'_>,
) -> Result<String> {
    let effective_color = if opts.output.is_some() {
        ColorMode::Never
    } else {
        opts.color_mode
    };
    let pal = AnsiPalette::resolve_with_theme(
        opts.theme,
        smg_core::ThemeName::Ansi,
        effective_color,
        smg_core::ColorChoice::Auto,
        opts.output.is_none() && std::io::stdout().is_terminal(),
        false,
        false,
    );
    let sym = pal.symbols();

    let mut out = String::new();
    match opts.format {
        OutputFormat::Json => {
            out = serde_json::to_string_pretty(&serde_json::json!({
                "ok": true,
                "elapsed_ms": outcome.elapsed_ms,
                "findings_count": outcome.graph.findings.len(),
                "findings": outcome.graph.findings,
                "delta": outcome.delta,
                "graph": outcome.graph,
                "sandbox_verification": outcome.sandbox.as_ref().map(|(bwrap, res)| serde_json::json!({
                    "bwrap_isolated": bwrap,
                    "results": res,
                })),
            }))?;
            out.push('\n');
        }
        OutputFormat::Sarif => {
            if let Some(payload) = opts.sarif_payload {
                out.push_str(payload);
                if !payload.ends_with('\n') {
                    out.push('\n');
                }
            }
        }
        OutputFormat::Compact => {
            if outcome.graph.findings.is_empty() {
                out.push_str(&format!(
                    "{} PASS ({} files, {}ms)\n",
                    pal.success(sym.ok),
                    outcome.graph.parsed_files,
                    outcome.elapsed_ms
                ));
            } else {
                for f in &outcome.graph.findings {
                    let proof_glyph = if f.status == "PROVEN" || f.confidence == Confidence::Proven
                    {
                        sym.proven
                    } else if f.confidence == Confidence::Confirmed {
                        sym.confirmed
                    } else {
                        sym.heuristic
                    };
                    let badge = pal.severity_badge(&f.severity, proof_glyph);
                    let st = if f.status == "PROVEN" {
                        pal.danger("proven")
                    } else if f.status == "MITIGATED" {
                        pal.success("mitigated")
                    } else {
                        pal.muted(f.confidence.as_str())
                    };
                    out.push_str(&format!(
                        "{} [{}] {} {} {}:{} {} {} ({})\n",
                        badge,
                        st,
                        pal.bold(&f.id),
                        f.rule_id,
                        f.file,
                        f.line,
                        sym.dot,
                        smg_report::redact_secrets_in_text(&f.title),
                        f.entry_route
                    ));
                }
            }
        }
        OutputFormat::Table => {
            out.push_str(&format!(
                "{} {} {} files {} {}ms\n",
                pal.bold("smg"),
                pal.muted(sym.dot),
                outcome.graph.parsed_files,
                pal.muted(sym.dot),
                outcome.elapsed_ms
            ));
            if outcome.graph.findings.is_empty() {
                out.push_str(&format!(
                    "  {} PASS  no security or logic findings detected\n",
                    pal.success(sym.ok)
                ));
            } else {
                out.push_str(&format!(
                    "{:<15} {:<8} {:<10} {:<16} {:<30} {}\n",
                    pal.bold("ID"),
                    pal.bold("SEV"),
                    pal.bold("PROOF"),
                    pal.bold("RULE"),
                    pal.bold("LOCATION"),
                    pal.bold("TITLE")
                ));
                out.push_str(&pal.muted(&sym.hr.repeat(100)));
                out.push('\n');
                for f in &outcome.graph.findings {
                    let loc = clip_str_with(&format!("{}:{}", f.file, f.line), 30, sym.ellipsis);
                    let title = clip_str_with(
                        &smg_report::redact_secrets_in_text(&f.title),
                        36,
                        sym.ellipsis,
                    );
                    let status = if f.status == "PROVEN" {
                        "proven"
                    } else {
                        f.confidence.as_str()
                    };
                    out.push_str(&format!(
                        "{:<15} {:<8} {:<10} {:<16} {:<30} {}\n",
                        clip_str_with(&f.id, 15, sym.ellipsis),
                        clip_str_with(&f.severity, 8, sym.ellipsis),
                        clip_str_with(status, 10, sym.ellipsis),
                        clip_str_with(&f.rule_id, 16, sym.ellipsis),
                        loc,
                        title
                    ));
                }
                let (crit, high, med, low, proven, _) =
                    summarize_findings_counts(&outcome.graph.findings);
                out.push_str(&format!(
                    "\nTotal: {} (CRIT={} HIGH={} MED={} LOW={} PROVEN={})\n",
                    outcome.graph.findings.len(),
                    crit,
                    high,
                    med,
                    low,
                    proven
                ));
            }
        }
        OutputFormat::Markdown => {
            let (crit, high, med, low, proven, cats) =
                summarize_findings_counts(&outcome.graph.findings);
            out.push_str("# ShellMind Guard (`smg`) Security Report\n\n");
            out.push_str(&format!(
                "- **Files scanned:** {} ({} symbols, {} edges, {} routes) in {}ms\n",
                outcome.graph.parsed_files,
                outcome.graph.symbol_count,
                outcome.graph.edge_count,
                outcome.graph.route_entries,
                outcome.elapsed_ms
            ));
            out.push_str(&format!(
                "- **Findings:** {} total (`CRITICAL: {}` · `HIGH: {}` · `MEDIUM: {}` · `LOW: {}` · `PROVEN: {}`)\n",
                outcome.graph.findings.len(),
                crit,
                high,
                med,
                low,
                proven
            ));
            if !cats.is_empty() {
                let cat_str = cats
                    .iter()
                    .map(|(k, v)| format!("`{}: {}`", k, v))
                    .collect::<Vec<_>>()
                    .join(" · ");
                out.push_str(&format!("- **Categories:** {}\n", cat_str));
            }
            out.push('\n');
            if outcome.graph.findings.is_empty() {
                out.push_str("> **Clean:** No unguarded security or logic issues detected.\n");
            } else {
                out.push_str("| ID | Severity | Confidence | Rule | Location | Title |\n");
                out.push_str("|---|---|---|---|---|---|\n");
                for f in &outcome.graph.findings {
                    out.push_str(&format!(
                        "| `{}` | **{}** | `{}` | `{}` | `{}:{}` | {} |\n",
                        f.id,
                        f.severity,
                        f.confidence.as_str(),
                        f.rule_id,
                        f.file,
                        f.line,
                        smg_report::redact_secrets_in_text(&f.title)
                            .replace('|', "\\|")
                            .replace(['\r', '\n'], " ")
                    ));
                }
                out.push('\n');
                for f in &outcome.graph.findings {
                    out.push_str(&format!(
                        "### `{}` — {}\n",
                        f.id,
                        smg_report::redact_secrets_in_text(&f.title)
                    ));
                    out.push_str(&format!("- **Entry:** `{}`\n", f.entry_route));
                    if !f.remediation.is_empty() {
                        out.push_str(&format!("- **Fix:** {}\n", f.remediation));
                    }
                    out.push_str(&format!(
                        "- **Replay:** `smg replay {} {}`\n\n",
                        f.id,
                        path.display()
                    ));
                }
            }
        }
        OutputFormat::Text => {
            let secs = outcome.elapsed_ms as f64 / 1000.0;
            let domains_str = if outcome.graph.active_domains.is_empty() {
                "core".to_string()
            } else {
                outcome.graph.active_domains.join(&format!(" {} ", sym.dot))
            };
            let hr = pal.muted(&sym.hr.repeat(96));

            // 1. Compact Claude-Code phase summary (symbols colored, text uncolored, timing muted)
            out.push_str(&format!(
                "{} Read      {} files {}      {}\n",
                pal.success(sym.ok),
                outcome.graph.parsed_files,
                pal.muted(&format!(
                    "(delta: +{} / {} cached)",
                    outcome.delta.added_or_modified, outcome.delta.unchanged_cached
                )),
                pal.muted(&format!("{secs:.2}s"))
            ));
            out.push_str(&format!(
                "{} Graph     {} symbols {} {} edges {} {} routes\n",
                pal.success(sym.ok),
                outcome.graph.symbol_count,
                pal.muted(sym.dot),
                outcome.graph.edge_count,
                pal.muted(sym.dot),
                outcome.graph.route_entries
            ));
            out.push_str(&format!(
                "{} Domains   {}\n",
                pal.success(sym.ok),
                domains_str
            ));
            if let Some((bwrap, verified)) = &outcome.sandbox {
                let proven_n = verified
                    .iter()
                    .filter(|v| matches!(v.status, VerificationStatus::Proven))
                    .count();
                let mit_n = verified
                    .iter()
                    .filter(|v| matches!(v.status, VerificationStatus::Mitigated))
                    .count();
                let iso = if *bwrap { "bwrap isolated" } else { "loopback" };
                out.push_str(&format!(
                    "{} Proof     {} proven {} {} mitigated {}\n",
                    if proven_n > 0 {
                        pal.danger(sym.err)
                    } else {
                        pal.success(sym.ok)
                    },
                    proven_n,
                    pal.muted(sym.dot),
                    mit_n,
                    pal.muted(&format!("({iso})"))
                ));
            } else {
                out.push_str(&format!(
                    "{} Proof     sandbox not run {}\n",
                    pal.warning(sym.warn),
                    pal.muted("(add --boot-cmd to prove findings)")
                ));
            }
            out.push('\n');

            // 2. Honest Verdict First
            let mut not_checked: Vec<String> = Vec::new();
            if outcome.graph.degraded_files > 0 {
                not_checked.push(format!(
                    "{} file(s) had syntax/parse errors",
                    outcome.graph.degraded_files
                ));
            }
            if outcome.sandbox.is_none() {
                not_checked.push("runtime behaviour (--boot-cmd)".into());
            }

            if outcome.graph.findings.is_empty() {
                out.push_str(&format!(
                    "{} {}  no findings detected   {}\n",
                    pal.success(sym.ok),
                    pal.bold("PASS"),
                    pal.muted("exit 0")
                ));
                out.push_str(&hr);
                out.push('\n');
                if !not_checked.is_empty() {
                    out.push_str(&format!(
                        "{} {}\n{}\n",
                        pal.muted("Not checked:"),
                        not_checked.join(&format!(" {} ", sym.dot)),
                        pal.muted("Clean never hides what was skipped.")
                    ));
                }
            } else {
                let mut sorted_refs: Vec<&LatticeFinding> = outcome.graph.findings.iter().collect();
                sorted_refs.sort_by(|a, b| {
                    let a_prov =
                        u8::from(a.status == "PROVEN" || a.confidence == Confidence::Proven);
                    let b_prov =
                        u8::from(b.status == "PROVEN" || b.confidence == Confidence::Proven);
                    b_prov
                        .cmp(&a_prov)
                        .then_with(|| b.confidence.cmp(&a.confidence))
                        .then_with(|| severity_rank(&b.severity).cmp(&severity_rank(&a.severity)))
                        .then_with(|| a.file.cmp(&b.file))
                        .then_with(|| a.line.cmp(&b.line))
                });

                let fix_first: Vec<&LatticeFinding> = sorted_refs
                    .iter()
                    .copied()
                    .filter(|f| matches!(f.severity.as_str(), "CRITICAL" | "HIGH"))
                    .collect();
                let review: Vec<&LatticeFinding> = sorted_refs
                    .iter()
                    .copied()
                    .filter(|f| !matches!(f.severity.as_str(), "CRITICAL" | "HIGH"))
                    .collect();
                let heuristic_count = sorted_refs
                    .iter()
                    .filter(|f| f.confidence == Confidence::Heuristic && f.status != "PROVEN")
                    .count();
                let chains = smg_graph::correlate_compound_chains(&outcome.graph.findings);

                out.push_str(&format!(
                    "{} {}  {} to fix {} {} to review{}{}\n",
                    pal.danger(sym.err),
                    pal.bold("NOT READY"),
                    fix_first.len(),
                    pal.muted(sym.dot),
                    review.len(),
                    if !chains.is_empty() {
                        format!(
                            " {} {}",
                            pal.muted(sym.dot),
                            pal.danger(&format!("{} chain(s)", chains.len()))
                        )
                    } else {
                        String::new()
                    },
                    if heuristic_count > 0 {
                        format!(
                            " {}",
                            pal.muted(&format!("{} {} heuristic", sym.dot, heuristic_count))
                        )
                    } else {
                        String::new()
                    }
                ));
                out.push_str(&hr);
                out.push('\n');

                // Compound Attack Chains upfront
                if !chains.is_empty() {
                    out.push_str(&format!(
                        "{} {}\n",
                        pal.bold("COMPOUND CHAIN"),
                        pal.muted("(cross-layer correlator)")
                    ));
                    for ch in chains.iter().take(5) {
                        out.push_str(&format!(
                            " {}  {} + {}  {}\n",
                            pal.severity_badge(&ch.severity, sym.proven),
                            pal.bold(&ch.rule_a),
                            pal.bold(&ch.rule_b),
                            pal.bold(&ch.chain_id)
                        ));
                        out.push_str(&format!(
                            "          {} {} {}\n",
                            ch.anchor,
                            pal.muted(sym.dot),
                            pal.muted(&ch.fix_first)
                        ));
                    }
                    out.push('\n');
                }

                let canon_root = fs::canonicalize(path).ok();
                let mut src_cache: HashMap<String, Vec<String>> = HashMap::new();

                let mut render_group = |heading: &str,
                                        items: &[&LatticeFinding],
                                        show_code: bool| {
                    if items.is_empty() {
                        return;
                    }
                    out.push_str(&format!("{}\n", pal.bold(heading)));
                    for f in items {
                        let proof_glyph =
                            if f.status == "PROVEN" || f.confidence == Confidence::Proven {
                                sym.proven
                            } else if f.confidence == Confidence::Confirmed {
                                sym.confirmed
                            } else {
                                sym.heuristic
                            };
                        let badge = if f.status == "MITIGATED" {
                            pal.success(&format!("{} FIX ", sym.ok))
                        } else {
                            pal.severity_badge(&f.severity, proof_glyph)
                        };
                        let title = smg_report::redact_secrets_in_text(&f.title);
                        out.push_str(&format!(
                            " {}  {}  {}\n",
                            badge,
                            clip_str_with(&title, 66, sym.ellipsis),
                            pal.bold(&f.id)
                        ));
                        let (loc_file, loc_line) = f
                            .witness_path
                            .last()
                            .map(|h| (h.file.as_str(), h.line))
                            .unwrap_or((f.file.as_str(), f.line));
                        out.push_str(&format!(
                            "          {}:{}   {}\n",
                            loc_file,
                            loc_line,
                            pal.muted(&f.entry_route)
                        ));
                        if show_code {
                            let snippet = read_source_snippet_lines(
                                canon_root.as_deref(),
                                loc_file,
                                loc_line,
                                &mut src_cache,
                            );
                            for (ln, code, is_target) in snippet {
                                let safe_code = smg_report::redact_secrets_in_text(code.trim_end());
                                let clipped = clip_str_with(&safe_code, 84, sym.ellipsis);
                                if is_target {
                                    out.push_str(&format!(
                                        "        {} {}  {}\n",
                                        pal.danger_bold(">"),
                                        pal.muted(&format!("{:>4}", ln)),
                                        pal.bold(&clipped)
                                    ));
                                } else {
                                    out.push_str(&format!(
                                        "          {}  {}\n",
                                        pal.muted(&format!("{:>4}", ln)),
                                        clipped
                                    ));
                                }
                            }
                        }
                        if !f.remediation.is_empty() && show_code {
                            out.push_str(&format!(
                                "          {} {}\n",
                                pal.bold("FIX"),
                                clip_str_with(&f.remediation, 84, sym.ellipsis)
                            ));
                        }
                    }
                    out.push('\n');
                };

                render_group("FIX FIRST", &fix_first, true);
                render_group("REVIEW", &review, false);

                if let Some((bwrap, verified)) = &outcome.sandbox
                    && !verified.is_empty()
                {
                    out.push_str(&format!(
                        "{} {}\n",
                        pal.bold("PROOF"),
                        pal.muted(&if *bwrap {
                            format!("isolated sandbox {} network off", sym.dot)
                        } else {
                            "loopback fallback".to_string()
                        })
                    ));
                    for v in verified {
                        let tag = verification_status_tag(&v.status);
                        let sym_tag = match v.status {
                            VerificationStatus::Proven => {
                                format!("{} {}", pal.danger(sym.err), pal.bold(tag))
                            }
                            VerificationStatus::Mitigated => {
                                format!("{} {}", pal.success(sym.ok), pal.bold(tag))
                            }
                            _ => format!("{} {}", pal.warning(sym.warn), pal.bold(tag)),
                        };
                        out.push_str(&format!(
                            "  {}  {} ({}) {} {}\n",
                            sym_tag,
                            pal.bold(&v.finding_id),
                            v.rule_id,
                            pal.muted(sym.dot),
                            v.evidence
                        ));
                    }
                    out.push('\n');
                }

                out.push_str(&hr);
                out.push('\n');
                out.push_str(&format!(
                    "{}\n",
                    pal.muted(&format!(
                        "{} proven   {} confirmed   {} heuristic",
                        sym.proven, sym.confirmed, sym.heuristic
                    ))
                ));
                if !not_checked.is_empty() {
                    out.push_str(&format!(
                        "{} {}\n{}\n",
                        pal.muted("Not checked:"),
                        not_checked.join(&format!(" {} ", sym.dot)),
                        pal.muted("Clean never hides what was skipped.")
                    ));
                }
                if let Some(first) = sorted_refs.first() {
                    out.push_str(&format!(
                        "\n{}  smg explain {}      smg ui      smg scan --write-baseline .shellmind-guard/baseline.json\n",
                        pal.accent("next"),
                        first.id
                    ));
                }
            }

            if opts.patch {
                for f in &outcome.graph.findings {
                    let v_opt = verified_list.iter().find(|v| v.finding_id == f.id);
                    if let Ok(p) = build_minimal_patch_prompt(path, f, v_opt) {
                        out.push_str(&format!(
                            "\n{} ({} bytes)\n{}\n",
                            pal.bold("MINIMAL PATCH CONTEXT"),
                            p.len(),
                            p
                        ));
                    }
                }
            }
        }
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn render_scan_output(
    path: &Path,
    format: OutputFormat,
    outcome: &ScanOutcome,
    verified_list: &[VerifiedFinding],
    sarif_payload: Option<&str>,
    patch: bool,
    color_mode: ColorMode,
    theme: Option<smg_core::ThemeName>,
    output: Option<&Path>,
) -> Result<()> {
    let opts = RenderOptions {
        format,
        sarif_payload,
        patch,
        color_mode,
        theme,
        output,
    };
    let rendered = format_scan_output(path, outcome, verified_list, &opts)?;
    write_rendered_output(output, &rendered)
}
