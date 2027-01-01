use serde_json::json;
use smg_graph::deps::ResolvedDependency;
use smg_graph::{Confidence, GraphAnalysisResult, LatticeFinding};
use smg_sandbox::{VerificationStatus, VerifiedFinding};
use std::collections::HashMap;

fn compute_attestation_digest(findings: &[LatticeFinding], verified: &[VerifiedFinding]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(env!("CARGO_PKG_VERSION").as_bytes());
    hasher.update(&[0u8]);
    hasher.update(&(findings.len() as u64).to_le_bytes());
    for f in findings {
        for field in [
            f.id.as_str(),
            f.rule_id.as_str(),
            f.severity.as_str(),
            f.status.as_str(),
            f.confidence.as_str(),
            f.title.as_str(),
            f.file.as_str(),
        ] {
            hasher.update(field.as_bytes());
            hasher.update(&[0u8]);
        }
        hasher.update(&f.line.to_le_bytes());
        hasher.update(&[0u8]);
    }
    hasher.update(&(verified.len() as u64).to_le_bytes());
    for v in verified {
        hasher.update(v.finding_id.as_bytes());
        hasher.update(&[0u8]);
        hasher.update(format!("{:?}", v.status).as_bytes());
        hasher.update(&[0u8]);
        hasher.update(v.evidence.as_bytes());
        hasher.update(&[0u8]);
    }
    hasher.finalize().to_hex().to_string()
}

fn security_severity_score(sev: &str) -> &'static str {
    match sev {
        "CRITICAL" => "9.0",
        "HIGH" => "7.5",
        "MEDIUM" => "5.0",
        "LOW" => "2.5",
        _ => "5.0",
    }
}

/// Redacts live credential/secret tokens (`sk_live_...` -> `sk_live_****abcd`),
/// PEM private key blocks, URI embedded passwords (`postgres://u:PASS@h`), and 3-segment JWTs
/// across all report & terminal outputs (`Phase 0 / RPT-009`).
pub fn redact_secrets_in_text(input: &str) -> String {
    const PREFIXES: &[&str] = &[
        "sk_live_",
        "sk_test_",
        "rk_live_",
        "whsec_",
        "ghp_",
        "gho_",
        "ghu_",
        "ghs_",
        "ghr_",
        "github_pat_",
        "glpat-",
        "xoxb-",
        "xoxp-",
        "xoxa-",
        "xoxr-",
        "xoxe-",
        "AKIA",
        "ASIA",
        "AIza",
        "sk-proj-",
        "sk-ant-",
        "hf_",
        "npm_",
        "pypi-",
        "dop_v1_",
        "sbp_",
        "gsk_",
        "r8_",
        "pcsk_",
        "sq0atp-",
        "sq0csp-",
        "ya29.",
        "SG.",
        "EAAG",
    ];
    let mut out = input.to_string();

    // 1. Redact PEM private key blocks linearly (zero regex backtracking).
    let mut pem_from = 0usize;
    while let Some(rel_begin) = out[pem_from..].find("-----BEGIN ") {
        let begin = pem_from + rel_begin;
        let Some(rel_hdr_end) = out[begin..].find("PRIVATE KEY-----") else {
            pem_from = begin + 11;
            continue;
        };
        let hdr_end = begin + rel_hdr_end + "PRIVATE KEY-----".len();
        if let Some(rel_end) = out[hdr_end..].find("-----END ") {
            let end_start = hdr_end + rel_end;
            if let Some(rel_end_tail) = out[end_start..].find("PRIVATE KEY-----") {
                let end_full = end_start + rel_end_tail + "PRIVATE KEY-----".len();
                let replacement = "-----BEGIN PRIVATE KEY-----[REDACTED]-----END PRIVATE KEY-----";
                out.replace_range(begin..end_full, replacement);
                pem_from = begin + replacement.len();
                continue;
            }
        }
        pem_from = hdr_end;
    }

    // 2. Redact embedded credentials in DB / broker / HTTP URIs (`scheme://user:PASS@host`).
    const URI_SCHEMES: &[&str] = &[
        "http://",
        "https://",
        "postgres://",
        "postgresql://",
        "mysql://",
        "mongodb://",
        "mongodb+srv://",
        "redis://",
        "rediss://",
        "amqp://",
        "amqps://",
    ];
    for scheme in URI_SCHEMES {
        let mut from = 0usize;
        while let Some(rel) = out[from..].find(scheme) {
            let auth_start = from + rel + scheme.len();
            let rest = &out[auth_start..];
            // Slice strictly to authority end (stop before path/query/fragment)
            // so `https://example.com/a:b@c` is never corrupted.
            let auth_end_rel = rest
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | ')' | ']' | '>')
                })
                .unwrap_or(rest.len());
            let authority = &rest[..auth_end_rel];
            if let Some(at_rel) = authority.rfind('@') {
                let userinfo = &authority[..at_rel];
                if let Some(colon_rel) = userinfo.find(':') {
                    let pass_start = auth_start + colon_rel + 1;
                    let pass_end = auth_start + at_rel;
                    if pass_end > pass_start && &out[pass_start..pass_end] != "****" {
                        out.replace_range(pass_start..pass_end, "****");
                        from = pass_start + 4;
                        continue;
                    }
                }
            }
            from = auth_start + auth_end_rel.max(1).min(rest.len());
        }
    }

    // 3. Redact 3-segment JWT tokens (`eyJ...eyJ...sig`).
    let mut jwt_from = 0usize;
    while let Some(rel) = out[jwt_from..].find("eyJ") {
        let start = jwt_from + rel;
        let rest = &out[start..];
        let mut end = start;
        for (off, ch) in rest.char_indices() {
            if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '.') {
                end = start + off + ch.len_utf8();
            } else {
                break;
            }
        }
        let candidate = &out[start..end];
        let parts: Vec<&str> = candidate.split('.').collect();
        if parts.len() == 3
            && parts[0].len() >= 10
            && parts[1].starts_with("eyJ")
            && parts[1].len() >= 10
            && parts[2].len() >= 8
            && !candidate.contains("****")
        {
            let tail = &candidate[candidate.len().saturating_sub(4)..];
            let masked = format!("eyJ****{tail}");
            out.replace_range(start..end, &masked);
            jwt_from = start + masked.len();
        } else {
            jwt_from = end.max(start + 3);
        }
    }

    // 3b. Redact opaque `Bearer <token>` (case-insensitive) linearly after JWT pass
    // so JWTs preserve `eyJ****<last4>` while opaque bearer secrets become `****<last4>`.
    let mut bearer_from = 0usize;
    while bearer_from + 7 <= out.len() {
        let lower_slice = &out[bearer_from..];
        let Some(rel) = lower_slice.to_ascii_lowercase().find("bearer ") else {
            break;
        };
        let b_start = bearer_from + rel;
        let tok_start = b_start + 7;
        let mut tok_end = tok_start;
        for (off, ch) in out[tok_start..].char_indices() {
            if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '~' | '+' | '/' | '=' | '-') {
                tok_end = tok_start + off + ch.len_utf8();
            } else {
                break;
            }
        }
        let tok = &out[tok_start..tok_end];
        if tok.len() >= 8 && !tok.contains("****") {
            let tail = &tok[tok.len().saturating_sub(4)..];
            let masked = format!("****{tail}");
            out.replace_range(tok_start..tok_end, &masked);
            bearer_from = tok_start + masked.len();
        } else {
            bearer_from = tok_end.max(tok_start);
        }
    }

    // 4. Redact known provider token prefixes.
    for prefix in PREFIXES {
        let mut search_from = 0usize;
        while let Some(rel_idx) = out[search_from..].find(prefix) {
            let start = search_from + rel_idx;
            let after_prefix = start + prefix.len();
            let mut end = after_prefix;
            for (off, ch) in out[after_prefix..].char_indices() {
                if ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-') {
                    end = after_prefix + off + ch.len_utf8();
                } else {
                    break;
                }
            }
            let body_len = end.saturating_sub(after_prefix);
            if body_len >= 8 && !out[after_prefix..end].contains("****") {
                let tail_start = end.saturating_sub(4);
                let masked = format!("{}****{}", prefix, &out[tail_start..end]);
                out.replace_range(start..end, &masked);
                search_from = start + masked.len();
            } else {
                search_from = end.max(after_prefix);
            }
        }
    }
    out
}

/// Renders a concise GitHub Pull Request Markdown summary containing ONLY high-signal
/// `Confirmed+` / `Proven` findings with 3-hop witness traces and redacted messages (`Phase 6 / Q53`).
pub fn to_pr_markdown_summary(findings: &[LatticeFinding], verified: &[VerifiedFinding]) -> String {
    to_pr_markdown_summary_with_codemods(findings, verified, |_| None)
}

/// Renders a GitHub PR Markdown summary with optional deterministic codemod diff blocks (`Q53`).
pub fn to_pr_markdown_summary_with_codemods<F>(
    findings: &[LatticeFinding],
    verified: &[VerifiedFinding],
    mut codemod_fn: F,
) -> String
where
    F: FnMut(&LatticeFinding) -> Option<String>,
{
    let ver_map: HashMap<&str, &VerifiedFinding> = verified
        .iter()
        .map(|v| (v.finding_id.as_str(), v))
        .collect();
    let actionable: Vec<&LatticeFinding> = findings
        .iter()
        .filter(|f| {
            f.status != "MITIGATED"
                && matches!(f.confidence, Confidence::Confirmed | Confidence::Proven)
        })
        .collect();
    let hidden_heuristic = findings
        .iter()
        .filter(|f| f.status != "MITIGATED" && f.confidence == Confidence::Heuristic)
        .count();

    let mut md = String::new();
    md.push_str("### ShellMind Guard Security Summary\n\n");
    if actionable.is_empty() {
        md.push_str("No `CONFIRMED` or `PROVEN` security findings detected.\n");
        if hidden_heuristic > 0 {
            md.push_str(&format!(
                "\n_{hidden_heuristic} heuristic finding(s) hidden — run `smg scan . --min-confidence heuristic` to inspect._\n"
            ));
        }
        return md;
    }

    let sanitize_md_cell = |s: &str| -> String {
        let clean = smg_core::sanitize_terminal_inline(s);
        clean
            .replace('|', "\\|")
            .replace('`', "'")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
    };
    md.push_str("| Severity | Confidence | Rule | Location | Summary |\n");
    md.push_str("|---|---|---|---|---|\n");
    for f in actionable.iter().take(25) {
        let conf = if ver_map
            .get(f.id.as_str())
            .is_some_and(|v| matches!(v.status, VerificationStatus::Proven))
        {
            "PROVEN"
        } else {
            f.confidence.as_str()
        };
        let sev = sanitize_md_cell(&f.severity);
        let rule = sanitize_md_cell(&f.rule_id);
        let file = sanitize_md_cell(&redact_secrets_in_text(
            &smg_core::normalize_rel_path_posix_nfc(&f.file),
        ));
        let title = sanitize_md_cell(&redact_secrets_in_text(&f.title));
        md.push_str(&format!(
            "| **{}** | `{}` | `{}` | `{}:{}` | {} |\n",
            sev, conf, rule, file, f.line, title
        ));
    }
    if actionable.len() > 25 {
        md.push_str(&format!(
            "\n_Showing top 25 of {} actionable findings._\n",
            actionable.len()
        ));
    }

    // Emit up to 5 compact 3-hop witness traces + deterministic codemod suggestions
    let mut details_emitted = 0usize;
    for f in actionable.iter().take(5) {
        let patch_opt = codemod_fn(f);
        if f.witness_path.is_empty() && patch_opt.is_none() {
            continue;
        }
        if details_emitted == 0 {
            md.push_str("\n<details><summary>Witness Traces &amp; Deterministic Fix Suggestions</summary>\n\n");
        }
        details_emitted += 1;
        md.push_str(&format!(
            "#### `{}` (`{}`)\n",
            sanitize_md_cell(&f.id),
            sanitize_md_cell(&f.rule_id)
        ));
        if !f.witness_path.is_empty() {
            for (idx, hop) in f.witness_path.iter().take(3).enumerate() {
                let hop_file = sanitize_md_cell(&redact_secrets_in_text(
                    &smg_core::normalize_rel_path_posix_nfc(&hop.file),
                ));
                let hop_sym = sanitize_md_cell(&redact_secrets_in_text(&hop.symbol));
                md.push_str(&format!(
                    "- Hop {}: `{}:{}` (`{}`)\n",
                    idx + 1,
                    hop_file,
                    hop.line,
                    hop_sym
                ));
            }
        }
        if let Some(diff) = patch_opt {
            let safe_diff =
                redact_secrets_in_text(&smg_core::sanitize_terminal_text(diff.trim_end()));
            let mut max_run = 0usize;
            let mut cur_run = 0usize;
            for ch in safe_diff.chars() {
                if ch == '`' {
                    cur_run += 1;
                    max_run = max_run.max(cur_run);
                } else {
                    cur_run = 0;
                }
            }
            let fence = "`".repeat(max_run.max(2) + 1);
            md.push_str(&format!("\n{fence}diff\n{safe_diff}\n{fence}\n"));
        }
        md.push('\n');
    }
    if details_emitted > 0 {
        md.push_str("</details>\n");
    }

    // RPT-003: Cross-Layer Compound Attack Chains section (confirmed/proven findings only)
    let confirmed_findings: Vec<LatticeFinding> = findings
        .iter()
        .filter(|f| !matches!(f.confidence, Confidence::Heuristic))
        .cloned()
        .collect();
    let chains = smg_graph::correlate_compound_chains(&confirmed_findings);
    if !chains.is_empty() {
        md.push_str("\n### Cross-Layer Compound Attack Chains\n\n");
        md.push_str("| Severity | Chain | Linked Rules | Pattern | Fix-First |\n");
        md.push_str("|---|---|---|---|---|\n");
        for c in chains.iter().take(15) {
            md.push_str(&format!(
                "| **{}** | `{} -> {}` | `{}` + `{}` | `{}` | `{}` |\n",
                sanitize_md_cell(&c.severity),
                sanitize_md_cell(&c.layer_a),
                sanitize_md_cell(&c.layer_b),
                sanitize_md_cell(&c.rule_a),
                sanitize_md_cell(&c.rule_b),
                sanitize_md_cell(&c.attack_pattern),
                sanitize_md_cell(&c.fix_first)
            ));
        }
        md.push('\n');
    }

    if hidden_heuristic > 0 {
        md.push_str(&format!(
            "\n_{hidden_heuristic} heuristic finding(s) collapsed — pass `--min-confidence heuristic` to view all._\n"
        ));
    }
    md
}

/// RPT-004: Deterministic safe unified-diff patch generator for `SAFE_AUTOFIX` rules
/// (K8s securityContext flags, TLS verification flags, safe config settings).
pub fn suggest_safe_autofix_diff(
    rule_id: &str,
    rel_path: &str,
    line: usize,
    source_line: &str,
) -> Option<String> {
    let norm = smg_core::normalize_rel_path_posix_nfc(rel_path);
    let replacement = match rule_id.to_ascii_uppercase().as_str() {
        "SMG-K8S-001" | "SMG-K8S-004" if source_line.contains("privileged: true") => {
            source_line.replace("privileged: true", "privileged: false")
        }
        "SMG-K8S-005" if source_line.contains("allowPrivilegeEscalation: true") => source_line
            .replace(
                "allowPrivilegeEscalation: true",
                "allowPrivilegeEscalation: false",
            ),
        "SMG-K8S-002" if source_line.contains("runAsNonRoot: false") => {
            source_line.replace("runAsNonRoot: false", "runAsNonRoot: true")
        }
        "SMG-K8S-007" if source_line.contains("automountServiceAccountToken: true") => source_line
            .replace(
                "automountServiceAccountToken: true",
                "automountServiceAccountToken: false",
            ),
        "SMG-CRYPTO-006" | "SMG-TLS-INSECURE"
            if source_line.contains(concat!("verify=", "False")) =>
        {
            source_line.replace(concat!("verify=", "False"), "verify=True")
        }
        "SMG-CRYPTO-006" | "SMG-TLS-INSECURE"
            if source_line.contains("rejectUnauthorized: false") =>
        {
            source_line.replace("rejectUnauthorized: false", "rejectUnauthorized: true")
        }
        "SMG-TLS-WEAK-CIPHER" if source_line.contains("VersionTLS10") => {
            source_line.replace("VersionTLS10", "VersionTLS13")
        }
        _ => return None,
    };
    if replacement == source_line {
        return None;
    }
    Some(format!(
        "--- a/{norm}\n+++ b/{norm}\n@@ -{line},1 +{line},1 @@\n-{source_line}\n+{replacement}\n"
    ))
}

fn sarif_cwe_tag_for_rule(rule_id: &str) -> &'static str {
    if rule_id.starts_with("SMG-SQLI") || rule_id == "SMG-DAST-SQLI" {
        "external/cwe/cwe-89"
    } else if rule_id.starts_with("SMG-XSS") || rule_id.contains("DOMXSS") {
        "external/cwe/cwe-79"
    } else if rule_id == "SMG-CMDI-DESER" || rule_id.contains("PICKLE") {
        "external/cwe/cwe-502"
    } else if rule_id.starts_with("SMG-CMDI") || rule_id == "SMG-DAST-CMDI" {
        "external/cwe/cwe-78"
    } else if rule_id.starts_with("SMG-PATH") || rule_id.starts_with("SMG-ZIP") {
        "external/cwe/cwe-22"
    } else if rule_id.starts_with("SMG-SSRF") {
        "external/cwe/cwe-918"
    } else if rule_id.starts_with("SMG-IDOR") {
        "external/cwe/cwe-639"
    } else if rule_id.starts_with("SMG-AUTH") || rule_id.starts_with("SMG-OAUTH") {
        "external/cwe/cwe-306"
    } else if rule_id.starts_with("SMG-CSRF") {
        "external/cwe/cwe-352"
    } else if rule_id.starts_with("SMG-RACE") || rule_id.contains("DEADLOCK") {
        "external/cwe/cwe-362"
    } else if rule_id.starts_with("SMG-SEC") {
        "external/cwe/cwe-798"
    } else if rule_id.starts_with("SMG-MEM") || rule_id.starts_with("SMG-HW") {
        "external/cwe/cwe-787"
    } else if rule_id.starts_with("SMG-DEP") {
        "external/cwe/cwe-1395"
    } else if rule_id.starts_with("SMG-CRYPTO")
        || rule_id.starts_with("SMG-PQC")
        || rule_id.starts_with("SMG-TLS")
        || rule_id.starts_with("SMG-X509")
    {
        "external/cwe/cwe-327"
    } else {
        "external/cwe/cwe-284"
    }
}

fn fnv1a_hex(s: &str) -> String {
    let mut hash: u64 = 0xcbf29ce484222325;
    for b in s.as_bytes() {
        hash ^= *b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    format!("{:016x}", hash)
}

/// Exports findings in standard SARIF 2.1.0 format for GitHub Code Scanning & CI/CD.
/// Enforces GitHub Code Scanning's 25,000-result upload ceiling (`Q124`).
pub fn to_sarif_json(findings: &[LatticeFinding], verified: &[VerifiedFinding]) -> String {
    const MAX_SARIF_RESULTS: usize = 25_000;
    let ver_map: HashMap<&str, &VerifiedFinding> = verified
        .iter()
        .map(|v| (v.finding_id.as_str(), v))
        .collect();
    let bounded_findings = if findings.len() > MAX_SARIF_RESULTS {
        &findings[..MAX_SARIF_RESULTS]
    } else {
        findings
    };

    let mut rules: Vec<serde_json::Value> = Vec::new();
    let mut seen_rules: HashMap<String, usize> = HashMap::new();
    for f in bounded_findings {
        if !seen_rules.contains_key(&f.rule_id) {
            let idx = rules.len();
            seen_rules.insert(f.rule_id.clone(), idx);
            let doc_opt = smg_graph::rules::find_rule_doc(&f.rule_id);
            let help_uri = format!(
                "https://github.com/qira-dev/ShellMind-Guard/blob/main/docs/rules.md#{}",
                f.rule_id.to_ascii_lowercase()
            );
            let cwe_tag = sarif_cwe_tag_for_rule(&f.rule_id);
            let mut tags = vec![
                "security".to_string(),
                "shellmind-guard".to_string(),
                cwe_tag.to_string(),
            ];
            if let Some(doc) = doc_opt {
                tags.push(format!("layer/{}", doc.layer));
            }
            rules.push(json!({
                "id": f.rule_id,
                "name": f.rule_id,
                "helpUri": help_uri,
                "shortDescription": { "text": redact_secrets_in_text(doc_opt.map(|d| d.title).unwrap_or(&f.title)) },
                "help": {
                    "text": redact_secrets_in_text(if !f.remediation.is_empty() {
                        &f.remediation
                    } else if let Some(doc) = doc_opt {
                        doc.remediation
                    } else {
                        &f.title
                    })
                },
                "properties": {
                    "security-severity": security_severity_score(&f.severity),
                    "tags": tags
                }
            }));
        }
    }

    let results: Vec<serde_json::Value> = bounded_findings
        .iter()
        .map(|f| {
            let v_opt = ver_map.get(f.id.as_str()).copied();
            let status_tag = match v_opt.map(|v| &v.status) {
                Some(VerificationStatus::Proven) => "PROVEN",
                Some(VerificationStatus::Mitigated) => "MITIGATED",
                Some(VerificationStatus::Unbootable) => "UNBOOTABLE",
                _ => "SUSPECT",
            };
            let level = if status_tag == "MITIGATED" {
                "note"
            } else if f.severity == "CRITICAL" || f.severity == "HIGH" {
                "error"
            } else {
                "warning"
            };

            let primary_hop = f.witness_path.last().or_else(|| f.witness_path.first());
            let raw_file = primary_hop
                .map(|h| h.file.as_str())
                .filter(|s| !s.is_empty())
                .or_else(|| (!f.file.is_empty()).then_some(f.file.as_str()))
                .unwrap_or("unknown");
            let norm_raw_file = smg_core::normalize_rel_path_posix_nfc(raw_file);
            let uri = percent_encode_uri_path(&norm_raw_file);
            let start_line = primary_hop
                .map(|h| h.line)
                .filter(|&l| l > 0)
                .unwrap_or_else(|| f.line.max(1));

            let thread_locations: Vec<serde_json::Value> = f
                .witness_path
                .iter()
                .map(|h| {
                    let norm_hop_file = smg_core::normalize_rel_path_posix_nfc(&h.file);
                    json!({
                        "location": {
                            "physicalLocation": {
                                "artifactLocation": { "uri": percent_encode_uri_path(&norm_hop_file) },
                                "region": { "startLine": h.line.max(1) }
                            },
                            "message": { "text": redact_secrets_in_text(&format!("Symbol: {}", h.symbol)) }
                        }
                    })
                })
                .collect();

            let conf_tag = if status_tag == "PROVEN" || f.confidence == Confidence::Proven {
                Confidence::Proven.as_str()
            } else {
                f.confidence.as_str()
            };
            let msg = redact_secrets_in_text(&match v_opt {
                Some(v) if !f.remediation.is_empty() => format!(
                    "[{}/{}] {} — {} | Fix: {}",
                    status_tag, conf_tag, f.title, v.evidence, f.remediation
                ),
                Some(v) => format!("[{}/{}] {} — {}", status_tag, conf_tag, f.title, v.evidence),
                None if !f.remediation.is_empty() => {
                    format!(
                        "[{}/{}] {} | Fix: {}",
                        status_tag, conf_tag, f.title, f.remediation
                    )
                }
                None => format!("[{}/{}] {}", status_tag, conf_tag, f.title),
            });

            let fingerprint = fnv1a_hex(&format!(
                "{}|{}|{}|{}",
                f.rule_id, norm_raw_file, start_line, f.entry_route
            ));

            let vex_tier = if f.proof_reasons.iter().any(|r| r == "ProvenRouteSymbolVEX") {
                Some("ProvenRouteSymbol")
            } else if f
                .proof_reasons
                .iter()
                .any(|r| r == "ImportedSafeApiOnlyVEX")
            {
                Some("ImportedSafeApiOnly")
            } else if f
                .proof_reasons
                .iter()
                .any(|r| r == "ImportedUnprovenSymbolVEX")
            {
                Some("ImportedUnprovenSymbol")
            } else if f.proof_reasons.iter().any(|r| r == "DeclaredUnusedVEX") {
                Some("DeclaredUnused")
            } else {
                None
            };

            let mut entry = json!({
                "ruleId": f.rule_id,
                "ruleIndex": seen_rules.get(&f.rule_id).copied().unwrap_or(0),
                "level": level,
                "message": { "text": msg },
                "properties": {
                    "confidence": conf_tag,
                    "verificationStatus": status_tag,
                    "missingGuard": format!("{:?}", f.missing_guard),
                    "vexProvenance": vex_tier,
                    "proofReasons": f.proof_reasons,
                },
                "partialFingerprints": {
                    "primaryLocationLineHash": fingerprint
                },
                "locations": [{
                    "physicalLocation": {
                        "artifactLocation": { "uri": uri },
                        "region": { "startLine": start_line }
                    }
                }]
            });
            // SARIF 2.1.0 requires `threadFlow.locations` to have `minItems: 1`, so only emit
            // `codeFlows` when a concrete multi-hop witness path exists.
            if !thread_locations.is_empty()
                && let Some(obj) = entry.as_object_mut()
            {
                obj.insert(
                    "codeFlows".to_string(),
                    json!([{
                        "threadFlows": [{
                            "locations": thread_locations
                        }]
                    }]),
                );
            }
            entry
        })
        .collect();

    let digest = compute_attestation_digest(findings, verified);
    let compound_chains = smg_graph::correlate_compound_chains(findings);
    let sarif = json!({
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "ShellMind Guard",
                    "informationUri": "https://github.com/qira-dev/ShellMind-Guard",
                    "version": env!("CARGO_PKG_VERSION"),
                    "rules": rules
                }
            },
            "properties": {
                "schemaVersion": "4.0",
                "blake3ReportDigest": digest,
                "compoundChainsCount": compound_chains.len(),
                "compoundAttackChains": compound_chains
            },
            "results": results
        }]
    });

    serde_json::to_string_pretty(&sarif).unwrap_or_else(|_| "{}".into())
}

fn purl_ecosystem(eco: &str) -> &str {
    match eco.trim().to_ascii_lowercase().as_str() {
        "npm" => "npm",
        "crates.io" | "cargo" | "rust" => "cargo",
        "go" | "golang" => "golang",
        "pypi" | "python" | "pip" => "pypi",
        "maven" | "java" | "gradle" => "maven",
        "packagist" | "composer" | "php" => "composer",
        "rubygems" | "ruby" | "gem" => "gem",
        "pub" | "dart" | "flutter" => "pub",
        "nuget" | "dotnet" | "csharp" => "nuget",
        _ => eco,
    }
}

/// Exports a combined CycloneDX 1.5 SBOM + VEX document tagging `SMG-DEP-*` vulnerabilities with
/// 4-tier call-graph VEX provenance (`ProvenRouteSymbol`, `ImportedSafeApiOnly`,
fn title_matches_package(title: &str, pkg: &str) -> bool {
    if pkg.is_empty() {
        return false;
    }
    let bytes = title.as_bytes();
    let mut start = 0;
    while let Some(pos) = title[start..].find(pkg) {
        let abs = start + pos;
        let end = abs + pkg.len();
        let left_ok = abs == 0
            || !matches!(
                bytes[abs - 1],
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-' | b'.' | b'/'
            );
        let right_ok = end == bytes.len()
            || !matches!(
                bytes[end],
                b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'-' | b'.' | b'/'
            );
        if left_ok && right_ok {
            return true;
        }
        start = abs + pkg.len().max(1);
    }
    false
}

fn percent_encode_purl_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        let safe = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~');
        if safe {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn build_purl(ecosystem: &str, name: &str, version: &str) -> String {
    let eco = percent_encode_purl_component(purl_ecosystem(ecosystem));
    let encoded_name = name
        .split('/')
        .map(percent_encode_purl_component)
        .collect::<Vec<_>>()
        .join("/");
    let encoded_ver = percent_encode_purl_component(version);
    if encoded_ver.is_empty() {
        format!("pkg:{eco}/{encoded_name}")
    } else {
        format!("pkg:{eco}/{encoded_name}@{encoded_ver}")
    }
}

/// `ImportedUnprovenSymbol`, `DeclaredUnused`), sealed with a deterministic BLAKE3 digest.
pub fn to_cyclonedx_vex_json(
    project_name: &str,
    deps: &[ResolvedDependency],
    findings: &[LatticeFinding],
    verified: &[VerifiedFinding],
) -> String {
    let ver_map: HashMap<&str, &VerifiedFinding> = verified
        .iter()
        .map(|v| (v.finding_id.as_str(), v))
        .collect();
    let components: Vec<serde_json::Value> = deps
        .iter()
        .map(|d| {
            let purl = build_purl(&d.ecosystem, &d.name, &d.version);
            json!({
                "type": "library",
                "bom-ref": purl,
                "name": d.name,
                "version": d.version,
                "purl": purl,
            })
        })
        .collect();

    let root_purl = build_purl("generic", project_name, "");
    let vulnerabilities: Vec<serde_json::Value> = findings
        .iter()
        .filter(|f| f.rule_id.starts_with("SMG-DEP-") || f.rule_id.starts_with("SMG-CICD-"))
        .map(|f| {
            let v_opt = ver_map.get(f.id.as_str()).copied();
            let is_declared_unused = f.proof_reasons.iter().any(|r| r == "DeclaredUnusedVEX");
            let is_safe_api_only = f
                .proof_reasons
                .iter()
                .any(|r| r == "ImportedSafeApiOnlyVEX");
            let is_proven_route_sym = f.proof_reasons.iter().any(|r| r == "ProvenRouteSymbolVEX");
            let is_proven = v_opt.is_some_and(|v| v.status == VerificationStatus::Proven)
                || f.confidence == Confidence::Proven;
            let (state, justification, detail) = if is_proven {
                (
                    "exploitable",
                    "requires_configuration",
                    "Verified exploitable inside isolated sandbox",
                )
            } else if is_proven_route_sym {
                (
                    "exploitable",
                    "requires_configuration",
                    "Route-reachable call path invokes vulnerable package symbol",
                )
            } else if is_safe_api_only {
                (
                    "not_affected",
                    "code_not_reachable",
                    "Package imported in codebase, but only non-vulnerable safe APIs are invoked",
                )
            } else if is_declared_unused {
                (
                    "not_affected",
                    "code_not_reachable",
                    "Declared in manifest/lockfile with zero static source imports",
                )
            } else {
                (
                    "in_triage",
                    "requires_environment",
                    "Package imported in codebase; vulnerable symbol usage is unconfirmed",
                )
            };
            let matched_comp_ref = deps
                .iter()
                .filter(|d| title_matches_package(&f.title, &d.name))
                .max_by_key(|d| d.name.len())
                .map(|d| build_purl(&d.ecosystem, &d.name, &d.version))
                .unwrap_or_else(|| root_purl.clone());
            json!({
                "id": f.id,
                "source": { "name": "ShellMind Guard", "url": "https://github.com/qira-dev/ShellMind-Guard" },
                "description": f.title,
                "ratings": [{ "severity": f.severity.to_ascii_lowercase(), "method": "other" }],
                "affects": [{ "ref": matched_comp_ref }],
                "analysis": {
                    "state": state,
                    "justification": justification,
                    "detail": detail,
                },
                "properties": [
                    { "name": "smg:rule_id", "value": f.rule_id },
                    { "name": "smg:file", "value": f.file.replace('\\', "/") },
                    { "name": "smg:proof_reasons", "value": f.proof_reasons.join(",") }
                ]
            })
        })
        .collect();

    let digest = compute_attestation_digest(findings, verified);
    let doc = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "bom-ref": root_purl,
                "name": project_name
            },
            "tools": [{
                "vendor": "ShellMind Guard",
                "name": "smg",
                "version": env!("CARGO_PKG_VERSION")
            }],
            "properties": [
                { "name": "smg:blake3_digest", "value": digest }
            ]
        },
        "components": components,
        "vulnerabilities": vulnerabilities
    });

    serde_json::to_string_pretty(&doc).unwrap_or_else(|_| "{}".into())
}

/// Generates a self-contained GitHub Carbon Slate HTML + inline SVG multi-file flow report.
pub fn to_html_graph(
    project_name: &str,
    graph: &GraphAnalysisResult,
    verified: &[VerifiedFinding],
) -> String {
    let ver_map: HashMap<&str, &VerifiedFinding> = verified
        .iter()
        .map(|v| (v.finding_id.as_str(), v))
        .collect();

    let proven_count = verified
        .iter()
        .filter(|v| v.status == VerificationStatus::Proven)
        .count();

    let safe_html = |s: &str| -> String {
        let clean = smg_core::sanitize_terminal_inline(s);
        escape_html(&redact_secrets_in_text(&clean))
    };

    const MAX_HTML_CARDS: usize = 250;
    const OPEN_HTML_CARDS: usize = 25;
    const MAX_DISPLAYED_HOPS: usize = 14;

    let mut hasher = blake3::Hasher::new();
    hasher.update(graph.findings.len().to_le_bytes().as_slice());
    for f in &graph.findings {
        hasher.update(f.id.as_bytes());
        hasher.update(b"\0");
    }
    let digest_hex = hasher.finalize().to_hex();
    let short_digest = &digest_hex[..16];

    let mut cards = String::new();
    if graph.findings.is_empty() {
        cards.push_str(
            "<div class=\"empty-card\"><strong>No findings detected.</strong> \
             Static graph scan completed cleanly.</div>",
        );
    }

    for (card_idx, f) in graph.findings.iter().take(MAX_HTML_CARDS).enumerate() {
        let marker_id = format!("arrow-{card_idx}");
        let v_opt = ver_map.get(f.id.as_str()).copied();
        let (badge, badge_cls, evidence_html) = match v_opt {
            Some(v) if v.status == VerificationStatus::Proven => (
                "PROVEN",
                "badge-proven",
                format!(
                    "<div class=\"proof\"><strong>Sandbox Proof:</strong> {}<br><code>{}</code></div>",
                    safe_html(&v.evidence),
                    safe_html(&v.replay_cmd)
                ),
            ),
            Some(v) if v.status == VerificationStatus::Mitigated => (
                "MITIGATED",
                "badge-mitigated",
                format!(
                    "<div class=\"proof\"><strong>Mitigated:</strong> {}</div>",
                    safe_html(&v.evidence)
                ),
            ),
            Some(v) if v.status == VerificationStatus::Unbootable => (
                "UNBOOTABLE",
                "badge-suspect",
                format!(
                    "<div class=\"proof\"><strong>Unbootable in Sandbox:</strong> {}</div>",
                    safe_html(&v.evidence)
                ),
            ),
            _ => ("SUSPECT", "badge-suspect", String::new()),
        };

        enum HopSlot<'a> {
            Real(usize, &'a smg_graph::TraceHop),
            Omitted(usize),
        }
        let slots: Vec<HopSlot<'_>> = if f.witness_path.len() > MAX_DISPLAYED_HOPS {
            let mut v = Vec::with_capacity(MAX_DISPLAYED_HOPS);
            for (i, h) in f.witness_path.iter().take(11).enumerate() {
                v.push(HopSlot::Real(i, h));
            }
            v.push(HopSlot::Omitted(f.witness_path.len() - 13));
            let tail_start = f.witness_path.len() - 2;
            for (i, h) in f.witness_path.iter().enumerate().skip(tail_start) {
                v.push(HopSlot::Real(i, h));
            }
            v
        } else {
            f.witness_path
                .iter()
                .enumerate()
                .map(|(i, h)| HopSlot::Real(i, h))
                .collect()
        };

        let hops_w = (slots.len().max(1) * 260) + 40;
        let mut svg_defs = format!(
            "<marker id=\"{marker_id}\" markerWidth=\"8\" markerHeight=\"8\" refX=\"6\" refY=\"3\" orient=\"auto\"><path d=\"M0,0 L0,6 L6,3 z\" fill=\"#58a6ff\"/></marker>"
        );
        let mut svg_nodes = String::new();
        for (slot_idx, slot) in slots.iter().enumerate() {
            let x = 20 + slot_idx * 260;
            let clip_id = format!("clip-{card_idx}-{slot_idx}");
            svg_defs.push_str(&format!(
                "<clipPath id=\"{clip_id}\"><rect x=\"{}\" y=\"12\" width=\"225\" height=\"66\" rx=\"8\"/></clipPath>",
                x
            ));
            if slot_idx > 0 {
                let prev_x = x - 35;
                svg_nodes.push_str(&format!(
                    "<line x1=\"{}\" y1=\"45\" x2=\"{}\" y2=\"45\" stroke=\"#58a6ff\" stroke-width=\"2\" marker-end=\"url(#{})\"/>",
                    prev_x, x, marker_id
                ));
            }
            match slot {
                HopSlot::Real(orig_idx, hop) => {
                    let sym_esc = safe_html(&hop.symbol);
                    let file_esc = safe_html(&hop.file);
                    svg_nodes.push_str(&format!(
                        "<g clip-path=\"url(#{clip_id})\">\
                         <title>[{}] {} — {}:{}</title>\
                         <rect x=\"{}\" y=\"12\" width=\"225\" height=\"66\" rx=\"8\" fill=\"#161b22\" stroke=\"#30363d\"/>\
                         <text x=\"{}\" y=\"34\" fill=\"#58a6ff\" font-size=\"12\" font-family=\"monospace\">[{}] {}</text>\
                         <text x=\"{}\" y=\"54\" fill=\"#c9d1d9\" font-size=\"11\" font-family=\"monospace\">{}:{}</text>\
                         </g>",
                        orig_idx + 1,
                        sym_esc,
                        file_esc,
                        hop.line,
                        x,
                        x + 12,
                        orig_idx + 1,
                        sym_esc,
                        x + 12,
                        file_esc,
                        hop.line
                    ));
                }
                HopSlot::Omitted(n) => {
                    svg_nodes.push_str(&format!(
                        "<g clip-path=\"url(#{clip_id})\">\
                         <rect x=\"{}\" y=\"12\" width=\"225\" height=\"66\" rx=\"8\" fill=\"#161b22\" stroke=\"#30363d\" stroke-dasharray=\"4 3\"/>\
                         <text x=\"{}\" y=\"49\" fill=\"#8b949e\" font-size=\"12\" font-family=\"monospace\">+{n} more hops</text>\
                         </g>",
                        x,
                        x + 12
                    ));
                }
            }
        }

        let id_esc = safe_html(&f.id);
        let open_attr = if card_idx < OPEN_HTML_CARDS {
            " open"
        } else {
            ""
        };
        cards.push_str(&format!(
            "<details class=\"card\"{open_attr}>\
              <summary class=\"card-head\">\
                <span class=\"badge {badge_cls}\">{badge}</span>\
                <span class=\"conf {conf_cls}\">{conf}</span>\
                <span class=\"sev\">{sev}</span>\
                <strong>{id}</strong> — {title}\
              </summary>\
              <div class=\"route\">Entry: <code>{entry}</code></div>\
              <div class=\"svg-wrap\">\
                <svg width=\"{hops_w}\" height=\"92\" role=\"img\" aria-label=\"Witness flow for {id}\" xmlns=\"http://www.w3.org/2000/svg\">\
                  <defs>{svg_defs}</defs>\
                  {svg_nodes}\
                </svg>\
              </div>\
              {evidence_html}\
            </details>",
            open_attr = open_attr,
            badge_cls = badge_cls,
            badge = badge,
            conf_cls = if badge == "PROVEN" || f.confidence == Confidence::Proven {
                "conf-proven"
            } else if f.confidence == Confidence::Confirmed {
                "conf-confirmed"
            } else {
                "conf-heuristic"
            },
            conf = if badge == "PROVEN" || f.confidence == Confidence::Proven {
                Confidence::Proven.as_str()
            } else {
                f.confidence.as_str()
            },
            sev = safe_html(&f.severity),
            id = id_esc,
            title = safe_html(&f.title),
            entry = safe_html(&f.entry_route),
            hops_w = hops_w,
            svg_defs = svg_defs,
            svg_nodes = svg_nodes,
            evidence_html = evidence_html
        ));
    }

    if graph.findings.len() > MAX_HTML_CARDS {
        cards.push_str(&format!(
            "<div class=\"empty-card\">Showing first {MAX_HTML_CARDS} of {} findings — export SARIF for the complete set.</div>",
            graph.findings.len()
        ));
    }

    format!(
        "<!doctype html>
<html lang=\"en\">
<head>
<meta charset=\"utf-8\">
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">
<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; form-action 'none'\">
<title>ShellMind Guard Report — {project}</title>
<style>
  body {{ background:#0d1117; color:#c9d1d9; font-family:system-ui,-apple-system,sans-serif; margin:0; padding:24px; }}
  .wrap {{ max-width:1100px; margin:0 auto; }}
  h1 {{ margin:0 0 8px; font-size:22px; color:#f0f6fc; }}
  .stats {{ display:flex; gap:12px; margin:16px 0 24px; flex-wrap:wrap; }}
  .stat {{ background:#161b22; border:1px solid #30363d; border-radius:8px; padding:10px 16px; font-size:13px; }}
  .card {{ background:#161b22; border:1px solid #30363d; border-radius:10px; padding:16px; margin-bottom:16px; }}
  .card-head {{ display:flex; align-items:center; gap:10px; font-size:15px; margin-bottom:8px; cursor:pointer; flex-wrap:wrap; }}
  .empty-card {{ background:#161b22; border:1px dashed #30363d; border-radius:10px; padding:20px; color:#8b949e; text-align:center; margin-bottom:16px; }}
  .badge {{ padding:2px 8px; border-radius:99px; font-size:11px; font-weight:700; }}
  .badge-proven {{ background:#da3633; color:#fff; }}
  .badge-mitigated {{ background:#238636; color:#fff; }}
  .badge-suspect {{ background:#d29922; color:#0d1117; }}
  .conf {{ font-size:11px; font-weight:600; padding:1px 7px; border-radius:4px; border:1px solid #30363d; }}
  .conf-proven {{ color:#ff7b72; border-color:#da3633; }}
  .conf-confirmed {{ color:#58a6ff; border-color:#1f6feb; }}
  .conf-heuristic {{ color:#d29922; border-color:#9e6a03; }}
  .sev {{ font-size:11px; color:#8b949e; border:1px solid #30363d; padding:1px 6px; border-radius:4px; }}
  .route {{ font-size:13px; color:#8b949e; margin-bottom:10px; }}
  .svg-wrap {{ overflow-x:auto; background:#0d1117; border:1px solid #21262d; border-radius:8px; padding:6px; }}
  .proof {{ margin-top:10px; background:#0d1117; border-left:3px solid #da3633; padding:10px 12px; font-size:13px; }}
  .attest {{ margin-top:20px; font-size:12px; color:#8b949e; border-top:1px solid #21262d; padding-top:12px; }}
  code {{ font-family:ui-monospace,SFMono-Regular,monospace; color:#79c0ff; }}
</style>
</head>
<body>
<div class=\"wrap\">
  <h1>ShellMind Guard Multi-File Security &amp; Logic Graph — {project}</h1>
  <div class=\"stats\">
    <div class=\"stat\">Parsed Files: <strong>{files}</strong></div>
    <div class=\"stat\">Symbols: <strong>{syms}</strong></div>
    <div class=\"stat\">Edges: <strong>{edges}</strong></div>
    <div class=\"stat\">Routes: <strong>{routes}</strong></div>
    <div class=\"stat\">Findings: <strong>{total}</strong></div>
    <div class=\"stat\">PROVEN: <strong style=\"color:#f85149\">{proven}</strong></div>
  </div>
  {cards}
  <div class=\"attest\">Generated by ShellMind Guard (offline HTML, zero scripts) · attestation digest: <code>blake3:{digest}</code></div>
</div>
</body>
</html>",
        project = safe_html(project_name),
        files = graph.parsed_files,
        syms = graph.symbol_count,
        edges = graph.edge_count,
        routes = graph.route_entries,
        total = graph.findings.len(),
        proven = proven_count,
        cards = cards,
        digest = short_digest
    )
}

fn percent_encode_uri_path(s: &str) -> String {
    let normalized = s.replace('\\', "/");
    let leading_slash = normalized.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in normalized.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(seg),
        }
    }
    let clean = if leading_slash {
        format!("/{}", parts.join("/"))
    } else {
        parts.join("/")
    };
    let mut out = String::with_capacity(clean.len());
    for b in clean.bytes() {
        let safe = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b'~');
        if safe {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{:02X}", b));
        }
    }
    out
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_percent_encode_uri_path_normalizes_windows_backslashes() {
        assert_eq!(
            percent_encode_uri_path("crates\\smg-graph\\src\\ast.rs"),
            "crates/smg-graph/src/ast.rs"
        );
    }

    #[test]
    fn test_cyclonedx_vex_and_sarif_digest() {
        let deps = vec![
            ResolvedDependency {
                ecosystem: "npm".into(),
                name: "axios".into(),
                version: "1.5.0".into(),
                line: 4,
            },
            ResolvedDependency {
                ecosystem: "npm".into(),
                name: "lodash".into(),
                version: "4.17.20".into(),
                line: 5,
            },
        ];
        let findings = vec![
            LatticeFinding {
                id: "SMG-DEP-001".into(),
                rule_id: "SMG-DEP-001".into(),
                severity: "HIGH".into(),
                title: "Vulnerable dependency `axios@1.5.0`".into(),
                file: "package-lock.json".into(),
                line: 4,
                status: "SUSPECT".into(),
                confidence: Confidence::Confirmed,
                entry_route: "package-lock.json:4".into(),
                sink_kind: smg_graph::SinkKind::DependencyRisk,
                missing_guard: smg_graph::GuardKind::DependencyPolicy,
                witness_path: Vec::new(),
                remediation: "Upgrade axios.".into(),
                proof_reasons: vec!["ManifestVersionMatch".into(), "ReachableImport".into()],
            },
            LatticeFinding {
                id: "SMG-DEP-002".into(),
                rule_id: "SMG-DEP-001".into(),
                severity: "HIGH".into(),
                title: "Vulnerable dependency `lodash@4.17.20`".into(),
                file: "package-lock.json".into(),
                line: 5,
                status: "SUSPECT".into(),
                confidence: Confidence::Confirmed,
                entry_route: "package-lock.json:5".into(),
                sink_kind: smg_graph::SinkKind::DependencyRisk,
                missing_guard: smg_graph::GuardKind::DependencyPolicy,
                witness_path: Vec::new(),
                remediation: "Upgrade lodash.".into(),
                proof_reasons: vec!["ManifestVersionMatch".into(), "DeclaredUnusedVEX".into()],
            },
        ];

        let sarif = to_sarif_json(&findings, &[]);
        assert!(sarif.contains("blake3ReportDigest"));

        let vex = to_cyclonedx_vex_json("demo-app", &deps, &findings, &[]);
        assert!(vex.contains("CycloneDX"));
        assert!(vex.contains("pkg:npm/axios@1.5.0"));
        assert!(vex.contains("not_affected"));
        assert!(vex.contains("code_not_reachable"));
        assert!(vex.contains("smg:blake3_digest"));
    }

    #[test]
    fn test_sprint4_cyclonedx_9_ecosystem_purls_and_4_tier_vex() {
        let deps = vec![
            ResolvedDependency {
                ecosystem: "Maven".into(),
                name: "log4j-core".into(),
                version: "2.14.1".into(),
                line: 10,
            },
            ResolvedDependency {
                ecosystem: "Packagist".into(),
                name: "symfony/http-kernel".into(),
                version: "5.4.0".into(),
                line: 12,
            },
            ResolvedDependency {
                ecosystem: "RubyGems".into(),
                name: "rack".into(),
                version: "2.2.3".into(),
                line: 14,
            },
            ResolvedDependency {
                ecosystem: "Pub".into(),
                name: "http_parser".into(),
                version: "4.0.2".into(),
                line: 16,
            },
            ResolvedDependency {
                ecosystem: "NuGet".into(),
                name: "Newtonsoft.Json".into(),
                version: "12.0.1".into(),
                line: 18,
            },
            ResolvedDependency {
                ecosystem: "npm".into(),
                name: "lodash".into(),
                version: "4.17.15".into(),
                line: 20,
            },
        ];
        let findings = vec![
            LatticeFinding {
                id: "SMG-DEP-PROVEN".into(),
                rule_id: "SMG-DEP-001".into(),
                severity: "CRITICAL".into(),
                title: "Vulnerable dependency `log4j-core@2.14.1`".into(),
                file: "pom.xml".into(),
                line: 10,
                status: "SUSPECT".into(),
                confidence: Confidence::Confirmed,
                entry_route: "pom.xml:10".into(),
                sink_kind: smg_graph::SinkKind::DependencyRisk,
                missing_guard: smg_graph::GuardKind::DependencyPolicy,
                witness_path: Vec::new(),
                remediation: "Upgrade log4j-core.".into(),
                proof_reasons: vec!["ProvenRouteSymbolVEX".into()],
            },
            LatticeFinding {
                id: "SMG-DEP-SAFEAPI".into(),
                rule_id: "SMG-DEP-001".into(),
                severity: "HIGH".into(),
                title: "Vulnerable dependency `lodash@4.17.15`".into(),
                file: "package-lock.json".into(),
                line: 20,
                status: "SUSPECT".into(),
                confidence: Confidence::Heuristic,
                entry_route: "package-lock.json:20".into(),
                sink_kind: smg_graph::SinkKind::DependencyRisk,
                missing_guard: smg_graph::GuardKind::DependencyPolicy,
                witness_path: Vec::new(),
                remediation: "Upgrade lodash.".into(),
                proof_reasons: vec!["ImportedSafeApiOnlyVEX".into()],
            },
        ];

        let vex = to_cyclonedx_vex_json("polyglot-app", &deps, &findings, &[]);
        assert!(vex.contains("pkg:maven/log4j-core@2.14.1"));
        assert!(vex.contains("pkg:composer/symfony/http-kernel@5.4.0"));
        assert!(vex.contains("pkg:gem/rack@2.2.3"));
        assert!(vex.contains("pkg:pub/http_parser@4.0.2"));
        assert!(vex.contains("pkg:nuget/Newtonsoft.Json@12.0.1"));
        assert!(vex.contains("\"state\": \"exploitable\""));
        assert!(vex.contains("\"justification\": \"code_not_reachable\""));
        assert!(!vex.contains("vulnerable_code_not_in_execute_path"));
        let sarif = to_sarif_json(&findings, &[]);
        assert!(sarif.contains("\"vexProvenance\": \"ProvenRouteSymbol\""));
        assert!(sarif.contains("\"vexProvenance\": \"ImportedSafeApiOnly\""));
        // SARIF 2.1.0: empty witness_path must omit `codeFlows` completely
        assert!(
            !sarif.contains("\"codeFlows\""),
            "empty witness_path must omit codeFlows in SARIF 2.1.0"
        );
        // Scoped npm PURL percent-encodes `@` cleanly and escape_html escapes single quotes
        assert_eq!(
            build_purl("npm", "@scope/pkg", "1.2.3"),
            "pkg:npm/%40scope/pkg@1.2.3"
        );
        assert_eq!(escape_html("a'b\"c<d>"), "a&#39;b&quot;c&lt;d&gt;");
    }

    #[test]
    fn test_phase6_sarif_schema_redaction_and_pr_markdown() {
        let fake_tok = concat!("sk_live_", "51H9xK2L8mNpQ4rStUvWxYz78");
        let redacted = redact_secrets_in_text(&format!("Found key {fake_tok} in config"));
        assert!(redacted.contains("sk_live_****Yz78"), "got: {redacted}");
        assert!(!redacted.contains("51H9xK2L8mNpQ4rStUvWx"));

        let findings = vec![
            LatticeFinding {
                id: "SMG-SEC-001".into(),
                rule_id: "SMG-SEC-STRIPE".into(),
                severity: "CRITICAL".into(),
                title: format!("Exposed Stripe key {fake_tok}"),
                file: "src\\pay.ts".into(),
                line: 12,
                status: "SUSPECT_UNGUARDED".into(),
                confidence: Confidence::Confirmed,
                entry_route: "src/pay.ts:12".into(),
                sink_kind: smg_graph::SinkKind::SecretLeak,
                missing_guard: smg_graph::GuardKind::SecretPolicy,
                witness_path: vec![smg_graph::TraceHop {
                    file: "src\\pay.ts".into(),
                    symbol: "charge".into(),
                    line: 12,
                }],
                remediation: "Rotate key and move to env.".into(),
                proof_reasons: vec!["ConfirmedSecret".into()],
            },
            LatticeFinding {
                id: "SMG-HEUR-001".into(),
                rule_id: "SMG-CFG-001".into(),
                severity: "LOW".into(),
                title: "Heuristic hint".into(),
                file: "src/cfg.ts".into(),
                line: 3,
                status: "SUSPECT_UNGUARDED".into(),
                confidence: Confidence::Heuristic,
                entry_route: "src/cfg.ts:3".into(),
                sink_kind: smg_graph::SinkKind::Misconfiguration,
                missing_guard: smg_graph::GuardKind::ConfigPolicy,
                witness_path: Vec::new(),
                remediation: "Review config.".into(),
                proof_reasons: Vec::new(),
            },
        ];

        let sarif_str = to_sarif_json(&findings, &[]);
        assert!(!sarif_str.contains("51H9xK2L8mNpQ4rStUvWx"));
        let sarif: serde_json::Value = serde_json::from_str(&sarif_str).unwrap();
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(
            sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"]["artifactLocation"]
                ["uri"],
            "src/pay.ts"
        );
        assert!(sarif["runs"][0]["results"][0]["codeFlows"].is_array());

        let pr_md = to_pr_markdown_summary(&findings, &[]);
        assert!(pr_md.contains("SMG-SEC-STRIPE"));
        assert!(pr_md.contains("sk_live_****Yz78"));
        assert!(!pr_md.contains("SMG-CFG-001"));
        assert!(pr_md.contains("1 heuristic finding(s) collapsed"));
    }

    #[test]
    fn test_phase0_rpt009_hardened_secret_redaction() {
        // 1. PEM private key block
        let pem = concat!(
            "-----BEGIN RSA ",
            "PRIVATE KEY-----\nMIIEpAIBAAKCAQEAsupersecretkeybytes\n-----END RSA ",
            "PRIVATE KEY-----"
        );
        let red_pem = redact_secrets_in_text(pem);
        assert!(!red_pem.contains("supersecretkeybytes"), "got: {red_pem}");
        assert!(red_pem.contains("[REDACTED]"));

        // 2. DB URI password
        let uri = "DATABASE_URL=postgres://admin:S3cr3tP4ss!@db.internal:5432/prod";
        let red_uri = redact_secrets_in_text(uri);
        assert!(!red_uri.contains("S3cr3tP4ss!"), "got: {red_uri}");
        assert!(red_uri.contains("postgres://admin:****@db.internal:5432/prod"));

        // 3. Safe URI without password stays intact
        let safe_uri = "postgres://db.internal:5432/prod";
        assert_eq!(redact_secrets_in_text(safe_uri), safe_uri);

        // 4. 3-segment JWT
        let jwt = concat!(
            "Bearer ",
            "eyJhbGciOiJIUzI1NiJ9.",
            "eyJzdWIiOiJ1c2VyMTIzIn0.",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        );
        let red_jwt = redact_secrets_in_text(jwt);
        assert!(
            !red_jwt.contains("eyJzdWIiOiJ1c2VyMTIzIn0"),
            "got: {red_jwt}"
        );
        assert!(red_jwt.contains("eyJ****sw5c"), "got: {red_jwt}");

        // 5. Modern provider prefix
        let gsk = concat!("gsk_", "aBcDeFgHiJkLmNoPqRsTuVwXyZ1234");
        let red_gsk = redact_secrets_in_text(gsk);
        assert_eq!(red_gsk, "gsk_****1234");
    }

    #[test]
    fn test_phase4_compound_chains_sarif_pr_and_safe_autofix() {
        let f_auth = LatticeFinding {
            id: "SMG-AUTH-001".into(),
            rule_id: "SMG-AUTH-001".into(),
            severity: "HIGH".into(),
            title: "Missing auth".into(),
            file: "src/orders.ts".into(),
            line: 10,
            status: "SUSPECT_UNGUARDED".into(),
            confidence: Confidence::Confirmed,
            entry_route: "POST /orders".into(),
            sink_kind: smg_graph::SinkKind::AuthMutation,
            missing_guard: smg_graph::GuardKind::Auth,
            witness_path: vec![],
            remediation: "Add auth".into(),
            proof_reasons: vec![],
        };
        let f_sqli = LatticeFinding {
            id: "SMG-SQLI-001".into(),
            rule_id: "SMG-SQLI-001".into(),
            severity: "CRITICAL".into(),
            title: "SQL injection".into(),
            file: "src/orders.ts".into(),
            line: 25,
            status: "SUSPECT_UNGUARDED".into(),
            confidence: Confidence::Confirmed,
            entry_route: "POST /orders".into(),
            sink_kind: smg_graph::SinkKind::SqlInjection,
            missing_guard: smg_graph::GuardKind::SqlSanitizer,
            witness_path: vec![],
            remediation: "Parameterize query".into(),
            proof_reasons: vec![],
        };
        let findings = vec![f_auth, f_sqli];

        let sarif = to_sarif_json(&findings, &[]);
        assert!(sarif.contains("\"schemaVersion\": \"4.0\""));
        assert!(sarif.contains("\"compoundAttackChains\""));
        assert!(sarif.contains("AUTH_TO_DATA_OR_ADMIN"));

        let pr_md = to_pr_markdown_summary(&findings, &[]);
        assert!(pr_md.contains("### Cross-Layer Compound Attack Chains"));
        assert!(pr_md.contains("`auth -> sqli`"));

        let diff = suggest_safe_autofix_diff(
            "SMG-K8S-001",
            "k8s\\deploy.yaml",
            14,
            "          privileged: true",
        )
        .expect("SAFE_AUTOFIX diff expected");
        assert!(diff.contains("--- a/k8s/deploy.yaml"));
        assert!(diff.contains("+          privileged: false"));
    }

    #[test]
    fn test_p2_b10_061_062_070_html_md_and_redaction_negative_controls() {
        let secret_key = concat!("sk_live_", "99XyzAbCdEfGhIjKlMnOpQrStUvWx");
        let https_cred = "https://alice:SuperSecret99@api.example.com/v1";
        let safe_path = "https://example.com/foo:bar@baz";
        let bearer_opaque = concat!("Bearer ", "opaque_secret_token_9876");
        let red_https = redact_secrets_in_text(https_cred);
        assert!(!red_https.contains("SuperSecret99"));
        assert!(red_https.contains("https://alice:****@api.example.com/v1"));
        assert_eq!(redact_secrets_in_text(safe_path), safe_path);
        let red_bearer = redact_secrets_in_text(bearer_opaque);
        assert!(!red_bearer.contains("opaque_secret_token_9876"));
        assert!(red_bearer.contains("Bearer ****9876"));

        let f = LatticeFinding {
            id: "SMG-XSS-1".into(),
            rule_id: "SMG-XSS-001".into(),
            severity: "HIGH".into(),
            title: "<img onerror=alert(1)> \x1b[31mboom\x1b[0m".into(),
            file: "src/a.js".into(),
            line: 5,
            status: "OPEN".into(),
            confidence: Confidence::Confirmed,
            entry_route: "GET /x".into(),
            sink_kind: smg_graph::SinkKind::Xss,
            missing_guard: smg_graph::GuardKind::XssSanitizer,
            witness_path: vec![smg_graph::TraceHop {
                file: format!("src/{secret_key}\x1b[31m\u{202E}evil.js"),
                symbol: "sym`break\nline".into(),
                line: 5,
            }],
            remediation: "Escape output".into(),
            proof_reasons: vec![],
        };
        let graph = GraphAnalysisResult {
            parsed_files: 1,
            symbol_count: 1,
            edge_count: 1,
            route_entries: 1,
            active_domains: vec![],
            findings: vec![f.clone()],
            route_schemas: vec![],
            degraded_files: 0,
        };
        let html = to_html_graph("</title><script>alert(1)</script>", &graph, &[]);
        assert!(html.contains("Content-Security-Policy"));
        assert!(html.contains("name=\"viewport\""));
        assert!(html.contains("<clipPath"));
        assert!(html.contains("role=\"img\""));
        assert!(html.contains("background:#d29922; color:#0d1117;"));
        assert!(!html.contains("<script"));
        assert!(!html.contains("99XyzAbCdEfGhIjKlMnOpQrStUvWx"));
        assert!(!html.contains('\x1b'));
        assert!(!html.contains('\u{202E}'));

        let pr_md = to_pr_markdown_summary_with_codemods(&[f], &[], |_| {
            Some("```diff\n+safe()\n```".to_string())
        });
        assert!(pr_md.contains("````diff"));
        assert!(!pr_md.contains("<img onerror="));
        assert!(pr_md.contains("&lt;img onerror="));
        assert!(!pr_md.contains("99XyzAbCdEfGhIjKlMnOpQrStUvWx"));
        assert!(!pr_md.contains("sym`break\nline"));

        // Empty state card renders cleanly
        let empty_graph = GraphAnalysisResult {
            parsed_files: 0,
            symbol_count: 0,
            edge_count: 0,
            route_entries: 0,
            active_domains: vec![],
            findings: vec![],
            route_schemas: vec![],
            degraded_files: 0,
        };
        let empty_html = to_html_graph("clean", &empty_graph, &[]);
        assert!(empty_html.contains("No findings detected."));
    }
}
