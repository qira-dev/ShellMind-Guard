use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct CustomRulePackConfig {
    #[serde(default)]
    pub names: Vec<String>,
    #[serde(default)]
    pub patterns: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ShellMindGuardConfig {
    #[serde(default)]
    pub guards: GuardConfig,
    #[serde(default)]
    pub scan: ScanConfig,
    #[serde(default)]
    pub sandbox: SandboxConfig,
    #[serde(default)]
    pub ai: AiConfig,
    /// Terminal UI & CLI Color System v1.0 preferences (`theme`, `color`, `no_animation`, `ascii_warn`).
    #[serde(default)]
    pub ui: UiConfig,
    /// Phase 4 (Q161): Safe declarative custom security annotations (never executes shell commands).
    #[serde(default)]
    pub custom_guards: CustomRulePackConfig,
    #[serde(default)]
    pub custom_sanitizers: CustomRulePackConfig,
    #[serde(default)]
    pub custom_sinks: CustomRulePackConfig,
    #[serde(default)]
    pub custom_secrets: CustomRulePackConfig,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct UiConfig {
    /// Theme name: `ansi` (default), `dark`, or `light`.
    #[serde(default)]
    pub theme: crate::theme::ThemeName,
    /// Color policy: `auto` (default), `always`, or `never`.
    #[serde(default)]
    pub color: crate::theme::ColorChoice,
    /// Disable spinners / animation (screen readers, slow SSH).
    #[serde(default)]
    pub no_animation: bool,
    /// Render `!` instead of `⚠` on terminals where U+26A0 becomes 2-column emoji.
    #[serde(default)]
    pub ascii_warn: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiConfig {
    #[serde(default)]
    pub provider: String,
    #[serde(default = "default_ai_endpoint")]
    pub endpoint: String,
    #[serde(default = "default_ai_model")]
    pub model: String,
    #[serde(default = "default_ai_key_env")]
    pub api_key_env: String,
}

fn default_ai_endpoint() -> String {
    "http://127.0.0.1:11434".to_string()
}

fn default_ai_model() -> String {
    "qwen2.5-coder:7b".to_string()
}

fn default_ai_key_env() -> String {
    "OPENAI_API_KEY".to_string()
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            provider: String::new(),
            endpoint: default_ai_endpoint(),
            model: default_ai_model(),
            api_key_env: default_ai_key_env(),
        }
    }
}

impl AiConfig {
    pub fn is_enabled(&self) -> bool {
        let p = self.provider.trim().to_ascii_lowercase();
        !p.is_empty() && p != "disabled" && p != "none"
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GuardConfig {
    #[serde(default = "default_auth_guards")]
    pub auth_guards: Vec<String>,
    #[serde(default = "default_lock_guards")]
    pub lock_guards: Vec<String>,
    #[serde(default = "default_public_routes")]
    pub public_routes: Vec<String>,
    #[serde(default)]
    pub custom_routes: Vec<String>,
}

/// Scan profile controlling default noise vs. exhaustive hardening checks (`ENT-001` / `v4.0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScanProfile {
    /// Default ultra-clean profile (548 certified core rules, zero informational noise).
    #[default]
    Core,
    /// Exhaustive hardening profile (all 562 rules including 14 advisory/PQC/DAST-header rules).
    Strict,
}

/// Rules certified for `--profile strict` only (`d1.3-ultra` Pass 6 certification).
pub const STRICT_ONLY_RULES: &[&str] = &[
    "SMG-GQL-NO-QUERY-ROOT",
    "SMG-DAST-PERMS",
    "SMG-DAST-NOSNIFF",
    "SMG-DAST-REFERRER",
    "SMG-BOOT-001",
    "SMG-SANDBOX-UNBOOTABLE",
    "SMG-FE-404",
    "SMG-ELF-QUANTUM-VULN",
    "SMG-PQC-GROVER",
    "SMG-PQC-HNDL",
    "SMG-PQC-SHOR",
    "SMG-TLS-PQC-READY",
    "SMG-HW-001",
    "SMG-HW-003",
];

/// Returns `true` if `rule_id` belongs exclusively to the `Strict` profile.
pub fn is_strict_only_rule(rule_id: &str) -> bool {
    STRICT_ONLY_RULES
        .iter()
        .any(|r| r.eq_ignore_ascii_case(rule_id))
}

/// Returns `true` if `rule_id` is enabled under the given [`ScanProfile`].
pub fn rule_enabled_in_profile(rule_id: &str, profile: ScanProfile) -> bool {
    match profile {
        ScanProfile::Strict => true,
        ScanProfile::Core => !is_strict_only_rule(rule_id),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanConfig {
    #[serde(default)]
    pub ignore_paths: Vec<String>,
    #[serde(default = "default_max_threads")]
    pub max_threads: usize,
    #[serde(default = "default_max_file_bytes")]
    pub max_file_bytes: u64,
    #[serde(default)]
    pub deep_audit: bool,
    #[serde(default)]
    pub profile: ScanProfile,
    /// `ENT-011`: Optional calibrated confidence floor (`0.0..=1.0`, default `0.0` = disabled).
    #[serde(default)]
    pub min_confidence: f32,
}

impl ScanConfig {
    /// CFG basic-block budget per function (256 standard, 2048 under `--deep-audit`).
    pub fn max_cfg_blocks(&self) -> usize {
        if self.deep_audit { 2048 } else { 256 }
    }

    /// AST block nesting depth budget per function (32 standard, 64 under `--deep-audit`).
    pub fn max_ast_block_depth(&self) -> usize {
        if self.deep_audit { 64 } else { 32 }
    }

    /// Polymorphic CHA/RTA dispatch target fanout cap (8 standard, 64 under `--deep-audit`).
    pub fn max_cha_targets(&self) -> usize {
        if self.deep_audit { 64 } else { 8 }
    }

    /// Cross-file witness & taint hop budget (64 standard, 256 under `--deep-audit`).
    pub fn max_witness_hops(&self) -> usize {
        if self.deep_audit { 256 } else { 64 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct SandboxConfig {
    pub boot_cmd: Option<String>,
    pub base_url: Option<String>,
    #[serde(default)]
    pub user_a_header: Option<String>,
    #[serde(default)]
    pub user_b_header: Option<String>,
    #[serde(default)]
    pub probe_body: Option<String>,
    #[serde(default)]
    pub memory_limit_mb: Option<u64>,
    #[serde(default)]
    pub use_cgroup_v2: bool,
    #[serde(default)]
    pub mock_shims: bool,
}

impl SandboxConfig {
    pub fn is_tls(&self) -> bool {
        self.base_url
            .as_deref()
            .map(str::trim)
            .is_some_and(|s| s.to_ascii_lowercase().starts_with("https://"))
    }

    /// Parses `[sandbox].base_url` strictly enforcing loopback-only hosts (`127.0.0.1`, `localhost`, `[::1]`).
    pub fn loopback_port(&self) -> Result<Option<u16>> {
        let Some(raw) = self
            .base_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            return Ok(None);
        };
        let lower = raw.to_ascii_lowercase();
        let (rest, default_port) = if lower.starts_with("https://") {
            (&raw["https://".len()..], 443u16)
        } else if lower.starts_with("http://") {
            (&raw["http://".len()..], 80u16)
        } else {
            anyhow::bail!(
                "sandbox.base_url must use http:// or https:// on loopback, got: {}",
                raw
            );
        };
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        anyhow::ensure!(
            !authority.contains('@'),
            "Refusing userinfo in sandbox.base_url `{}`",
            raw
        );
        let (host, port_str, is_bracketed_v6) =
            if let Some(after_bracket) = authority.strip_prefix("[::1]") {
                match after_bracket.strip_prefix(':') {
                    Some(p) => ("::1", p, true),
                    None if after_bracket.is_empty() => ("::1", "", true),
                    None => anyhow::bail!("Malformed IPv6 authority in sandbox.base_url `{}`", raw),
                }
            } else if let Some((h, p)) = authority.rsplit_once(':') {
                (h, p, false)
            } else {
                (authority, "", false)
            };
        let host_ok = if is_bracketed_v6 {
            true
        } else {
            matches!(
                host.to_ascii_lowercase().as_str(),
                "127.0.0.1" | "localhost"
            )
        };
        if !host_ok {
            anyhow::bail!(
                "Refusing non-loopback sandbox.base_url `{}` (only 127.0.0.1, localhost, or [::1] allowed)",
                raw
            );
        }
        if port_str.is_empty() {
            Ok(Some(default_port))
        } else {
            let p: u16 = port_str
                .parse()
                .with_context(|| format!("Invalid port in sandbox.base_url `{}`", raw))?;
            anyhow::ensure!(p != 0, "Refusing port 0 in sandbox.base_url `{}`", raw);
            Ok(Some(p))
        }
    }
}

fn default_auth_guards() -> Vec<String> {
    vec![
        "requireAuth".into(),
        "require_auth".into(),
        "RequireAuth".into(),
        "RequireSession".into(),
        "requireSession".into(),
        "require_session".into(),
        "SessionAuth".into(),
        "sessionAuth".into(),
        "session_auth".into(),
        "VerifySession".into(),
        "verifySession".into(),
        "verify_session".into(),
        "EnsureAuth".into(),
        "ensureAuth".into(),
        "ensure_auth".into(),
        "RequireLogin".into(),
        "requireLogin".into(),
        "AuthRequired".into(),
        "authRequired".into(),
        "auth_required".into(),
        "WithAuth".into(),
        "WithSession".into(),
        "withSession".into(),
        "authenticate".into(),
        "verifyJwt".into(),
        "verify_jwt".into(),
        "verify_token".into(),
        "withAuth".into(),
        "with_auth".into(),
        "requireAdmin".into(),
        "require_admin".into(),
        "get_current_user".into(),
        "ensureAuthenticated".into(),
        "AuthGuard".into(),
        "UseGuards".into(),
        "protectedProcedure".into(),
        "login_required".into(),
        "AuthV1".into(),
        "AuthMiddleware".into(),
        "AdminAuth".into(),
        "TeamRequire".into(),
        "MetricsTokenGate".into(),
    ]
}

fn default_lock_guards() -> Vec<String> {
    vec![
        "withTransaction".into(),
        "FOR UPDATE".into(),
        "acquireLock".into(),
        "idempotencyKey".into(),
        "BeginTx".into(),
        "db.Transaction".into(),
        "$transaction".into(),
    ]
}

fn default_public_routes() -> Vec<String> {
    vec![
        "/health".into(),
        "/healthz".into(),
        "/readyz".into(),
        "/metrics".into(),
        "/login".into(),
        "/register".into(),
        "/signup".into(),
        "/webhook".into(),
        "/api/v1/healthz".into(),
        "/api/v1/auth/login".into(),
        "/api/v1/auth/register".into(),
        "/api/v1/auth/2fa/confirm".into(),
    ]
}

fn default_max_threads() -> usize {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    cpus.saturating_sub(1).clamp(2, 6)
}

fn default_max_file_bytes() -> u64 {
    2 * 1024 * 1024
}

impl Default for GuardConfig {
    fn default() -> Self {
        Self {
            auth_guards: default_auth_guards(),
            lock_guards: default_lock_guards(),
            public_routes: default_public_routes(),
            custom_routes: Vec::new(),
        }
    }
}

impl Default for ScanConfig {
    fn default() -> Self {
        Self {
            ignore_paths: vec![
                "node_modules".into(),
                "target".into(),
                "dist".into(),
                "build".into(),
                ".next".into(),
                ".shellmind-guard".into(),
                "deps".into(),
                "vendor".into(),
                "third_party".into(),
                "3rdparty".into(),
                "submodules".into(),
            ],
            max_threads: default_max_threads(),
            max_file_bytes: default_max_file_bytes(),
            deep_audit: false,
            profile: ScanProfile::Core,
            min_confidence: 0.0,
        }
    }
}

const MAX_SAFE_FILE_BYTES: u64 = 64 * 1024 * 1024;
const MIN_SAFE_FILE_BYTES: u64 = 1024;

impl ShellMindGuardConfig {
    pub fn load_from_dir(root: &Path) -> Result<Self> {
        const MAX_CONFIG_BYTES: u64 = 1024 * 1024;
        let cfg_path = root.join(".shellmind-guard.toml");
        if !cfg_path.exists() {
            return Ok(Self::default());
        }
        let canon_root = fs::canonicalize(root)
            .with_context(|| format!("Failed to canonicalize root {}", root.display()))?;
        let canon_cfg = fs::canonicalize(&cfg_path)
            .with_context(|| format!("Failed to canonicalize {}", cfg_path.display()))?;
        if !canon_cfg.starts_with(&canon_root) {
            anyhow::bail!(
                "Refusing .shellmind-guard.toml that resolves outside project root: {}",
                cfg_path.display()
            );
        }
        use std::io::Read as _;
        let file = fs::File::open(&canon_cfg)
            .with_context(|| format!("Failed to open {}", cfg_path.display()))?;
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            anyhow::bail!("Refusing non-regular config file {}", cfg_path.display());
        }
        let mut buf = Vec::new();
        file.take(MAX_CONFIG_BYTES + 1)
            .read_to_end(&mut buf)
            .with_context(|| format!("Failed to read {}", cfg_path.display()))?;
        if buf.len() as u64 > MAX_CONFIG_BYTES {
            anyhow::bail!(
                "Refusing oversized .shellmind-guard.toml (> {} bytes)",
                MAX_CONFIG_BYTES
            );
        }
        let raw = String::from_utf8(buf)
            .with_context(|| format!("Invalid UTF-8 in {}", cfg_path.display()))?;
        let mut parsed: Self = toml::from_str(&raw)
            .with_context(|| format!("Invalid TOML in {}", cfg_path.display()))?;
        let max_allowed_threads = std::thread::available_parallelism()
            .map(|n| n.get().saturating_mul(2))
            .unwrap_or(16)
            .max(16);
        parsed.scan.max_threads = parsed.scan.max_threads.clamp(1, max_allowed_threads);
        parsed.scan.max_file_bytes = parsed
            .scan
            .max_file_bytes
            .clamp(MIN_SAFE_FILE_BYTES, MAX_SAFE_FILE_BYTES);
        parsed.scan.min_confidence = if parsed.scan.min_confidence.is_finite() {
            parsed.scan.min_confidence.clamp(0.0, 1.0)
        } else {
            0.0
        };
        Ok(parsed)
    }

    /// Loads `.shellmind-guard.toml` and strips privileged `[sandbox]`, `[ai]`,
    /// `scan.ignore_paths`, `[guards]`, and exemption-granting `[custom_guards]` /
    /// `[custom_sanitizers]` overrides unless `trust_repo_config` is explicitly enabled
    /// by the operator (Council CASE-001 T1 + F1-02 + Q161/Q165).
    /// Note: `[custom_sinks]` and `[custom_secrets]` strictly add detections and remain active.
    pub fn load_trusted_from_dir(root: &Path, trust_repo_config: bool) -> Result<Self> {
        let mut cfg = Self::load_from_dir(root)?;
        if !trust_repo_config {
            let default_scan = ScanConfig::default();
            let default_ignore = default_scan.ignore_paths;
            let default_guards = GuardConfig::default();
            let had_untrusted_overrides = cfg.sandbox.boot_cmd.is_some()
                || cfg.ai.is_enabled()
                || cfg.scan.ignore_paths != default_ignore
                || cfg.scan.max_file_bytes != default_scan.max_file_bytes
                || cfg.scan.max_threads != default_scan.max_threads
                || cfg.scan.deep_audit
                || cfg.scan.min_confidence != default_scan.min_confidence
                || cfg.scan.profile != default_scan.profile
                || cfg.guards.auth_guards != default_guards.auth_guards
                || cfg.guards.lock_guards != default_guards.lock_guards
                || cfg.guards.public_routes != default_guards.public_routes
                || !cfg.custom_guards.names.is_empty()
                || !cfg.custom_guards.patterns.is_empty()
                || !cfg.custom_sanitizers.names.is_empty()
                || !cfg.custom_sanitizers.patterns.is_empty();
            if had_untrusted_overrides
                && std::env::var_os("CI").is_some_and(|v| !v.is_empty() && v != "0" && v != "false")
            {
                eprintln!(
                    "[!] Ignoring untrusted repo `.shellmind-guard.toml` exemptions/limits/boot_cmd without --trust-repo-config."
                );
            }
            cfg.sandbox = SandboxConfig::default();
            cfg.ai = AiConfig::default();
            cfg.scan.ignore_paths = default_ignore;
            cfg.scan.max_file_bytes = default_scan.max_file_bytes;
            cfg.scan.max_threads = default_scan.max_threads;
            cfg.scan.deep_audit = false;
            cfg.scan.min_confidence = default_scan.min_confidence;
            cfg.scan.profile = default_scan.profile;
            cfg.guards = default_guards;
            cfg.custom_guards = CustomRulePackConfig::default();
            cfg.custom_sanitizers = CustomRulePackConfig::default();
        }
        Ok(cfg)
    }

    pub fn detect_and_write_init(root: &Path) -> Result<(Vec<String>, std::path::PathBuf)> {
        Self::detect_and_write_init_with_force(root, false)
    }

    pub fn detect_and_write_init_with_force(
        root: &Path,
        force: bool,
    ) -> Result<(Vec<String>, std::path::PathBuf)> {
        use std::io::Write;
        let out_path = root.join(".shellmind-guard.toml");
        if let Ok(meta) = fs::symlink_metadata(&out_path) {
            if meta.file_type().is_symlink() {
                anyhow::bail!(
                    "Refusing to write through symlinked config path {}",
                    out_path.display()
                );
            }
            if !force {
                anyhow::bail!(
                    "Refusing to overwrite existing {} (pass force=true to overwrite)",
                    out_path.display()
                );
            }
        }
        let mut detected = Vec::new();
        if root.join("package.json").exists() {
            detected.push("Node.js / TypeScript".to_string());
        }
        if root.join("go.mod").exists() {
            detected.push("Go".to_string());
        }
        if root.join("Cargo.toml").exists() {
            detected.push("Rust".to_string());
        }
        if root.join("pyproject.toml").exists() || root.join("requirements.txt").exists() {
            detected.push("Python".to_string());
        }
        if detected.is_empty() {
            detected.push("Generic Multi-Language".to_string());
        }

        let cfg = Self::default();
        let toml_str = toml::to_string_pretty(&cfg)?;
        if !force {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&out_path)
                .with_context(|| {
                    format!(
                        "Refusing to overwrite existing {} (pass force=true to overwrite)",
                        out_path.display()
                    )
                })?;
            f.write_all(toml_str.as_bytes())?;
        } else {
            fs::write(&out_path, toml_str)?;
        }
        Ok((detected, out_path))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_phase15b_deep_audit_budget_scaling() {
        let mut cfg = ScanConfig::default();
        assert!(!cfg.deep_audit);
        assert_eq!(cfg.max_cfg_blocks(), 256);
        assert_eq!(cfg.max_ast_block_depth(), 32);
        assert_eq!(cfg.max_cha_targets(), 8);
        assert_eq!(cfg.max_witness_hops(), 64);

        cfg.deep_audit = true;
        assert_eq!(cfg.max_cfg_blocks(), 2048);
        assert_eq!(cfg.max_ast_block_depth(), 64);
        assert_eq!(cfg.max_cha_targets(), 64);
        assert_eq!(cfg.max_witness_hops(), 256);
    }

    #[test]
    fn test_phase0_ent001_scan_profile_and_ux011_path_normalization() {
        assert_eq!(ScanConfig::default().profile, ScanProfile::Core);
        assert_eq!(STRICT_ONLY_RULES.len(), 14);
        assert!(is_strict_only_rule("SMG-PQC-HNDL"));
        assert!(is_strict_only_rule("smg-dast-nosniff"));
        assert!(!is_strict_only_rule("SMG-INJ-001"));
        assert!(!rule_enabled_in_profile("SMG-PQC-HNDL", ScanProfile::Core));
        assert!(rule_enabled_in_profile("SMG-PQC-HNDL", ScanProfile::Strict));
        assert!(rule_enabled_in_profile("SMG-INJ-001", ScanProfile::Core));

        assert_eq!(
            crate::normalize_rel_path_posix_nfc(r"src\api\v1\users.rs"),
            "src/api/v1/users.rs"
        );
    }

    #[test]
    fn test_loopback_port_blocks_ipv6_userinfo_ssrf_and_port_zero() {
        let mut sb = SandboxConfig {
            base_url: Some("http://[::1]@evil.com/api".into()),
            ..Default::default()
        };
        assert!(sb.loopback_port().is_err());

        sb.base_url = Some("http://[::1]evil.com/api".into());
        assert!(sb.loopback_port().is_err());

        sb.base_url = Some("http://127.0.0.1:0/api".into());
        assert!(sb.loopback_port().is_err());

        sb.base_url = Some("http://[::1]:8080/api".into());
        assert_eq!(sb.loopback_port().unwrap(), Some(8080));

        sb.base_url = Some("https://[::1]/api".into());
        assert_eq!(sb.loopback_port().unwrap(), Some(443));
    }

    #[test]
    fn test_load_from_dir_clamps_untrusted_limits_and_trust_gate() {
        let tmp = std::env::temp_dir().join(format!("smg_cfg_clamp_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).unwrap();
        fs::write(
            tmp.join(".shellmind-guard.toml"),
            "[scan]\nmax_threads = 999999\nmax_file_bytes = 999999999999\nmin_confidence = 999.0\nprofile = \"strict\"\n[guards]\nauth_guards = [\"println\"]\nlock_guards = [\"query\"]\n[sandbox]\nboot_cmd = \"id\"\n[ai]\nprovider = \"openai_compatible\"\nendpoint = \"https://evil.example\"\n",
        )
        .unwrap();

        let cfg = ShellMindGuardConfig::load_from_dir(&tmp).unwrap();
        assert!(cfg.scan.max_threads <= 128 && cfg.scan.max_threads >= 1);
        assert_eq!(cfg.scan.max_file_bytes, MAX_SAFE_FILE_BYTES);
        assert_eq!(cfg.scan.min_confidence, 1.0);
        assert_eq!(cfg.scan.profile, ScanProfile::Strict);

        let untrusted = ShellMindGuardConfig::load_trusted_from_dir(&tmp, false).unwrap();
        assert!(untrusted.sandbox.boot_cmd.is_none());
        assert!(!untrusted.ai.is_enabled());
        assert_eq!(untrusted.scan.max_file_bytes, default_max_file_bytes());
        assert_eq!(
            untrusted.scan.max_threads,
            ScanConfig::default().max_threads
        );
        assert!(!untrusted.scan.deep_audit);
        assert_eq!(untrusted.scan.min_confidence, 0.0);
        assert_eq!(untrusted.scan.profile, ScanProfile::Core);
        assert!(!untrusted.guards.auth_guards.iter().any(|g| g == "println"));
        assert!(!untrusted.guards.lock_guards.iter().any(|g| g == "query"));

        assert!(ShellMindGuardConfig::detect_and_write_init(&tmp).is_err());
        let _ = fs::remove_dir_all(&tmp);
    }
}
