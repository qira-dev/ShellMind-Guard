use crate::palette::{DetailTab, WorkspaceTab};
use serde::{Deserialize, Serialize};
use smg_graph::LatticeFinding;
use std::collections::HashSet;
use std::fs;
use std::io::{self, Write};
use std::path::Path;
use std::process::{Command, Stdio};

const SESSION_REL_PATH: &str = ".shellmind-guard/tui-session.json";
const BASELINE_REL_PATH: &str = ".shellmind-guard/baseline.json";
const MAX_SESSION_PREFS_BYTES: u64 = 65_536;
static TMP_FILE_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn default_schema_version() -> u32 {
    1
}

/// Strictly non-executable UI preferences persisted across TUI runs.
/// Security Trust Boundary (`0.9946`): never stores or re-executes `boot_cmd`,
/// sandbox targets, or AI provider credentials from repo state.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TuiSessionPrefs {
    #[serde(default = "default_schema_version")]
    pub schema_version: u32,
    pub workspace: String,
    pub filter_mode: String,
    pub category_filter: String,
    pub detail_tab: String,
    pub hide_baselined: bool,
    #[serde(default)]
    pub theme: String,
}

impl Default for TuiSessionPrefs {
    fn default() -> Self {
        Self {
            schema_version: default_schema_version(),
            workspace: "findings".to_string(),
            filter_mode: "all".to_string(),
            category_filter: "all".to_string(),
            detail_tab: "trace".to_string(),
            hide_baselined: false,
            theme: "ansi".to_string(),
        }
    }
}

impl TuiSessionPrefs {
    pub fn parse_workspace(&self) -> WorkspaceTab {
        match self.workspace.as_str() {
            "overview" => WorkspaceTab::Overview,
            "sandbox" => WorkspaceTab::Sandbox,
            "rules" => WorkspaceTab::Rules,
            _ => WorkspaceTab::Findings,
        }
    }

    pub fn parse_detail_tab(&self) -> DetailTab {
        match self.detail_tab.as_str() {
            "proof" => DetailTab::ProofDiff,
            "rules" => DetailTab::RuleDocs,
            _ => DetailTab::TraceSource,
        }
    }
}

pub(crate) fn is_symlink_or_reparse(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

/// Atomically writes `bytes` to `path` via a unique same-directory temp file (`create_new`,
/// `sync_all`, rename), refusing symlinks and Windows reparse points on parent and target.
pub(crate) fn atomic_write_no_symlink(
    path: &Path,
    bytes: &[u8],
    mode_0600: bool,
) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "Missing parent directory"))?;
    if is_symlink_or_reparse(parent) || is_symlink_or_reparse(path) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Refusing to write through symlink or reparse point",
        ));
    }
    fs::create_dir_all(parent)?;
    if is_symlink_or_reparse(parent) || is_symlink_or_reparse(path) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Refusing to write through symlink or reparse point",
        ));
    }

    let seq = TMP_FILE_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp_path = parent.join(format!(".smg-tmp-{}-{}-{}", std::process::id(), seq, nanos));

    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    if mode_0600 {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = mode_0600;

    let mut file = opts.open(&tmp_path)?;
    if let Err(e) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    drop(file);

    if is_symlink_or_reparse(path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Refusing to rename onto symlink or reparse point",
        ));
    }
    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(e);
    }
    Ok(())
}

pub fn load_session_prefs(root: &Path) -> TuiSessionPrefs {
    use std::io::Read as _;
    let dir = root.join(".shellmind-guard");
    let path = root.join(SESSION_REL_PATH);
    if is_symlink_or_reparse(&dir) || is_symlink_or_reparse(&path) {
        return TuiSessionPrefs::default();
    }
    let Ok(file) = fs::File::open(path) else {
        return TuiSessionPrefs::default();
    };
    let mut raw = String::new();
    let Ok(n) = file
        .take(MAX_SESSION_PREFS_BYTES + 1)
        .read_to_string(&mut raw)
    else {
        return TuiSessionPrefs::default();
    };
    if n as u64 > MAX_SESSION_PREFS_BYTES {
        return TuiSessionPrefs::default();
    }
    serde_json::from_str::<TuiSessionPrefs>(&raw).unwrap_or_default()
}

pub fn save_session_prefs(root: &Path, prefs: &TuiSessionPrefs) {
    let dir = root.join(".shellmind-guard");
    let path = root.join(SESSION_REL_PATH);
    if is_symlink_or_reparse(&dir) || is_symlink_or_reparse(&path) {
        return;
    }
    if let Ok(json) = serde_json::to_string_pretty(prefs) {
        let _ = atomic_write_no_symlink(&path, json.as_bytes(), true);
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct BaselineEntry {
    #[serde(default)]
    pub rule_id: String,
    #[serde(default)]
    pub file: String,
    #[serde(default)]
    pub enclosing_symbol: String,
    #[serde(default)]
    pub sink_line_hash: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub entry_route: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sink_symbol: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct BaselineFile {
    pub version: u32,
    pub entries: Vec<BaselineEntry>,
}

/// Computes the Baseline v2 key for a finding, matching `src/baseline.rs::finding_fingerprint_with_root`.
pub fn finding_baseline_key_with_root(
    canon_root: Option<&Path>,
    f: &LatticeFinding,
    file_cache: &mut std::collections::HashMap<String, Vec<String>>,
) -> BaselineEntry {
    let primary_hop = f.witness_path.last().or_else(|| f.witness_path.first());
    let raw_file = primary_hop
        .map(|h| h.file.as_str())
        .filter(|s| !s.is_empty())
        .or_else(|| (!f.file.is_empty()).then_some(f.file.as_str()))
        .unwrap_or("");
    let file = smg_core::normalize_rel_path_posix_nfc(raw_file);
    let primary_line = primary_hop
        .map(|h| h.line)
        .filter(|&l| l > 0)
        .unwrap_or(f.line);
    let enclosing_symbol = primary_hop
        .map(|h| h.symbol.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| f.entry_route.clone());

    let sink_line_hash = if let Some(root) = canon_root
        && !file.is_empty()
        && primary_line > 0
    {
        if !file_cache.contains_key(&file) {
            let loaded = fs::canonicalize(root.join(&file))
                .ok()
                .filter(|canon| canon.starts_with(root))
                .and_then(|canon| fs::read_to_string(canon).ok())
                .map(|raw| {
                    smg_core::strip_utf8_bom(&raw)
                        .lines()
                        .map(|s| s.to_string())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            file_cache.insert(file.clone(), loaded);
        }
        file_cache
            .get(&file)
            .and_then(|lines| lines.get(primary_line - 1))
            .map(|line| smg_core::whitespace_normalized_line_hash(line))
            .unwrap_or_else(|| {
                smg_core::whitespace_normalized_line_hash(&format!(
                    "{}|{}",
                    enclosing_symbol, f.title
                ))
            })
    } else {
        smg_core::whitespace_normalized_line_hash(&format!("{}|{}", enclosing_symbol, f.title))
    };

    BaselineEntry {
        rule_id: f.rule_id.clone(),
        file,
        enclosing_symbol,
        sink_line_hash,
        entry_route: String::new(),
        sink_symbol: String::new(),
    }
}

pub fn finding_baseline_key(f: &LatticeFinding) -> BaselineEntry {
    let mut cache = std::collections::HashMap::new();
    finding_baseline_key_with_root(None, f, &mut cache)
}

/// Checks whether a finding matches any loaded Baseline v2 or legacy v1 entry.
pub fn finding_matches_baseline(
    canon_root: Option<&Path>,
    f: &LatticeFinding,
    keys: &HashSet<BaselineEntry>,
    file_cache: &mut std::collections::HashMap<String, Vec<String>>,
) -> bool {
    if keys.is_empty() {
        return false;
    }
    let v2 = finding_baseline_key_with_root(canon_root, f, file_cache);
    if keys.contains(&v2) {
        return true;
    }
    // Also match v2 key computed without root (fallback hash) and legacy v1 entries
    let v2_no_root = finding_baseline_key(f);
    if keys.contains(&v2_no_root) {
        return true;
    }
    let sink_symbol = f
        .witness_path
        .last()
        .map(|h| h.symbol.clone())
        .unwrap_or_default();
    let v1 = BaselineEntry {
        rule_id: f.rule_id.clone(),
        file: smg_core::normalize_rel_path_posix_nfc(&f.file),
        enclosing_symbol: String::new(),
        sink_line_hash: String::new(),
        entry_route: f.entry_route.clone(),
        sink_symbol,
    };
    keys.contains(&v1)
}

pub fn load_baseline_keys(root: &Path) -> HashSet<BaselineEntry> {
    let dir = root.join(".shellmind-guard");
    let path = root.join(BASELINE_REL_PATH);
    if is_symlink_or_reparse(&dir) || is_symlink_or_reparse(&path) {
        return HashSet::new();
    }
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<BaselineFile>(&raw).ok())
        .map(|bf| {
            bf.entries
                .into_iter()
                .map(|mut e| {
                    e.file = smg_core::normalize_rel_path_posix_nfc(&e.file);
                    e
                })
                .collect()
        })
        .unwrap_or_default()
}

pub fn write_baseline_file(root: &Path, findings: &[LatticeFinding]) -> io::Result<usize> {
    let dir = root.join(".shellmind-guard");
    let path = root.join(BASELINE_REL_PATH);
    if is_symlink_or_reparse(&dir) || is_symlink_or_reparse(&path) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "Refusing to write baseline through symlinked path",
        ));
    }
    let canon_root = fs::canonicalize(root).ok();
    let mut file_cache = std::collections::HashMap::new();
    let mut entries: Vec<BaselineEntry> = findings
        .iter()
        .map(|f| finding_baseline_key_with_root(canon_root.as_deref(), f, &mut file_cache))
        .collect();
    entries.sort();
    entries.dedup();
    let count = entries.len();
    let file = BaselineFile {
        version: 2,
        entries,
    };
    let json = serde_json::to_string_pretty(&file).map_err(io::Error::other)?;
    atomic_write_no_symlink(&path, json.as_bytes(), false)?;
    Ok(count)
}

pub fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

/// Copies via OSC 52 (works over SSH/tmux, capped at 64 KiB) plus optional native clipboard helper fallback (`wl-copy`/`xclip`/`pbcopy`).
pub fn copy_clipboard(text: &str) -> io::Result<&'static str> {
    const MAX_OSC52_RAW_BYTES: usize = 65_536;
    let osc_slice = if text.len() > MAX_OSC52_RAW_BYTES {
        let mut cut = MAX_OSC52_RAW_BYTES;
        while cut > 0 && !text.is_char_boundary(cut) {
            cut -= 1;
        }
        &text[..cut]
    } else {
        text
    };
    let b64 = encode_base64(osc_slice.as_bytes());
    let mut stdout = io::stdout();
    write!(stdout, "\x1b]52;c;{}\x07", b64)?;
    stdout.flush()?;

    #[cfg(target_os = "windows")]
    let helpers: &[(&str, &[&str])] = &[("clip.exe", &[])];
    #[cfg(not(target_os = "windows"))]
    let helpers: &[(&str, &[&str])] = &[
        ("wl-copy", &[]),
        ("xclip", &["-selection", "clipboard"]),
        ("pbcopy", &[]),
    ];

    for (bin, args) in helpers {
        if let Ok(mut child) = Command::new(bin)
            .args(*args)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
        {
            if let Some(mut stdin) = child.stdin.take() {
                let _ = stdin.write_all(text.as_bytes());
            }
            let deadline = std::time::Instant::now() + std::time::Duration::from_millis(750);
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        if status.success() {
                            return Ok(bin);
                        }
                        break;
                    }
                    Ok(None) if std::time::Instant::now() < deadline => {
                        std::thread::sleep(std::time::Duration::from_millis(15));
                    }
                    _ => {
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                }
            }
        }
    }
    Ok("OSC 52")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn test_session_prefs_and_baseline_roundtrip_without_exec_fields() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("smg_tui_sess_{}", nanos));
        fs::create_dir_all(&tmp).unwrap();

        let prefs = TuiSessionPrefs {
            schema_version: 1,
            workspace: "sandbox".into(),
            filter_mode: "proven".into(),
            category_filter: "auth".into(),
            detail_tab: "rules".into(),
            hide_baselined: true,
            theme: "dark".into(),
        };
        save_session_prefs(&tmp, &prefs);
        let raw = fs::read_to_string(tmp.join(SESSION_REL_PATH)).unwrap();
        assert!(!raw.contains("boot_cmd"));
        let loaded = load_session_prefs(&tmp);
        assert_eq!(loaded, prefs);
        assert_eq!(loaded.parse_workspace(), WorkspaceTab::Sandbox);
        assert_eq!(loaded.parse_detail_tab(), DetailTab::RuleDocs);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn f7b01_tui_baseline_v2_roundtrip_and_v1_compat() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("smg_tui_b2_{}", nanos));
        fs::create_dir_all(tmp.join("src")).unwrap();
        fs::write(tmp.join("src/app.js"), "db.query(req.body.q);\n").unwrap();

        let finding = LatticeFinding {
            id: "SMG-1".into(),
            rule_id: "SMG-SQLI-001".into(),
            severity: "CRITICAL".into(),
            title: "SQL injection".into(),
            file: "src/app.js".into(),
            line: 1,
            entry_route: "POST /search".into(),
            sink_kind: smg_graph::SinkKind::SqlInjection,
            missing_guard: smg_graph::GuardKind::ConfigPolicy,
            witness_path: vec![],
            remediation: String::new(),
            confidence: smg_graph::Confidence::Confirmed,
            proof_reasons: vec![],
            status: "OPEN".into(),
        };

        let n = write_baseline_file(&tmp, std::slice::from_ref(&finding)).unwrap();
        assert_eq!(n, 1);
        let raw = fs::read_to_string(tmp.join(BASELINE_REL_PATH)).unwrap();
        assert!(raw.contains("\"version\": 2"));
        assert!(raw.contains("\"sink_line_hash\""));

        let keys = load_baseline_keys(&tmp);
        let canon = fs::canonicalize(&tmp).ok();
        let mut cache = std::collections::HashMap::new();
        assert!(finding_matches_baseline(
            canon.as_deref(),
            &finding,
            &keys,
            &mut cache
        ));

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_p2_b10_058_059_symlink_reject_and_64k_cap() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("smg_tui_neg_{}", nanos));
        let cfg_dir = tmp.join(".shellmind-guard");
        fs::create_dir_all(&cfg_dir).unwrap();

        // P2_B10_059: oversized (>64 KiB) or corrupt JSON safely falls back to Default
        let big = format!("{{\"workspace\":\"{}\"}}", "x".repeat(70_000));
        fs::write(tmp.join(SESSION_REL_PATH), big).unwrap();
        assert_eq!(load_session_prefs(&tmp), TuiSessionPrefs::default());

        fs::write(tmp.join(SESSION_REL_PATH), "{not valid json").unwrap();
        assert_eq!(load_session_prefs(&tmp), TuiSessionPrefs::default());

        // Unknown future fields still deserialize valid subset cleanly
        fs::write(
            tmp.join(SESSION_REL_PATH),
            r#"{"workspace":"rules","filter_mode":"all","category_filter":"all","detail_tab":"trace","hide_baselined":false,"theme":"dark","future_key":123}"#,
        )
        .unwrap();
        let parsed = load_session_prefs(&tmp);
        assert_eq!(parsed.workspace, "rules");
        assert_eq!(parsed.schema_version, 1);

        // P2_B10_058: refuse symlinked file/dir target
        #[cfg(unix)]
        {
            let outside = std::env::temp_dir().join(format!("smg_tui_outside_{}", nanos));
            fs::write(&outside, "KEEP_ME").unwrap();
            let sym_root = std::env::temp_dir().join(format!("smg_tui_sym_{}", nanos));
            fs::create_dir_all(sym_root.join(".shellmind-guard")).unwrap();
            std::os::unix::fs::symlink(&outside, sym_root.join(SESSION_REL_PATH)).unwrap();
            std::os::unix::fs::symlink(&outside, sym_root.join(BASELINE_REL_PATH)).unwrap();

            let p = TuiSessionPrefs {
                theme: "light".into(),
                ..Default::default()
            };
            save_session_prefs(&sym_root, &p);
            assert!(write_baseline_file(&sym_root, &[]).is_err());
            assert_eq!(fs::read_to_string(&outside).unwrap(), "KEEP_ME");

            let _ = fs::remove_file(&outside);
            let _ = fs::remove_dir_all(&sym_root);
        }

        let _ = fs::remove_dir_all(&tmp);
    }
}
