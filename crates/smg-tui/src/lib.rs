#![forbid(unsafe_code)]
//! ShellMind Guard (`smg`) interactive terminal UI — Claude-Code-style hybrid session + triage.
//!
//! Strictly enforces **CLI Color System v1.0** (`smg_core::CliTheme` via `theme::TuiTheme`):
//! - 6 roles (`text`, `muted`, `accent`, `success`, `warning`, `danger`), default `ansi`.
//! - Zero background fills; true reverse video (`Modifier::REVERSED`) for selection & active tabs.
//! - Guaranteed `ESC[0m` reset and cursor/screen restoration on exit, Ctrl+C, or UI panic.

mod palette;
pub mod proxy_tui;
mod session;
pub mod theme;
mod views;

use anyhow::Result;
use crossterm::event::{
    self, DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture,
    Event, KeyCode, KeyEventKind, KeyModifiers, MouseButton, MouseEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use palette::{
    AT_MENU_VISIBLE_ROWS, DetailTab, SLASH_MENU_VISIBLE_ROWS, SlashAction, UiScreen, VerifyMode,
    WorkspaceTab, active_arg_completion, command_requires_arg, complete_slash_input,
    extract_at_mention, filter_repo_files, filter_slash_commands, has_prefix_slash_match,
    is_exact_slash_or_alias, parse_slash_command,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::Rect;
use ratatui::widgets::ListState;
use session::{
    BaselineEntry, TuiSessionPrefs, atomic_write_no_symlink, copy_clipboard,
    finding_matches_baseline, is_symlink_or_reparse, load_baseline_keys, load_session_prefs,
    save_session_prefs, write_baseline_file,
};
use smg_ai::{
    ApplyCheckParams, build_minimal_patch_prompt, generate_patch_plan, provider_from_config,
    synthesize_deterministic_codemod_diff, verify_patch_in_isolated_copy,
};
use smg_core::{
    ColorChoice, RESET_ALL, ShellMindGuardConfig, StateStore, ThemeName, scan_repository,
    scan_repository_metadata_signature,
};
use smg_graph::{
    CompoundAttackChain, Confidence, GraphAnalysisResult, GuardKind, LatticeFinding, RULE_CATALOG,
    analyze_codebase_cached, collect_deep_schema_findings, find_rule_doc, finding_matches_layer,
};
use smg_report::{to_cyclonedx_vex_json, to_html_graph, to_pr_markdown_summary, to_sarif_json};
use smg_sandbox::{
    SandboxProbeConfig, VerificationStatus, VerifiedFinding, detect_sandbox_backend,
    verify_findings_in_sandbox_with_config,
};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs;
use std::io::{self, IsTerminal, Stdout, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};
use theme::{SemLine, SemSpan, TextRole, TuiTheme};

const MAX_LOG_LINES: usize = 200;
const MAX_WIRE_FEED: usize = 256;
const MAX_CACHED_FILES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FilterMode {
    All,
    ProvenOnly,
    ConfirmedOrProven,
    CriticalOnly,
}

impl FilterMode {
    fn next(self) -> Self {
        match self {
            FilterMode::All => FilterMode::ProvenOnly,
            FilterMode::ProvenOnly => FilterMode::ConfirmedOrProven,
            FilterMode::ConfirmedOrProven => FilterMode::CriticalOnly,
            FilterMode::CriticalOnly => FilterMode::All,
        }
    }

    fn label(self) -> &'static str {
        match self {
            FilterMode::All => "ALL",
            FilterMode::ProvenOnly => "PROVEN",
            FilterMode::ConfirmedOrProven => "CONFIRMED+",
            FilterMode::CriticalOnly => "CRITICAL",
        }
    }

    fn slug(self) -> &'static str {
        match self {
            FilterMode::All => "all",
            FilterMode::ProvenOnly => "proven",
            FilterMode::ConfirmedOrProven => "confirmed",
            FilterMode::CriticalOnly => "critical",
        }
    }

    fn from_slug(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "proven" => Self::ProvenOnly,
            "confirmed" => Self::ConfirmedOrProven,
            "critical" => Self::CriticalOnly,
            _ => Self::All,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CategoryFilter {
    All,
    Auth,
    RaceLock,
    Injection,
    SecretsCfg,
    Deps,
    EngineMem,
    Mobile,
    FrontendFuzz,
}

impl CategoryFilter {
    fn next(self) -> Self {
        match self {
            CategoryFilter::All => CategoryFilter::Auth,
            CategoryFilter::Auth => CategoryFilter::RaceLock,
            CategoryFilter::RaceLock => CategoryFilter::Injection,
            CategoryFilter::Injection => CategoryFilter::SecretsCfg,
            CategoryFilter::SecretsCfg => CategoryFilter::Deps,
            CategoryFilter::Deps => CategoryFilter::EngineMem,
            CategoryFilter::EngineMem => CategoryFilter::Mobile,
            CategoryFilter::Mobile => CategoryFilter::FrontendFuzz,
            CategoryFilter::FrontendFuzz => CategoryFilter::All,
        }
    }

    fn label(self) -> &'static str {
        match self {
            CategoryFilter::All => "ALL",
            CategoryFilter::Auth => "AUTH/IDOR",
            CategoryFilter::RaceLock => "RACE/LOCK",
            CategoryFilter::Injection => "TAINT/INJ",
            CategoryFilter::SecretsCfg => "SEC/CFG",
            CategoryFilter::Deps => "DEPS",
            CategoryFilter::EngineMem => "ENGINE/MEM",
            CategoryFilter::Mobile => "MOBILE",
            CategoryFilter::FrontendFuzz => "FE/FUZZ",
        }
    }

    fn slug(self) -> &'static str {
        match self {
            CategoryFilter::All => "all",
            CategoryFilter::Auth => "auth",
            CategoryFilter::RaceLock => "race",
            CategoryFilter::Injection => "inj",
            CategoryFilter::SecretsCfg => "sec",
            CategoryFilter::Deps => "deps",
            CategoryFilter::EngineMem => "eng",
            CategoryFilter::Mobile => "mob",
            CategoryFilter::FrontendFuzz => "fe",
        }
    }

    fn from_slug_strict(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "all" | "" => Some(Self::All),
            "auth" | "idor" | "csrf" => Some(Self::Auth),
            "race" | "lock" => Some(Self::RaceLock),
            "inj" | "taint" | "sqli" | "xss" | "cmdi" | "ssrf" | "path" => Some(Self::Injection),
            "sec" | "secret" | "cfg" | "config" => Some(Self::SecretsCfg),
            "deps" | "dep" => Some(Self::Deps),
            "eng" | "engine" | "mem" | "memory" => Some(Self::EngineMem),
            "mob" | "mobile" => Some(Self::Mobile),
            "fe" | "frontend" | "fuzz" => Some(Self::FrontendFuzz),
            _ => None,
        }
    }

    fn from_slug(s: &str) -> Self {
        Self::from_slug_strict(s).unwrap_or(Self::All)
    }

    fn matches(self, f: &LatticeFinding) -> bool {
        match self {
            CategoryFilter::All => true,
            CategoryFilter::Auth => matches!(
                f.missing_guard,
                GuardKind::Auth | GuardKind::OwnershipCheck | GuardKind::CsrfProtection
            ),
            CategoryFilter::RaceLock => {
                matches!(f.missing_guard, GuardKind::TxLock | GuardKind::LockOrdering)
            }
            CategoryFilter::Injection => matches!(
                f.missing_guard,
                GuardKind::SqlSanitizer
                    | GuardKind::CmdSanitizer
                    | GuardKind::PathSanitizer
                    | GuardKind::SsrfSanitizer
                    | GuardKind::XssSanitizer
            ),
            CategoryFilter::SecretsCfg => matches!(
                f.missing_guard,
                GuardKind::SecretPolicy | GuardKind::ConfigPolicy
            ),
            CategoryFilter::Deps => f.missing_guard == GuardKind::DependencyPolicy,
            CategoryFilter::EngineMem => matches!(
                f.missing_guard,
                GuardKind::LockOrdering | GuardKind::ResourceCleanup | GuardKind::MemoryBounds
            ),
            CategoryFilter::Mobile => f.missing_guard == GuardKind::MobilePolicy,
            CategoryFilter::FrontendFuzz => matches!(
                f.missing_guard,
                GuardKind::FrontendContract | GuardKind::InputValidation
            ),
        }
    }
}

pub type TuiRescanHook = std::sync::Arc<dyn Fn(&Path) -> Result<GraphAnalysisResult> + Send + Sync>;

/// UX-001: O(1) virtualized slice window for zero-lag browsing of 10,000+ findings.
pub fn virtualized_window(total: usize, selected: usize, viewport_rows: usize) -> (usize, usize) {
    if total == 0 || viewport_rows == 0 {
        return (0, 0);
    }
    let clamped_sel = selected.min(total - 1);
    let half = viewport_rows / 2;
    let start = clamped_sel
        .saturating_sub(half)
        .min(total.saturating_sub(viewport_rows));
    let end = (start + viewport_rows).min(total);
    (start, end)
}

/// UX-002: Live cross-layer compound attack chains summary for TUI Chains & Session views.
pub fn compound_chains_summary(
    findings: &[smg_graph::LatticeFinding],
) -> Vec<smg_graph::CompoundAttackChain> {
    smg_graph::correlate_compound_chains(findings)
}

#[derive(Clone)]
pub struct TuiLaunchConfig {
    pub boot_cmd: Option<String>,
    pub port: u16,
    pub sync_race: usize,
    pub unsafe_host_fallback: bool,
    pub trust_repo_config: bool,
    pub deep: bool,
    pub layers: Vec<String>,
    pub min_confidence: Option<Confidence>,
    pub sandbox_mem_mb: Option<u64>,
    pub sandbox_tls: bool,
    pub mock_shims: bool,
    pub cgroup_v2: bool,
    /// Optional explicit `--theme` override (else `[ui].theme` -> `ansi` default).
    pub theme: Option<ThemeName>,
    /// Optional `--color` flag policy.
    pub color: ColorChoice,
    /// Disable spinner animation (`--no-anim`).
    pub no_anim: bool,
    /// Optional full multi-domain rescan callback (preserves Web3/HW/PQC/AI findings).
    pub rescan_hook: Option<TuiRescanHook>,
}

impl std::fmt::Debug for TuiLaunchConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TuiLaunchConfig")
            .field("boot_cmd", &self.boot_cmd)
            .field("port", &self.port)
            .field("sync_race", &self.sync_race)
            .field("unsafe_host_fallback", &self.unsafe_host_fallback)
            .field("trust_repo_config", &self.trust_repo_config)
            .field("deep", &self.deep)
            .field("layers", &self.layers)
            .field("min_confidence", &self.min_confidence)
            .field("sandbox_mem_mb", &self.sandbox_mem_mb)
            .field("sandbox_tls", &self.sandbox_tls)
            .field("mock_shims", &self.mock_shims)
            .field("cgroup_v2", &self.cgroup_v2)
            .field("theme", &self.theme)
            .field("color", &self.color)
            .field("no_anim", &self.no_anim)
            .field("rescan_hook", &self.rescan_hook.is_some())
            .finish()
    }
}

impl Default for TuiLaunchConfig {
    fn default() -> Self {
        Self {
            boot_cmd: None,
            port: 39911,
            sync_race: 12,
            unsafe_host_fallback: false,
            trust_repo_config: false,
            deep: false,
            layers: Vec::new(),
            min_confidence: None,
            sandbox_mem_mb: None,
            sandbox_tls: false,
            mock_shims: false,
            cgroup_v2: false,
            theme: None,
            color: ColorChoice::Auto,
            no_anim: false,
            rescan_hook: None,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) enum SessionIcon {
    Ok,
    Err,
    Warn,
    Info,
}

pub(crate) struct ScanBlockSnapshot {
    pub id: usize,
    pub scope: String,
    pub show_all: bool,
    pub parsed_files: usize,
    pub symbol_count: usize,
    pub edge_count: usize,
    pub route_entries: usize,
    pub elapsed_ms: u128,
    pub active_domains: Vec<String>,
    pub chains_count: usize,
    pub baseline_count: usize,
    pub degraded_files: usize,
    pub verified_empty: bool,
    pub findings: Vec<LatticeFinding>,
    pub chains: Vec<CompoundAttackChain>,
}

pub(crate) struct ExplainBlockSnapshot {
    pub finding: LatticeFinding,
    pub verified: Option<VerifiedFinding>,
    pub snippet_file: String,
    pub snippet_line: usize,
    pub snippet_lines: Vec<(usize, String)>,
}

pub(crate) enum SessionBlock {
    UserPrompt(String),
    Note(SemLine),
    Scan(Box<ScanBlockSnapshot>),
    Explain(Box<ExplainBlockSnapshot>),
    PatchDiff {
        fallback_file: String,
        file_lines: Vec<String>,
        raw_diff: String,
    },
    Tool {
        id: usize,
        icon: SessionIcon,
        name: String,
        arg: String,
        meta: String,
        preview: Vec<SemLine>,
        body: Vec<SemLine>,
        collapsible_label: String,
        collapsible_lines: Vec<SemLine>,
    },
}

pub(crate) struct BgProgress {
    pub label: String,
    pub tick: usize,
    pub pct: u8,
    pub started: Instant,
    pub phases: Vec<(String, bool)>,
}

#[derive(Debug, Clone)]
pub(crate) enum ConfirmKind {
    OverwriteBaseline,
    OverwritePatchFile {
        rel_path: String,
        diff: String,
    },
    UnsafeHostFallback {
        scope: Option<String>,
        show_all: bool,
    },
    LabTraffic,
}

pub(crate) struct ConfirmModal {
    pub danger_verb: Option<String>,
    pub warn_prefix: bool,
    pub title: String,
    pub lines: Vec<String>,
    pub options: Vec<String>,
    pub selected: usize,
    pub kind: ConfirmKind,
}

#[derive(Debug, Clone)]
pub(crate) struct PickerItem {
    pub prefix: String,
    pub prefix_role: TextRole,
    pub label: String,
    pub meta: String,
    pub value: String,
}

#[derive(Debug, Clone)]
pub(crate) enum PickerKind {
    Explain,
    Replay,
    Fix,
    Theme,
    Rewind,
}

pub(crate) struct PickerModal {
    pub title: String,
    pub items: Vec<PickerItem>,
    pub selected: usize,
    pub kind: PickerKind,
}

#[derive(Debug, Clone)]
pub(crate) struct LogEntry {
    pub level: &'static str, // "DEBUG" | "INFO" | "WARN" | "ERROR"
    pub message: String,
}

enum BgEvent {
    Replay {
        fid: String,
        result: Result<(bool, Option<VerifiedFinding>), String>,
    },
    Rescan {
        scan_gen: u64,
        scope: Option<String>,
        show_all: bool,
        result: Result<(GraphAnalysisResult, u128), String>,
    },
    Patch {
        fid: String,
        rule_id: String,
        fallback_file: String,
        diff: Option<String>,
        check_result: Option<(bool, String, bool, usize)>,
        note: String,
    },
    ApplyCheck {
        fid: String,
        mitigated: bool,
        summary: String,
    },
    WorkerPanic(String),
}

const MAX_SESSION_BLOCKS: usize = 500;
const MAX_PASTE_BYTES: usize = 8 * 1024;
const MAX_REPO_FILES: usize = 25_000;

static TUI_PANIC_HOOK_INIT: std::sync::Once = std::sync::Once::new();
static TUI_UI_THREAD_ID: std::sync::OnceLock<std::thread::ThreadId> = std::sync::OnceLock::new();
static TUI_GUARD_ACTIVE: AtomicBool = AtomicBool::new(false);
static TUI_GUARD_MOUSE: AtomicBool = AtomicBool::new(false);

pub(crate) struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
    mouse_enabled: bool,
}

impl TerminalGuard {
    pub(crate) fn init() -> Result<Self> {
        Self::init_with_options(true)
    }

    pub(crate) fn init_with_options(enable_mouse: bool) -> Result<Self> {
        if !io::stdout().is_terminal() {
            anyhow::bail!("Interactive TUI requires a TTY stdout.");
        }
        let _ = TUI_UI_THREAD_ID.set(std::thread::current().id());
        TUI_PANIC_HOOK_INIT.call_once(|| {
            let orig_hook = std::panic::take_hook();
            std::panic::set_hook(Box::new(move |info| {
                if TUI_GUARD_ACTIVE.load(Ordering::SeqCst)
                    && TUI_UI_THREAD_ID
                        .get()
                        .is_some_and(|id| *id == std::thread::current().id())
                {
                    let _ = disable_raw_mode();
                    let _ = execute!(io::stdout(), DisableBracketedPaste);
                    if TUI_GUARD_MOUSE.load(Ordering::SeqCst) {
                        let _ = execute!(io::stdout(), DisableMouseCapture);
                    }
                    let _ = execute!(io::stdout(), crossterm::cursor::Show, LeaveAlternateScreen);
                    let _ = write!(io::stdout(), "{RESET_ALL}");
                    let _ = io::stdout().flush();
                    TUI_GUARD_ACTIVE.store(false, Ordering::SeqCst);
                }
                orig_hook(info);
            }));
        });

        enable_raw_mode()?;
        let mut stdout = io::stdout();
        let enter_res = if enable_mouse {
            execute!(
                stdout,
                EnterAlternateScreen,
                EnableMouseCapture,
                EnableBracketedPaste
            )
        } else {
            execute!(stdout, EnterAlternateScreen, EnableBracketedPaste)
        };
        if let Err(e) = enter_res {
            let _ = disable_raw_mode();
            return Err(e.into());
        }
        TUI_GUARD_MOUSE.store(enable_mouse, Ordering::SeqCst);
        TUI_GUARD_ACTIVE.store(true, Ordering::SeqCst);
        let backend = CrosstermBackend::new(stdout);
        let terminal = Terminal::new(backend).inspect_err(|_| {
            TUI_GUARD_ACTIVE.store(false, Ordering::SeqCst);
            let _ = disable_raw_mode();
            let _ = execute!(io::stdout(), DisableBracketedPaste);
            if enable_mouse {
                let _ = execute!(io::stdout(), DisableMouseCapture);
            }
            let _ = execute!(io::stdout(), crossterm::cursor::Show, LeaveAlternateScreen);
            let _ = write!(io::stdout(), "{RESET_ALL}");
            let _ = io::stdout().flush();
        })?;
        Ok(Self {
            terminal,
            mouse_enabled: enable_mouse,
        })
    }

    pub(crate) fn terminal_mut(&mut self) -> &mut Terminal<CrosstermBackend<Stdout>> {
        &mut self.terminal
    }

    pub(crate) fn suspend(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(self.terminal.backend_mut(), DisableBracketedPaste);
        if self.mouse_enabled {
            let _ = execute!(self.terminal.backend_mut(), DisableMouseCapture);
        }
        let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen);
        let _ = self.terminal.show_cursor();
    }

    pub(crate) fn resume(&mut self) {
        let _ = enable_raw_mode();
        if self.mouse_enabled {
            let _ = execute!(
                self.terminal.backend_mut(),
                EnterAlternateScreen,
                EnableMouseCapture,
                EnableBracketedPaste
            );
        } else {
            let _ = execute!(
                self.terminal.backend_mut(),
                EnterAlternateScreen,
                EnableBracketedPaste
            );
        }
        let _ = self.terminal.clear();
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        TUI_GUARD_ACTIVE.store(false, Ordering::SeqCst);
        let _ = disable_raw_mode();
        let _ = execute!(self.terminal.backend_mut(), DisableBracketedPaste);
        if self.mouse_enabled {
            let _ = execute!(self.terminal.backend_mut(), DisableMouseCapture);
        }
        let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen);
        let _ = self.terminal.show_cursor();
        let _ = write!(io::stdout(), "{RESET_ALL}");
        let _ = io::stdout().flush();
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FilterSignature {
    filter_mode: FilterMode,
    category_filter: CategoryFilter,
    hide_baselined: bool,
    show_heuristics: bool,
    findings_len: usize,
    verified_len: usize,
    baseline_len: usize,
    search_query: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct TextSelection {
    pub(crate) anchor: (u16, u16),
    pub(crate) head: (u16, u16),
    pub(crate) dragging: bool,
}

impl TextSelection {
    pub(crate) fn normalized(self) -> ((u16, u16), (u16, u16)) {
        if (self.anchor.1, self.anchor.0) <= (self.head.1, self.head.0) {
            (self.anchor, self.head)
        } else {
            (self.head, self.anchor)
        }
    }

    pub(crate) fn is_non_empty(self) -> bool {
        self.anchor != self.head
    }
}

#[derive(Debug, Default, Clone)]
pub(crate) struct CopyViewport {
    pub(crate) area: Rect,
    pub(crate) row_text: Vec<String>,
    pub(crate) row_col_bytes: Vec<Vec<usize>>,
}

impl CopyViewport {
    pub(crate) fn clear_area(&mut self) {
        self.area = Rect::default();
        self.row_text.clear();
        self.row_col_bytes.clear();
    }

    pub(crate) fn capture_from_buffer(&mut self, buf: &ratatui::buffer::Buffer, area: Rect) {
        self.area = area;
        let w = area.width as usize;
        let h = area.height as usize;
        if w == 0 || h == 0 {
            self.row_text.clear();
            self.row_col_bytes.clear();
            return;
        }
        self.row_text.resize_with(h, String::new);
        self.row_col_bytes.resize_with(h, Vec::new);
        for r in 0..h {
            let line = &mut self.row_text[r];
            let offsets = &mut self.row_col_bytes[r];
            line.clear();
            offsets.clear();
            offsets.reserve(w + 1);
            let mut skip_cols = 0usize;
            for c in 0..w {
                offsets.push(line.len());
                if skip_cols > 0 {
                    skip_cols -= 1;
                    continue;
                }
                let sym = buf[(area.x + c as u16, area.y + r as u16)].symbol();
                let dw = ratatui::text::Span::raw(sym).width();
                if !sym.is_empty() {
                    line.push_str(sym);
                }
                if dw > 1 {
                    skip_cols = dw - 1;
                }
            }
            offsets.push(line.len());
        }
    }

    pub(crate) fn extract_selection(&self, sel: TextSelection) -> String {
        let w = self.area.width as usize;
        if w == 0 || self.area.height == 0 || !sel.is_non_empty() || self.row_text.is_empty() {
            return String::new();
        }
        let ((sc_u16, sr_u16), (ec_u16, er_u16)) = sel.normalized();
        let max_r = self.row_text.len() - 1;
        let sr = (sr_u16 as usize).min(max_r);
        let er = (er_u16 as usize).min(max_r);
        let sc = (sc_u16 as usize).min(w - 1);
        let ec = (ec_u16 as usize).min(w - 1);

        let mut lines = Vec::with_capacity(er.saturating_sub(sr) + 1);
        for r in sr..=er {
            let c_start = if r == sr { sc } else { 0 };
            let c_end_excl = if r == er { (ec + 1).min(w) } else { w };
            let text = &self.row_text[r];
            let offsets = &self.row_col_bytes[r];
            let b0 = offsets
                .get(c_start)
                .copied()
                .unwrap_or(text.len())
                .min(text.len());
            let b1 = offsets
                .get(c_end_excl)
                .copied()
                .unwrap_or(text.len())
                .min(text.len());
            if b0 <= b1 && text.is_char_boundary(b0) && text.is_char_boundary(b1) {
                lines.push(text[b0..b1].trim_end());
            } else {
                lines.push("");
            }
        }
        let joined = lines.join("\n");
        let clean = smg_core::sanitize_terminal_text(&joined).into_owned();
        if clean.trim().is_empty() {
            String::new()
        } else {
            clean
        }
    }
}

pub(crate) struct TuiState {
    pub(crate) project_root: PathBuf,
    canon_root: Option<PathBuf>,
    pub(crate) graph: GraphAnalysisResult,
    pub(crate) verified_map: HashMap<String, VerifiedFinding>,
    pub(crate) elapsed_ms: u128,
    pub(crate) theme: TuiTheme,
    persisted_theme: ThemeName,
    last_persisted_prefs: TuiSessionPrefs,

    // Hybrid Claude-Code Session State
    pub(crate) screen: UiScreen,
    pub(crate) verify_mode: VerifyMode,
    pub(crate) session_blocks: Vec<SessionBlock>,
    next_block_id: usize,
    scan_gen: u64,
    pub(crate) sentinel_tick: u64,
    pub(crate) expanded_blocks: HashSet<usize>,
    pub(crate) session_scroll: u16,
    pub(crate) last_max_scroll: u16,
    pub(crate) session_follow_bottom: bool,
    pub(crate) last_stream_width: usize,
    pub(crate) prompt_input: String,
    pub(crate) prompt_cursor: usize,
    pub(crate) prompt_history: Vec<String>,
    history_idx: Option<usize>,
    pub(crate) menu_selected: usize,
    pub(crate) menu_scroll: usize,
    pub(crate) menu_area: Rect,
    pub(crate) copy_viewport: CopyViewport,
    pub(crate) text_sel: Option<TextSelection>,
    pub(crate) copy_flash: Option<(bool, String, Instant)>,
    menu_touched: bool,
    pub(crate) repo_files: Vec<String>,
    active_scan_scope: Option<String>,
    pub(crate) show_shortcuts: bool,
    pub(crate) rev_search: Option<String>,
    last_esc_at: Option<Instant>,
    pub(crate) confirm_modal: Option<ConfirmModal>,
    pub(crate) picker_modal: Option<PickerModal>,
    pub(crate) watch_active: bool,
    watch_signature: Option<Vec<(String, i64, u64)>>,
    last_watch_poll: Instant,

    // Full-Screen Triage (`smg ui` / `/findings`) State
    pub(crate) workspace: WorkspaceTab,
    pub(crate) detail_tab: DetailTab,
    pub(crate) selected_idx: usize,
    pub(crate) selected_hop: usize,
    pub(crate) source_scroll: isize,
    pub(crate) zoom_source: bool,
    pub(crate) show_chains: bool,
    pub(crate) chains_selected: usize,
    pub(crate) show_heuristics: bool,
    pub(crate) queue_area: Rect,
    pub(crate) list_state: ListState,
    filter_mode: FilterMode,
    category_filter: CategoryFilter,
    pub(crate) search_mode: bool,
    pub(crate) search_query: String,
    pub(crate) rules_selected: usize,
    pub(crate) rules_doc_scroll: u16,
    pub(crate) wire_feed: VecDeque<String>,
    pub(crate) sandbox_scroll: usize,
    pub(crate) baseline_keys: HashSet<BaselineEntry>,
    pub(crate) hide_baselined: bool,
    pub(crate) triage_toast: String,

    // Trust Onboarding (`/trust`) State
    pub(crate) trust_step: u8,
    pub(crate) trust_cursor: usize,
    pub(crate) trust_repo_config: bool,
    trust_prev_theme: Option<ThemeName>,

    // Sandbox & Cache Metadata
    pub(crate) sandbox_port: u16,
    pub(crate) sandbox_tls: bool,
    pub(crate) sandbox_cgroup_v2: bool,
    pub(crate) sandbox_mem_mb: Option<u64>,
    pub(crate) sandbox_mock_shims: bool,
    pub(crate) sandbox_has_boot_cmd: bool,
    pub(crate) sandbox_isolated: bool,
    pub(crate) sandbox_backend_label: String,
    unsafe_host_fallback: bool,

    cached_filtered_indices: Vec<usize>,
    cache_sig: Option<FilterSignature>,
    pub(crate) virtual_window_start: usize,
    pub(crate) cached_compound_chains_count: usize,
    pub(crate) cached_compound_chains: Vec<CompoundAttackChain>,

    pub(crate) show_help: bool,
    pub(crate) help_scroll: u16,
    pub(crate) patch_diff: Option<(String, String)>,
    pub(crate) bg_running: Option<BgProgress>,
    bg_rx: Option<Receiver<BgEvent>>,
    pub(crate) logs: VecDeque<LogEntry>,
    file_cache: HashMap<String, Vec<String>>,
}

fn severity_priority(s: &str) -> u8 {
    match s {
        "CRITICAL" => 0,
        "HIGH" => 1,
        "MEDIUM" => 2,
        "LOW" => 3,
        _ => 4,
    }
}

pub(crate) fn clip_right_chars(s: &str, max_cols: usize, ellipsis: &str) -> String {
    if max_cols == 0 {
        return s.to_string();
    }
    let total_w = ratatui::text::Span::raw(s).width();
    if total_w <= max_cols {
        return s.to_string();
    }
    let e_w = ratatui::text::Span::raw(ellipsis).width();
    if max_cols <= e_w {
        let mut out = String::new();
        let mut used = 0usize;
        for ch in ellipsis.chars() {
            let mut buf = [0u8; 4];
            let cw = ratatui::text::Span::raw(&*ch.encode_utf8(&mut buf)).width();
            if used + cw > max_cols {
                break;
            }
            out.push(ch);
            used += cw;
        }
        return out;
    }
    let target = max_cols - e_w;
    let mut head = String::new();
    let mut used = 0usize;
    for ch in s.chars() {
        let mut buf = [0u8; 4];
        let cw = ratatui::text::Span::raw(&*ch.encode_utf8(&mut buf)).width();
        if used + cw > target {
            break;
        }
        head.push(ch);
        used += cw;
    }
    head.push_str(ellipsis);
    head
}

fn collect_repo_file_list(graph: &GraphAnalysisResult, root: &Path) -> Vec<String> {
    let mut set: HashSet<String> = HashSet::new();
    for f in &graph.findings {
        if set.len() >= MAX_REPO_FILES {
            break;
        }
        if !f.file.is_empty() {
            set.insert(f.file.clone());
        }
        for h in &f.witness_path {
            if set.len() >= MAX_REPO_FILES {
                break;
            }
            if !h.file.is_empty() {
                set.insert(h.file.clone());
            }
        }
    }
    if set.len() < MAX_REPO_FILES && set.len() < 12 {
        let mut stack = vec![root.to_path_buf()];
        while let Some(dir) = stack.pop() {
            if set.len() >= MAX_REPO_FILES {
                break;
            }
            let Ok(rd) = fs::read_dir(&dir) else {
                continue;
            };
            for ent in rd.flatten() {
                if set.len() >= MAX_REPO_FILES {
                    break;
                }
                let Ok(ft) = ent.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                let name = ent.file_name().to_string_lossy().to_string();
                if matches!(
                    name.as_str(),
                    ".git" | "target" | "node_modules" | "dist" | "build" | ".shellmind-guard"
                ) {
                    continue;
                }
                let path = ent.path();
                if ft.is_dir() {
                    if stack.len() < 128 && !name.starts_with('.') {
                        stack.push(path);
                    }
                } else if ft.is_file()
                    && !name.starts_with('.')
                    && let Ok(rel) = path.strip_prefix(root)
                {
                    let norm = rel.to_string_lossy().replace('\\', "/");
                    set.insert(norm);
                }
            }
        }
    }
    let mut out: Vec<String> = set.into_iter().collect();
    out.sort();
    out
}

impl TuiState {
    fn sort_findings(
        findings: &mut [LatticeFinding],
        verified_map: &HashMap<String, VerifiedFinding>,
    ) {
        findings.sort_by(|a, b| {
            let ap = matches!(
                verified_map.get(&a.id).map(|v| &v.status),
                Some(VerificationStatus::Proven)
            );
            let bp = matches!(
                verified_map.get(&b.id).map(|v| &v.status),
                Some(VerificationStatus::Proven)
            );
            bp.cmp(&ap)
                .then_with(|| severity_priority(&a.severity).cmp(&severity_priority(&b.severity)))
                .then_with(|| b.confidence.cmp(&a.confidence))
                .then_with(|| a.id.cmp(&b.id))
        });
    }

    fn new(
        project_root: &Path,
        mut graph: GraphAnalysisResult,
        verified: Vec<VerifiedFinding>,
        elapsed_ms: u128,
    ) -> Self {
        let canon_root = fs::canonicalize(project_root).ok();
        let mut verified_map = HashMap::new();
        let mut wire_feed = VecDeque::new();
        for v in verified {
            if wire_feed.len() < MAX_WIRE_FEED {
                wire_feed.push_back(format!(
                    "{} ({:?}) -> {} - {}",
                    v.finding_id, v.status, v.entry_route, v.evidence
                ));
            }
            verified_map.insert(v.finding_id.clone(), v);
        }
        Self::sort_findings(&mut graph.findings, &verified_map);

        let prefs = load_session_prefs(project_root);
        let cfg_theme = ThemeName::parse(&prefs.theme).unwrap_or(ThemeName::Ansi);
        let theme = TuiTheme::from_process(
            None,
            cfg_theme,
            ColorChoice::Auto,
            ColorChoice::Auto,
            false,
            false,
        );

        let cached_compound_chains = compound_chains_summary(&graph.findings);
        let cached_compound_chains_count = cached_compound_chains.len();
        let baseline_keys = load_baseline_keys(project_root);
        let repo_files = collect_repo_file_list(&graph, project_root);

        let logs = VecDeque::from([
            LogEntry {
                level: "DEBUG",
                message: format!(
                    "BLAKE3 walk + graph: {} files, {} symbols, {} edges ({}ms)",
                    graph.parsed_files, graph.symbol_count, graph.edge_count, elapsed_ms
                ),
            },
            LogEntry {
                level: "INFO",
                message: format!(
                    "Loaded {} findings ({} verified, {} baselined, {} chains)",
                    graph.findings.len(),
                    verified_map.len(),
                    baseline_keys.len(),
                    cached_compound_chains_count
                ),
            },
        ]);

        let mut list_state = ListState::default();
        if !graph.findings.is_empty() {
            list_state.select(Some(0));
        }

        let has_bwrap = smg_sandbox::has_bwrap();
        let backend_label = match detect_sandbox_backend() {
            smg_sandbox::SandboxBackend::LinuxBubblewrap => "bwrap",
            smg_sandbox::SandboxBackend::MacOsSandboxExec => "seatbelt",
            smg_sandbox::SandboxBackend::WindowsJobObject => "job-object",
            smg_sandbox::SandboxBackend::LocalLoopback => "loopback",
        }
        .to_string();
        let term_w = crossterm::terminal::size()
            .map(|(w, _)| w as usize)
            .unwrap_or(80);
        let mut st = Self {
            project_root: project_root.to_path_buf(),
            canon_root,
            graph,
            verified_map,
            elapsed_ms,
            theme,
            persisted_theme: cfg_theme,
            last_persisted_prefs: prefs.clone(),
            screen: UiScreen::Session,
            verify_mode: if has_bwrap {
                VerifyMode::SandboxBwrap
            } else {
                VerifyMode::StaticOnly
            },
            session_blocks: Vec::new(),
            next_block_id: 1,
            scan_gen: 0,
            sentinel_tick: 0,
            expanded_blocks: HashSet::new(),
            session_scroll: 0,
            last_max_scroll: 0,
            session_follow_bottom: true,
            last_stream_width: term_w,
            prompt_input: String::new(),
            prompt_cursor: 0,
            prompt_history: vec!["scan".into(), "/findings".into(), "/doctor".into()],
            history_idx: None,
            menu_selected: 0,
            menu_scroll: 0,
            menu_area: Rect::default(),
            copy_viewport: CopyViewport::default(),
            text_sel: None,
            copy_flash: None,
            menu_touched: false,
            repo_files,
            active_scan_scope: None,
            show_shortcuts: false,
            rev_search: None,
            last_esc_at: None,
            confirm_modal: None,
            picker_modal: None,
            watch_active: false,
            watch_signature: None,
            last_watch_poll: Instant::now(),
            workspace: prefs.parse_workspace(),
            detail_tab: prefs.parse_detail_tab(),
            selected_idx: 0,
            selected_hop: 0,
            source_scroll: 0,
            zoom_source: false,
            show_chains: false,
            chains_selected: 0,
            show_heuristics: true,
            queue_area: Rect::default(),
            list_state,
            filter_mode: FilterMode::from_slug(&prefs.filter_mode),
            category_filter: CategoryFilter::from_slug(&prefs.category_filter),
            search_mode: false,
            search_query: String::new(),
            rules_selected: 0,
            rules_doc_scroll: 0,
            wire_feed,
            sandbox_scroll: 0,
            baseline_keys,
            hide_baselined: prefs.hide_baselined,
            triage_toast: String::new(),
            trust_step: 0,
            trust_cursor: 0,
            trust_repo_config: false,
            trust_prev_theme: None,
            sandbox_port: 39911,
            sandbox_tls: false,
            sandbox_cgroup_v2: false,
            sandbox_mem_mb: None,
            sandbox_mock_shims: false,
            sandbox_has_boot_cmd: false,
            sandbox_isolated: has_bwrap,
            sandbox_backend_label: backend_label,
            unsafe_host_fallback: false,
            cached_filtered_indices: Vec::new(),
            cache_sig: None,
            virtual_window_start: 0,
            cached_compound_chains_count,
            cached_compound_chains,
            show_help: false,
            help_scroll: 0,
            patch_diff: None,
            bg_running: None,
            bg_rx: None,
            logs,
            file_cache: HashMap::new(),
        };
        st.refresh_filter_cache();
        st.push_initial_scan_block();
        st
    }

    fn apply_launch_config(&mut self, cfg: &TuiLaunchConfig) {
        self.sandbox_port = cfg.port;
        self.sandbox_tls = cfg.sandbox_tls;
        self.sandbox_cgroup_v2 = cfg.cgroup_v2;
        self.sandbox_mem_mb = cfg.sandbox_mem_mb;
        self.sandbox_mock_shims = cfg.mock_shims;
        self.sandbox_has_boot_cmd = cfg.boot_cmd.is_some();
        self.trust_repo_config = cfg.trust_repo_config;
        self.unsafe_host_fallback = cfg.unsafe_host_fallback;
        if cfg.boot_cmd.is_some() {
            self.verify_mode = VerifyMode::SandboxBwrap;
        }
        let ui_cfg = ShellMindGuardConfig::load_trusted_from_dir(&self.project_root, false)
            .map(|c| c.ui)
            .unwrap_or_default();
        let prefs = load_session_prefs(&self.project_root);
        let pref_theme = ThemeName::parse(&prefs.theme).unwrap_or(ui_cfg.theme);
        // Preserve saved theme separately so one-off `--theme <X>` CLI overrides do not overwrite tui-session.json
        self.persisted_theme = pref_theme;
        self.last_persisted_prefs = prefs.clone();
        self.theme = TuiTheme::from_process(
            cfg.theme,
            pref_theme,
            cfg.color,
            ui_cfg.color,
            cfg.no_anim || ui_cfg.no_animation,
            ui_cfg.ascii_warn,
        );
        // Rebuild initial scan block with final resolved state
        self.session_blocks.clear();
        self.push_initial_scan_block();
    }

    fn next_id(&mut self) -> usize {
        let id = self.next_block_id;
        self.next_block_id += 1;
        id
    }

    fn push_log_entry(&mut self, level: &'static str, msg: String) {
        if self.logs.len() >= MAX_LOG_LINES {
            self.logs.pop_front();
        }
        self.triage_toast = msg.clone();
        self.logs.push_back(LogEntry {
            level,
            message: msg,
        });
    }

    fn push_wire_event(&mut self, msg: String) {
        if self.wire_feed.len() >= MAX_WIRE_FEED {
            self.wire_feed.pop_front();
        }
        self.wire_feed.push_back(msg);
    }

    fn push_session_block(&mut self, block: SessionBlock) {
        if self.session_blocks.len() >= MAX_SESSION_BLOCKS {
            let evict_idx = usize::from(self.session_blocks.len() > 1);
            let evicted = self.session_blocks.remove(evict_idx);
            let evicted_id = match evicted {
                SessionBlock::Scan(snap) => Some(snap.id),
                SessionBlock::Tool { id, .. } => Some(id),
                _ => None,
            };
            if let Some(eid) = evicted_id {
                self.expanded_blocks.remove(&eid);
            }
        }
        self.session_blocks.push(block);
    }

    #[allow(clippy::too_many_arguments)]
    fn push_tool_block(
        &mut self,
        icon: SessionIcon,
        name: impl Into<String>,
        arg: impl Into<String>,
        meta: impl Into<String>,
        preview: Vec<SemLine>,
        body: Vec<SemLine>,
        collapsible_label: impl Into<String>,
        collapsible_lines: Vec<SemLine>,
    ) {
        let id = self.next_id();
        self.push_session_block(SessionBlock::Tool {
            id,
            icon,
            name: name.into(),
            arg: arg.into(),
            meta: meta.into(),
            preview,
            body,
            collapsible_label: collapsible_label.into(),
            collapsible_lines,
        });
        self.session_follow_bottom = true;
    }

    fn push_note_block(&mut self, line: SemLine) {
        self.push_session_block(SessionBlock::Note(line));
        self.session_follow_bottom = true;
    }

    pub(crate) fn patch_diff_for(&self, fid: &str) -> Option<&str> {
        self.patch_diff
            .as_ref()
            .filter(|(owner, _)| owner == fid)
            .map(|(_, d)| d.as_str())
    }

    pub(crate) fn filter_mode_label(&self) -> &'static str {
        self.filter_mode.label()
    }

    pub(crate) fn category_filter_label(&self) -> &'static str {
        self.category_filter.label()
    }

    pub(crate) fn is_filter_active(&self) -> bool {
        self.filter_mode != FilterMode::All
    }

    pub(crate) fn is_category_active(&self) -> bool {
        self.category_filter != CategoryFilter::All
    }

    fn prompt_char_len(&self) -> usize {
        self.prompt_input.chars().count()
    }

    fn prompt_byte_index(&self, char_idx: usize) -> usize {
        self.prompt_input
            .char_indices()
            .nth(char_idx)
            .map(|(b, _)| b)
            .unwrap_or(self.prompt_input.len())
    }

    fn set_prompt_input(&mut self, text: String) {
        self.prompt_cursor = text.chars().count();
        self.prompt_input = text;
        self.menu_selected = 0;
        self.menu_scroll = 0;
        self.menu_touched = false;
    }

    fn clear_prompt(&mut self) {
        self.prompt_input.clear();
        self.prompt_cursor = 0;
        self.menu_selected = 0;
        self.menu_scroll = 0;
        self.menu_touched = false;
    }

    fn prompt_insert_char(&mut self, c: char) {
        let cur = self.prompt_cursor.min(self.prompt_char_len());
        let byte_idx = self.prompt_byte_index(cur);
        self.prompt_input.insert(byte_idx, c);
        self.prompt_cursor = cur + 1;
        self.menu_selected = 0;
        self.menu_scroll = 0;
        self.menu_touched = false;
    }

    fn prompt_backspace(&mut self) {
        let cur = self.prompt_cursor.min(self.prompt_char_len());
        if cur == 0 {
            return;
        }
        let start_b = self.prompt_byte_index(cur - 1);
        let end_b = self.prompt_byte_index(cur);
        self.prompt_input.drain(start_b..end_b);
        self.prompt_cursor = cur - 1;
        self.menu_selected = 0;
        self.menu_scroll = 0;
        self.menu_touched = false;
    }

    fn prompt_delete_forward(&mut self) {
        let len = self.prompt_char_len();
        let cur = self.prompt_cursor.min(len);
        if cur >= len {
            return;
        }
        let start_b = self.prompt_byte_index(cur);
        let end_b = self.prompt_byte_index(cur + 1);
        self.prompt_input.drain(start_b..end_b);
        self.menu_selected = 0;
        self.menu_scroll = 0;
        self.menu_touched = false;
    }

    /// UTF-8-safe Ctrl+W word deletion before cursor (never panics on multi-byte whitespace like NBSP).
    fn prompt_delete_prev_word(&mut self) {
        let cur = self.prompt_cursor.min(self.prompt_char_len());
        if cur == 0 {
            return;
        }
        let end_b = self.prompt_byte_index(cur);
        let before = &self.prompt_input[..end_b];
        let trimmed = before.trim_end();
        let cut_b = trimmed
            .char_indices()
            .rev()
            .find(|(_, ch)| ch.is_whitespace())
            .map(|(idx, ch)| idx + ch.len_utf8())
            .unwrap_or(0);
        self.prompt_input.drain(cut_b..end_b);
        self.prompt_cursor = self.prompt_input[..cut_b].chars().count();
        self.menu_selected = 0;
        self.menu_scroll = 0;
        self.menu_touched = false;
    }

    pub(crate) fn blocking_count(&self) -> usize {
        self.graph
            .findings
            .iter()
            .filter(|f| {
                let mitigated = matches!(
                    self.verified_map.get(&f.id).map(|v| &v.status),
                    Some(VerificationStatus::Mitigated)
                ) || f.status == "MITIGATED";
                !mitigated && matches!(f.severity.as_str(), "CRITICAL" | "HIGH")
            })
            .count()
    }

    /// Renders a calm, Slide-7-harmonized scan summary block into the session stream.
    fn push_initial_scan_block(&mut self) {
        self.push_session_block(SessionBlock::UserPrompt("/scan".to_string()));
        self.push_scan_summary_block(".", false);
        self.session_follow_bottom = false;
        self.session_scroll = 0;
    }

    fn push_scan_summary_block(&mut self, scope: &str, show_all: bool) {
        let id = self.next_id();
        let snap = ScanBlockSnapshot {
            id,
            scope: scope.to_string(),
            show_all,
            parsed_files: self.graph.parsed_files,
            symbol_count: self.graph.symbol_count,
            edge_count: self.graph.edge_count,
            route_entries: self.graph.route_entries,
            elapsed_ms: self.elapsed_ms,
            active_domains: self.graph.active_domains.clone(),
            chains_count: self.cached_compound_chains_count,
            baseline_count: self.baseline_keys.len(),
            degraded_files: self.graph.degraded_files,
            verified_empty: self.verified_map.is_empty(),
            findings: self.graph.findings.clone(),
            chains: self.cached_compound_chains.clone(),
        };
        let first_id = snap
            .findings
            .iter()
            .find(|f| show_all || f.confidence >= Confidence::Confirmed || f.status == "PROVEN")
            .map(|f| f.id.clone());
        self.push_session_block(SessionBlock::Scan(Box::new(snap)));
        self.session_follow_bottom = true;
        if let Some(first) = first_id {
            self.push_note_block(SemLine::new(vec![
                SemSpan::new("Type ", TextRole::Text),
                SemSpan::new(first.clone(), TextRole::TextBold),
                SemSpan::new(" to inspect, ", TextRole::Muted),
                SemSpan::new(format!("/patch {}", first), TextRole::TextBold),
                SemSpan::new(" to fix, or ", TextRole::Muted),
                SemSpan::new("/findings", TextRole::TextBold),
            ]));
        }
    }

    /// Compact single-block Reference Board 2 `/explain <id>` right in the session stream!
    fn push_explain_block(&mut self, query: &str) {
        let sym = self.theme.symbols();
        let ql = query.trim().to_ascii_lowercase();
        let finding = self
            .graph
            .findings
            .iter()
            .find(|f| {
                f.id.to_ascii_lowercase() == ql
                    || f.rule_id.to_ascii_lowercase() == ql
                    || f.id.to_ascii_lowercase().contains(&ql)
            })
            .cloned();

        if let Some(f) = finding {
            let ver = self.verified_map.get(&f.id).cloned();
            let (snip_file, snip_line) = f
                .witness_path
                .last()
                .map(|h| (h.file.clone(), h.line))
                .unwrap_or_else(|| (f.file.clone(), f.line));
            let all = self.read_lines_contained(&snip_file);
            let mut snippet_lines = Vec::new();
            if !all.is_empty() {
                let target = snip_line.saturating_sub(1);
                let start = target.saturating_sub(1);
                let end = (target + 3).min(all.len());
                for (i, raw) in all[start..end].iter().enumerate() {
                    snippet_lines.push((start + i + 1, raw.clone()));
                }
            }
            let fid = f.id.clone();
            self.push_session_block(SessionBlock::Explain(Box::new(ExplainBlockSnapshot {
                finding: f,
                verified: ver,
                snippet_file: snip_file,
                snippet_line: snip_line,
                snippet_lines,
            })));
            self.session_follow_bottom = true;
            self.push_note_block(SemLine::new(vec![
                SemSpan::new("Next: ", TextRole::Muted),
                SemSpan::new(format!("/patch {}", fid), TextRole::TextBold),
                SemSpan::new("  test fix on a copy  ", TextRole::Muted),
                SemSpan::new(format!("/replay {}", fid), TextRole::TextBold),
                SemSpan::new("  run sandbox proof", TextRole::Muted),
            ]));
        } else if let Some(doc) = find_rule_doc(query) {
            let mut body = vec![
                SemLine::single(format!("      {}", doc.description), TextRole::Text),
                SemLine::default(),
            ];
            for l in doc.vulnerable_example.lines().take(4) {
                let s = format!("- {}", l);
                let role = TuiTheme::diff_line_role(&s);
                body.push(SemLine::new(vec![
                    SemSpan::new("      ", TextRole::Text),
                    SemSpan::new(s, role),
                ]));
            }
            for l in doc.fixed_example.lines().take(4) {
                let s = format!("+ {}", l);
                let role = TuiTheme::diff_line_role(&s);
                body.push(SemLine::new(vec![
                    SemSpan::new("      ", TextRole::Text),
                    SemSpan::new(s, role),
                ]));
            }
            body.push(SemLine::default());
            body.push(SemLine::new(vec![
                SemSpan::new("      Fix  ", TextRole::TextBold),
                SemSpan::new(doc.remediation, TextRole::Text),
            ]));
            self.push_tool_block(
                SessionIcon::Info,
                "Explain",
                doc.rule_id,
                format!("{} {} {}", doc.severity, sym.dot, doc.layer),
                vec![SemLine::single(doc.title, TextRole::Text)],
                body,
                "",
                Vec::new(),
            );
        } else {
            self.push_tool_block(
                SessionIcon::Err,
                "Explain",
                query,
                "",
                vec![SemLine::new(vec![
                    SemSpan::new(format!("{} ", sym.err), TextRole::Danger),
                    SemSpan::new(
                        format!(
                            "No finding or rule matches '{}' {} run /findings or /rules.",
                            query, sym.dot
                        ),
                        TextRole::Text,
                    ),
                ])],
                vec![],
                "",
                Vec::new(),
            );
        }
    }

    fn persist_prefs(&mut self) {
        let workspace = match self.workspace {
            WorkspaceTab::Overview => "overview",
            WorkspaceTab::Findings => "findings",
            WorkspaceTab::Sandbox => "sandbox",
            WorkspaceTab::Rules => "rules",
        };
        let detail_tab = match self.detail_tab {
            DetailTab::TraceSource => "trace",
            DetailTab::ProofDiff => "proof",
            DetailTab::RuleDocs => "rules",
        };
        let prefs = TuiSessionPrefs {
            schema_version: 1,
            workspace: workspace.to_string(),
            filter_mode: self.filter_mode.slug().to_string(),
            category_filter: self.category_filter.slug().to_string(),
            detail_tab: detail_tab.to_string(),
            hide_baselined: self.hide_baselined,
            theme: self.persisted_theme.as_str().to_string(),
        };
        if prefs == self.last_persisted_prefs {
            return;
        }
        save_session_prefs(&self.project_root, &prefs);
        self.last_persisted_prefs = prefs;
    }

    fn filter_signature(&self) -> FilterSignature {
        FilterSignature {
            filter_mode: self.filter_mode,
            category_filter: self.category_filter,
            hide_baselined: self.hide_baselined,
            show_heuristics: self.show_heuristics,
            findings_len: self.graph.findings.len(),
            verified_len: self.verified_map.len(),
            baseline_len: self.baseline_keys.len(),
            search_query: self.search_query.clone(),
        }
    }

    fn invalidate_filter_cache(&mut self) {
        self.cache_sig = None;
    }

    fn compute_filtered_indices(&self) -> Vec<usize> {
        let q = self.search_query.trim().to_ascii_lowercase();
        let canon_root = if self.hide_baselined && !self.baseline_keys.is_empty() {
            fs::canonicalize(&self.project_root).ok()
        } else {
            None
        };
        let mut baseline_file_cache = HashMap::new();
        self.graph
            .findings
            .iter()
            .enumerate()
            .filter(|(_, f)| {
                if !self.show_heuristics
                    && f.confidence == Confidence::Heuristic
                    && f.status != "PROVEN"
                {
                    return false;
                }
                if self.hide_baselined
                    && !self.baseline_keys.is_empty()
                    && finding_matches_baseline(
                        canon_root.as_deref(),
                        f,
                        &self.baseline_keys,
                        &mut baseline_file_cache,
                    )
                {
                    return false;
                }
                let status_ok = match self.filter_mode {
                    FilterMode::All => true,
                    FilterMode::ProvenOnly => matches!(
                        self.verified_map.get(&f.id).map(|v| &v.status),
                        Some(VerificationStatus::Proven)
                    ),
                    FilterMode::ConfirmedOrProven => {
                        matches!(
                            self.verified_map.get(&f.id).map(|v| &v.status),
                            Some(VerificationStatus::Proven)
                        ) || f.confidence >= Confidence::Confirmed
                    }
                    FilterMode::CriticalOnly => f.severity == "CRITICAL",
                };
                if !status_ok || !self.category_filter.matches(f) {
                    return false;
                }
                if q.is_empty() {
                    return true;
                }
                f.id.to_ascii_lowercase().contains(&q)
                    || f.rule_id.to_ascii_lowercase().contains(&q)
                    || f.file.to_ascii_lowercase().contains(&q)
                    || f.entry_route.to_ascii_lowercase().contains(&q)
                    || f.title.to_ascii_lowercase().contains(&q)
                    || f.witness_path.iter().any(|h| {
                        h.symbol.to_ascii_lowercase().contains(&q)
                            || h.file.to_ascii_lowercase().contains(&q)
                    })
            })
            .map(|(i, _)| i)
            .collect()
    }

    pub(crate) fn refresh_filter_cache(&mut self) {
        let sig = self.filter_signature();
        if self.cache_sig.as_ref() != Some(&sig) {
            self.cached_filtered_indices = self.compute_filtered_indices();
            self.cache_sig = Some(sig);
        }
    }

    fn filtered_len_mut(&mut self) -> usize {
        self.refresh_filter_cache();
        self.cached_filtered_indices.len()
    }

    fn set_selected(&mut self, idx: usize) {
        let count = self.filtered_len_mut();
        if count == 0 {
            self.selected_idx = 0;
            self.list_state.select(None);
        } else {
            let clamped = idx.min(count - 1);
            self.selected_idx = clamped;
            self.list_state.select(Some(clamped));
        }
        self.selected_hop = 0;
        self.source_scroll = 0;
    }

    fn filtered_findings(&self) -> Vec<&LatticeFinding> {
        let sig = self.filter_signature();
        if self.cache_sig.as_ref() == Some(&sig) {
            return self
                .cached_filtered_indices
                .iter()
                .filter_map(|&idx| self.graph.findings.get(idx))
                .collect();
        }
        self.compute_filtered_indices()
            .into_iter()
            .filter_map(|idx| self.graph.findings.get(idx))
            .collect()
    }

    pub(crate) fn current_finding(&self) -> Option<LatticeFinding> {
        let list = self.filtered_findings();
        if list.is_empty() {
            return None;
        }
        let idx = self.selected_idx.min(list.len() - 1);
        Some(list[idx].clone())
    }

    pub(crate) fn read_lines_contained(&mut self, rel_path: &str) -> Vec<String> {
        if let Some(cached) = self.file_cache.get(rel_path) {
            return cached.clone();
        }
        let mut lines_out = Vec::new();
        if let Some(root) = &self.canon_root {
            let joined = root.join(rel_path);
            if let Ok(canon_file) = fs::canonicalize(&joined)
                && canon_file.starts_with(root)
                && let Ok(raw) = fs::read_to_string(&canon_file)
            {
                lines_out = raw.lines().map(|s| s.to_string()).collect();
            }
        }
        if self.file_cache.len() >= MAX_CACHED_FILES {
            self.file_cache.clear();
        }
        self.file_cache
            .insert(rel_path.to_string(), lines_out.clone());
        lines_out
    }

    pub(crate) fn proof_counts(&self) -> (usize, usize, usize) {
        let mut proven = 0;
        let mut mitigated = 0;
        let mut suspect = 0;
        for f in &self.graph.findings {
            match self.verified_map.get(&f.id).map(|v| &v.status) {
                Some(VerificationStatus::Proven) => proven += 1,
                Some(VerificationStatus::Mitigated) => mitigated += 1,
                _ => suspect += 1,
            }
        }
        (proven, mitigated, suspect)
    }
}

fn build_probe_config(
    cfg: &ShellMindGuardConfig,
    launch_cfg: &TuiLaunchConfig,
) -> SandboxProbeConfig {
    let mut probe = SandboxProbeConfig::from_sandbox_config(&cfg.sandbox);
    if let Some(mem) = launch_cfg.sandbox_mem_mb {
        probe.memory_limit_mb = Some(mem);
    }
    if launch_cfg.cgroup_v2 {
        probe.use_cgroup_v2 = true;
    }
    if launch_cfg.sandbox_tls {
        probe.use_tls = true;
    }
    if launch_cfg.mock_shims {
        probe.mock_shims = true;
    }
    probe
}

fn format_finding_clipboard_summary(
    finding: &LatticeFinding,
    verified: Option<&VerifiedFinding>,
    root: &Path,
) -> String {
    let replay = verified
        .map(|v| v.replay_cmd.clone())
        .unwrap_or_else(|| format!("smg replay {} {}", finding.id, root.display()));
    format!(
        "[{}] {} ({})\nTitle  : {}\nSource : {}:{}\nRoute  : {}\nReplay : {}\nFix    : {}\n",
        finding.id,
        finding.severity,
        finding.rule_id,
        finding.title,
        finding.file,
        finding.line,
        finding.entry_route,
        replay,
        finding.remediation
    )
}

fn select_finding_by_id(state: &mut TuiState, fid: &str) {
    state.refresh_filter_cache();
    if let Some(pos) = state
        .cached_filtered_indices
        .iter()
        .position(|&idx| state.graph.findings.get(idx).is_some_and(|f| f.id == fid))
    {
        state.set_selected(pos);
    } else {
        state.set_selected(0);
    }
}

fn export_report(state: &mut TuiState, fmt: &str) {
    let verified_vec: Vec<VerifiedFinding> = state.verified_map.values().cloned().collect();
    let dir = state.project_root.join(".shellmind-guard");
    if is_symlink_or_reparse(&dir) {
        state.push_log_entry(
            "ERROR",
            format!("Refused export: {} is a symlink", dir.display()),
        );
        return;
    }
    let sym = state.theme.symbols();
    match fmt {
        "html" => {
            let out = dir.join("report.html");
            let html = to_html_graph(
                &state.project_root.display().to_string(),
                &state.graph,
                &verified_vec,
            );
            match atomic_write_no_symlink(&out, html.as_bytes(), false) {
                Ok(_) => {
                    state.push_log_entry("INFO", format!("Exported HTML -> {}", out.display()));
                    state.push_tool_block(
                        SessionIcon::Ok,
                        "Export",
                        "html",
                        "0 ANSI bytes",
                        vec![SemLine::new(vec![
                            SemSpan::new(format!("{} ", sym.ok), TextRole::Success),
                            SemSpan::new(format!("Wrote {}", out.display()), TextRole::Text),
                        ])],
                        vec![],
                        "",
                        Vec::new(),
                    );
                }
                Err(e) => state.push_log_entry("ERROR", format!("HTML export error: {}", e)),
            }
        }
        "sarif" => {
            let out = dir.join("report.sarif");
            let sarif = to_sarif_json(&state.graph.findings, &verified_vec);
            match atomic_write_no_symlink(&out, sarif.as_bytes(), false) {
                Ok(_) => {
                    state.push_log_entry("INFO", format!("Exported SARIF -> {}", out.display()));
                    state.triage_toast = format!("Exported {}", out.display());
                    state.push_tool_block(
                        SessionIcon::Ok,
                        "Export",
                        "sarif",
                        "SARIF 2.1.0",
                        vec![SemLine::new(vec![
                            SemSpan::new(format!("{} ", sym.ok), TextRole::Success),
                            SemSpan::new(format!("Wrote {}", out.display()), TextRole::Text),
                        ])],
                        vec![],
                        "",
                        Vec::new(),
                    );
                }
                Err(e) => state.push_log_entry("ERROR", format!("SARIF export error: {}", e)),
            }
        }
        "pr-markdown" | "pr" | "md" => {
            let out = dir.join("pr.md");
            let md = to_pr_markdown_summary(&state.graph.findings, &verified_vec);
            match atomic_write_no_symlink(&out, md.as_bytes(), false) {
                Ok(_) => {
                    state.push_log_entry(
                        "INFO",
                        format!("Exported PR Markdown -> {}", out.display()),
                    );
                    state.triage_toast = format!("Exported {}", out.display());
                    state.push_tool_block(
                        SessionIcon::Ok,
                        "Export",
                        "pr-markdown",
                        "0 ANSI bytes",
                        vec![SemLine::new(vec![
                            SemSpan::new(format!("{} ", sym.ok), TextRole::Success),
                            SemSpan::new(format!("Wrote {}", out.display()), TextRole::Text),
                        ])],
                        vec![],
                        "",
                        Vec::new(),
                    );
                }
                Err(e) => state.push_log_entry("ERROR", format!("PR Markdown export error: {}", e)),
            }
        }
        "openvex" | "vex" | "cyclonedx" => {
            let out = dir.join("vex.json");
            let proj = state
                .project_root
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("workspace");
            let vex = to_cyclonedx_vex_json(proj, &[], &state.graph.findings, &verified_vec);
            match atomic_write_no_symlink(&out, vex.as_bytes(), false) {
                Ok(_) => {
                    state.push_log_entry("INFO", format!("Exported VEX -> {}", out.display()));
                    state.triage_toast = format!("Exported {}", out.display());
                    state.push_tool_block(
                        SessionIcon::Ok,
                        "Export",
                        "openvex",
                        "CycloneDX VEX",
                        vec![SemLine::new(vec![
                            SemSpan::new(format!("{} ", sym.ok), TextRole::Success),
                            SemSpan::new(format!("Wrote {}", out.display()), TextRole::Text),
                        ])],
                        vec![],
                        "",
                        Vec::new(),
                    );
                }
                Err(e) => state.push_log_entry("ERROR", format!("VEX export error: {}", e)),
            }
        }
        other => {
            state.push_log_entry(
                "WARN",
                format!(
                    "Unsupported export `{}` (use sarif, html, openvex, or pr-markdown).",
                    other
                ),
            );
            state.push_tool_block(
                SessionIcon::Warn,
                "Export",
                other,
                "",
                vec![SemLine::single(
                    "Use /export sarif | html | openvex | pr-markdown",
                    TextRole::Muted,
                )],
                vec![],
                "",
                Vec::new(),
            );
        }
    }
}

fn start_bg_job<F>(state: &mut TuiState, label: String, phases: Vec<(&str, bool)>, work: F)
where
    F: FnOnce() -> BgEvent + Send + 'static,
{
    if let Some(ref active) = state.bg_running {
        let running_lbl = active.label.clone();
        let sym = state.theme.symbols();
        state.push_tool_block(
            SessionIcon::Warn,
            "Busy",
            "",
            "",
            vec![SemLine::new(vec![
                SemSpan::new(format!("{} ", sym.warn), TextRole::Warning),
                SemSpan::new(
                    format!(
                        "Task already running ({}) - press Esc to interrupt.",
                        running_lbl
                    ),
                    TextRole::Text,
                ),
            ])],
            vec![],
            "",
            Vec::new(),
        );
        return;
    }
    let (tx, rx) = mpsc::channel();
    state.bg_running = Some(BgProgress {
        label,
        tick: 0,
        pct: 20,
        started: Instant::now(),
        phases: phases
            .into_iter()
            .map(|(s, d)| (s.to_string(), d))
            .collect(),
    });
    state.bg_rx = Some(rx);
    std::thread::spawn(move || {
        match std::panic::catch_unwind(std::panic::AssertUnwindSafe(work)) {
            Ok(ev) => {
                let _ = tx.send(ev);
            }
            Err(payload) => {
                let msg = payload
                    .downcast_ref::<&str>()
                    .map(|s| (*s).to_string())
                    .or_else(|| payload.downcast_ref::<String>().cloned())
                    .unwrap_or_else(|| "unknown panic payload".to_string());
                let _ = tx.send(BgEvent::WorkerPanic(msg));
            }
        }
    });
}

fn spawn_bg_replay(state: &mut TuiState, launch_cfg: &TuiLaunchConfig, cur: LatticeFinding) {
    let Some(cmd) = launch_cfg.boot_cmd.clone() else {
        let sym = state.theme.symbols();
        state.push_log_entry(
            "WARN",
            "Pass --boot-cmd <cmd> to run live sandbox replay.".into(),
        );
        state.push_tool_block(
            SessionIcon::Warn,
            "Replay",
            cur.id.clone(),
            "sandbox not configured",
            vec![SemLine::new(vec![
                SemSpan::new(format!("{} ", sym.warn), TextRole::Warning),
                SemSpan::new(
                    format!("Pass --boot-cmd \"<cmd>\" to prove {} in bwrap.", cur.id),
                    TextRole::Text,
                ),
            ])],
            vec![],
            "",
            Vec::new(),
        );
        return;
    };
    let root = state.project_root.clone();
    let cfg_clone = launch_cfg.clone();
    let trust_cfg = state.trust_repo_config || cfg_clone.trust_repo_config;
    let unsafe_host = state.unsafe_host_fallback || cfg_clone.unsafe_host_fallback;
    let fid = cur.id.clone();
    start_bg_job(
        state,
        format!("Replaying {} in isolated bwrap sandbox", fid),
        vec![
            ("Mount bwrap", true),
            ("Prime 12 sockets", false),
            ("Corroborate oracles", false),
        ],
        move || {
            let result = (|| -> Result<(bool, Option<VerifiedFinding>)> {
                let cfg = ShellMindGuardConfig::load_trusted_from_dir(&root, trust_cfg)?;
                let eff_port = if cfg_clone.port != 39911 {
                    cfg_clone.port
                } else {
                    cfg.sandbox.loopback_port()?.unwrap_or(cfg_clone.port)
                };
                let probe_cfg = build_probe_config(&cfg, &cfg_clone);
                let (unbootable, mut res) = verify_findings_in_sandbox_with_config(
                    &root,
                    &cmd,
                    eff_port,
                    std::slice::from_ref(&cur),
                    cfg_clone.sync_race,
                    unsafe_host,
                    &probe_cfg,
                )?;
                Ok((unbootable, res.pop()))
            })()
            .map_err(|e| e.to_string());
            BgEvent::Replay { fid, result }
        },
    );
}

fn spawn_bg_rescan(
    state: &mut TuiState,
    launch_cfg: &TuiLaunchConfig,
    scope: Option<String>,
    show_all: bool,
) {
    let root = state.project_root.clone();
    let layers = launch_cfg.layers.clone();
    let deep = launch_cfg.deep;
    let min_conf = launch_cfg.min_confidence;
    let trust_cfg = state.trust_repo_config || launch_cfg.trust_repo_config;
    let rescan_hook = launch_cfg.rescan_hook.clone();
    state.scan_gen = state.scan_gen.wrapping_add(1);
    let scan_gen = state.scan_gen;
    let scope_clone = scope.clone();
    start_bg_job(
        state,
        "Scanning workspace (BLAKE3 delta + O(V+E) lattice)".into(),
        vec![
            ("Read files", true),
            ("Build graph", false),
            ("541 rules + chains", false),
        ],
        move || {
            let result = (|| -> Result<(GraphAnalysisResult, u128)> {
                let t0 = Instant::now();
                let mut graph_res = if let Some(ref hook) = rescan_hook {
                    hook(&root)?
                } else {
                    let cfg = ShellMindGuardConfig::load_trusted_from_dir(&root, trust_cfg)?;
                    let summary = scan_repository(&root, &cfg)?;
                    let mut store = StateStore::open(&root)?;
                    let (_delta, _) = store.sync_files(&summary.files)?;
                    let mut res = analyze_codebase_cached(&summary.files, &cfg, &mut store)?;
                    if deep {
                        res.findings.extend(collect_deep_schema_findings(&res));
                    }
                    res
                };
                if !layers.is_empty() {
                    graph_res
                        .findings
                        .retain(|f| layers.iter().any(|l| finding_matches_layer(f, l)));
                }
                if let Some(mc) = min_conf {
                    graph_res.findings.retain(|f| f.confidence >= mc);
                }
                if let Some(ref sc) = scope_clone {
                    let clean = sc.trim_start_matches('@').to_ascii_lowercase();
                    if !clean.is_empty() && clean != "." {
                        // Match sink file OR any witness hop file (entry routes, middleware, services)
                        graph_res.findings.retain(|f| {
                            f.file.to_ascii_lowercase().contains(&clean)
                                || f.witness_path
                                    .iter()
                                    .any(|h| h.file.to_ascii_lowercase().contains(&clean))
                        });
                    }
                }
                Ok((graph_res, t0.elapsed().as_millis()))
            })()
            .map_err(|e| e.to_string());
            BgEvent::Rescan {
                scan_gen,
                scope,
                show_all,
                result,
            }
        },
    );
}

fn spawn_bg_patch(
    state: &mut TuiState,
    launch_cfg: &TuiLaunchConfig,
    cur: LatticeFinding,
    v_opt: Option<VerifiedFinding>,
) {
    let root = state.project_root.clone();
    let cfg_clone = launch_cfg.clone();
    let trust_cfg = state.trust_repo_config || launch_cfg.trust_repo_config;
    let unsafe_host = state.unsafe_host_fallback || launch_cfg.unsafe_host_fallback;
    let fid = cur.id.clone();
    let rule_id = cur.rule_id.clone();
    let fallback_file = cur
        .witness_path
        .last()
        .map(|h| h.file.clone())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| cur.file.clone());
    start_bg_job(
        state,
        format!("Checking patch for {} on an isolated copy", fid),
        vec![("Synthesize diff", true), ("Verify on temp copy", false)],
        move || {
            let prompt = build_minimal_patch_prompt(&root, &cur, v_opt.as_ref())
                .unwrap_or_else(|e| format!("Failed to build patch context: {e}"));
            let mut diff_out = synthesize_deterministic_codemod_diff(&root, &cur);
            let mut note = if diff_out.is_some() {
                format!("Deterministic patch ready for {}", fid)
            } else {
                format!("Prepared witness context ({} B) for {}", prompt.len(), fid)
            };

            if diff_out.is_none()
                && trust_cfg
                && let Ok(cfg) = ShellMindGuardConfig::load_trusted_from_dir(&root, trust_cfg)
                && let Ok(provider) = provider_from_config(&cfg.ai)
                && let Ok(Some(plan)) = generate_patch_plan(&provider, &root, &cur, v_opt.as_ref())
            {
                note = format!("Generated patch ({} B) for {}", plan.len(), fid);
                diff_out = Some(plan);
            }

            // Automatically verify the synthesized diff against an isolated temporary copy
            // (workspace files stay 100% untouched; temp directory is removed on drop).
            let check_result = diff_out.as_ref().map(|raw_diff| {
                let res = (|| -> Result<(bool, String, bool, usize)> {
                    let cfg = ShellMindGuardConfig::load_trusted_from_dir(&root, trust_cfg)?;
                    let eff_port = if cfg_clone.port != 39911 {
                        cfg_clone.port
                    } else {
                        cfg.sandbox.loopback_port()?.unwrap_or(cfg_clone.port)
                    };
                    let probe_cfg = build_probe_config(&cfg, &cfg_clone);
                    let boot_ref = if trust_cfg {
                        cfg_clone
                            .boot_cmd
                            .clone()
                            .or_else(|| cfg.sandbox.boot_cmd.clone())
                    } else {
                        cfg_clone.boot_cmd.clone()
                    };
                    let used_sandbox = boot_ref.is_some();
                    let outcome = verify_patch_in_isolated_copy(&ApplyCheckParams {
                        project_root: &root,
                        cfg: &cfg,
                        finding: &cur,
                        raw_diff,
                        boot_cmd: boot_ref.as_deref(),
                        port: eff_port,
                        sync_race: cfg_clone.sync_race,
                        unsafe_host_fallback: unsafe_host,
                        probe_cfg: &probe_cfg,
                    })?;
                    Ok((
                        outcome.mitigated,
                        outcome.summary,
                        used_sandbox,
                        cfg_clone.sync_race,
                    ))
                })();
                match res {
                    Ok(tuple) => tuple,
                    Err(e) => (
                        false,
                        format!("Check error: {}", e),
                        false,
                        cfg_clone.sync_race,
                    ),
                }
            });

            BgEvent::Patch {
                fid,
                rule_id,
                fallback_file,
                diff: diff_out,
                check_result,
                note,
            }
        },
    );
}

fn spawn_bg_apply_check(
    state: &mut TuiState,
    launch_cfg: &TuiLaunchConfig,
    cur: LatticeFinding,
    raw_diff: String,
) {
    let root = state.project_root.clone();
    let cfg_clone = launch_cfg.clone();
    let trust_cfg = state.trust_repo_config || launch_cfg.trust_repo_config;
    let unsafe_host = state.unsafe_host_fallback || launch_cfg.unsafe_host_fallback;
    let fid = cur.id.clone();
    start_bg_job(
        state,
        format!("Running isolated --apply-check for {}", fid),
        vec![
            ("Copy workspace to temp", true),
            ("Apply diff & re-graph", false),
            ("Re-verify sandbox proof", false),
        ],
        move || {
            let (mitigated, summary) = match (|| -> Result<(bool, String)> {
                let cfg = ShellMindGuardConfig::load_trusted_from_dir(&root, trust_cfg)?;
                let eff_port = if cfg_clone.port != 39911 {
                    cfg_clone.port
                } else {
                    cfg.sandbox.loopback_port()?.unwrap_or(cfg_clone.port)
                };
                let probe_cfg = build_probe_config(&cfg, &cfg_clone);
                let boot_ref = if trust_cfg {
                    cfg_clone
                        .boot_cmd
                        .clone()
                        .or_else(|| cfg.sandbox.boot_cmd.clone())
                } else {
                    cfg_clone.boot_cmd.clone()
                };
                let outcome = verify_patch_in_isolated_copy(&ApplyCheckParams {
                    project_root: &root,
                    cfg: &cfg,
                    finding: &cur,
                    raw_diff: &raw_diff,
                    boot_cmd: boot_ref.as_deref(),
                    port: eff_port,
                    sync_race: cfg_clone.sync_race,
                    unsafe_host_fallback: unsafe_host,
                    probe_cfg: &probe_cfg,
                })?;
                Ok((outcome.mitigated, outcome.summary))
            })() {
                Ok(pair) => pair,
                Err(e) => (false, format!("Error: {}", e)),
            };
            BgEvent::ApplyCheck {
                fid,
                mitigated,
                summary,
            }
        },
    );
}

fn handle_bg_events(state: &mut TuiState) {
    let mut events = Vec::new();
    let mut disconnected = false;
    if let Some(rx) = &state.bg_rx {
        loop {
            match rx.try_recv() {
                Ok(ev) => events.push(ev),
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    disconnected = true;
                    break;
                }
            }
        }
    }
    if disconnected {
        state.bg_running = None;
        state.bg_rx = None;
    }

    let sym = state.theme.symbols();

    for ev in events {
        state.bg_running = None;
        state.bg_rx = None;
        match ev {
            BgEvent::Replay { fid, result } => match result {
                Ok((_unbootable, Some(v))) => {
                    let is_proven = matches!(v.status, VerificationStatus::Proven);
                    let is_mit = matches!(v.status, VerificationStatus::Mitigated);
                    let msg = format!("Replay {}: {:?} - {}", fid, v.status, v.evidence);
                    let evidence = v.evidence.clone();
                    state.verified_map.insert(fid.clone(), v);
                    TuiState::sort_findings(&mut state.graph.findings, &state.verified_map);
                    state.invalidate_filter_cache();
                    select_finding_by_id(state, &fid);
                    state.push_wire_event(msg.clone());
                    state.push_log_entry(if is_proven { "ERROR" } else { "INFO" }, msg);

                    let (ico, sym_span, word) = if is_proven {
                        (
                            SessionIcon::Err,
                            SemSpan::new(format!("{} ", sym.err), TextRole::Danger),
                            "PROVEN",
                        )
                    } else if is_mit {
                        (
                            SessionIcon::Ok,
                            SemSpan::new(format!("{} ", sym.ok), TextRole::Success),
                            "MITIGATED",
                        )
                    } else {
                        (
                            SessionIcon::Warn,
                            SemSpan::new(format!("{} ", sym.warn), TextRole::Warning),
                            "UNVERIFIED",
                        )
                    };
                    state.push_tool_block(
                        ico,
                        "Replay",
                        fid.clone(),
                        "bwrap sandbox",
                        vec![SemLine::new(vec![
                            sym_span,
                            SemSpan::new(word, TextRole::TextBold),
                            SemSpan::new(format!("  {}", evidence), TextRole::Text),
                        ])],
                        vec![],
                        "",
                        Vec::new(),
                    );
                    state.push_note_block(SemLine::new(vec![
                        SemSpan::new("Next: ", TextRole::Muted),
                        SemSpan::new(format!("/patch {}", fid), TextRole::TextBold),
                        SemSpan::new("  test fix on a copy", TextRole::Muted),
                    ]));
                }
                Ok((_, None)) => {
                    let msg = format!("Replay {} returned no verification result.", fid);
                    state.push_log_entry("WARN", msg.clone());
                    state.push_tool_block(
                        SessionIcon::Warn,
                        "Replay",
                        fid,
                        "no oracle match",
                        vec![SemLine::new(vec![
                            SemSpan::new(format!("{} ", sym.warn), TextRole::Warning),
                            SemSpan::new(msg, TextRole::Text),
                        ])],
                        vec![],
                        "",
                        Vec::new(),
                    );
                }
                Err(e) => {
                    state.push_log_entry("ERROR", format!("Replay {} failed: {}", fid, e));
                    state.push_tool_block(
                        SessionIcon::Err,
                        "Replay",
                        fid,
                        "sandbox error",
                        vec![SemLine::new(vec![
                            SemSpan::new(format!("{} ", sym.err), TextRole::Danger),
                            SemSpan::new(e, TextRole::Text),
                        ])],
                        vec![],
                        "",
                        Vec::new(),
                    );
                }
            },
            BgEvent::Rescan {
                scan_gen,
                scope,
                show_all,
                result,
            } => {
                if scan_gen != state.scan_gen {
                    continue;
                }
                state.file_cache.clear();
                match result {
                    Ok((mut graph, elapsed_ms)) => {
                        let prev_ids: HashSet<String> =
                            state.graph.findings.iter().map(|f| f.id.clone()).collect();
                        let new_ids: HashSet<String> =
                            graph.findings.iter().map(|f| f.id.clone()).collect();
                        let added = new_ids.difference(&prev_ids).count();
                        let resolved = prev_ids.difference(&new_ids).count();

                        let prev_sel = state.current_finding().map(|f| f.id);
                        TuiState::sort_findings(&mut graph.findings, &state.verified_map);
                        state.graph = graph;
                        state.elapsed_ms = elapsed_ms;
                        state.active_scan_scope = scope.clone().filter(|s| s != ".");
                        state.cached_compound_chains =
                            compound_chains_summary(&state.graph.findings);
                        state.cached_compound_chains_count = state.cached_compound_chains.len();
                        if state.chains_selected >= state.cached_compound_chains_count {
                            state.chains_selected = 0;
                        }
                        state.repo_files =
                            collect_repo_file_list(&state.graph, &state.project_root);
                        state.invalidate_filter_cache();
                        if let Some(id) = prev_sel {
                            select_finding_by_id(state, &id);
                        } else {
                            state.set_selected(0);
                        }
                        state.push_log_entry(
                            "INFO",
                            format!(
                                "Rescan finished in {}ms (+{} new, -{} resolved)",
                                elapsed_ms, added, resolved
                            ),
                        );
                        let sc = scope.unwrap_or_else(|| ".".to_string());
                        state.push_scan_summary_block(&sc, show_all);
                    }
                    Err(e) => {
                        state.push_log_entry("ERROR", format!("Rescan failed: {}", e));
                        state.push_tool_block(
                            SessionIcon::Err,
                            "Scan",
                            scope.unwrap_or_else(|| ".".to_string()),
                            "error",
                            vec![SemLine::new(vec![
                                SemSpan::new(format!("{} ", sym.err), TextRole::Danger),
                                SemSpan::new(e, TextRole::Text),
                            ])],
                            vec![],
                            "",
                            Vec::new(),
                        );
                    }
                }
            }
            BgEvent::Patch {
                fid,
                rule_id,
                fallback_file,
                diff,
                check_result,
                note,
            } => {
                state.patch_diff = diff.clone().map(|d| (fid.clone(), d));
                state.push_log_entry("INFO", note);
                if let Some(ref d) = diff {
                    let display_file = views::extract_diff_display_file(d, &fallback_file);
                    let file_lines = state.read_lines_contained(&display_file);
                    state.push_session_block(SessionBlock::PatchDiff {
                        fallback_file: display_file,
                        file_lines,
                        raw_diff: d.clone(),
                    });
                    state.session_follow_bottom = true;

                    if let Some((mitigated, summary, used_sandbox, sync_race)) = check_result {
                        let tag = if mitigated {
                            "MITIGATED"
                        } else {
                            "STILL EXPOSED"
                        };
                        let log_msg = format!("Check {} ({}): {}", fid, tag, summary);
                        state.push_wire_event(log_msg.clone());
                        state.push_log_entry(if mitigated { "INFO" } else { "WARN" }, log_msg);

                        let check_arg = if used_sandbox {
                            format!("same {} requests against the copy", sync_race)
                        } else {
                            "syntax + graph lattice against the copy".to_string()
                        };
                        let verdict_line = if mitigated {
                            let detail = if used_sandbox {
                                summary
                            } else {
                                "syntax valid, finding eliminated".to_string()
                            };
                            SemLine::new(vec![
                                SemSpan::new(format!("{} MITIGATED", sym.ok), TextRole::Success),
                                SemSpan::new(format!("  {}", detail), TextRole::Text),
                            ])
                        } else {
                            SemLine::new(vec![
                                SemSpan::new(
                                    format!("{} STILL EXPOSED", sym.err),
                                    TextRole::Danger,
                                ),
                                SemSpan::new(format!("  {}", summary), TextRole::Text),
                            ])
                        };
                        let not_checked_txt = if used_sandbox {
                            "Not checked: your tests, other callers"
                        } else {
                            "Not checked: your tests, other callers, runtime replay (--boot-cmd)"
                        };
                        let check_body = vec![SemLine::new(vec![
                            SemSpan::new("      ", TextRole::Text),
                            SemSpan::new(format!("{} ", sym.warn), TextRole::Warning),
                            SemSpan::new(not_checked_txt, TextRole::Text),
                        ])];
                        state.push_tool_block(
                            if mitigated {
                                SessionIcon::Ok
                            } else {
                                SessionIcon::Err
                            },
                            "Check",
                            check_arg,
                            "",
                            vec![verdict_line],
                            check_body,
                            "",
                            Vec::new(),
                        );
                    }

                    state.push_note_block(SemLine::new(vec![
                        SemSpan::new("Your files are unchanged. ", TextRole::Text),
                        SemSpan::new("/patch save", TextRole::TextBold),
                        SemSpan::new("  writes fix.diff", TextRole::Muted),
                    ]));
                } else {
                    let mut body = Vec::new();
                    if let Some(doc) = find_rule_doc(&rule_id) {
                        for l in doc.vulnerable_example.lines().take(4) {
                            let s = format!("- {}", l);
                            let role = TuiTheme::diff_line_role(&s);
                            body.push(SemLine::new(vec![
                                SemSpan::new("      ", TextRole::Text),
                                SemSpan::new(s, role),
                            ]));
                        }
                        for l in doc.fixed_example.lines().take(4) {
                            let s = format!("+ {}", l);
                            let role = TuiTheme::diff_line_role(&s);
                            body.push(SemLine::new(vec![
                                SemSpan::new("      ", TextRole::Text),
                                SemSpan::new(s, role),
                            ]));
                        }
                    }
                    body.push(SemLine::new(vec![
                        SemSpan::new("      ", TextRole::Text),
                        SemSpan::new(format!("{} ", sym.warn), TextRole::Warning),
                        SemSpan::new(
                            "Not checked: manual edit needed for this rule",
                            TextRole::Text,
                        ),
                    ]));
                    state.push_tool_block(
                        SessionIcon::Warn,
                        "Patch",
                        fallback_file,
                        "pattern preview",
                        vec![SemLine::single(
                            format!("No automatic codemod for {} (witness ready)", rule_id),
                            TextRole::Text,
                        )],
                        body,
                        "",
                        Vec::new(),
                    );
                    state.push_note_block(SemLine::single(
                        "Your files are unchanged.",
                        TextRole::Text,
                    ));
                }
            }
            BgEvent::ApplyCheck {
                fid,
                mitigated,
                summary,
            } => {
                let tag = if mitigated {
                    "MITIGATED"
                } else {
                    "STILL EXPOSED"
                };
                let msg = format!("Check {} ({}): {}", fid, tag, summary);
                state.push_wire_event(msg.clone());
                state.push_log_entry(if mitigated { "INFO" } else { "WARN" }, msg);
                let verdict_line = if mitigated {
                    SemLine::new(vec![
                        SemSpan::new(format!("{} MITIGATED", sym.ok), TextRole::Success),
                        SemSpan::new(format!("  {}", summary), TextRole::Text),
                    ])
                } else {
                    SemLine::new(vec![
                        SemSpan::new(format!("{} STILL EXPOSED", sym.err), TextRole::Danger),
                        SemSpan::new(format!("  {}", summary), TextRole::Text),
                    ])
                };
                state.push_tool_block(
                    if mitigated {
                        SessionIcon::Ok
                    } else {
                        SessionIcon::Err
                    },
                    "Check",
                    format!("{} against the copy", fid),
                    "",
                    vec![verdict_line],
                    vec![SemLine::new(vec![
                        SemSpan::new("      ", TextRole::Text),
                        SemSpan::new(format!("{} ", sym.warn), TextRole::Warning),
                        SemSpan::new("Not checked: your tests, other callers", TextRole::Text),
                    ])],
                    "",
                    Vec::new(),
                );
                state.push_note_block(SemLine::new(vec![
                    SemSpan::new("Your files are unchanged. ", TextRole::Text),
                    SemSpan::new("/patch save", TextRole::TextBold),
                    SemSpan::new("  writes fix.diff", TextRole::Muted),
                ]));
            }
            BgEvent::WorkerPanic(reason) => {
                let msg = format!("Background worker panicked: {reason}");
                state.push_log_entry("ERROR", msg.clone());
                state.push_tool_block(
                    SessionIcon::Err,
                    "Worker",
                    "panic",
                    "",
                    vec![SemLine::new(vec![
                        SemSpan::new(format!("{} ", sym.err), TextRole::Danger),
                        SemSpan::new(msg, TextRole::Text),
                    ])],
                    vec![],
                    "",
                    Vec::new(),
                );
            }
        }
    }
}

/// Quote-aware non-shell argv tokenizer for `$VISUAL` / `$EDITOR` (never invokes a shell).
fn parse_editor_command(raw: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut chars = raw.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) if c == q => quote = None,
            Some('\\') if quote == Some('"') => {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            Some(_) => cur.push(c),
            None => match c {
                '\'' | '"' => quote = Some(c),
                '\\' if cfg!(unix) => {
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                }
                c if c.is_whitespace() => {
                    if !cur.is_empty() {
                        args.push(std::mem::take(&mut cur));
                    }
                }
                _ => cur.push(c),
            },
        }
    }
    if !cur.is_empty() {
        args.push(cur);
    }
    args
}

/// Validates containment under `canon_root` and builds shell-free `(program, argv)`.
fn build_editor_argv(
    editor_raw: &str,
    canon_root: &Path,
    rel_file: &str,
    line: usize,
) -> Result<(String, Vec<String>), String> {
    let abs_file = fs::canonicalize(canon_root.join(rel_file))
        .map_err(|_| format!("File not found on disk: {}", rel_file))?;
    if !abs_file.starts_with(canon_root) {
        return Err(format!(
            "Blocked opening path outside project: {}",
            rel_file
        ));
    }
    let parts = parse_editor_command(editor_raw);
    let Some(bin) = parts.first() else {
        return Err("Empty editor command.".into());
    };
    let base = Path::new(bin)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(bin)
        .to_ascii_lowercase();
    let mut argv: Vec<String> = parts[1..].to_vec();
    let abs_str = abs_file.to_string_lossy().into_owned();
    if matches!(base.as_str(), "code" | "codium" | "cursor" | "code.cmd") {
        argv.push("-g".into());
        argv.push(format!("{}:{}", abs_str, line));
    } else if matches!(
        base.as_str(),
        "vi" | "vim" | "nvim" | "nano" | "hx" | "helix" | "emacs" | "emacsclient"
    ) {
        argv.push(format!("+{}", line));
        argv.push("--".into());
        argv.push(abs_str);
    } else if matches!(base.as_str(), "notepad" | "notepad.exe") {
        argv.push(abs_str);
    } else {
        argv.push("--".into());
        argv.push(abs_str);
    }
    Ok((bin.clone(), argv))
}

fn launch_editor_for_hop(
    guard: &mut TerminalGuard,
    state: &mut TuiState,
    rel_file: &str,
    line: usize,
) {
    let Some(ref root) = state.canon_root else {
        state.push_log_entry("WARN", "Cannot resolve workspace root for editor.".into());
        return;
    };

    #[cfg(target_os = "windows")]
    let default_editor = "notepad.exe";
    #[cfg(not(target_os = "windows"))]
    let default_editor = "vi";

    let editor_raw = std::env::var("VISUAL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            std::env::var("EDITOR")
                .ok()
                .filter(|s| !s.trim().is_empty())
        })
        .unwrap_or_else(|| default_editor.to_string());

    let (bin, argv) = match build_editor_argv(&editor_raw, root, rel_file, line) {
        Ok(pair) => pair,
        Err(msg) => {
            let lvl = if msg.starts_with("Blocked") {
                "ERROR"
            } else {
                "WARN"
            };
            state.push_log_entry(lvl, msg);
            return;
        }
    };

    guard.suspend();
    let run_res = Command::new(&bin).args(&argv).status();
    guard.resume();

    match run_res {
        Ok(st) if st.success() => {
            state.file_cache.remove(rel_file);
            state.push_log_entry("INFO", format!("Closed editor for {}:{}", rel_file, line));
        }
        Ok(st) => state.push_log_entry("WARN", format!("Editor exited with status {}", st)),
        Err(e) => state.push_log_entry("ERROR", format!("Failed to launch '{}': {}", bin, e)),
    }
}

fn copy_current_finding(state: &mut TuiState) {
    let sym = state.theme.symbols();
    if let Some(cur) = state.current_finding() {
        let summary = format_finding_clipboard_summary(
            &cur,
            state.verified_map.get(&cur.id),
            &state.project_root,
        );
        match copy_clipboard(&summary) {
            Ok(method) => {
                state.push_log_entry("INFO", format!("Copied {} via {}.", cur.id, method));
                state.triage_toast = format!("Copied {} via {}", cur.id, method);
                if state.screen == UiScreen::Session {
                    state.push_tool_block(
                        SessionIcon::Ok,
                        "Copy",
                        cur.id.clone(),
                        method,
                        vec![SemLine::new(vec![
                            SemSpan::new(format!("{} ", sym.ok), TextRole::Success),
                            SemSpan::new(
                                format!("Copied {} summary via {}", cur.id, method),
                                TextRole::Text,
                            ),
                        ])],
                        vec![],
                        "",
                        Vec::new(),
                    );
                }
            }
            Err(e) => {
                state.push_log_entry("ERROR", format!("Clipboard copy failed: {}", e));
                state.triage_toast = format!("Clipboard copy failed: {}", e);
                if state.screen == UiScreen::Session {
                    state.push_tool_block(
                        SessionIcon::Err,
                        "Copy",
                        cur.id,
                        "",
                        vec![SemLine::new(vec![
                            SemSpan::new(format!("{} ", sym.err), TextRole::Danger),
                            SemSpan::new(format!("Clipboard copy failed: {}", e), TextRole::Text),
                        ])],
                        vec![],
                        "",
                        Vec::new(),
                    );
                }
            }
        }
    } else {
        state.push_log_entry("WARN", "No finding selected to copy.".into());
        if state.screen == UiScreen::Session {
            state.push_tool_block(
                SessionIcon::Warn,
                "Copy",
                "",
                "",
                vec![SemLine::new(vec![
                    SemSpan::new(format!("{} ", sym.warn), TextRole::Warning),
                    SemSpan::new("No finding available to copy.", TextRole::Text),
                ])],
                vec![],
                "",
                Vec::new(),
            );
        }
    }
}

fn edit_current_finding(guard: &mut TerminalGuard, state: &mut TuiState) {
    let sym = state.theme.symbols();
    if let Some(cur) = state.current_finding() {
        let (file, line) = cur
            .witness_path
            .get(
                state
                    .selected_hop
                    .min(cur.witness_path.len().saturating_sub(1)),
            )
            .map(|h| (h.file.clone(), h.line))
            .unwrap_or_else(|| (cur.file.clone(), cur.line));
        launch_editor_for_hop(guard, state, &file, line);
    } else {
        state.push_log_entry("WARN", "No finding selected to edit.".into());
        if state.screen == UiScreen::Session {
            state.push_tool_block(
                SessionIcon::Warn,
                "Edit",
                "",
                "",
                vec![SemLine::new(vec![
                    SemSpan::new(format!("{} ", sym.warn), TextRole::Warning),
                    SemSpan::new("No finding selected to open in $EDITOR.", TextRole::Text),
                ])],
                vec![],
                "",
                Vec::new(),
            );
        }
    }
}

fn point_in_rect(col: u16, row: u16, rect: Rect) -> bool {
    col >= rect.x && col < rect.x + rect.width && row >= rect.y && row < rect.y + rect.height
}

fn clamp_to_rect_rel(col: u16, row: u16, rect: Rect) -> Option<(u16, u16)> {
    if rect.width == 0 || rect.height == 0 {
        return None;
    }
    let cx = col.clamp(rect.x, rect.x + rect.width - 1);
    let cy = row.clamp(rect.y, rect.y + rect.height - 1);
    Some((cx - rect.x, cy - rect.y))
}

fn copy_active_selection(state: &mut TuiState) -> bool {
    let Some(sel) = state.text_sel else {
        return false;
    };
    if !sel.is_non_empty() {
        return false;
    }
    let extracted = state.copy_viewport.extract_selection(sel);
    if extracted.trim().is_empty() {
        return false;
    }
    let char_count = extracted.chars().count();
    match copy_clipboard(&extracted) {
        Ok(method) => {
            let msg = format!("Copied {} chars via {}", char_count, method);
            if state.screen == UiScreen::Session {
                state.copy_flash = Some((true, msg, Instant::now()));
            } else {
                state.triage_toast = msg;
            }
            true
        }
        Err(e) => {
            let msg = format!("Clipboard copy failed: {}", e);
            if state.screen == UiScreen::Session {
                state.copy_flash = Some((false, msg, Instant::now()));
            } else {
                state.triage_toast = msg;
            }
            false
        }
    }
}

fn sync_finding_to_selected_chain(state: &mut TuiState) {
    let Some(ch) = state
        .cached_compound_chains
        .get(state.chains_selected)
        .cloned()
    else {
        return;
    };
    state.refresh_filter_cache();
    if let Some(pos) = state.cached_filtered_indices.iter().position(|&idx| {
        state
            .graph
            .findings
            .get(idx)
            .is_some_and(|f| f.rule_id == ch.rule_a || f.rule_id == ch.rule_b)
    }) {
        state.set_selected(pos);
    }
}

fn step_workspace_selection(state: &mut TuiState, delta: isize, jump: Option<bool>) {
    match state.workspace {
        WorkspaceTab::Findings if state.show_chains => {
            let len = state.cached_compound_chains.len();
            if len == 0 {
                return;
            }
            state.chains_selected = match jump {
                Some(false) => 0,
                Some(true) => len - 1,
                None if delta == 1 => (state.chains_selected + 1) % len,
                None if delta == -1 => {
                    if state.chains_selected == 0 {
                        len - 1
                    } else {
                        state.chains_selected - 1
                    }
                }
                None if delta > 0 => (state.chains_selected + delta as usize).min(len - 1),
                None => state.chains_selected.saturating_sub((-delta) as usize),
            };
            sync_finding_to_selected_chain(state);
        }
        WorkspaceTab::Findings => {
            let len = state.filtered_len_mut();
            if len == 0 {
                return;
            }
            let target = match jump {
                Some(false) => 0,
                Some(true) => len - 1,
                None if delta == 1 => (state.selected_idx + 1) % len,
                None if delta == -1 => {
                    if state.selected_idx == 0 {
                        len - 1
                    } else {
                        state.selected_idx - 1
                    }
                }
                None if delta > 0 => (state.selected_idx + delta as usize).min(len - 1),
                None => state.selected_idx.saturating_sub((-delta) as usize),
            };
            state.set_selected(target);
        }
        WorkspaceTab::Rules => {
            let len = RULE_CATALOG.len();
            if len == 0 {
                return;
            }
            state.rules_selected = match jump {
                Some(false) => 0,
                Some(true) => len - 1,
                None if delta >= 0 => (state.rules_selected + delta as usize).min(len - 1),
                None => state.rules_selected.saturating_sub((-delta) as usize),
            };
            state.rules_doc_scroll = 0;
        }
        WorkspaceTab::Sandbox => {
            let len = state.wire_feed.len().max(1);
            state.sandbox_scroll = match jump {
                Some(false) => 0,
                Some(true) => len.saturating_sub(1),
                None if delta >= 0 => (state.sandbox_scroll + delta as usize).min(len - 1),
                None => state.sandbox_scroll.saturating_sub((-delta) as usize),
            };
        }
        WorkspaceTab::Overview => {}
    }
}

fn validate_safe_patch_save_rel(raw: &str) -> Result<PathBuf, String> {
    use std::path::Component;
    if raw.is_empty()
        || raw.trim().is_empty()
        || raw.contains('\0')
        || raw.contains('\r')
        || raw.contains('\n')
        || raw.contains('\x1b')
    {
        return Err("Invalid output path.".into());
    }
    if raw.starts_with('/') || raw.starts_with('\\') || raw.chars().nth(1) == Some(':') {
        return Err("Output path must be relative to the workspace root.".into());
    }
    let trimmed = raw;
    let mut out = PathBuf::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Normal(seg) => {
                let seg_str = seg.to_string_lossy();
                // Reject NTFS Alternate Data Streams (`:`), trailing dots/spaces, and Windows reserved device names
                if seg_str.contains(':') || seg_str.ends_with('.') || seg_str.ends_with(' ') {
                    return Err(format!("Refusing unsafe path segment '{}'.", seg_str));
                }
                let low = seg_str.to_ascii_lowercase();
                let stem = low.split('.').next().unwrap_or(low.as_str());
                if matches!(
                    stem,
                    "con"
                        | "prn"
                        | "aux"
                        | "nul"
                        | "com1"
                        | "com2"
                        | "com3"
                        | "com4"
                        | "com5"
                        | "com6"
                        | "com7"
                        | "com8"
                        | "com9"
                        | "lpt1"
                        | "lpt2"
                        | "lpt3"
                        | "lpt4"
                        | "lpt5"
                        | "lpt6"
                        | "lpt7"
                        | "lpt8"
                        | "lpt9"
                ) {
                    return Err(format!(
                        "Refusing Windows reserved device name '{}'.",
                        seg_str
                    ));
                }
                if matches!(
                    low.as_str(),
                    ".git" | ".env" | ".shellmind-guard" | ".shellmind-guard.toml"
                ) || low.starts_with(".env.")
                {
                    return Err(format!(
                        "Refusing to write patch inside protected path '{}'.",
                        trimmed
                    ));
                }
                out.push(seg);
            }
            Component::CurDir => {}
            _ => return Err("Refusing path traversal outside workspace.".into()),
        }
    }
    if out.as_os_str().is_empty() {
        return Err("Empty output filename.".into());
    }
    Ok(out)
}

fn write_patch_diff_confined(root: &Path, rel_path: &Path, diff: &str) -> Result<usize, String> {
    if diff.contains('\x1b') {
        return Err("Refusing to write diff containing ANSI escape bytes (0x1B).".into());
    }
    let canon_root = fs::canonicalize(root).map_err(|e| format!("Workspace root error: {e}"))?;
    let mut cur = canon_root.clone();
    for comp in rel_path.components() {
        cur.push(comp);
        if is_symlink_or_reparse(&cur) {
            return Err(format!(
                "Refusing to write through symlink '{}'.",
                rel_path.display()
            ));
        }
        if fs::symlink_metadata(&cur).is_ok()
            && let Ok(c) = fs::canonicalize(&cur)
            && !c.starts_with(&canon_root)
        {
            return Err("Target path escapes workspace root.".into());
        }
    }
    atomic_write_no_symlink(&cur, diff.as_bytes(), false)
        .map_err(|e| format!("Failed writing {}: {e}", rel_path.display()))?;
    Ok(diff.len())
}

fn open_finding_picker(state: &mut TuiState, title: &str, kind: PickerKind) {
    let items: Vec<PickerItem> = state
        .graph
        .findings
        .iter()
        .take(24)
        .map(|f| PickerItem {
            prefix: f.severity.chars().take(4).collect(),
            prefix_role: TuiTheme::severity_role(&f.severity),
            label: clip_right_chars(
                &smg_report::redact_secrets_in_text(&f.title),
                46,
                state.theme.symbols().ellipsis,
            ),
            meta: f.id.clone(),
            value: f.id.clone(),
        })
        .collect();
    if items.is_empty() {
        state.push_tool_block(
            SessionIcon::Ok,
            "Picker",
            "",
            "",
            vec![SemLine::single(
                "No active findings to pick.",
                TextRole::Muted,
            )],
            vec![],
            "",
            Vec::new(),
        );
        return;
    }
    state.picker_modal = Some(PickerModal {
        title: title.to_string(),
        items,
        selected: 0,
        kind,
    });
}

fn execute_slash_action(
    action: SlashAction,
    guard: &mut TerminalGuard,
    state: &mut TuiState,
    launch_cfg: &TuiLaunchConfig,
) -> bool {
    let sym = state.theme.symbols();

    match action {
        SlashAction::Scan(arg) => {
            let show_all = arg.contains("--all");
            let scope = arg
                .split_whitespace()
                .find(|w| w.starts_with('@'))
                .map(|s| s.to_string());
            if arg.contains("--unsafe-host-fallback") {
                state.confirm_modal = Some(ConfirmModal {
                    danger_verb: None,
                    warn_prefix: true,
                    title: "UNSANDBOXED - run repository code directly on host?".into(),
                    lines: vec![
                        "Flag: --unsafe-host-fallback executes repository code without bwrap isolation.".into(),
                        "Affects: 1 host process on 127.0.0.1. Non-interactive CI requires --yes.".into(),
                    ],
                    options: vec![
                        "No, abort (keep sandbox)".into(),
                        "Yes, run unsandboxed".into(),
                    ],
                    selected: 0,
                    kind: ConfirmKind::UnsafeHostFallback { scope, show_all },
                });
            } else if show_all && scope.is_none() && state.active_scan_scope.is_none() {
                state.push_scan_summary_block(". --all", true);
            } else {
                spawn_bg_rescan(state, launch_cfg, scope, show_all);
            }
        }
        SlashAction::Rescan => {
            spawn_bg_rescan(state, launch_cfg, None, false);
        }
        SlashAction::OpenTriage(tab) | SlashAction::Workspace(tab) => {
            state.workspace = tab;
            state.screen = UiScreen::Triage;
            state.persist_prefs();
        }
        SlashAction::OpenTrust => {
            state.trust_step = 0;
            state.trust_cursor = 0;
            state.trust_prev_theme = Some(state.theme.inner.name);
            state.screen = UiScreen::Trust;
        }
        SlashAction::Explain(q) => {
            if q.is_empty() {
                open_finding_picker(state, "Select finding to explain", PickerKind::Explain);
            } else {
                state.push_explain_block(&q);
            }
        }
        SlashAction::Replay(q) => {
            let found = state
                .graph
                .findings
                .iter()
                .find(|f| f.id.eq_ignore_ascii_case(&q) || f.rule_id.eq_ignore_ascii_case(&q))
                .cloned();
            if let Some(cur) = found {
                spawn_bg_replay(state, launch_cfg, cur);
            } else {
                open_finding_picker(
                    state,
                    "Select finding to replay in bwrap",
                    PickerKind::Replay,
                );
            }
        }
        SlashAction::ReplaySelected => {
            if state.screen == UiScreen::Triage {
                if let Some(cur) = state.current_finding() {
                    spawn_bg_replay(state, launch_cfg, cur);
                }
            } else {
                open_finding_picker(
                    state,
                    "Select finding to replay in bwrap",
                    PickerKind::Replay,
                );
            }
        }
        SlashAction::Fix(q) => {
            let target = if q.is_empty() {
                None
            } else {
                state
                    .graph
                    .findings
                    .iter()
                    .find(|f| f.id.eq_ignore_ascii_case(&q) || f.rule_id.eq_ignore_ascii_case(&q))
                    .cloned()
            };
            if let Some(cur) = target {
                let v = state.verified_map.get(&cur.id).cloned();
                spawn_bg_patch(state, launch_cfg, cur, v);
            } else if q.is_empty() {
                open_finding_picker(state, "Select finding to patch on a copy", PickerKind::Fix);
            } else {
                state.push_tool_block(
                    SessionIcon::Err,
                    "Patch",
                    q,
                    "",
                    vec![SemLine::new(vec![
                        SemSpan::new(format!("{} ", sym.err), TextRole::Danger),
                        SemSpan::new(
                            "Finding not found. Run /findings to pick one.",
                            TextRole::Text,
                        ),
                    ])],
                    vec![],
                    "",
                    Vec::new(),
                );
            }
        }
        SlashAction::PatchSave(raw_target) => {
            let Some((_, diff)) = state.patch_diff.clone() else {
                state.push_tool_block(
                    SessionIcon::Warn,
                    "Save",
                    raw_target,
                    "",
                    vec![SemLine::new(vec![
                        SemSpan::new(format!("{} ", sym.warn), TextRole::Warning),
                        SemSpan::new(
                            "No active patch yet. Run /patch <ID> first.",
                            TextRole::Text,
                        ),
                    ])],
                    vec![],
                    "",
                    Vec::new(),
                );
                return false;
            };
            let rel_path = match validate_safe_patch_save_rel(&raw_target) {
                Ok(p) => p,
                Err(msg) => {
                    state.push_tool_block(
                        SessionIcon::Err,
                        "Save",
                        raw_target,
                        "",
                        vec![SemLine::new(vec![
                            SemSpan::new(format!("{} ", sym.err), TextRole::Danger),
                            SemSpan::new(msg, TextRole::Text),
                        ])],
                        vec![],
                        "",
                        Vec::new(),
                    );
                    return false;
                }
            };
            let target_abs = state.project_root.join(&rel_path);
            let rel_disp = rel_path.display().to_string();
            if fs::symlink_metadata(&target_abs).is_ok() {
                state.confirm_modal = Some(ConfirmModal {
                    danger_verb: Some("Overwrite".into()),
                    warn_prefix: false,
                    title: format!("{}?", rel_disp),
                    lines: vec![
                        format!(
                            "Affects: 1 file ({}) already exists in workspace.",
                            rel_disp
                        ),
                        "Writes the active unified diff (0 ANSI bytes).".into(),
                    ],
                    options: vec![
                        "No, keep existing file".into(),
                        format!("Yes, overwrite {}", rel_disp),
                    ],
                    selected: 0,
                    kind: ConfirmKind::OverwritePatchFile {
                        rel_path: rel_disp,
                        diff,
                    },
                });
            } else {
                match write_patch_diff_confined(&state.project_root, &rel_path, &diff) {
                    Ok(bytes) => {
                        state.push_log_entry(
                            "INFO",
                            format!("Saved patch to {} ({} B)", rel_disp, bytes),
                        );
                        state.push_tool_block(
                            SessionIcon::Ok,
                            "Save",
                            rel_disp.clone(),
                            "0 ANSI bytes",
                            vec![SemLine::new(vec![
                                SemSpan::new(format!("{} ", sym.ok), TextRole::Success),
                                SemSpan::new(
                                    format!("Wrote {} ({} bytes)", rel_disp, bytes),
                                    TextRole::Text,
                                ),
                            ])],
                            vec![SemLine::single(
                                format!("      apply with: git apply {}", rel_disp),
                                TextRole::Muted,
                            )],
                            "",
                            Vec::new(),
                        );
                    }
                    Err(msg) => {
                        state.push_log_entry("ERROR", msg.clone());
                        state.push_tool_block(
                            SessionIcon::Err,
                            "Save",
                            rel_disp,
                            "",
                            vec![SemLine::new(vec![
                                SemSpan::new(format!("{} ", sym.err), TextRole::Danger),
                                SemSpan::new(msg, TextRole::Text),
                            ])],
                            vec![],
                            "",
                            Vec::new(),
                        );
                    }
                }
            }
        }
        SlashAction::ApplyCheck => {
            if let Some((owner_id, diff)) = state.patch_diff.clone() {
                let target = state
                    .graph
                    .findings
                    .iter()
                    .find(|f| f.id == owner_id)
                    .cloned()
                    .or_else(|| state.current_finding());
                if let Some(cur) = target {
                    spawn_bg_apply_check(state, launch_cfg, cur, diff);
                } else {
                    state.push_tool_block(
                        SessionIcon::Warn,
                        "Check",
                        owner_id,
                        "",
                        vec![SemLine::new(vec![
                            SemSpan::new(format!("{} ", sym.warn), TextRole::Warning),
                            SemSpan::new(
                                "Patched finding is no longer in the current scan.",
                                TextRole::Text,
                            ),
                        ])],
                        vec![],
                        "",
                        Vec::new(),
                    );
                }
            } else {
                state.push_log_entry("WARN", "No diff active; run /patch <ID> first.".into());
                state.push_tool_block(
                    SessionIcon::Warn,
                    "Check",
                    "",
                    "",
                    vec![SemLine::new(vec![
                        SemSpan::new(format!("{} ", sym.warn), TextRole::Warning),
                        SemSpan::new(
                            "No active patch yet. Run /patch <ID> first.",
                            TextRole::Text,
                        ),
                    ])],
                    vec![],
                    "",
                    Vec::new(),
                );
            }
        }
        SlashAction::ToggleWatch => {
            state.watch_active = !state.watch_active;
            if state.watch_active {
                let cfg = ShellMindGuardConfig::load_trusted_from_dir(
                    &state.project_root,
                    state.trust_repo_config,
                )
                .unwrap_or_default();
                state.watch_signature =
                    scan_repository_metadata_signature(&state.project_root, &cfg).ok();
                state.last_watch_poll = Instant::now();
                state.push_tool_block(
                    SessionIcon::Ok,
                    "Watch",
                    ".",
                    "incremental",
                    vec![SemLine::new(vec![
                        SemSpan::new(format!("{} ", sym.ok), TextRole::Success),
                        SemSpan::new(
                            format!(
                                "Watching {} ({} active findings)",
                                state.project_root.display(),
                                state.graph.findings.len()
                            ),
                            TextRole::Text,
                        ),
                    ])],
                    vec![SemLine::single(
                        "      Esc or /watch stops",
                        TextRole::Muted,
                    )],
                    "",
                    Vec::new(),
                );
            } else {
                state.push_tool_block(
                    SessionIcon::Ok,
                    "Watch",
                    "stopped",
                    "",
                    vec![SemLine::single("File watch stopped", TextRole::Muted)],
                    vec![],
                    "",
                    Vec::new(),
                );
            }
        }
        SlashAction::ShowProxyHelp => {
            state.push_tool_block(
                SessionIcon::Info,
                "Proxy",
                "smg proxy",
                "localhost MITM",
                vec![SemLine::new(vec![
                    SemSpan::new("Launch  ", TextRole::TextBold),
                    SemSpan::new(
                        "smg proxy --listen 127.0.0.1:8099 --mitm-ca",
                        TextRole::Accent,
                    ),
                ])],
                vec![SemLine::single(
                    format!(
                        "      j/k select {} Tab focus {} r replay {} d decode {} i intruder {} x compare {} e export",
                        sym.dot, sym.dot, sym.dot, sym.dot, sym.dot, sym.dot
                    ),
                    TextRole::Muted,
                )],
                "",
                Vec::new(),
            );
        }
        SlashAction::ShowLabConfirm => {
            state.confirm_modal = Some(ConfirmModal {
                danger_verb: None,
                warn_prefix: true,
                title: "LAB TRAFFIC - active probes send live HTTP/TLS packets".into(),
                lines: vec![
                    "Tools: dast  sqli  idor  templates  tls  http-audit  proxy  oob".into(),
                    "Loopback-default (IMDS/link-local blocked). Only test systems you own.".into(),
                ],
                options: vec![
                    "No, stay offline".into(),
                    "Yes, show loopback lab commands".into(),
                ],
                selected: 0,
                kind: ConfirmKind::LabTraffic,
            });
        }
        SlashAction::Rules(layer) => {
            let norm = layer.trim().to_ascii_lowercase();
            let d = sym.dot;
            if norm.is_empty() {
                state.push_tool_block(
                    SessionIcon::Info,
                    "Rules",
                    "catalog",
                    format!("{} rules {} 32 layers", RULE_CATALOG.len(), d),
                    vec![SemLine::single(
                        format!(
                            "Core     secrets {d} config {d} deps {d} sqli {d} xss {d} cmdi {d} path {d} ssrf {d} auth {d} idor {d} race {d} memory"
                        ),
                        TextRole::Text,
                    )],
                    vec![
                        SemLine::single(
                            format!(
                                "    Cloud/AI cicd {d} k8s {d} dos {d} zip {d} crypto {d} queue {d} api {d} frontend {d} mobile {d} ai/mcp"
                            ),
                            TextRole::Text,
                        ),
                        SemLine::single(
                            format!(
                                "    Frontier hw (Tnum/SVD) {d} web3 (revm) {d} pqc (CBOM) {d} enterprise (TEE)"
                            ),
                            TextRole::Text,
                        ),
                    ],
                    "",
                    Vec::new(),
                );
            } else {
                let matching: Vec<_> = RULE_CATALOG
                    .iter()
                    .filter(|r| {
                        r.layer.eq_ignore_ascii_case(&norm)
                            || r.layer.to_ascii_lowercase().contains(&norm)
                            || r.rule_id.to_ascii_lowercase().contains(&norm)
                    })
                    .collect();
                if matching.is_empty() {
                    state.push_tool_block(
                        SessionIcon::Warn,
                        "Rules",
                        norm,
                        "0 matches",
                        vec![SemLine::new(vec![
                            SemSpan::new(format!("{} ", sym.warn), TextRole::Warning),
                            SemSpan::new(
                                "No rules match that layer/query. Run /rules to view layers.",
                                TextRole::Text,
                            ),
                        ])],
                        vec![],
                        "",
                        Vec::new(),
                    );
                } else {
                    let shown = matching.len().min(10);
                    let mut body: Vec<SemLine> = matching
                        .iter()
                        .take(shown)
                        .map(|r| {
                            SemLine::new(vec![
                                SemSpan::new("      ", TextRole::Text),
                                SemSpan::new(format!("{:<18} ", r.rule_id), TextRole::TextBold),
                                SemSpan::new(
                                    format!("{:<8} ", r.severity),
                                    TuiTheme::severity_role(r.severity),
                                ),
                                SemSpan::new(
                                    clip_right_chars(r.title, 44, sym.ellipsis),
                                    TextRole::Text,
                                ),
                            ])
                        })
                        .collect();
                    if matching.len() > shown {
                        body.push(SemLine::single(
                            format!(
                                "      + {} more {} open /findings (tab 3 Rules)",
                                matching.len() - shown,
                                d
                            ),
                            TextRole::Muted,
                        ));
                    }
                    state.push_tool_block(
                        SessionIcon::Info,
                        "Rules",
                        norm,
                        format!("{} matching rules", matching.len()),
                        vec![SemLine::single(
                            format!("Showing {} of {} matching rules", shown, matching.len()),
                            TextRole::Text,
                        )],
                        body,
                        "",
                        Vec::new(),
                    );
                }
            }
            state.push_note_block(SemLine::new(vec![
                SemSpan::new("Next: ", TextRole::Muted),
                SemSpan::new("/findings", TextRole::TextBold),
                SemSpan::new(" (tab 3 Rules)  or  ", TextRole::Muted),
                SemSpan::new("<RULE_ID>", TextRole::TextBold),
            ]));
        }
        SlashAction::BaselineOp(op) => match op.as_str() {
            "write" | "save" => {
                // CLI Color System v1.0 §4 Risky Action: `Overwrite` in danger + bold,
                // exact count first, cursor ALWAYS defaults to 0 ("No")!
                state.confirm_modal = Some(ConfirmModal {
                    danger_verb: Some("Overwrite".into()),
                    warn_prefix: false,
                    title: ".shellmind-guard/baseline.json?".into(),
                    lines: vec![
                        format!(
                            "Affects: 1 file - replaces {} saved entries with {} current findings.",
                            state.baseline_keys.len(),
                            state.graph.findings.len()
                        ),
                        "Baselined findings will not fail CI gates until removed.".into(),
                    ],
                    options: vec![
                        "No, keep existing baseline".into(),
                        format!("Yes, overwrite ({} entries)", state.graph.findings.len()),
                    ],
                    selected: 0,
                    kind: ConfirmKind::OverwriteBaseline,
                });
            }
            "toggle" => {
                state.hide_baselined = !state.hide_baselined;
                state.invalidate_filter_cache();
                state.set_selected(0);
                state.persist_prefs();
                let visible = state.filtered_len_mut();
                let msg = if state.hide_baselined {
                    format!(
                        "Baseline filter ON (Net-New only: {} of {} findings)",
                        visible,
                        state.graph.findings.len()
                    )
                } else {
                    format!(
                        "Baseline filter OFF (showing all {} findings)",
                        state.graph.findings.len()
                    )
                };
                state.push_log_entry("INFO", msg.clone());
                state.push_tool_block(
                    SessionIcon::Ok,
                    "Baseline",
                    "toggle",
                    format!("{} entries", state.baseline_keys.len()),
                    vec![SemLine::new(vec![
                        SemSpan::new(format!("{} ", sym.ok), TextRole::Success),
                        SemSpan::new(msg, TextRole::Text),
                    ])],
                    vec![],
                    "",
                    Vec::new(),
                );
            }
            "load" | "reload" => {
                state.baseline_keys = load_baseline_keys(&state.project_root);
                state.invalidate_filter_cache();
                state.set_selected(0);
                let msg = format!("Loaded {} baseline entries.", state.baseline_keys.len());
                state.push_log_entry("INFO", msg.clone());
                state.push_tool_block(
                    SessionIcon::Ok,
                    "Baseline",
                    "load",
                    "",
                    vec![SemLine::new(vec![
                        SemSpan::new(format!("{} ", sym.ok), TextRole::Success),
                        SemSpan::new(msg, TextRole::Text),
                    ])],
                    vec![],
                    "",
                    Vec::new(),
                );
            }
            _ => {
                state.push_tool_block(
                    SessionIcon::Info,
                    "Baseline",
                    "status",
                    format!("{} entries", state.baseline_keys.len()),
                    vec![SemLine::single(
                        format!(
                            ".shellmind-guard/baseline.json (hide_baselined={})",
                            state.hide_baselined
                        ),
                        TextRole::Text,
                    )],
                    vec![],
                    "",
                    Vec::new(),
                );
                state.push_note_block(SemLine::new(vec![
                    SemSpan::new("/baseline write", TextRole::TextBold),
                    SemSpan::new("  save baseline  ", TextRole::Muted),
                    SemSpan::new("/baseline toggle", TextRole::TextBold),
                    SemSpan::new("  filter net-new", TextRole::Muted),
                ]));
            }
        },
        SlashAction::ExportFormat(fmt) => export_report(state, &fmt),
        SlashAction::Doctor => {
            let backend = detect_sandbox_backend();
            let bwrap_ok = smg_sandbox::has_bwrap();
            let cfg_ok = state.project_root.join(".shellmind-guard.toml").exists();
            let osv_db = smg_core::default_advisories_db_path();
            let osv_ok = osv_db.exists();
            let body = vec![
                SemLine::new(vec![
                    SemSpan::new("      Config     ", TextRole::Muted),
                    if cfg_ok {
                        SemSpan::new(format!("{} ", sym.ok), TextRole::Success)
                    } else {
                        SemSpan::new(format!("{} ", sym.info), TextRole::Accent)
                    },
                    SemSpan::new(
                        if cfg_ok {
                            ".shellmind-guard.toml present"
                        } else {
                            "built-in defaults (smg init)"
                        },
                        TextRole::Text,
                    ),
                ]),
                SemLine::new(vec![
                    SemSpan::new("      Offline OSV", TextRole::Muted),
                    SemSpan::new(" ", TextRole::Text),
                    if osv_ok {
                        SemSpan::new(format!("{} ", sym.ok), TextRole::Success)
                    } else {
                        SemSpan::new(format!("{} ", sym.warn), TextRole::Warning)
                    },
                    SemSpan::new(
                        if osv_ok {
                            osv_db.display().to_string()
                        } else {
                            "not initialized (smg deps sync)".to_string()
                        },
                        TextRole::Text,
                    ),
                ]),
                SemLine::new(vec![
                    SemSpan::new("      MCP Stdio  ", TextRole::Muted),
                    SemSpan::new(format!("{} ", sym.ok), TextRole::Success),
                    SemSpan::new(
                        "smg mcp --print-config (read-only JSON-RPC 2.0)",
                        TextRole::Text,
                    ),
                ]),
            ];
            let sb_preview = SemLine::new(vec![
                if bwrap_ok {
                    SemSpan::new(format!("{} ", sym.ok), TextRole::Success)
                } else {
                    SemSpan::new(format!("{} ", sym.warn), TextRole::Warning)
                },
                SemSpan::new(
                    if bwrap_ok {
                        format!("Sandbox {} active", backend.label())
                    } else {
                        format!(
                            "Sandbox {} unavailable (static scan works)",
                            backend.label()
                        )
                    },
                    TextRole::Text,
                ),
            ]);
            state.push_tool_block(
                if bwrap_ok {
                    SessionIcon::Ok
                } else {
                    SessionIcon::Warn
                },
                "Doctor",
                ".",
                format!(
                    "v{} ({}/{})",
                    env!("CARGO_PKG_VERSION"),
                    std::env::consts::OS,
                    std::env::consts::ARCH
                ),
                vec![sb_preview],
                body,
                "",
                Vec::new(),
            );
        }
        SlashAction::ShowLogs => {
            let body: Vec<SemLine> = state
                .logs
                .iter()
                .rev()
                .take(12)
                .rev()
                .map(|entry| {
                    let lvl_role = match entry.level {
                        "DEBUG" => TextRole::Muted,
                        "WARN" => TextRole::Warning,
                        "ERROR" => TextRole::Danger,
                        _ => TextRole::Text,
                    };
                    let msg_role = if entry.level == "DEBUG" {
                        TextRole::Muted
                    } else {
                        TextRole::Text
                    };
                    SemLine::new(vec![
                        SemSpan::new("      ", TextRole::Text),
                        SemSpan::new(format!("{:<6} ", entry.level), lvl_role),
                        SemSpan::new(smg_report::redact_secrets_in_text(&entry.message), msg_role),
                    ])
                })
                .collect();
            state.push_tool_block(
                SessionIcon::Info,
                "Logs",
                "stderr ring-buffer",
                "",
                vec![SemLine::single(
                    "stdout stays clean for pipes / --json / SARIF",
                    TextRole::Muted,
                )],
                body,
                "",
                Vec::new(),
            );
        }
        SlashAction::ShowCommands => {
            let body = vec![
                SemLine::new(vec![
                    SemSpan::new("      CHECK   ", TextRole::TextBold),
                    SemSpan::new("scan  ui  explain  replay", TextRole::Text),
                ]),
                SemLine::new(vec![
                    SemSpan::new("      GUARD   ", TextRole::TextBold),
                    SemSpan::new("init  hook  deps  rules  doctor", TextRole::Text),
                ]),
                SemLine::new(vec![
                    SemSpan::new("      LAB     ", TextRole::TextBold),
                    SemSpan::new(
                        "dast  sqli  idor  templates  tls  http-audit  proxy  oob",
                        TextRole::Text,
                    ),
                ]),
                SemLine::new(vec![
                    SemSpan::new("              ", TextRole::Text),
                    SemSpan::new(format!("{} ", sym.warn), TextRole::Warning),
                    SemSpan::new(
                        "sends traffic: only systems you own or may test",
                        TextRole::Text,
                    ),
                ]),
                SemLine::new(vec![
                    SemSpan::new("      MORE    ", TextRole::TextBold),
                    SemSpan::new(
                        "image  mcp  index  completions  verify-attestation  enterprise",
                        TextRole::Text,
                    ),
                ]),
            ];
            state.push_tool_block(
                SessionIcon::Info,
                "Commands",
                "smg --help",
                "23 subcommands",
                vec![SemLine::single(
                    "Four command groups, safe defaults",
                    TextRole::Text,
                )],
                body,
                "",
                Vec::new(),
            );
        }
        SlashAction::ColorAudit => {
            let inner = state.theme.inner;
            let d = sym.dot;
            let body = vec![
                SemLine::new(vec![
                    SemSpan::new("      Precedence ", TextRole::Muted),
                    SemSpan::new(
                        "--color -> config -> NO_COLOR -> FORCE_COLOR=0 -> FORCE_COLOR -> TTY & TERM!=dumb",
                        TextRole::Text,
                    ),
                ]),
                SemLine::new(vec![
                    SemSpan::new("      Invariants ", TextRole::Muted),
                    SemSpan::new(
                        format!(
                            "6 roles {d} 0 bg fills {d} reverse selection {d} never bold+success/warning {d} ESC[0m reset"
                        ),
                        TextRole::Text,
                    ),
                ]),
            ];
            state.push_tool_block(
                SessionIcon::Info,
                "ColorAudit",
                "CLI Color System v1.0",
                "switch with /theme",
                vec![SemLine::single(
                    format!(
                        "theme={} {d} depth={:?} ({}-bit) {d} styles={} {d} unicode={} {d} anim={}",
                        inner.name.as_str(),
                        inner.depth,
                        inner.depth.bits(),
                        inner.styles,
                        inner.unicode,
                        inner.animate
                    ),
                    TextRole::Text,
                )],
                body,
                "",
                Vec::new(),
            );
        }
        SlashAction::SetTheme(name) => {
            if let Some(tn) = ThemeName::parse(&name) {
                state.theme = state.theme.with_theme_name(tn);
                state.persisted_theme = tn;
                state.persist_prefs();
                state.push_tool_block(
                    SessionIcon::Ok,
                    "Theme",
                    tn.as_str(),
                    "",
                    vec![SemLine::single(
                        format!("Switched theme to {}", tn.as_str()),
                        TextRole::Text,
                    )],
                    vec![],
                    "",
                    Vec::new(),
                );
            } else {
                if !name.is_empty() {
                    state.push_tool_block(
                        SessionIcon::Warn,
                        "Theme",
                        name,
                        "",
                        vec![SemLine::new(vec![
                            SemSpan::new(format!("{} ", sym.warn), TextRole::Warning),
                            SemSpan::new(
                                "Unknown theme - pick ansi, dark, or light below.",
                                TextRole::Text,
                            ),
                        ])],
                        vec![],
                        "",
                        Vec::new(),
                    );
                }
                state.picker_modal = Some(PickerModal {
                    title: "Select smg --theme (default: ansi)".into(),
                    items: vec![
                        PickerItem {
                            prefix: String::new(),
                            prefix_role: TextRole::Muted,
                            label: "ansi".into(),
                            meta: "default - uses your terminal palette (SGR 2, 31-34)".into(),
                            value: "ansi".into(),
                        },
                        PickerItem {
                            prefix: String::new(),
                            prefix_role: TextRole::Muted,
                            label: "dark".into(),
                            meta: "exact xterm-256 hex on #1E1E1E".into(),
                            value: "dark".into(),
                        },
                        PickerItem {
                            prefix: String::new(),
                            prefix_role: TextRole::Muted,
                            label: "light".into(),
                            meta: "exact xterm-256 hex on #FFFFFF".into(),
                            value: "light".into(),
                        },
                    ],
                    selected: match state.theme.inner.name {
                        ThemeName::Ansi => 0,
                        ThemeName::Dark => 1,
                        ThemeName::Light => 2,
                    },
                    kind: PickerKind::Theme,
                });
            }
        }
        SlashAction::FilterQuery(q) => {
            state.search_query = q;
            state.invalidate_filter_cache();
            state.set_selected(0);
            state.workspace = WorkspaceTab::Findings;
            state.screen = UiScreen::Triage;
        }
        SlashAction::CategoryLayer(arg) => {
            if let Some(cat) = CategoryFilter::from_slug_strict(&arg) {
                state.category_filter = cat;
                state.invalidate_filter_cache();
                state.set_selected(0);
                state.persist_prefs();
                state.workspace = WorkspaceTab::Findings;
                state.screen = UiScreen::Triage;
            } else {
                state.push_tool_block(
                    SessionIcon::Err,
                    "Layer",
                    arg,
                    "",
                    vec![SemLine::new(vec![
                        SemSpan::new(format!("{} ", sym.err), TextRole::Danger),
                        SemSpan::new(
                            "Unknown layer. Use: all | auth | race | inj | sec | deps | eng | mob | fe",
                            TextRole::Text,
                        ),
                    ])],
                    vec![],
                    "",
                    Vec::new(),
                );
            }
        }
        SlashAction::FilterStatus(st) => {
            state.filter_mode = match st {
                "proven" => FilterMode::ProvenOnly,
                "confirmed" => FilterMode::ConfirmedOrProven,
                "critical" => FilterMode::CriticalOnly,
                _ => FilterMode::All,
            };
            if st == "all" {
                state.show_heuristics = true;
                state.hide_baselined = false;
                state.category_filter = CategoryFilter::All;
                state.search_query.clear();
            }
            state.invalidate_filter_cache();
            state.set_selected(0);
            state.persist_prefs();
            let matched = state.filtered_len_mut();
            let total = state.graph.findings.len();
            state.push_tool_block(
                SessionIcon::Ok,
                "Filter",
                state.filter_mode.label(),
                format!("{} of {}", matched, total),
                vec![SemLine::new(vec![
                    SemSpan::new(format!("{} ", sym.ok), TextRole::Success),
                    SemSpan::new(
                        format!(
                            "Active filter: {} ({} of {} findings) {} run /findings to triage",
                            state.filter_mode.label(),
                            matched,
                            total,
                            sym.dot
                        ),
                        TextRole::Text,
                    ),
                ])],
                vec![],
                "",
                Vec::new(),
            );
        }
        SlashAction::CopySelected => copy_current_finding(state),
        SlashAction::OpenEditor => edit_current_finding(guard, state),
        SlashAction::ClearSession => {
            state.session_blocks.clear();
            state.session_scroll = 0;
            state.session_follow_bottom = true;
        }
        SlashAction::ToggleHelp => {
            if state.screen == UiScreen::Triage {
                state.show_help = !state.show_help;
                state.help_scroll = 0;
            } else {
                let all_cmds = palette::SLASH_COMMANDS;
                let primary: Vec<SemLine> = all_cmds
                    .iter()
                    .take(14)
                    .map(|s| {
                        SemLine::new(vec![
                            SemSpan::new(format!("      {:<16} ", s.cmd), TextRole::TextBold),
                            SemSpan::new(s.summary, TextRole::Muted),
                        ])
                    })
                    .collect();
                let extra: Vec<SemLine> = all_cmds
                    .iter()
                    .skip(14)
                    .map(|s| {
                        SemLine::new(vec![
                            SemSpan::new(format!("{:<16} ", s.cmd), TextRole::TextBold),
                            SemSpan::new(s.summary, TextRole::Muted),
                        ])
                    })
                    .collect();
                state.push_tool_block(
                    SessionIcon::Info,
                    "Help",
                    "session commands",
                    format!("{} commands", all_cmds.len()),
                    vec![SemLine::single(
                        "Type a slash command or any finding ID directly",
                        TextRole::Text,
                    )],
                    primary,
                    "More commands",
                    extra,
                );
            }
        }
        SlashAction::Quit => return true,
    }
    false
}

pub fn run_tui(
    project_root: &Path,
    graph: GraphAnalysisResult,
    verified: Vec<VerifiedFinding>,
    elapsed_ms: u128,
    launch_cfg: TuiLaunchConfig,
) -> Result<()> {
    let mut guard = TerminalGuard::init()?;
    let mut state = TuiState::new(project_root, graph, verified, elapsed_ms);
    state.apply_launch_config(&launch_cfg);
    let mut last_tick = Instant::now();
    let sentinel_started = Instant::now();

    loop {
        handle_bg_events(&mut state);
        if let Some(ref mut bg) = state.bg_running
            && last_tick.elapsed() >= Duration::from_millis(90)
        {
            bg.tick = bg.tick.wrapping_add(1);
            if bg.pct < 90 && bg.tick.is_multiple_of(4) {
                bg.pct = (bg.pct + 8).min(90);
                if bg.pct >= 55 && bg.phases.len() > 1 {
                    bg.phases[1].1 = true;
                }
            }
            last_tick = Instant::now();
        }
        if state.theme.inner.animate && state.screen == UiScreen::Session {
            state.sentinel_tick = (sentinel_started.elapsed().as_millis() / 120) as u64;
        }
        if state
            .copy_flash
            .as_ref()
            .is_some_and(|(_, _, at)| at.elapsed() >= Duration::from_millis(2500))
        {
            state.copy_flash = None;
        }

        // Incremental `/watch` file-change polling
        if state.watch_active
            && state.bg_running.is_none()
            && state.last_watch_poll.elapsed() >= Duration::from_millis(1200)
        {
            state.last_watch_poll = Instant::now();
            if let Ok(cfg) = ShellMindGuardConfig::load_trusted_from_dir(
                &state.project_root,
                state.trust_repo_config,
            ) && let Ok(sig) = scan_repository_metadata_signature(&state.project_root, &cfg)
                && state.watch_signature.as_ref() != Some(&sig)
            {
                state.watch_signature = Some(sig);
                spawn_bg_rescan(&mut state, &launch_cfg, None, false);
            }
        }

        guard
            .terminal_mut()
            .draw(|f| views::render_app(f, &mut state))?;

        let poll_ms = if state.theme.inner.animate && state.screen == UiScreen::Session {
            60
        } else {
            80
        };
        if !event::poll(Duration::from_millis(poll_ms))? {
            continue;
        }

        // Drain already-queued input events (e.g. fast typing / terminal paste) up to 64 events
        // per frame so pasting long paths or commands renders instantaneously without frame lag.
        let mut quit_now = false;
        let mut processed = 0usize;
        while processed == 0 || (processed < 64 && event::poll(Duration::ZERO)?) {
            processed += 1;
            let ev = match event::read() {
                Ok(e) => e,
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::BrokenPipe | io::ErrorKind::UnexpectedEof
                    ) =>
                {
                    quit_now = true;
                    break;
                }
                Err(e) => return Err(e.into()),
            };
            match ev {
                Event::Resize(_, _) => {
                    state.text_sel = None;
                }
                Event::Paste(raw_paste) => {
                    state.text_sel = None;
                    let clean = smg_core::sanitize_terminal_inline(&raw_paste);
                    let mut cut = clean.len().min(MAX_PASTE_BYTES);
                    while cut > 0 && !clean.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    let slice = &clean[..cut];
                    // NEVER auto-execute pasted text (`P2_B10_019` / `P2_B10_064`)
                    if let Some(ref mut rq) = state.rev_search {
                        rq.push_str(slice);
                    } else if state.screen == UiScreen::Triage && state.search_mode {
                        state.search_query.push_str(slice);
                        state.invalidate_filter_cache();
                        state.set_selected(0);
                    } else if state.screen == UiScreen::Session
                        && state.confirm_modal.is_none()
                        && state.picker_modal.is_none()
                    {
                        for ch in slice.chars() {
                            state.prompt_insert_char(ch);
                        }
                        state.show_shortcuts = false;
                    }
                }
                Event::Mouse(mouse) => match state.screen {
                    UiScreen::Session => {
                        let menu_blocked = state.bg_running.is_some()
                            || state.confirm_modal.is_some()
                            || state.picker_modal.is_some()
                            || state.rev_search.is_some();
                        let in_slash_menu = !menu_blocked
                            && state.prompt_input.starts_with('/')
                            && !state.prompt_input.contains(' ');
                        let in_arg_menu = if !menu_blocked && !in_slash_menu {
                            active_arg_completion(&state.prompt_input).map(|(_, o)| o.len())
                        } else {
                            None
                        };
                        let at_menu_q = if !menu_blocked && !in_slash_menu && in_arg_menu.is_none()
                        {
                            extract_at_mention(&state.prompt_input).map(str::to_string)
                        } else {
                            None
                        };
                        let modal_blocking_drag = state.confirm_modal.is_some()
                            || state.picker_modal.is_some()
                            || state.rev_search.is_some();
                        match mouse.kind {
                            MouseEventKind::ScrollUp if in_slash_menu => {
                                let m = filter_slash_commands(&state.prompt_input).len();
                                if m > 0 {
                                    state.menu_selected = state.menu_selected.saturating_sub(1);
                                    state.menu_touched = true;
                                }
                            }
                            MouseEventKind::ScrollDown if in_slash_menu => {
                                let m = filter_slash_commands(&state.prompt_input).len();
                                if m > 0 {
                                    state.menu_selected =
                                        (state.menu_selected + 1).min(m.saturating_sub(1));
                                    state.menu_touched = true;
                                }
                            }
                            MouseEventKind::Down(MouseButton::Left)
                                if in_slash_menu
                                    && point_in_rect(mouse.column, mouse.row, state.menu_area) =>
                            {
                                state.text_sel = None;
                                let m = filter_slash_commands(&state.prompt_input).len();
                                let rel = mouse.row.saturating_sub(state.menu_area.y) as usize;
                                let idx = state.menu_scroll.saturating_add(rel);
                                if idx < m {
                                    state.menu_selected = idx;
                                    state.menu_touched = true;
                                }
                            }
                            MouseEventKind::ScrollUp if in_arg_menu.is_some() => {
                                let m = in_arg_menu.unwrap_or(0);
                                if m > 0 {
                                    state.menu_selected = state.menu_selected.saturating_sub(1);
                                    state.menu_touched = true;
                                }
                            }
                            MouseEventKind::ScrollDown if in_arg_menu.is_some() => {
                                let m = in_arg_menu.unwrap_or(0);
                                if m > 0 {
                                    state.menu_selected =
                                        (state.menu_selected + 1).min(m.saturating_sub(1));
                                    state.menu_touched = true;
                                }
                            }
                            MouseEventKind::Down(MouseButton::Left)
                                if in_arg_menu.is_some()
                                    && point_in_rect(mouse.column, mouse.row, state.menu_area) =>
                            {
                                state.text_sel = None;
                                let m = in_arg_menu.unwrap_or(0);
                                let rel = mouse.row.saturating_sub(state.menu_area.y) as usize;
                                let idx = state.menu_scroll.saturating_add(rel);
                                if idx < m {
                                    state.menu_selected = idx;
                                    state.menu_touched = true;
                                }
                            }
                            MouseEventKind::ScrollUp if at_menu_q.is_some() => {
                                let m = filter_repo_files(
                                    at_menu_q.as_deref().unwrap_or(""),
                                    &state.repo_files,
                                )
                                .len();
                                if m > 0 {
                                    state.menu_selected = state.menu_selected.saturating_sub(1);
                                }
                            }
                            MouseEventKind::ScrollDown if at_menu_q.is_some() => {
                                let m = filter_repo_files(
                                    at_menu_q.as_deref().unwrap_or(""),
                                    &state.repo_files,
                                )
                                .len();
                                if m > 0 {
                                    state.menu_selected =
                                        (state.menu_selected + 1).min(m.saturating_sub(1));
                                }
                            }
                            MouseEventKind::Down(MouseButton::Left)
                                if at_menu_q.is_some()
                                    && point_in_rect(mouse.column, mouse.row, state.menu_area) =>
                            {
                                state.text_sel = None;
                                let m = filter_repo_files(
                                    at_menu_q.as_deref().unwrap_or(""),
                                    &state.repo_files,
                                )
                                .len();
                                let rel = mouse.row.saturating_sub(state.menu_area.y) as usize;
                                let idx = state.menu_scroll.saturating_add(rel);
                                if idx < m {
                                    state.menu_selected = idx;
                                }
                            }
                            MouseEventKind::Down(MouseButton::Left)
                                if !modal_blocking_drag
                                    && point_in_rect(
                                        mouse.column,
                                        mouse.row,
                                        state.copy_viewport.area,
                                    ) =>
                            {
                                let rel = (
                                    mouse.column - state.copy_viewport.area.x,
                                    mouse.row - state.copy_viewport.area.y,
                                );
                                state.text_sel = Some(TextSelection {
                                    anchor: rel,
                                    head: rel,
                                    dragging: true,
                                });
                            }
                            MouseEventKind::Down(MouseButton::Left) => {
                                state.text_sel = None;
                            }
                            MouseEventKind::Drag(MouseButton::Left) => {
                                if let Some(mut sel) = state.text_sel
                                    && sel.dragging
                                    && let Some(rel) = clamp_to_rect_rel(
                                        mouse.column,
                                        mouse.row,
                                        state.copy_viewport.area,
                                    )
                                {
                                    sel.head = rel;
                                    state.text_sel = Some(sel);
                                }
                            }
                            MouseEventKind::Up(MouseButton::Left) => {
                                if let Some(mut sel) = state.text_sel
                                    && sel.dragging
                                {
                                    if let Some(rel) = clamp_to_rect_rel(
                                        mouse.column,
                                        mouse.row,
                                        state.copy_viewport.area,
                                    ) {
                                        sel.head = rel;
                                    }
                                    sel.dragging = false;
                                    state.text_sel = Some(sel);
                                    if sel.is_non_empty() {
                                        if !copy_active_selection(&mut state) {
                                            state.text_sel = None;
                                        }
                                    } else {
                                        state.text_sel = None;
                                    }
                                }
                            }
                            MouseEventKind::Down(MouseButton::Right) => {
                                if state.text_sel.is_some_and(TextSelection::is_non_empty) {
                                    copy_active_selection(&mut state);
                                    state.text_sel = None;
                                }
                            }
                            MouseEventKind::ScrollUp => {
                                state.text_sel = None;
                                state.session_follow_bottom = false;
                                state.session_scroll = state.session_scroll.saturating_sub(3);
                            }
                            MouseEventKind::ScrollDown => {
                                state.text_sel = None;
                                state.session_scroll = state
                                    .session_scroll
                                    .saturating_add(3)
                                    .min(state.last_max_scroll);
                                if state.session_scroll >= state.last_max_scroll {
                                    state.session_follow_bottom = true;
                                }
                            }
                            _ => {}
                        }
                    }
                    UiScreen::Triage => {
                        let in_queue = point_in_rect(mouse.column, mouse.row, state.queue_area);
                        let modal_blocking_drag = state.show_help || state.search_mode;
                        let filtered_len = state.filtered_len_mut();
                        match mouse.kind {
                            MouseEventKind::Down(MouseButton::Left) if in_queue => {
                                state.text_sel = None;
                                let rel_row =
                                    mouse.row.saturating_sub(state.queue_area.y + 1) as usize;
                                if state.show_chains {
                                    let clicked = state.virtual_window_start + (rel_row / 2);
                                    if clicked < state.cached_compound_chains.len() {
                                        state.chains_selected = clicked;
                                        sync_finding_to_selected_chain(&mut state);
                                    }
                                } else if filtered_len > 0 {
                                    let clicked = state.virtual_window_start + rel_row;
                                    if clicked < filtered_len {
                                        state.set_selected(clicked);
                                    }
                                }
                            }
                            MouseEventKind::Down(MouseButton::Left)
                                if !modal_blocking_drag
                                    && !in_queue
                                    && point_in_rect(
                                        mouse.column,
                                        mouse.row,
                                        state.copy_viewport.area,
                                    ) =>
                            {
                                let rel = (
                                    mouse.column - state.copy_viewport.area.x,
                                    mouse.row - state.copy_viewport.area.y,
                                );
                                state.text_sel = Some(TextSelection {
                                    anchor: rel,
                                    head: rel,
                                    dragging: true,
                                });
                            }
                            MouseEventKind::Down(MouseButton::Left) => {
                                state.text_sel = None;
                            }
                            MouseEventKind::Drag(MouseButton::Left) => {
                                if let Some(mut sel) = state.text_sel
                                    && sel.dragging
                                    && let Some(rel) = clamp_to_rect_rel(
                                        mouse.column,
                                        mouse.row,
                                        state.copy_viewport.area,
                                    )
                                {
                                    sel.head = rel;
                                    state.text_sel = Some(sel);
                                }
                            }
                            MouseEventKind::Up(MouseButton::Left) => {
                                if let Some(mut sel) = state.text_sel
                                    && sel.dragging
                                {
                                    if let Some(rel) = clamp_to_rect_rel(
                                        mouse.column,
                                        mouse.row,
                                        state.copy_viewport.area,
                                    ) {
                                        sel.head = rel;
                                    }
                                    sel.dragging = false;
                                    state.text_sel = Some(sel);
                                    if sel.is_non_empty() {
                                        if !copy_active_selection(&mut state) {
                                            state.text_sel = None;
                                        }
                                    } else {
                                        state.text_sel = None;
                                    }
                                }
                            }
                            MouseEventKind::Down(MouseButton::Right) => {
                                if state.text_sel.is_some_and(TextSelection::is_non_empty) {
                                    copy_active_selection(&mut state);
                                    state.text_sel = None;
                                }
                            }
                            MouseEventKind::ScrollDown => {
                                state.text_sel = None;
                                if state.workspace == WorkspaceTab::Rules {
                                    state.rules_doc_scroll =
                                        state.rules_doc_scroll.saturating_add(3);
                                } else if in_queue {
                                    step_workspace_selection(&mut state, 1, None);
                                } else {
                                    state.source_scroll = state.source_scroll.saturating_add(3);
                                }
                            }
                            MouseEventKind::ScrollUp => {
                                state.text_sel = None;
                                if state.workspace == WorkspaceTab::Rules {
                                    state.rules_doc_scroll =
                                        state.rules_doc_scroll.saturating_sub(3);
                                } else if in_queue {
                                    step_workspace_selection(&mut state, -1, None);
                                } else {
                                    state.source_scroll = state.source_scroll.saturating_sub(3);
                                }
                            }
                            _ => {}
                        }
                    }
                    UiScreen::Trust => {}
                },
                Event::Key(key) => {
                    if !matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) {
                        continue;
                    }
                    if key.modifiers.contains(KeyModifiers::CONTROL)
                        && matches!(key.code, KeyCode::Char('c') | KeyCode::Char('C'))
                    {
                        if state.text_sel.is_some_and(TextSelection::is_non_empty) {
                            copy_active_selection(&mut state);
                            state.text_sel = None;
                            continue;
                        }
                        quit_now = true;
                        break;
                    }
                    let esc_clears_sel = key.code == KeyCode::Esc
                        && state.text_sel.is_some()
                        && match state.screen {
                            UiScreen::Session => {
                                state.confirm_modal.is_none()
                                    && state.picker_modal.is_none()
                                    && state.rev_search.is_none()
                                    && state.bg_running.is_none()
                            }
                            UiScreen::Triage => !state.show_help && !state.search_mode,
                            UiScreen::Trust => false,
                        };
                    if esc_clears_sel {
                        state.text_sel = None;
                        continue;
                    }

                    // Dispatch by active screen
                    match state.screen {
                        UiScreen::Trust => {
                            let max = if state.trust_step == 0 { 2 } else { 3 };
                            match key.code {
                                KeyCode::Esc => {
                                    // Restore pre-preview theme on cancel!
                                    if let Some(prev) = state.trust_prev_theme.take() {
                                        state.theme = state.theme.with_theme_name(prev);
                                    }
                                    state.screen = UiScreen::Session;
                                }
                                KeyCode::Down | KeyCode::Char('j') => {
                                    state.trust_cursor = (state.trust_cursor + 1) % max;
                                    if state.trust_step == 1 {
                                        let tn =
                                            [ThemeName::Ansi, ThemeName::Dark, ThemeName::Light]
                                                [state.trust_cursor];
                                        state.theme = state.theme.with_theme_name(tn);
                                    }
                                }
                                KeyCode::Up | KeyCode::Char('k') => {
                                    state.trust_cursor = (state.trust_cursor + max - 1) % max;
                                    if state.trust_step == 1 {
                                        let tn =
                                            [ThemeName::Ansi, ThemeName::Dark, ThemeName::Light]
                                                [state.trust_cursor];
                                        state.theme = state.theme.with_theme_name(tn);
                                    }
                                }
                                KeyCode::Enter => {
                                    if state.trust_step == 0 {
                                        state.trust_repo_config = state.trust_cursor == 1;
                                        state.trust_step = 1;
                                        state.trust_cursor = match state.theme.inner.name {
                                            ThemeName::Ansi => 0,
                                            ThemeName::Dark => 1,
                                            ThemeName::Light => 2,
                                        };
                                    } else {
                                        let tn =
                                            [ThemeName::Ansi, ThemeName::Dark, ThemeName::Light]
                                                [state.trust_cursor];
                                        state.theme = state.theme.with_theme_name(tn);
                                        state.persisted_theme = tn;
                                        state.trust_prev_theme = None;
                                        state.persist_prefs();
                                        state.screen = UiScreen::Session;
                                        let dot = state.theme.symbols().dot;
                                        state.push_tool_block(
                                            SessionIcon::Ok,
                                            "Setup",
                                            tn.as_str(),
                                            "",
                                            vec![SemLine::single(
                                                format!(
                                                    "trust_repo_config={} {} theme={}",
                                                    state.trust_repo_config,
                                                    dot,
                                                    tn.as_str()
                                                ),
                                                TextRole::Text,
                                            )],
                                            vec![],
                                            "",
                                            Vec::new(),
                                        );
                                    }
                                }
                                _ => {}
                            }
                            continue;
                        }
                        UiScreen::Triage => {
                            if state.show_help {
                                match key.code {
                                    KeyCode::Esc | KeyCode::Char('?') | KeyCode::Char('q') => {
                                        state.show_help = false;
                                        state.help_scroll = 0;
                                    }
                                    KeyCode::Down | KeyCode::Char('j') => {
                                        state.help_scroll = state.help_scroll.saturating_add(1);
                                    }
                                    KeyCode::Up | KeyCode::Char('k') => {
                                        state.help_scroll = state.help_scroll.saturating_sub(1);
                                    }
                                    KeyCode::PageDown => {
                                        state.help_scroll = state.help_scroll.saturating_add(6);
                                    }
                                    KeyCode::PageUp => {
                                        state.help_scroll = state.help_scroll.saturating_sub(6);
                                    }
                                    _ => {}
                                }
                                continue;
                            }
                            if state.search_mode {
                                match key.code {
                                    KeyCode::Esc => {
                                        state.search_query.clear();
                                        state.search_mode = false;
                                        state.invalidate_filter_cache();
                                        state.set_selected(0);
                                    }
                                    KeyCode::Enter => state.search_mode = false,
                                    KeyCode::Backspace => {
                                        state.search_query.pop();
                                        state.invalidate_filter_cache();
                                        state.set_selected(0);
                                    }
                                    KeyCode::Char(c) => {
                                        state.search_query.push(c);
                                        state.invalidate_filter_cache();
                                        state.set_selected(0);
                                    }
                                    _ => {}
                                }
                                continue;
                            }
                            match key.code {
                                KeyCode::Esc | KeyCode::Char('q') => {
                                    state.text_sel = None;
                                    if state.workspace == WorkspaceTab::Findings
                                        && state.zoom_source
                                    {
                                        state.zoom_source = false;
                                    } else {
                                        state.screen = UiScreen::Session;
                                    }
                                }
                                KeyCode::Char('1') => {
                                    state.text_sel = None;
                                    state.workspace = WorkspaceTab::Findings;
                                    state.zoom_source = false;
                                }
                                KeyCode::Char('2') => {
                                    state.text_sel = None;
                                    state.workspace = WorkspaceTab::Sandbox;
                                    state.zoom_source = false;
                                }
                                KeyCode::Char('3') => {
                                    state.text_sel = None;
                                    state.workspace = WorkspaceTab::Rules;
                                    state.zoom_source = false;
                                }
                                KeyCode::Char('4') => {
                                    state.text_sel = None;
                                    state.workspace = WorkspaceTab::Overview;
                                    state.zoom_source = false;
                                }
                                KeyCode::Char('t') if state.workspace == WorkspaceTab::Findings => {
                                    state.text_sel = None;
                                    state.detail_tab = state.detail_tab.next();
                                }
                                KeyCode::Char('z') if state.workspace == WorkspaceTab::Findings => {
                                    state.text_sel = None;
                                    state.zoom_source = !state.zoom_source;
                                }
                                KeyCode::Char('C') if state.workspace == WorkspaceTab::Findings => {
                                    state.show_chains = !state.show_chains;
                                    if state.show_chains {
                                        sync_finding_to_selected_chain(&mut state);
                                        state.triage_toast =
                                            "Showing Compound Chains (j/k move · C return)".into();
                                    } else {
                                        state.triage_toast.clear();
                                    }
                                }
                                KeyCode::Char('h') if state.workspace == WorkspaceTab::Findings => {
                                    state.show_heuristics = !state.show_heuristics;
                                    state.invalidate_filter_cache();
                                    state.set_selected(0);
                                    state.triage_toast = if state.show_heuristics {
                                        "Heuristics: ON".into()
                                    } else {
                                        "Heuristics: hidden".into()
                                    };
                                }
                                KeyCode::Char('b') if state.workspace == WorkspaceTab::Findings => {
                                    state.hide_baselined = !state.hide_baselined;
                                    state.invalidate_filter_cache();
                                    state.set_selected(0);
                                    state.triage_toast = if state.hide_baselined {
                                        "Baseline: Net-New only".into()
                                    } else {
                                        "Baseline: showing all+baselined".into()
                                    };
                                }
                                KeyCode::Char('f') if state.workspace == WorkspaceTab::Findings => {
                                    state.filter_mode = state.filter_mode.next();
                                    state.invalidate_filter_cache();
                                    state.set_selected(0);
                                    state.triage_toast =
                                        format!("Filter: {}", state.filter_mode.label());
                                }
                                KeyCode::Char('c') if state.workspace == WorkspaceTab::Findings => {
                                    state.category_filter = state.category_filter.next();
                                    state.invalidate_filter_cache();
                                    state.set_selected(0);
                                    state.triage_toast =
                                        format!("Category: {}", state.category_filter.label());
                                }
                                KeyCode::Char('/') => {
                                    state.workspace = WorkspaceTab::Findings;
                                    state.zoom_source = false;
                                    state.search_mode = true;
                                }
                                KeyCode::Char('?') => state.show_help = true,
                                KeyCode::Down | KeyCode::Char('j') => {
                                    step_workspace_selection(&mut state, 1, None);
                                }
                                KeyCode::Up | KeyCode::Char('k') => {
                                    step_workspace_selection(&mut state, -1, None);
                                }
                                KeyCode::Home | KeyCode::Char('g') => {
                                    step_workspace_selection(&mut state, 0, Some(false));
                                }
                                KeyCode::End | KeyCode::Char('G') => {
                                    step_workspace_selection(&mut state, 0, Some(true));
                                }
                                KeyCode::Right | KeyCode::Tab
                                    if state.workspace == WorkspaceTab::Findings =>
                                {
                                    if let Some(cur) = state.current_finding()
                                        && !cur.witness_path.is_empty()
                                    {
                                        state.selected_hop =
                                            (state.selected_hop + 1) % cur.witness_path.len();
                                        state.source_scroll = 0;
                                    }
                                }
                                KeyCode::Left if state.workspace == WorkspaceTab::Findings => {
                                    if let Some(cur) = state.current_finding()
                                        && !cur.witness_path.is_empty()
                                    {
                                        state.selected_hop = if state.selected_hop == 0 {
                                            cur.witness_path.len() - 1
                                        } else {
                                            state.selected_hop - 1
                                        };
                                        state.source_scroll = 0;
                                    }
                                }
                                KeyCode::Char('[') => {
                                    if state.workspace == WorkspaceTab::Rules {
                                        state.rules_doc_scroll =
                                            state.rules_doc_scroll.saturating_sub(3);
                                    } else {
                                        state.source_scroll = state.source_scroll.saturating_sub(3);
                                    }
                                }
                                KeyCode::Char(']') => {
                                    if state.workspace == WorkspaceTab::Rules {
                                        state.rules_doc_scroll =
                                            state.rules_doc_scroll.saturating_add(3);
                                    } else {
                                        state.source_scroll = state.source_scroll.saturating_add(3);
                                    }
                                }
                                KeyCode::Char('\\') => {
                                    state.source_scroll = 0;
                                    state.rules_doc_scroll = 0;
                                }
                                KeyCode::Char('p') | KeyCode::Enter
                                    if matches!(
                                        state.workspace,
                                        WorkspaceTab::Findings | WorkspaceTab::Sandbox
                                    ) =>
                                {
                                    if let Some(cur) = state.current_finding() {
                                        state.screen = UiScreen::Session;
                                        spawn_bg_replay(&mut state, &launch_cfg, cur);
                                    }
                                }
                                KeyCode::Char('a')
                                    if matches!(
                                        state.workspace,
                                        WorkspaceTab::Findings | WorkspaceTab::Sandbox
                                    ) =>
                                {
                                    if let Some(cur) = state.current_finding() {
                                        let v = state.verified_map.get(&cur.id).cloned();
                                        state.screen = UiScreen::Session;
                                        spawn_bg_patch(&mut state, &launch_cfg, cur, v);
                                    }
                                }
                                KeyCode::Char('e') | KeyCode::Char('o')
                                    if matches!(
                                        state.workspace,
                                        WorkspaceTab::Findings | WorkspaceTab::Sandbox
                                    ) =>
                                {
                                    edit_current_finding(&mut guard, &mut state);
                                }
                                KeyCode::Char('y') => {
                                    if state.workspace == WorkspaceTab::Rules {
                                        if let Some(doc) = RULE_CATALOG.get(state.rules_selected) {
                                            let txt = format!(
                                                "{} ({}) - {}\nhttps://shellmind.dev/rules/{}\n",
                                                doc.rule_id, doc.severity, doc.title, doc.rule_id
                                            );
                                            let _ = copy_clipboard(&txt);
                                            state.triage_toast = format!("Copied {}", doc.rule_id);
                                        }
                                    } else if matches!(
                                        state.workspace,
                                        WorkspaceTab::Findings | WorkspaceTab::Sandbox
                                    ) {
                                        copy_current_finding(&mut state);
                                    }
                                }
                                KeyCode::Char('r') => {
                                    state.screen = UiScreen::Session;
                                    spawn_bg_rescan(&mut state, &launch_cfg, None, false);
                                }
                                KeyCode::Char('s') => export_report(&mut state, "sarif"),
                                _ => {}
                            }
                            continue;
                        }
                        UiScreen::Session => {}
                    }

                    // === SESSION SCREEN KEYBOARD HANDLING ===

                    // 1. Active Confirmation Dialog (Risky action ALWAYS defaults to 0 = No)
                    if let Some(ref mut cm) = state.confirm_modal {
                        let n = cm.options.len();
                        match key.code {
                            KeyCode::Down | KeyCode::Char('j') => {
                                cm.selected = (cm.selected + 1) % n;
                            }
                            KeyCode::Up | KeyCode::Char('k') => {
                                cm.selected = (cm.selected + n - 1) % n;
                            }
                            KeyCode::Esc => {
                                state.confirm_modal = None;
                                state.push_tool_block(
                                    SessionIcon::Info,
                                    "Cancelled",
                                    "",
                                    "",
                                    vec![SemLine::single("No changes made", TextRole::Muted)],
                                    vec![],
                                    "",
                                    Vec::new(),
                                );
                            }
                            KeyCode::Char(c) if ('1'..='9').contains(&c) => {
                                let idx = usize::from(c as u8 - b'1');
                                if idx < n
                                    && let Some(chosen) = state.confirm_modal.take()
                                {
                                    apply_confirm_choice(idx, chosen, &mut state, &launch_cfg);
                                }
                            }
                            KeyCode::Enter => {
                                if let Some(chosen) = state.confirm_modal.take() {
                                    apply_confirm_choice(
                                        chosen.selected,
                                        chosen,
                                        &mut state,
                                        &launch_cfg,
                                    );
                                }
                            }
                            _ => {}
                        }
                        continue;
                    }

                    // 2. Active Picker Modal (/explain, /replay, /fix, /theme, Esc Esc Rewind)
                    if let Some(ref mut pm) = state.picker_modal {
                        let n = pm.items.len();
                        match key.code {
                            KeyCode::Down | KeyCode::Char('j') if n > 0 => {
                                pm.selected = (pm.selected + 1) % n;
                            }
                            KeyCode::Up | KeyCode::Char('k') if n > 0 => {
                                pm.selected = (pm.selected + n - 1) % n;
                            }
                            KeyCode::Esc => {
                                state.picker_modal = None;
                            }
                            KeyCode::Enter => {
                                if let Some(picked) = state.picker_modal.take()
                                    && let Some(item) = picked.items.get(picked.selected)
                                {
                                    let val = item.value.clone();
                                    match picked.kind {
                                        PickerKind::Explain => state.push_explain_block(&val),
                                        PickerKind::Replay => {
                                            let _ = execute_slash_action(
                                                SlashAction::Replay(val),
                                                &mut guard,
                                                &mut state,
                                                &launch_cfg,
                                            );
                                        }
                                        PickerKind::Fix => {
                                            let _ = execute_slash_action(
                                                SlashAction::Fix(val),
                                                &mut guard,
                                                &mut state,
                                                &launch_cfg,
                                            );
                                        }
                                        PickerKind::Theme => {
                                            let _ = execute_slash_action(
                                                SlashAction::SetTheme(val),
                                                &mut guard,
                                                &mut state,
                                                &launch_cfg,
                                            );
                                        }
                                        PickerKind::Rewind => {
                                            if val == "scan" {
                                                state.session_blocks.clear();
                                                state.push_initial_scan_block();
                                            } else {
                                                state.session_blocks.clear();
                                                state.session_scroll = 0;
                                                state.session_follow_bottom = true;
                                            }
                                        }
                                    }
                                }
                            }
                            _ => {}
                        }
                        continue;
                    }

                    // 3. Ctrl+R Reverse History Search
                    if let Some(ref mut rq) = state.rev_search {
                        match key.code {
                            KeyCode::Esc => state.rev_search = None,
                            KeyCode::Backspace => {
                                rq.pop();
                            }
                            KeyCode::Enter => {
                                let q = rq.to_ascii_lowercase();
                                let found = state
                                    .prompt_history
                                    .iter()
                                    .find(|h| h.to_ascii_lowercase().contains(&q))
                                    .cloned();
                                state.rev_search = None;
                                if let Some(cmd) = found {
                                    state.set_prompt_input(cmd);
                                }
                            }
                            KeyCode::Char(c) => rq.push(c),
                            _ => {}
                        }
                        continue;
                    }

                    // 4. Esc interrupts active background job cleanly (`└ ✗ Interrupted by user`)
                    if key.code == KeyCode::Esc && state.bg_running.is_some() {
                        state.text_sel = None;
                        state.bg_running = None;
                        state.bg_rx = None;
                        let sym = state.theme.symbols();
                        state.push_tool_block(
                            SessionIcon::Err,
                            "Interrupted",
                            "",
                            "",
                            vec![SemLine::new(vec![
                                SemSpan::new(format!("{} Interrupted", sym.err), TextRole::Danger),
                                SemSpan::new(" by user", TextRole::Text),
                            ])],
                            vec![],
                            "",
                            Vec::new(),
                        );
                        continue;
                    }

                    // 5. Global Claude-Code Session Shortcuts
                    if key.code == KeyCode::BackTab {
                        state.verify_mode = state.verify_mode.next();
                        continue;
                    }
                    if key.modifiers.contains(KeyModifiers::CONTROL) {
                        match key.code {
                            KeyCode::Char('r') | KeyCode::Char('R') => {
                                state.rev_search = Some(String::new());
                                continue;
                            }
                            KeyCode::Char('o') | KeyCode::Char('O') => {
                                // Toggle expansion on the most recent collapsible Scan or Tool block
                                if let Some(last_id) =
                                    state.session_blocks.iter().rev().find_map(|b| match b {
                                        SessionBlock::Scan(snap) => Some(snap.id),
                                        SessionBlock::Tool {
                                            id,
                                            collapsible_lines,
                                            ..
                                        } if !collapsible_lines.is_empty() => Some(*id),
                                        _ => None,
                                    })
                                    && !state.expanded_blocks.remove(&last_id)
                                {
                                    state.expanded_blocks.insert(last_id);
                                }
                                continue;
                            }
                            KeyCode::Char('l') | KeyCode::Char('L') => {
                                state.text_sel = None;
                                state.session_blocks.clear();
                                state.session_scroll = 0;
                                state.session_follow_bottom = true;
                                continue;
                            }
                            KeyCode::Char('a') | KeyCode::Char('A') => {
                                state.prompt_cursor = 0;
                                continue;
                            }
                            KeyCode::Char('e') | KeyCode::Char('E') => {
                                state.prompt_cursor = state.prompt_char_len();
                                continue;
                            }
                            KeyCode::Char('k') | KeyCode::Char('K') => {
                                state.text_sel = None;
                                let b = state.prompt_byte_index(state.prompt_cursor);
                                state.prompt_input.truncate(b);
                                state.menu_selected = 0;
                                state.menu_scroll = 0;
                                state.menu_touched = false;
                                continue;
                            }
                            KeyCode::Char('u') | KeyCode::Char('U') => {
                                state.text_sel = None;
                                state.clear_prompt();
                                continue;
                            }
                            KeyCode::Char('w') | KeyCode::Char('W') => {
                                state.text_sel = None;
                                state.prompt_delete_prev_word();
                                continue;
                            }
                            KeyCode::Char('n') | KeyCode::Char('N') => {
                                if state.bg_running.is_none() {
                                    let in_sl = state.prompt_input.starts_with('/')
                                        && !state.prompt_input.contains(' ');
                                    if in_sl {
                                        let m = filter_slash_commands(&state.prompt_input).len();
                                        if m > 0 {
                                            state.menu_selected = (state.menu_selected + 1) % m;
                                            state.menu_touched = true;
                                        }
                                    } else if let Some((_, opts)) =
                                        active_arg_completion(&state.prompt_input)
                                    {
                                        let m = opts.len();
                                        if m > 0 {
                                            state.menu_selected = (state.menu_selected + 1) % m;
                                            state.menu_touched = true;
                                        }
                                    } else if let Some(aq) = extract_at_mention(&state.prompt_input)
                                    {
                                        let m = filter_repo_files(aq, &state.repo_files).len();
                                        if m > 0 {
                                            state.menu_selected = (state.menu_selected + 1) % m;
                                        }
                                    } else if let Some(i) = state.history_idx {
                                        if i == 0 {
                                            state.history_idx = None;
                                            state.clear_prompt();
                                        } else {
                                            state.history_idx = Some(i - 1);
                                            let h = state.prompt_history[i - 1].clone();
                                            state.set_prompt_input(h);
                                        }
                                    }
                                }
                                continue;
                            }
                            KeyCode::Char('p') | KeyCode::Char('P') => {
                                if state.bg_running.is_none() {
                                    let in_sl = state.prompt_input.starts_with('/')
                                        && !state.prompt_input.contains(' ');
                                    if in_sl {
                                        let m = filter_slash_commands(&state.prompt_input).len();
                                        if m > 0 {
                                            state.menu_selected = (state.menu_selected + m - 1) % m;
                                            state.menu_touched = true;
                                        }
                                    } else if let Some((_, opts)) =
                                        active_arg_completion(&state.prompt_input)
                                    {
                                        let m = opts.len();
                                        if m > 0 {
                                            state.menu_selected = (state.menu_selected + m - 1) % m;
                                            state.menu_touched = true;
                                        }
                                    } else if let Some(aq) = extract_at_mention(&state.prompt_input)
                                    {
                                        let m = filter_repo_files(aq, &state.repo_files).len();
                                        if m > 0 {
                                            state.menu_selected = (state.menu_selected + m - 1) % m;
                                        }
                                    } else if !state.prompt_history.is_empty() {
                                        let next = match state.history_idx {
                                            None => 0,
                                            Some(i) => (i + 1).min(state.prompt_history.len() - 1),
                                        };
                                        state.history_idx = Some(next);
                                        let h = state.prompt_history[next].clone();
                                        state.set_prompt_input(h);
                                    }
                                }
                                continue;
                            }
                            _ => {}
                        }
                    }

                    // 6. Session Scroll & Full Mid-Line Prompt Box Editing
                    let in_slash = state.bg_running.is_none()
                        && state.prompt_input.starts_with('/')
                        && !state.prompt_input.contains(' ');
                    let arg_menu = if state.bg_running.is_none() && !in_slash {
                        active_arg_completion(&state.prompt_input)
                    } else {
                        None
                    };
                    let at_q = if state.bg_running.is_none() && !in_slash && arg_menu.is_none() {
                        extract_at_mention(&state.prompt_input).map(str::to_string)
                    } else {
                        None
                    };

                    match key.code {
                        KeyCode::PageUp if in_slash => {
                            let m = filter_slash_commands(&state.prompt_input).len();
                            if m > 0 {
                                state.menu_selected =
                                    state.menu_selected.saturating_sub(SLASH_MENU_VISIBLE_ROWS);
                                state.menu_touched = true;
                            }
                        }
                        KeyCode::PageDown if in_slash => {
                            let m = filter_slash_commands(&state.prompt_input).len();
                            if m > 0 {
                                state.menu_selected = (state.menu_selected
                                    + SLASH_MENU_VISIBLE_ROWS)
                                    .min(m.saturating_sub(1));
                                state.menu_touched = true;
                            }
                        }
                        KeyCode::PageUp if at_q.is_some() => {
                            let m =
                                filter_repo_files(at_q.as_deref().unwrap_or(""), &state.repo_files)
                                    .len();
                            if m > 0 {
                                state.menu_selected =
                                    state.menu_selected.saturating_sub(AT_MENU_VISIBLE_ROWS);
                            }
                        }
                        KeyCode::PageDown if at_q.is_some() => {
                            let m =
                                filter_repo_files(at_q.as_deref().unwrap_or(""), &state.repo_files)
                                    .len();
                            if m > 0 {
                                state.menu_selected = (state.menu_selected + AT_MENU_VISIBLE_ROWS)
                                    .min(m.saturating_sub(1));
                            }
                        }
                        KeyCode::PageUp => {
                            state.text_sel = None;
                            state.session_follow_bottom = false;
                            state.session_scroll = state.session_scroll.saturating_sub(8);
                        }
                        KeyCode::PageDown => {
                            state.text_sel = None;
                            state.session_scroll = state
                                .session_scroll
                                .saturating_add(8)
                                .min(state.last_max_scroll);
                            if state.session_scroll >= state.last_max_scroll {
                                state.session_follow_bottom = true;
                            }
                        }
                        KeyCode::Left => {
                            state.prompt_cursor = state.prompt_cursor.saturating_sub(1);
                        }
                        KeyCode::Right => {
                            let max_c = state.prompt_char_len();
                            state.prompt_cursor = (state.prompt_cursor + 1).min(max_c);
                        }
                        KeyCode::Home => {
                            state.prompt_cursor = 0;
                        }
                        KeyCode::End => {
                            state.prompt_cursor = state.prompt_char_len();
                        }
                        KeyCode::Delete => {
                            state.text_sel = None;
                            state.prompt_delete_forward();
                        }
                        KeyCode::Char('?') if state.prompt_input.is_empty() => {
                            state.show_shortcuts = !state.show_shortcuts;
                        }
                        KeyCode::Down if in_slash => {
                            let m = filter_slash_commands(&state.prompt_input).len();
                            if m > 0 {
                                state.menu_selected = (state.menu_selected + 1) % m;
                                state.menu_touched = true;
                            }
                        }
                        KeyCode::Up if in_slash => {
                            let m = filter_slash_commands(&state.prompt_input).len();
                            if m > 0 {
                                state.menu_selected = (state.menu_selected + m - 1) % m;
                                state.menu_touched = true;
                            }
                        }
                        KeyCode::Down if arg_menu.is_some() => {
                            let m = arg_menu.as_ref().map(|(_, o)| o.len()).unwrap_or(0);
                            if m > 0 {
                                state.menu_selected = (state.menu_selected + 1) % m;
                                state.menu_touched = true;
                            }
                        }
                        KeyCode::Up if arg_menu.is_some() => {
                            let m = arg_menu.as_ref().map(|(_, o)| o.len()).unwrap_or(0);
                            if m > 0 {
                                state.menu_selected = (state.menu_selected + m - 1) % m;
                                state.menu_touched = true;
                            }
                        }
                        KeyCode::Tab if arg_menu.is_some() => {
                            if let Some((cmd, ref opts)) = arg_menu
                                && let Some(opt) =
                                    opts.get(state.menu_selected.min(opts.len().saturating_sub(1)))
                            {
                                state.set_prompt_input(format!("{} {}", cmd, opt.value));
                            }
                        }
                        KeyCode::Down if at_q.is_some() => {
                            let m =
                                filter_repo_files(at_q.as_deref().unwrap_or(""), &state.repo_files)
                                    .len();
                            if m > 0 {
                                state.menu_selected = (state.menu_selected + 1) % m;
                            }
                        }
                        KeyCode::Up if at_q.is_some() => {
                            let m =
                                filter_repo_files(at_q.as_deref().unwrap_or(""), &state.repo_files)
                                    .len();
                            if m > 0 {
                                state.menu_selected = (state.menu_selected + m - 1) % m;
                            }
                        }
                        KeyCode::Tab if in_slash => {
                            let matches = filter_slash_commands(&state.prompt_input);
                            if let Some(spec) = matches
                                .get(state.menu_selected.min(matches.len().saturating_sub(1)))
                            {
                                let completed =
                                    if spec.usage.contains('<') || spec.usage.contains('[') {
                                        format!("{} ", spec.cmd)
                                    } else {
                                        spec.cmd.to_string()
                                    };
                                state.set_prompt_input(completed);
                            } else if let Some(done) = complete_slash_input(&state.prompt_input) {
                                state.set_prompt_input(done);
                            }
                        }
                        KeyCode::Tab if at_q.is_some() => {
                            let files =
                                filter_repo_files(at_q.as_deref().unwrap_or(""), &state.repo_files);
                            if let Some(f) =
                                files.get(state.menu_selected.min(files.len().saturating_sub(1)))
                                && let Some(pos) = state.prompt_input.rfind('@')
                            {
                                state.prompt_input.truncate(pos);
                                state.prompt_input.push('@');
                                state.prompt_input.push_str(f);
                                state.prompt_input.push(' ');
                                state.prompt_cursor = state.prompt_char_len();
                                state.menu_selected = 0;
                                state.menu_scroll = 0;
                                state.menu_touched = false;
                            }
                        }
                        KeyCode::Up if !in_slash && arg_menu.is_none() && at_q.is_none() => {
                            if !state.prompt_history.is_empty() {
                                let next = match state.history_idx {
                                    None => 0,
                                    Some(i) => (i + 1).min(state.prompt_history.len() - 1),
                                };
                                state.history_idx = Some(next);
                                let h = state.prompt_history[next].clone();
                                state.set_prompt_input(h);
                            }
                        }
                        KeyCode::Down if !in_slash && arg_menu.is_none() && at_q.is_none() => {
                            match state.history_idx {
                                Some(0) | None => {
                                    state.history_idx = None;
                                    state.clear_prompt();
                                }
                                Some(i) => {
                                    state.history_idx = Some(i - 1);
                                    let h = state.prompt_history[i - 1].clone();
                                    state.set_prompt_input(h);
                                }
                            }
                        }
                        KeyCode::Esc => {
                            if !state.prompt_input.is_empty() {
                                state.clear_prompt();
                                state.show_shortcuts = false;
                                state.last_esc_at = None;
                            } else if state.show_shortcuts {
                                state.show_shortcuts = false;
                                state.last_esc_at = None;
                            } else if state.watch_active {
                                state.watch_active = false;
                                state.last_esc_at = None;
                                state.push_tool_block(
                                    SessionIcon::Ok,
                                    "Watch",
                                    "stopped",
                                    "",
                                    vec![SemLine::single("File watch stopped", TextRole::Muted)],
                                    vec![],
                                    "",
                                    Vec::new(),
                                );
                            } else if state
                                .last_esc_at
                                .is_some_and(|t| t.elapsed() < Duration::from_millis(650))
                                && !state.session_blocks.is_empty()
                            {
                                // Esc Esc Rewind picker (Claude Code!)
                                state.last_esc_at = None;
                                state.picker_modal = Some(PickerModal {
                                    title: "Rewind session (Esc Esc)".into(),
                                    items: vec![
                                        PickerItem {
                                            prefix: String::new(),
                                            prefix_role: TextRole::Muted,
                                            label: "Keep latest scan only".into(),
                                            meta: "drops later blocks".into(),
                                            value: "scan".into(),
                                        },
                                        PickerItem {
                                            prefix: String::new(),
                                            prefix_role: TextRole::Muted,
                                            label: "Reset to welcome box".into(),
                                            meta: "fresh scrollback".into(),
                                            value: "clear".into(),
                                        },
                                    ],
                                    selected: 0,
                                    kind: PickerKind::Rewind,
                                });
                            } else {
                                state.last_esc_at = Some(Instant::now());
                            }
                        }
                        KeyCode::Backspace => {
                            state.text_sel = None;
                            state.prompt_backspace();
                        }
                        KeyCode::Enter => {
                            if let Some((cmd, ref opts)) = arg_menu
                                && state.menu_touched
                                && let Some(opt) =
                                    opts.get(state.menu_selected.min(opts.len().saturating_sub(1)))
                            {
                                state.set_prompt_input(format!("{} {}", cmd, opt.value));
                                continue;
                            }
                            if let Some(ref at_tok) = at_q {
                                let files = filter_repo_files(at_tok, &state.repo_files);
                                if let Some(f) = files
                                    .get(state.menu_selected.min(files.len().saturating_sub(1)))
                                    && !f.eq_ignore_ascii_case(at_tok)
                                    && let Some(pos) = state.prompt_input.rfind('@')
                                {
                                    state.prompt_input.truncate(pos);
                                    state.prompt_input.push('@');
                                    state.prompt_input.push_str(f);
                                    state.prompt_input.push(' ');
                                    state.prompt_cursor = state.prompt_char_len();
                                    state.menu_selected = 0;
                                    state.menu_scroll = 0;
                                    state.menu_touched = false;
                                    continue;
                                }
                            }

                            let mut raw = state.prompt_input.trim().to_string();
                            let menu_touched = state.menu_touched;
                            if in_slash {
                                let matches = filter_slash_commands(&raw);
                                let should_autocomplete = raw == "/"
                                    || menu_touched
                                    || (!is_exact_slash_or_alias(&raw)
                                        && has_prefix_slash_match(&raw));
                                if should_autocomplete
                                    && !matches.iter().any(|m| m.cmd == raw)
                                    && let Some(spec) = matches.get(
                                        state.menu_selected.min(matches.len().saturating_sub(1)),
                                    )
                                {
                                    raw = spec.cmd.to_string();
                                }
                                // Prefill `"/cmd "` on arg-requiring slash commands (`P2_B10_004`)
                                if let Some(spec) = matches.iter().find(|m| m.cmd == raw)
                                    && command_requires_arg(spec)
                                    && matches!(
                                        spec.cmd,
                                        "/export" | "/filter" | "/layer" | "/baseline" | "/theme"
                                    )
                                {
                                    state.set_prompt_input(format!("{} ", spec.cmd));
                                    continue;
                                }
                            }
                            state.clear_prompt();
                            state.history_idx = None;
                            state.show_shortcuts = false;
                            if raw.is_empty() {
                                continue;
                            }
                            state.prompt_history.insert(0, raw.clone());
                            state.push_session_block(SessionBlock::UserPrompt(raw.clone()));
                            state.session_follow_bottom = true;

                            let resolved_action = match parse_slash_command(&raw) {
                                Ok(act) => Ok(act),
                                Err(err) => {
                                    let is_known_finding = state.graph.findings.iter().any(|f| {
                                        f.id.eq_ignore_ascii_case(&raw)
                                            || f.rule_id.eq_ignore_ascii_case(&raw)
                                    }) || find_rule_doc(&raw).is_some();
                                    if is_known_finding {
                                        Ok(SlashAction::Explain(raw.clone()))
                                    } else {
                                        Err(err)
                                    }
                                }
                            };

                            match resolved_action {
                                Ok(action) => {
                                    if execute_slash_action(
                                        action,
                                        &mut guard,
                                        &mut state,
                                        &launch_cfg,
                                    ) {
                                        quit_now = true;
                                        break;
                                    }
                                }
                                Err(err) => {
                                    let sym = state.theme.symbols();
                                    state.push_tool_block(
                                        SessionIcon::Err,
                                        "Command",
                                        raw,
                                        "",
                                        vec![SemLine::new(vec![
                                            SemSpan::new(format!("{} ", sym.err), TextRole::Danger),
                                            SemSpan::new(err, TextRole::Text),
                                        ])],
                                        vec![],
                                        "",
                                        Vec::new(),
                                    );
                                }
                            }
                        }
                        KeyCode::Char(c) => {
                            state.text_sel = None;
                            state.prompt_insert_char(c);
                            state.show_shortcuts = false;
                        }
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        if quit_now {
            break;
        }
    }

    Ok(())
}

fn apply_confirm_choice(
    idx: usize,
    modal: ConfirmModal,
    state: &mut TuiState,
    launch_cfg: &TuiLaunchConfig,
) {
    let sym = state.theme.symbols();
    match modal.kind {
        ConfirmKind::OverwriteBaseline => {
            if idx != 1 {
                state.push_tool_block(
                    SessionIcon::Info,
                    "Baseline",
                    "write",
                    "",
                    vec![SemLine::single(
                        "Kept existing baseline (default No)",
                        TextRole::Muted,
                    )],
                    vec![],
                    "",
                    Vec::new(),
                );
                return;
            }
            match write_baseline_file(&state.project_root, &state.graph.findings) {
                Ok(n) => {
                    state.baseline_keys = load_baseline_keys(&state.project_root);
                    state.invalidate_filter_cache();
                    state.set_selected(0);
                    state.push_tool_block(
                        SessionIcon::Ok,
                        "Baseline",
                        "write",
                        "",
                        vec![SemLine::new(vec![
                            SemSpan::new(format!("{} ", sym.ok), TextRole::Success),
                            SemSpan::new(
                                format!("Wrote {} entries to .shellmind-guard/baseline.json", n),
                                TextRole::Text,
                            ),
                        ])],
                        vec![],
                        "",
                        Vec::new(),
                    );
                }
                Err(e) => {
                    let msg = format!("Baseline write failed: {}", e);
                    state.push_log_entry("ERROR", msg.clone());
                    state.push_tool_block(
                        SessionIcon::Err,
                        "Baseline",
                        "write",
                        "",
                        vec![SemLine::new(vec![
                            SemSpan::new(format!("{} ", sym.err), TextRole::Danger),
                            SemSpan::new(msg, TextRole::Text),
                        ])],
                        vec![],
                        "",
                        Vec::new(),
                    );
                }
            }
        }
        ConfirmKind::OverwritePatchFile { rel_path, diff } => {
            if idx != 1 {
                state.push_tool_block(
                    SessionIcon::Info,
                    "Save",
                    rel_path,
                    "",
                    vec![SemLine::single(
                        "Kept existing file (default No)",
                        TextRole::Muted,
                    )],
                    vec![],
                    "",
                    Vec::new(),
                );
                return;
            }
            match validate_safe_patch_save_rel(&rel_path)
                .and_then(|p| write_patch_diff_confined(&state.project_root, &p, &diff))
            {
                Ok(bytes) => {
                    state.push_log_entry("INFO", format!("Overwrote {} ({} B)", rel_path, bytes));
                    state.push_tool_block(
                        SessionIcon::Ok,
                        "Save",
                        rel_path.clone(),
                        "0 ANSI bytes",
                        vec![SemLine::new(vec![
                            SemSpan::new(format!("{} ", sym.ok), TextRole::Success),
                            SemSpan::new(
                                format!("Wrote {} ({} bytes)", rel_path, bytes),
                                TextRole::Text,
                            ),
                        ])],
                        vec![SemLine::single(
                            format!("      apply with: git apply {}", rel_path),
                            TextRole::Muted,
                        )],
                        "",
                        Vec::new(),
                    );
                }
                Err(msg) => {
                    state.push_log_entry("ERROR", msg.clone());
                    state.push_tool_block(
                        SessionIcon::Err,
                        "Save",
                        rel_path,
                        "",
                        vec![SemLine::new(vec![
                            SemSpan::new(format!("{} ", sym.err), TextRole::Danger),
                            SemSpan::new(msg, TextRole::Text),
                        ])],
                        vec![],
                        "",
                        Vec::new(),
                    );
                }
            }
        }
        ConfirmKind::UnsafeHostFallback { scope, show_all } => {
            if idx != 1 {
                state.push_tool_block(
                    SessionIcon::Info,
                    "Scan",
                    "--unsafe-host-fallback",
                    "",
                    vec![SemLine::single(
                        "Aborted - default No preserved (sandbox kept)",
                        TextRole::Muted,
                    )],
                    vec![],
                    "",
                    Vec::new(),
                );
                return;
            }
            state.unsafe_host_fallback = true;
            state.push_log_entry(
                "WARN",
                "Unsafe host fallback enabled for this session (unsandboxed replay).".into(),
            );
            spawn_bg_rescan(state, launch_cfg, scope, show_all);
        }
        ConfirmKind::LabTraffic => {
            if idx != 1 {
                state.push_tool_block(
                    SessionIcon::Info,
                    "Lab",
                    "cancelled",
                    "",
                    vec![SemLine::single(
                        "No packets sent (offline)",
                        TextRole::Muted,
                    )],
                    vec![],
                    "",
                    Vec::new(),
                );
                return;
            }
            state.push_tool_block(
                SessionIcon::Warn,
                "Lab",
                "loopback tools",
                "IMDS/link-local blocked",
                vec![SemLine::single(
                    "Active probes send live traffic - loopback default",
                    TextRole::Text,
                )],
                vec![
                    SemLine::new(vec![
                        SemSpan::new("      DAST   ", TextRole::TextBold),
                        SemSpan::new("smg dast http://127.0.0.1:3000", TextRole::Accent),
                    ]),
                    SemLine::new(vec![
                        SemSpan::new("      TLS    ", TextRole::TextBold),
                        SemSpan::new("smg tls 127.0.0.1:443", TextRole::Accent),
                    ]),
                    SemLine::new(vec![
                        SemSpan::new("      Proxy  ", TextRole::TextBold),
                        SemSpan::new(
                            "smg proxy --listen 127.0.0.1:8099 --mitm-ca",
                            TextRole::Accent,
                        ),
                    ]),
                    SemLine::new(vec![
                        SemSpan::new("      IDOR   ", TextRole::TextBold),
                        SemSpan::new(
                            "smg idor --url http://127.0.0.1:3000/api/invoices/1",
                            TextRole::Accent,
                        ),
                    ]),
                ],
                "",
                Vec::new(),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::encode_base64;
    use ratatui::backend::TestBackend;
    use smg_core::{CliTheme, EnvSnapshot};
    use smg_graph::{GuardKind, SinkKind, TraceHop};

    fn sample_graph() -> (GraphAnalysisResult, Vec<VerifiedFinding>) {
        let graph = GraphAnalysisResult {
            parsed_files: 5,
            symbol_count: 8,
            edge_count: 6,
            route_entries: 2,
            active_domains: vec!["web".to_string()],
            route_schemas: Vec::new(),
            degraded_files: 0,
            findings: vec![LatticeFinding {
                id: "SMG-RACE-002".into(),
                rule_id: "SMG-RACE-001".into(),
                severity: "CRITICAL".into(),
                title: "Double refund: balance checked outside a lock".into(),
                file: "src/db/queries.ts".into(),
                line: 1,
                status: "PROVEN".into(),
                confidence: Confidence::Proven,
                entry_route: "POST /api/v1/checkout/withdraw".into(),
                sink_kind: SinkKind::BalanceUpdate,
                missing_guard: GuardKind::TxLock,
                witness_path: vec![
                    TraceHop {
                        file: "src/routes/checkout.ts".into(),
                        symbol: "POST /api/v1/checkout/withdraw".into(),
                        line: 8,
                    },
                    TraceHop {
                        file: "src/db/queries.ts".into(),
                        symbol: "debitBalance".into(),
                        line: 1,
                    },
                ],
                remediation: "Use SELECT ... FOR UPDATE".into(),
                proof_reasons: Vec::new(),
            }],
        };
        let verified = vec![VerifiedFinding {
            finding_id: "SMG-RACE-002".into(),
            rule_id: "SMG-RACE-001".into(),
            entry_route: "POST /api/v1/checkout/withdraw".into(),
            status: VerificationStatus::Proven,
            evidence: "Last-Byte Sync (12x): 5 refunds paid".into(),
            replay_cmd: "smg replay SMG-RACE-002".into(),
        }];
        (graph, verified)
    }

    #[test]
    fn test_claude_style_session_triage_and_trust_render_cleanly_across_sizes_and_ascii() {
        let (graph, verified) = sample_graph();
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("fixtures")
            .join("vuln-payment-node");
        let mut state = TuiState::new(&root, graph, verified, 120);
        state.push_explain_block("SMG-RACE-002");

        for (w, h) in [(80, 24), (100, 30), (120, 36)] {
            for screen in [UiScreen::Session, UiScreen::Triage, UiScreen::Trust] {
                state.screen = screen;
                let backend = TestBackend::new(w, h);
                let mut terminal = Terminal::new(backend).unwrap();
                terminal.draw(|f| views::render_app(f, &mut state)).unwrap();
            }
        }

        // Verify LC_ALL=C ASCII mode renders true `+---+` borders and `[OK]` / `>` glyphs
        let ascii_env = EnvSnapshot::from_map(&HashMap::from([("LC_ALL", "C")]));
        state.theme = TuiTheme::new(CliTheme::resolve(
            Some(ThemeName::Ansi),
            ThemeName::Ansi,
            ColorChoice::Auto,
            ColorChoice::Auto,
            true,
            false,
            false,
            &ascii_env,
        ));
        state.screen = UiScreen::Session;
        state.session_blocks.clear();
        state.push_initial_scan_block();
        state.push_explain_block("SMG-RACE-002");
        for screen in [UiScreen::Session, UiScreen::Triage, UiScreen::Trust] {
            state.screen = screen;
            let tabs: &[WorkspaceTab] = if screen == UiScreen::Triage {
                &WorkspaceTab::ALL
            } else {
                &[WorkspaceTab::Findings]
            };
            for &ws in tabs {
                state.workspace = ws;
                let backend = TestBackend::new(100, 30);
                let mut terminal = Terminal::new(backend).unwrap();
                terminal.draw(|f| views::render_app(f, &mut state)).unwrap();
                let buf = terminal.backend().buffer();
                for y in 0..30 {
                    for x in 0..100 {
                        let cell = &buf[(x, y)];
                        assert_eq!(
                            cell.bg,
                            ratatui::style::Color::Reset,
                            "ASCII mode must have 0 bg fills at ({x},{y}) in {screen:?}/{ws:?}"
                        );
                        assert!(
                            cell.symbol().is_ascii(),
                            "LC_ALL=C leaked non-ASCII {:?} at ({x},{y}) in {screen:?}/{ws:?}",
                            cell.symbol()
                        );
                    }
                }
            }
        }
        state.screen = UiScreen::Session;
        state.session_follow_bottom = false;
        state.session_scroll = 0;
        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| views::render_app(f, &mut state)).unwrap();
        let buf = terminal.backend().buffer();
        let full: String = (0..30)
            .flat_map(|y| (0..100).map(move |x| buf[(x, y)].symbol()))
            .collect();
        assert!(
            full.contains(".----."),
            "Expected ASCII Guard Sentinel emblem under LC_ALL=C"
        );
        assert!(
            full.contains("/[ o  o ]\\"),
            "Expected ASCII Guard Sentinel visor under LC_ALL=C"
        );
        assert!(full.contains("ShellMind Guard"));
        assert!(full.contains("type a command or a finding ID"));
        assert!(full.contains("/ commands - ? keys"));
        assert!(
            !full.contains("TTY UTF-8"),
            "Top telemetry bar must not appear in Session"
        );

        // Verify boxed Trust modal still uses pure ASCII `+---` border under LC_ALL=C
        state.screen = UiScreen::Trust;
        let backend_t = TestBackend::new(100, 30);
        let mut terminal_t = Terminal::new(backend_t).unwrap();
        terminal_t
            .draw(|f| views::render_app(f, &mut state))
            .unwrap();
        let buf_t = terminal_t.backend().buffer();
        let full_t: String = (0..30)
            .flat_map(|y| (0..100).map(move |x| buf_t[(x, y)].symbol()))
            .collect();
        assert!(
            full_t.contains("+---"),
            "Expected ASCII +--- box border on Trust modal"
        );
    }

    #[test]
    fn test_reference_slide7_patch_diff_open_prompt_and_real_fixture_mitigation() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("fixtures")
            .join("vuln-payment-node");
        let cfg = ShellMindGuardConfig::default();
        let summary = scan_repository(&root, &cfg).unwrap();
        let graph = smg_graph::analyze_codebase(&summary.files, &cfg).unwrap();

        // Both SMG-RACE-001 and SMG-AUTH-001 in vuln-payment-node must synthesize real valid diffs
        // and verify as MITIGATED on an isolated copy without touching the fixture!
        let race = graph
            .findings
            .iter()
            .find(|f| f.rule_id == "SMG-RACE-001")
            .expect("vuln-payment-node must contain SMG-RACE-001");
        let race_diff = synthesize_deterministic_codemod_diff(&root, race)
            .expect("SMG-RACE-001 must synthesize a real deterministic diff");
        assert!(
            race_diff.contains("src/services/ledger.ts"),
            "TxLock codemod should patch service boundary src/services/ledger.ts, got:\n{race_diff}"
        );
        let probe = SandboxProbeConfig::from_sandbox_config(&cfg.sandbox);
        let race_check = verify_patch_in_isolated_copy(&ApplyCheckParams {
            project_root: &root,
            cfg: &cfg,
            finding: race,
            raw_diff: &race_diff,
            boot_cmd: None,
            port: 39911,
            sync_race: 12,
            unsafe_host_fallback: false,
            probe_cfg: &probe,
        })
        .unwrap();
        assert!(
            race_check.mitigated,
            "Isolated copy check must mitigate SMG-RACE-001, got: {}",
            race_check.summary
        );

        let auth = graph
            .findings
            .iter()
            .find(|f| f.rule_id == "SMG-AUTH-001")
            .expect("vuln-payment-node must contain SMG-AUTH-001");
        let auth_diff = synthesize_deterministic_codemod_diff(&root, auth)
            .expect("SMG-AUTH-001 must synthesize a real deterministic diff");
        assert!(
            auth_diff.contains("src/routes/checkout.ts"),
            "Auth codemod should patch entry route src/routes/checkout.ts, got:\n{auth_diff}"
        );
        let auth_check = verify_patch_in_isolated_copy(&ApplyCheckParams {
            project_root: &root,
            cfg: &cfg,
            finding: auth,
            raw_diff: &auth_diff,
            boot_cmd: None,
            port: 39911,
            sync_race: 12,
            unsafe_host_fallback: false,
            probe_cfg: &probe,
        })
        .unwrap();
        assert!(
            auth_check.mitigated,
            "Isolated copy check must mitigate SMG-AUTH-001, got: {}",
            auth_check.summary
        );

        // Render Slide-7 style Patch + Check + Note + Open Dual-Hairline Prompt + Live Status Bar
        let mut state = TuiState::new(&root, graph, Vec::new(), 25);
        state.session_blocks.clear();
        state
            .session_blocks
            .push(SessionBlock::UserPrompt("/patch SMG-RACE-001".into()));
        let ledger_lines = state.read_lines_contained("src/services/ledger.ts");
        let parsed = views::format_numbered_diff_lines(
            &race_diff,
            &ledger_lines,
            "src/services/ledger.ts",
            92,
            state.theme,
        );
        assert!(parsed.added >= 3 && parsed.removed >= 1);
        state.session_blocks.push(SessionBlock::PatchDiff {
            fallback_file: parsed.display_file,
            file_lines: ledger_lines,
            raw_diff: race_diff.clone(),
        });
        let sym = state.theme.symbols();
        state.push_tool_block(
            SessionIcon::Ok,
            "Check",
            "syntax + graph lattice against the copy",
            "",
            vec![SemLine::new(vec![
                SemSpan::new(format!("{} MITIGATED", sym.ok), TextRole::Success),
                SemSpan::new("  syntax valid, finding eliminated", TextRole::Text),
            ])],
            vec![SemLine::new(vec![
                SemSpan::new("      ", TextRole::Text),
                SemSpan::new(format!("{} ", sym.warn), TextRole::Warning),
                SemSpan::new(
                    "Not checked: your tests, other callers, runtime replay (--boot-cmd)",
                    TextRole::Text,
                ),
            ])],
            "",
            Vec::new(),
        );
        state.push_note_block(SemLine::new(vec![
            SemSpan::new("Your files are unchanged. ", TextRole::Text),
            SemSpan::new("/patch save", TextRole::TextBold),
            SemSpan::new("  writes fix.diff", TextRole::Muted),
        ]));

        let backend = TestBackend::new(100, 32);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| views::render_app(f, &mut state)).unwrap();
        let buf = terminal.backend().buffer();
        let rows: Vec<String> = (0..32)
            .map(|y| (0..100).map(|x| buf[(x, y)].symbol()).collect::<String>())
            .collect();
        let screen_txt = rows.join("\n");

        // Zero background fills on every single cell
        for y in 0..32 {
            for x in 0..100 {
                assert_eq!(buf[(x, y)].bg, ratatui::style::Color::Reset);
            }
        }
        // Verify exact Slide 7 structure
        assert!(screen_txt.contains("Patch(src/services/ledger.ts)"));
        assert!(screen_txt.contains("on a copy"));
        assert!(screen_txt.contains("Added "));
        assert!(screen_txt.contains("processWithdrawal"));
        assert!(
            !screen_txt.contains("--- a/"),
            "Inline numbered diff must not show raw git headers"
        );
        assert!(
            !screen_txt.contains("@@ -"),
            "Inline numbered diff must not show raw @@ hunk headers"
        );
        assert!(screen_txt.contains("MITIGATED"));
        assert!(screen_txt.contains("Not checked: your tests, other callers"));
        assert!(screen_txt.contains("Your files are unchanged."));
        assert!(screen_txt.contains("/patch save"));
        assert!(screen_txt.contains("type a command or a finding ID"));
        assert!(screen_txt.contains("2 blocking"));
        assert!(screen_txt.contains("network off"));
        assert!(screen_txt.contains("/ commands"));
        assert!(screen_txt.contains("? keys"));
        // Open dual-hairline prompt must NOT have boxed vertical side borders on the prompt input row
        let prompt_row = rows
            .iter()
            .find(|r| r.contains("type a command or a finding ID"))
            .expect("Prompt input row must be visible");
        assert!(!prompt_row.contains('│') && !prompt_row.contains('|'));

        // Verify safe /patch save path confinement
        assert!(validate_safe_patch_save_rel("../escape.diff").is_err());
        assert!(validate_safe_patch_save_rel("/etc/passwd").is_err());
        assert!(validate_safe_patch_save_rel(".git/config").is_err());
        assert!(validate_safe_patch_save_rel("fix.diff").is_ok());

        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("smg_patch_save_{}", nanos));
        fs::create_dir_all(&tmp).unwrap();
        let rel = validate_safe_patch_save_rel("fix.diff").unwrap();
        let bytes = write_patch_diff_confined(&tmp, &rel, &race_diff).unwrap();
        assert_eq!(bytes, race_diff.len());
        let saved = fs::read_to_string(tmp.join("fix.diff")).unwrap();
        assert_eq!(saved, race_diff);
        assert!(!saved.contains('\x1b'));
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_triage_workspaces_slash_menu_at_mention_and_zero_bg_fills() {
        let (graph, verified) = sample_graph();
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("fixtures")
            .join("vuln-payment-node");
        let mut state = TuiState::new(&root, graph, verified, 45);

        // Verify `/` slash menu in Session
        state.screen = UiScreen::Session;
        state.prompt_input = "/re".into();
        let backend = TestBackend::new(100, 30);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| views::render_app(f, &mut state)).unwrap();
        let buf = terminal.backend().buffer();
        let txt: String = (0..30)
            .flat_map(|y| (0..100).map(move |x| buf[(x, y)].symbol()))
            .collect();
        assert!(txt.contains("/replay"));

        // Verify ZERO explicit RGB background fills on every single cell of Triage screen!
        state.screen = UiScreen::Triage;
        for ws in WorkspaceTab::ALL {
            state.workspace = ws;
            let backend = TestBackend::new(100, 30);
            let mut terminal = Terminal::new(backend).unwrap();
            terminal.draw(|f| views::render_app(f, &mut state)).unwrap();
            let buf = terminal.backend().buffer();
            for y in 0..30 {
                for x in 0..100 {
                    assert_eq!(
                        buf[(x, y)].bg,
                        ratatui::style::Color::Reset,
                        "CLI Color System v1.0 forbids background color fills at ({x},{y}) in {:?}",
                        ws
                    );
                }
            }
        }
    }

    #[test]
    fn test_baseline_cache_vim_stepping_and_osc52() {
        assert_eq!(encode_base64(b"SMG"), "U01H");
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("smg_tui_b_{}", nanos));
        fs::create_dir_all(&tmp).unwrap();

        let f1 = LatticeFinding {
            id: "SMG-AUTH-001".into(),
            rule_id: "SMG-AUTH-001".into(),
            severity: "HIGH".into(),
            title: "Unauth endpoint".into(),
            file: "a.ts".into(),
            line: 5,
            status: "SUSPECT".into(),
            confidence: Confidence::Confirmed,
            entry_route: "POST /a".into(),
            sink_kind: SinkKind::PaymentMutation,
            missing_guard: GuardKind::Auth,
            witness_path: vec![TraceHop {
                file: "a.ts".into(),
                symbol: "handleA".into(),
                line: 5,
            }],
            remediation: "Auth".into(),
            proof_reasons: Vec::new(),
        };
        let f2 = LatticeFinding {
            id: "SMG-SQLI-001".into(),
            rule_id: "SMG-SQLI-001".into(),
            severity: "CRITICAL".into(),
            title: "SQLi".into(),
            file: "b.ts".into(),
            line: 9,
            status: "SUSPECT".into(),
            confidence: Confidence::Confirmed,
            entry_route: "GET /b".into(),
            sink_kind: SinkKind::SqlInjection,
            missing_guard: GuardKind::SqlSanitizer,
            witness_path: vec![TraceHop {
                file: "b.ts".into(),
                symbol: "handleB".into(),
                line: 9,
            }],
            remediation: "Bind".into(),
            proof_reasons: Vec::new(),
        };
        let graph = GraphAnalysisResult {
            parsed_files: 2,
            symbol_count: 2,
            edge_count: 1,
            route_entries: 2,
            active_domains: vec!["web".into()],
            route_schemas: Vec::new(),
            degraded_files: 0,
            findings: vec![f1.clone(), f2],
        };
        let mut state = TuiState::new(&tmp, graph, Vec::new(), 5);
        assert_eq!(write_baseline_file(&tmp, &[f1]).unwrap(), 1);
        state.baseline_keys = load_baseline_keys(&tmp);
        state.hide_baselined = true;
        state.invalidate_filter_cache();
        assert_eq!(state.filtered_len_mut(), 1);
        assert_eq!(state.filtered_findings()[0].id, "SMG-SQLI-001");

        state.hide_baselined = false;
        assert_eq!(state.filtered_len_mut(), 2);

        state.workspace = WorkspaceTab::Findings;
        step_workspace_selection(&mut state, 0, Some(true));
        assert_eq!(state.selected_idx, 1);
        step_workspace_selection(&mut state, 0, Some(false));
        assert_eq!(state.selected_idx, 0);

        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn test_phase4_tui_virtualized_window_and_compound_chains() {
        let (s, e) = virtualized_window(25_000, 12_345, 40);
        assert_eq!(e - s, 40);
        assert!(s <= 12_345 && 12_345 < e);
        assert_eq!(virtualized_window(0, 0, 40), (0, 0));

        let mk = |rule_id: &str, severity: &str, line: usize| LatticeFinding {
            id: rule_id.into(),
            rule_id: rule_id.into(),
            severity: severity.into(),
            title: rule_id.into(),
            file: "src/pay.ts".into(),
            line,
            status: "SUSPECT_UNGUARDED".into(),
            confidence: Confidence::Confirmed,
            entry_route: "POST /pay".into(),
            sink_kind: SinkKind::SqlInjection,
            missing_guard: GuardKind::Auth,
            witness_path: vec![],
            remediation: "Fix".into(),
            proof_reasons: Vec::new(),
        };
        let chains = compound_chains_summary(&[
            mk("SMG-AUTH-001", "HIGH", 10),
            mk("SMG-SQLI-001", "CRITICAL", 20),
        ]);
        assert!(chains.iter().any(|c| c.severity == "CRITICAL"));
    }

    #[test]
    fn test_audit_regressions_live_retheme_wrap_scroll_prompt_utf8_and_diff_scope() {
        let (graph, verified) = sample_graph();
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("fixtures")
            .join("vuln-payment-node");

        // 1. Live theme switch recolors ALL existing Scan/Explain/Note blocks (zero stale light RGBs!)
        let tc_env = EnvSnapshot::from_map(&HashMap::from([
            ("TERM", "xterm-256color"),
            ("COLORTERM", "truecolor"),
        ]));
        let mut state = TuiState::new(&root, graph, verified, 42);
        state.theme = TuiTheme::new(CliTheme::resolve(
            Some(ThemeName::Light),
            ThemeName::Light,
            ColorChoice::Auto,
            ColorChoice::Auto,
            true,
            false,
            false,
            &tc_env,
        ));
        state.push_explain_block("SMG-RACE-002");

        // Switch live to dark theme
        state.theme = state.theme.with_theme_name(ThemeName::Dark);
        let backend = TestBackend::new(96, 30);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| views::render_app(f, &mut state)).unwrap();
        let buf = terminal.backend().buffer();
        for y in 0..30 {
            for x in 0..96 {
                let fg = buf[(x, y)].fg;
                assert_ne!(
                    fg,
                    ratatui::style::Color::Rgb(135, 0, 0),
                    "Stale light-theme danger RGB remained at ({x},{y}) after /theme dark"
                );
                assert_ne!(
                    fg,
                    ratatui::style::Color::Rgb(95, 95, 95),
                    "Stale light-theme muted RGB remained at ({x},{y}) after /theme dark"
                );
                assert_ne!(
                    fg,
                    ratatui::style::Color::Rgb(135, 95, 0),
                    "Stale light-theme warning RGB remained at ({x},{y}) after /theme dark"
                );
            }
        }
        // Bottom Note line after Explain must NOT be clipped by word-wrap max_scroll underestimation!
        let txt: String = (0..30)
            .flat_map(|y| (0..96).map(move |x| buf[(x, y)].symbol()))
            .collect();
        assert!(
            txt.contains("/patch SMG-RACE-002"),
            "Word-wrap max_scroll must keep bottom Note fully visible on 96x30"
        );

        // 2. UTF-8 NBSP Ctrl+W and mid-line cursor editing never panic
        state.set_prompt_input("hello\u{00a0}world".into());
        state.prompt_delete_prev_word();
        assert_eq!(state.prompt_input, "hello\u{00a0}");
        state.set_prompt_input("abcd".into());
        state.prompt_cursor = 2;
        state.prompt_insert_char('X');
        assert_eq!(state.prompt_input, "abXcd");
        state.prompt_delete_forward();
        assert_eq!(state.prompt_input, "abXd");
        state.prompt_backspace();
        assert_eq!(state.prompt_input, "abd");

        // 3. Patch diff strictly scoped by finding_id (never leaks onto other findings)
        state.patch_diff = Some(("SMG-RACE-002".into(), "--- a/x\n+++ b/x\n".into()));
        assert!(state.patch_diff_for("SMG-RACE-002").is_some());
        assert!(state.patch_diff_for("SMG-AUTH-001").is_none());

        // 4. Persisted theme stays isolated from one-off `--theme` CLI flag
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("smg_tui_pt_{}", nanos));
        fs::create_dir_all(&tmp).unwrap();
        let (g2, v2) = sample_graph();
        let mut st2 = TuiState::new(&tmp, g2, v2, 10);
        let cfg = TuiLaunchConfig {
            theme: Some(ThemeName::Light),
            ..Default::default()
        };
        st2.apply_launch_config(&cfg);
        assert_eq!(st2.theme.inner.name, ThemeName::Light);
        assert_eq!(st2.persisted_theme, ThemeName::Ansi);
        st2.persist_prefs();
        let reloaded = load_session_prefs(&tmp);
        assert_eq!(reloaded.theme, "ansi");
        let _ = fs::remove_dir_all(&tmp);

        // 5. Triage 80x24 bottom keybar and Help modal must not clip critical hints
        state.screen = UiScreen::Triage;
        state.workspace = WorkspaceTab::Findings;
        state.show_help = false;
        let b80 = TestBackend::new(80, 24);
        let mut t80 = Terminal::new(b80).unwrap();
        t80.draw(|f| views::render_app(f, &mut state)).unwrap();
        let buf80 = t80.backend().buffer();
        let keybar: String = (0..80).map(|x| buf80[(x, 23)].symbol()).collect();
        assert!(
            keybar.contains("Esc session"),
            "80x24 triage keybar clipped: {keybar:?}"
        );
        assert!(
            keybar.contains("? help"),
            "80x24 triage keybar missing ? help: {keybar:?}"
        );

        state.show_help = true;
        t80.draw(|f| views::render_app(f, &mut state)).unwrap();
        let buf_help = t80.backend().buffer();
        let help_txt: String = (0..24)
            .flat_map(|y| (0..80).map(move |x| buf_help[(x, y)].symbol()))
            .collect();
        assert!(
            help_txt.contains("Return to session"),
            "80x24 triage Help overlay clipped bottom line"
        );
    }

    #[test]
    fn test_p2_b10_057_063_067_patch_paths_sizes_and_editor_argv() {
        // P2_B10_057: validate_safe_patch_save_rel rejects traversal, abs, .git/.GIT, Windows reserved, trailing dot/space, ADS
        for bad in [
            "../x",
            "/etc/passwd",
            "C:\\evil.diff",
            "\\\\srv\\x",
            ".git/hooks/pre-commit",
            ".GIT/config",
            "CON",
            "COM1.diff",
            "fix.diff.",
            "fix.diff ",
            "a:b",
            "ok\x1b.diff",
        ] {
            assert!(
                validate_safe_patch_save_rel(bad).is_err(),
                "expected rejection for {bad:?}"
            );
        }
        assert!(validate_safe_patch_save_rel("fix.diff").is_ok());

        // write_patch_diff_confined rejects ANSI 0x1B in diff body
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let tmp = std::env::temp_dir().join(format!("smg_tui_w1_{}", nanos));
        fs::create_dir_all(&tmp).unwrap();
        assert!(write_patch_diff_confined(&tmp, Path::new("fix.diff"), "+x\x1b[31m").is_err());

        // P2_B10_067: build_editor_argv refuses escaping symlinks and passes `--` without shell
        let safe_name = "file$(id);.js";
        fs::write(tmp.join(safe_name), "console.log(1);\n").unwrap();
        let canon = fs::canonicalize(&tmp).unwrap();
        let (prog, argv) = build_editor_argv("vim \"--noplugin\"", &canon, safe_name, 1).unwrap();
        assert_eq!(prog, "vim");
        assert_eq!(argv[0], "--noplugin");
        assert_eq!(argv[1], "+1");
        assert_eq!(argv[2], "--");
        assert!(argv[3].ends_with(safe_name));
        #[cfg(unix)]
        {
            let outside = std::env::temp_dir().join(format!("smg_tui_esc_{}", nanos));
            fs::write(&outside, "secret").unwrap();
            std::os::unix::fs::symlink(&outside, tmp.join("escape.js")).unwrap();
            assert!(build_editor_argv("vim", &canon, "escape.js", 1).is_err());
            let _ = fs::remove_file(&outside);
        }
        let _ = fs::remove_dir_all(&tmp);

        // P2_B10_063: smg ui renders cleanly at 0x0, 40x12, 60x20, 80x24, 200x50 across all screens
        let (graph, verified) = sample_graph();
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("fixtures")
            .join("vuln-payment-node");
        let mut state = TuiState::new(&root, graph, verified, 12);
        // Also verify menu scroll clamps cleanly when narrowing `/` (28) -> `/s` (P2_B6_065)
        state.menu_selected = 25;
        state.menu_scroll = 21;
        state.prompt_input = "/s".into();
        for screen in [UiScreen::Session, UiScreen::Triage, UiScreen::Trust] {
            state.screen = screen;
            for (w, h) in [(0, 0), (40, 12), (60, 20), (80, 24), (200, 50)] {
                let backend = TestBackend::new(w, h);
                let mut terminal = Terminal::new(backend).unwrap();
                terminal.draw(|f| views::render_app(f, &mut state)).unwrap();
            }
        }
        assert_eq!(state.menu_scroll, 0);

        // Argument dropdown renders cleanly on `/theme ` and `/export `
        state.screen = UiScreen::Session;
        state.prompt_input = "/export ".into();
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| views::render_app(f, &mut state)).unwrap();
        let buf = terminal.backend().buffer();
        let screen_txt: String = (0..24)
            .flat_map(|y| (0..80).map(move |x| buf[(x, y)].symbol()))
            .collect();
        assert!(screen_txt.contains("pr-markdown"));

        // Verify 500-block ring cap pins Welcome/initial prompt at index 0
        for i in 0..520 {
            state.push_note_block(SemLine::single(format!("note {i}"), TextRole::Muted));
        }
        assert!(state.session_blocks.len() <= MAX_SESSION_BLOCKS);
        assert!(matches!(
            state.session_blocks[0],
            SessionBlock::UserPrompt(_)
        ));

        // Verify centered_rect clamps >100% safely
        let clamped = views::centered_rect(150, 120, Rect::new(0, 0, 80, 24));
        assert_eq!(clamped, Rect::new(0, 0, 80, 24));
    }

    #[test]
    fn test_guard_sentinel_living_animation_geometry_ascii_and_no_anim() {
        use ratatui::text::Span;

        let check_dims = |sf: views::SentinelFrame, unicode: bool| {
            assert_eq!(Span::raw(sf.row0).width(), 10);
            assert_eq!(Span::raw(sf.visor).width(), 4);
            assert_eq!(
                Span::raw(sf.row1_left).width()
                    + Span::raw(sf.visor).width()
                    + Span::raw(sf.row1_right).width(),
                10
            );
            assert_eq!(Span::raw(sf.row2).width(), 10);
            assert_eq!(Span::raw(sf.row3).width(), 10);
            if !unicode {
                assert!(sf.row0.is_ascii());
                assert!(sf.row1_left.is_ascii());
                assert!(sf.visor.is_ascii());
                assert!(sf.row1_right.is_ascii());
                assert!(sf.row2.is_ascii());
                assert!(sf.row3.is_ascii());
            }
        };

        for unicode in [true, false] {
            let rest_visor = if unicode { "▄  ▄" } else { "o  o" };
            let rest_row0 = if unicode {
                " ▗▄████▄▖ "
            } else {
                "  .----.  "
            };
            let inhale_row0 = if unicode {
                " ▗██████▖ "
            } else {
                "  ,----,  "
            };

            // `--no-anim` / `NO_ANIMATION=1` stays strictly static at Frame A
            for tick in 0..40u64 {
                let sf = views::sentinel_emblem_frame(unicode, false, None, false, tick);
                check_dims(sf, unicode);
                assert_eq!(sf.row0, rest_row0);
                assert_eq!(sf.visor, rest_visor);
                assert!(!sf.crown_glint);
                assert!(!sf.visor_is_scan);
                let sf_scan =
                    views::sentinel_emblem_frame(unicode, false, Some(tick as usize), true, tick);
                assert_eq!(sf_scan.row0, rest_row0);
                assert_eq!(sf_scan.visor, rest_visor);
            }

            // Idle (32 ticks), watch (16 ticks), and scan (12 ticks) all maintain exact 10x4 box
            let mut idle_row0s = std::collections::HashSet::new();
            let mut idle_visors = std::collections::HashSet::new();
            let mut saw_glint = false;
            for tick in 0..32u64 {
                let sf = views::sentinel_emblem_frame(unicode, true, None, false, tick);
                check_dims(sf, unicode);
                idle_row0s.insert(sf.row0);
                idle_visors.insert(sf.visor);
                saw_glint |= sf.crown_glint;
            }
            assert!(saw_glint, "idle cycle must emit subtle crown sheen");
            assert!(idle_row0s.contains(rest_row0));
            assert!(idle_row0s.contains(inhale_row0));
            if unicode {
                assert!(idle_visors.contains("▄  ▄"));
                assert!(idle_visors.contains("▀  ▀"));
                assert!(idle_visors.contains("▝  ▝"));
                assert!(idle_visors.contains("▘  ▘"));
                assert!(idle_visors.contains("▁  ▁"));
            } else {
                assert!(idle_visors.contains("o  o"));
                assert!(idle_visors.contains("O  O"));
                assert!(idle_visors.contains("-  -"));
            }

            for tick in 0..16u64 {
                let sf = views::sentinel_emblem_frame(unicode, true, None, true, tick);
                check_dims(sf, unicode);
            }

            let mut scan_visors = std::collections::HashSet::new();
            let mut scan_row0s = std::collections::HashSet::new();
            for t in 0..12usize {
                let sf = views::sentinel_emblem_frame(unicode, true, Some(t), false, 0);
                check_dims(sf, unicode);
                assert!(sf.visor_is_scan);
                scan_visors.insert(sf.visor);
                scan_row0s.insert(sf.row0);
            }
            assert!(scan_visors.len() >= 4);
            assert!(scan_row0s.contains(rest_row0));
            assert!(scan_row0s.contains(inhale_row0));
        }

        // Render TestBackend across key idle ticks -> 0 jitter, 0 bg fills
        let (graph, verified) = sample_graph();
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("fixtures")
            .join("vuln-payment-node");
        let mut state = TuiState::new(&root, graph, verified, 12);
        state.theme.inner.animate = true;
        state.screen = UiScreen::Session;

        let mut expected_title_x: Option<usize> = None;
        for tick in [0u64, 6, 9, 17, 25, 31] {
            state.sentinel_tick = tick;
            let backend = TestBackend::new(80, 24);
            let mut terminal = Terminal::new(backend).unwrap();
            terminal.draw(|f| views::render_app(f, &mut state)).unwrap();
            let buf = terminal.backend().buffer();
            for y in 0..24 {
                for x in 0..80 {
                    assert_eq!(buf[(x, y)].bg, ratatui::style::Color::Reset);
                }
            }
            let row1: String = (0..80).map(|x| buf[(x, 1)].symbol()).collect();
            let tx = row1
                .find("ShellMind Guard")
                .expect("ShellMind Guard title missing");
            if let Some(prev) = expected_title_x {
                assert_eq!(tx, prev, "emblem jittered at tick {tick}");
            } else {
                expected_title_x = Some(tx);
            }
        }
    }

    #[test]
    fn test_mouse_drag_selection_extract_highlight_and_zero_bg_fills() {
        use ratatui::style::Modifier;

        let (graph, verified) = sample_graph();
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("..")
            .join("fixtures")
            .join("vuln-payment-node");

        for unicode in [true, false] {
            let mut state = TuiState::new(&root, graph.clone(), verified.clone(), 12);
            state.theme.inner.unicode = unicode;
            state.screen = UiScreen::Session;

            let backend = TestBackend::new(80, 24);
            let mut terminal = Terminal::new(backend).unwrap();
            terminal.draw(|f| views::render_app(f, &mut state)).unwrap();

            assert!(state.copy_viewport.area.height >= 4);
            let title_row = state
                .copy_viewport
                .row_text
                .iter()
                .position(|r| r.contains("ShellMind Guard"))
                .expect("ShellMind Guard title row captured");
            let title_line = &state.copy_viewport.row_text[title_row];
            let byte_start = title_line.find("ShellMind Guard").unwrap();
            let byte_end = byte_start + "ShellMind Guard".len();
            let col_start = state.copy_viewport.row_col_bytes[title_row]
                .iter()
                .position(|&b| b == byte_start)
                .unwrap() as u16;
            let col_end = (state.copy_viewport.row_col_bytes[title_row]
                .iter()
                .position(|&b| b == byte_end)
                .unwrap()
                - 1) as u16;

            // Single click (`anchor == head`) yields empty string
            let single_click = TextSelection {
                anchor: (col_start, title_row as u16),
                head: (col_start, title_row as u16),
                dragging: false,
            };
            assert!(!single_click.is_non_empty());
            assert_eq!(state.copy_viewport.extract_selection(single_click), "");

            // Single-line forward drag
            let fwd = TextSelection {
                anchor: (col_start, title_row as u16),
                head: (col_end, title_row as u16),
                dragging: false,
            };
            assert_eq!(
                state.copy_viewport.extract_selection(fwd),
                "ShellMind Guard"
            );

            // Single-line reverse drag (`end -> start`)
            let rev = TextSelection {
                anchor: (col_end, title_row as u16),
                head: (col_start, title_row as u16),
                dragging: false,
            };
            assert_eq!(
                state.copy_viewport.extract_selection(rev),
                "ShellMind Guard"
            );

            // Multi-line drag trims trailing spaces and never emits ESC
            let multi = TextSelection {
                anchor: (col_start, title_row as u16),
                head: (79, (title_row + 1) as u16),
                dragging: false,
            };
            let multi_txt = state.copy_viewport.extract_selection(multi);
            assert!(multi_txt.starts_with("ShellMind Guard"));
            assert!(multi_txt.contains('\n'));
            for ln in multi_txt.split('\n') {
                assert_eq!(ln, ln.trim_end());
            }
            assert!(!multi_txt.as_bytes().contains(&0x1B));

            // Out-of-bounds clamping helper & extraction safety
            assert_eq!(
                clamp_to_rect_rel(999, 999, state.copy_viewport.area),
                Some((
                    state.copy_viewport.area.width - 1,
                    state.copy_viewport.area.height - 1
                ))
            );
            assert_eq!(clamp_to_rect_rel(5, 5, Rect::default()), None);
            let oob = TextSelection {
                anchor: (0, 0),
                head: (999, 999),
                dragging: false,
            };
            let oob_txt = state.copy_viewport.extract_selection(oob);
            assert!(oob_txt.contains("ShellMind Guard"));
            assert!(!oob_txt.as_bytes().contains(&0x1B));

            // Active selection renders with Modifier::REVERSED and ZERO bg fills
            state.text_sel = Some(fwd);
            state.copy_flash = Some((true, "Copied 15 chars via OSC 52".into(), Instant::now()));
            let backend = TestBackend::new(80, 24);
            let mut terminal = Terminal::new(backend).unwrap();
            terminal.draw(|f| views::render_app(f, &mut state)).unwrap();
            let buf = terminal.backend().buffer();
            for y in 0..24 {
                for x in 0..80 {
                    assert_eq!(buf[(x, y)].bg, ratatui::style::Color::Reset);
                    if !unicode {
                        assert!(
                            buf[(x, y)].symbol().is_ascii(),
                            "non-ASCII under LC_ALL=C at ({x},{y}): {:?}",
                            buf[(x, y)].symbol()
                        );
                    }
                }
            }
            let sy = state.copy_viewport.area.y + title_row as u16;
            for x in
                (state.copy_viewport.area.x + col_start)..=(state.copy_viewport.area.x + col_end)
            {
                assert!(
                    buf[(x, sy)].modifier.contains(Modifier::REVERSED),
                    "expected REVERSED at ({x},{sy})"
                );
            }
            assert!(
                !buf[(state.copy_viewport.area.x + col_end + 1, sy)]
                    .modifier
                    .contains(Modifier::REVERSED)
            );

            // Flash renders cleanly across narrow and wide viewports
            let mut saw_copied = false;
            for (w, h) in [(40, 12), (60, 20), (80, 24), (200, 50)] {
                let backend = TestBackend::new(w, h);
                let mut terminal = Terminal::new(backend).unwrap();
                terminal.draw(|f| views::render_app(f, &mut state)).unwrap();
                let b = terminal.backend().buffer();
                if (w, h) == (80, 24) {
                    let bottom: String = (0..w).map(|x| b[(x, h - 1)].symbol()).collect();
                    saw_copied = bottom.contains("Copied 15 chars via OSC 52");
                }
            }
            assert!(saw_copied);
        }

        // Synthetic wide Unicode char + embedded CSI escape sequence split across cells
        let mut buf = ratatui::buffer::Buffer::empty(Rect::new(0, 0, 10, 1));
        buf[(0, 0)].set_symbol("你");
        buf[(1, 0)].set_symbol(" ");
        buf[(2, 0)].set_symbol("A");
        buf[(3, 0)].set_symbol("\x1b");
        buf[(4, 0)].set_symbol("[");
        buf[(5, 0)].set_symbol("3");
        buf[(6, 0)].set_symbol("1");
        buf[(7, 0)].set_symbol("m");
        buf[(8, 0)].set_symbol("B");
        let mut vp = CopyViewport::default();
        vp.capture_from_buffer(&buf, Rect::new(0, 0, 10, 1));
        let sel_wide = TextSelection {
            anchor: (0, 0),
            head: (8, 0),
            dragging: false,
        };
        let wide_txt = vp.extract_selection(sel_wide);
        assert_eq!(wide_txt, "你AB");
        assert!(!wide_txt.as_bytes().contains(&0x1B));
        let sel_cont = TextSelection {
            anchor: (1, 0),
            head: (2, 0),
            dragging: false,
        };
        assert_eq!(vp.extract_selection(sel_cont), "A");

        // Triage copy viewport covers detail pane without overlapping queue_area
        let mut tstate = TuiState::new(&root, graph, verified, 12);
        tstate.screen = UiScreen::Triage;
        tstate.workspace = WorkspaceTab::Findings;
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal
            .draw(|f| views::render_app(f, &mut tstate))
            .unwrap();
        assert!(tstate.copy_viewport.area.width > 0);
        assert!(tstate.copy_viewport.area.x >= tstate.queue_area.x + tstate.queue_area.width);
    }
}
