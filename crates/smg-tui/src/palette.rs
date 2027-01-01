//! Slash command palette & `@path` file-mention autocomplete for ShellMind Guard TUI.

/// Top-level TUI display surface (hybrid Claude-Code architecture):
/// - `Session`: Inline scrollback session with `❯` prompt box, tool blocks, `/` and `@path` menus.
/// - `Triage`: Full-screen `smg ui` hairline split workbench (`1 Findings · 2 Proof · 3 Rules · 4 Health`).
/// - `Trust`: First-run `--trust-repo-config` onboarding & live `/theme` selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiScreen {
    Session,
    Triage,
    Trust,
}

/// Shift+Tab verification safety mode shown on the session status line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyMode {
    StaticOnly,
    SandboxBwrap,
    LabTraffic,
}

impl VerifyMode {
    pub fn next(self) -> Self {
        match self {
            Self::StaticOnly => Self::SandboxBwrap,
            Self::SandboxBwrap => Self::LabTraffic,
            Self::LabTraffic => Self::StaticOnly,
        }
    }
}

/// Workspace tab inside the full-screen `smg ui` Triage overlay (`[1]..[4]`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WorkspaceTab {
    Findings = 1,
    Sandbox = 2,
    Rules = 3,
    Overview = 4,
}

impl WorkspaceTab {
    pub const ALL: [Self; 4] = [Self::Findings, Self::Sandbox, Self::Rules, Self::Overview];

    pub fn label(self) -> &'static str {
        match self {
            Self::Findings => "1 Findings",
            Self::Sandbox => "2 Proof",
            Self::Rules => "3 Rules",
            Self::Overview => "4 Health",
        }
    }
}

/// Right-hand detail pane mode inside `[1 Findings]` (`[t]` cycle).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetailTab {
    TraceSource,
    ProofDiff,
    RuleDocs,
}

impl DetailTab {
    pub fn next(self) -> Self {
        match self {
            Self::TraceSource => Self::ProofDiff,
            Self::ProofDiff => Self::RuleDocs,
            Self::RuleDocs => Self::TraceSource,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::TraceSource => "Rail+Code",
            Self::ProofDiff => "Proof+Diff",
            Self::RuleDocs => "Rule Docs",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct SlashCommandSpec {
    pub cmd: &'static str,
    pub usage: &'static str,
    pub summary: &'static str,
}

pub const SLASH_COMMANDS: &[SlashCommandSpec] = &[
    SlashCommandSpec {
        cmd: "/patch",
        usage: "/patch <id | save>",
        summary: "Preview diff on a copy, verify fix, or save fix.diff",
    },
    SlashCommandSpec {
        cmd: "/scan",
        usage: "/scan [--all | @path]",
        summary: "Run incremental scan (optional @path scope or --all)",
    },
    SlashCommandSpec {
        cmd: "/findings",
        usage: "/findings",
        summary: "Open full-screen triage workbench (Esc returns)",
    },
    SlashCommandSpec {
        cmd: "/explain",
        usage: "/explain <id|rule>",
        summary: "Show witness rail, source, proof, and fix",
    },
    SlashCommandSpec {
        cmd: "/replay",
        usage: "/replay [id]",
        summary: "Run isolated bwrap sandbox exploit proof",
    },
    SlashCommandSpec {
        cmd: "/fix",
        usage: "/fix [id]",
        summary: "Alias for /patch - preview diff and check on a copy",
    },
    SlashCommandSpec {
        cmd: "/watch",
        usage: "/watch",
        summary: "Toggle live incremental file-change watch mode",
    },
    SlashCommandSpec {
        cmd: "/proxy",
        usage: "/proxy",
        summary: "Show smg proxy MITM inspection TUI launch & keybindings",
    },
    SlashCommandSpec {
        cmd: "/lab",
        usage: "/lab",
        summary: "Active loopback traffic tools (dast, sqli, idor, tls, oob)",
    },
    SlashCommandSpec {
        cmd: "/rules",
        usage: "/rules [layer]",
        summary: "Inspect 541 canonical rules, 32 layers and 337 chains",
    },
    SlashCommandSpec {
        cmd: "/baseline",
        usage: "/baseline <toggle|write|load>",
        summary: "Check Net-New baseline or overwrite baseline.json (asks No/Yes)",
    },
    SlashCommandSpec {
        cmd: "/export",
        usage: "/export <sarif|html|openvex|pr-markdown>",
        summary: "Export clean report to .shellmind-guard/ (0 ANSI bytes)",
    },
    SlashCommandSpec {
        cmd: "/doctor",
        usage: "/doctor",
        summary: "Check bwrap, cgroups v2, git, OSV DB, hooks and MCP",
    },
    SlashCommandSpec {
        cmd: "/logs",
        usage: "/logs",
        summary: "Show stderr DEBUG/INFO/WARN/ERROR diagnostic log",
    },
    SlashCommandSpec {
        cmd: "/commands",
        usage: "/commands",
        summary: "Show exact 23-subcommand map (CHECK / GUARD / LAB / MORE)",
    },
    SlashCommandSpec {
        cmd: "/trust",
        usage: "/trust",
        summary: "Open first-run repo trust (--trust-repo-config) & theme setup",
    },
    SlashCommandSpec {
        cmd: "/color-audit",
        usage: "/color-audit",
        summary: "Inspect live CLI Color System v1.0 resolution & release rules",
    },
    SlashCommandSpec {
        cmd: "/theme",
        usage: "/theme <ansi|dark|light>",
        summary: "Switch terminal color theme live (default: ansi)",
    },
    SlashCommandSpec {
        cmd: "/filter",
        usage: "/filter <query|clear>",
        summary: "Filter findings by ID, rule, file, route, or symbol",
    },
    SlashCommandSpec {
        cmd: "/layer",
        usage: "/layer <all|auth|race|inj|sec|deps|eng|mob|fe>",
        summary: "Filter findings by guard/vulnerability category",
    },
    SlashCommandSpec {
        cmd: "/proven",
        usage: "/proven",
        summary: "Filter to execution/bytecode-proven findings",
    },
    SlashCommandSpec {
        cmd: "/critical",
        usage: "/critical",
        summary: "Filter to CRITICAL severity findings only",
    },
    SlashCommandSpec {
        cmd: "/all",
        usage: "/all",
        summary: "Reset status, category and heuristic filters",
    },
    SlashCommandSpec {
        cmd: "/copy",
        usage: "/copy",
        summary: "Copy selected finding summary via OSC 52 / OS clipboard",
    },
    SlashCommandSpec {
        cmd: "/edit",
        usage: "/edit",
        summary: "Open current witness hop safely in $VISUAL / $EDITOR",
    },
    SlashCommandSpec {
        cmd: "/clear",
        usage: "/clear",
        summary: "Clear session scrollback back to welcome box",
    },
    SlashCommandSpec {
        cmd: "/help",
        usage: "/help",
        summary: "Show keyboard shortcuts and slash command reference",
    },
    SlashCommandSpec {
        cmd: "/quit",
        usage: "/quit",
        summary: "Exit ShellMind Guard cleanly (restores ESC[0m)",
    },
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SlashAction {
    Scan(String),
    OpenTriage(WorkspaceTab),
    Explain(String),
    Replay(String),
    Fix(String),
    PatchSave(String),
    ToggleWatch,
    ShowProxyHelp,
    ShowLabConfirm,
    Rules(String),
    BaselineOp(String),
    ExportFormat(String),
    Doctor,
    ShowLogs,
    ShowCommands,
    OpenTrust,
    ColorAudit,
    SetTheme(String),
    FilterQuery(String),
    CategoryLayer(String),
    FilterStatus(&'static str),
    CopySelected,
    OpenEditor,
    ClearSession,
    ToggleHelp,
    Quit,
    // Compatibility alias preserved for Workspace switching
    Workspace(WorkspaceTab),
    ReplaySelected,
    Rescan,
    ApplyCheck,
}

/// Compact visible viewport rows for the `/` slash command menu (keeps dock compact while scrolling all 28 commands).
pub const SLASH_MENU_VISIBLE_ROWS: usize = 7;

/// Compact visible viewport rows for the `@path` file autocomplete menu.
pub const AT_MENU_VISIBLE_ROWS: usize = 6;

/// Computes a smooth sliding viewport window `(start, end)` for a scrollable list menu.
pub fn compute_menu_window(
    total: usize,
    selected: usize,
    prev_scroll: usize,
    visible_rows: usize,
) -> (usize, usize) {
    if total == 0 || visible_rows == 0 {
        return (0, 0);
    }
    let vis = visible_rows.min(total);
    let sel = selected.min(total - 1);
    let mut start = prev_scroll.min(total.saturating_sub(vis));
    if sel < start {
        start = sel;
    } else if sel >= start + vis {
        start = sel + 1 - vis;
    }
    (start, (start + vis).min(total))
}

/// Filters `SLASH_COMMANDS` for autocomplete as the user types `/...`.
/// Returns all matching commands (all 28 on bare `/`) so the compact 7-row popup can scroll through every command.
pub fn filter_slash_commands(input: &str) -> Vec<&'static SlashCommandSpec> {
    let trimmed = input.trim().to_ascii_lowercase();
    let head = trimmed.split_whitespace().next().unwrap_or("");
    if head.is_empty() || head == "/" {
        return SLASH_COMMANDS.iter().collect();
    }
    let q = head.trim_start_matches('/');
    let mut prefix: Vec<&'static SlashCommandSpec> = Vec::new();
    let mut contains: Vec<&'static SlashCommandSpec> = Vec::new();
    for spec in SLASH_COMMANDS {
        let name = spec.cmd.trim_start_matches('/');
        if name.starts_with(q) {
            prefix.push(spec);
        } else if name.contains(q) {
            contains.push(spec);
        }
    }
    prefix.extend(contains);
    prefix
}

/// Returns true if `input` (starting with `/`) is a strict prefix of at least one canonical
/// slash command in [`SLASH_COMMANDS`]. Prevents substring matches (e.g. `/x` -> `/explain`)
/// from hijacking unknown commands on `Enter`.
pub fn has_prefix_slash_match(input: &str) -> bool {
    let trimmed = input.trim().to_ascii_lowercase();
    let head = trimmed.split_whitespace().next().unwrap_or("");
    if !head.starts_with('/') || head == "/" {
        return false;
    }
    SLASH_COMMANDS.iter().any(|spec| spec.cmd.starts_with(head))
}

/// Returns true if `input` (with leading `/`) is already an exact command or documented alias
/// recognized by [`parse_slash_command`] (e.g. `/e`, `/y`, `/o`, `/q`, `/1`..`/4`, `/ex`, `/log`).
pub fn is_exact_slash_or_alias(input: &str) -> bool {
    let trimmed = input.trim();
    trimmed.starts_with('/') && parse_slash_command(trimmed).is_ok()
}

/// Extracts an active trailing `@path` mention token from prompt input (e.g. `scan @src/re` -> `Some("src/re")`).
pub fn extract_at_mention(input: &str) -> Option<&str> {
    let last_token = input
        .rsplit_once(char::is_whitespace)
        .map_or(input, |(_, t)| t);
    last_token.strip_prefix('@')
}

/// Finite-enum argument completion option for `/theme `, `/export `, `/baseline `, `/layer `.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArgOption {
    pub value: &'static str,
    pub summary: &'static str,
}

const THEME_ARGS: &[ArgOption] = &[
    ArgOption {
        value: "ansi",
        summary: "Default terminal ANSI colors (zero hex override)",
    },
    ArgOption {
        value: "dark",
        summary: "WCAG AA dark palette (#1E1E1E background)",
    },
    ArgOption {
        value: "light",
        summary: "WCAG AA light palette (#FFFFFF background)",
    },
];

const EXPORT_ARGS: &[ArgOption] = &[
    ArgOption {
        value: "sarif",
        summary: "SARIF 2.1.0 security report (0 ANSI bytes)",
    },
    ArgOption {
        value: "html",
        summary: "Offline HTML/SVG witness flow report (zero scripts)",
    },
    ArgOption {
        value: "openvex",
        summary: "CycloneDX OpenVEX JSON report",
    },
    ArgOption {
        value: "pr-markdown",
        summary: "GitHub Pull Request Markdown summary",
    },
];

const BASELINE_ARGS: &[ArgOption] = &[
    ArgOption {
        value: "toggle",
        summary: "Show/hide baselined findings (Net-New mode)",
    },
    ArgOption {
        value: "write",
        summary: "Overwrite baseline.json (asks No/Yes)",
    },
    ArgOption {
        value: "load",
        summary: "Reload .shellmind-guard/baseline.json",
    },
    ArgOption {
        value: "status",
        summary: "Show loaded baseline count and active state",
    },
];

const LAYER_ARGS: &[ArgOption] = &[
    ArgOption {
        value: "all",
        summary: "All guard/vulnerability categories",
    },
    ArgOption {
        value: "auth",
        summary: "Authentication, ownership & CSRF checks",
    },
    ArgOption {
        value: "race",
        summary: "TOCTOU, tx locks & concurrency",
    },
    ArgOption {
        value: "inj",
        summary: "SQLi, command, path, SSRF & XSS injection",
    },
    ArgOption {
        value: "sec",
        summary: "Secrets & security configuration",
    },
    ArgOption {
        value: "deps",
        summary: "Dependency & OSV advisories",
    },
    ArgOption {
        value: "eng",
        summary: "Resource cleanup & memory bounds",
    },
    ArgOption {
        value: "mob",
        summary: "Mobile platform security policies",
    },
    ArgOption {
        value: "fe",
        summary: "Frontend contracts & input validation",
    },
];

/// Returns `true` when a slash command requires an argument (`<...>` in usage) so `Enter`
/// from the `/` menu prefills `"/cmd "` instead of immediately failing.
pub fn command_requires_arg(spec: &SlashCommandSpec) -> bool {
    spec.usage.contains('<')
}

/// Returns active finite-enum argument completion candidates for `/theme `, `/export `,
/// `/baseline `, and `/layer ` (P2_B10_003).
pub fn active_arg_completion(input: &str) -> Option<(&'static str, Vec<&'static ArgOption>)> {
    if !input.starts_with('/') {
        return None;
    }
    let (head, rest) = input.split_once(char::is_whitespace)?;
    // Only complete the first argument token (stop once a second space is typed)
    if rest.trim_start().contains(char::is_whitespace) {
        return None;
    }
    let head_low = head.to_ascii_lowercase();
    let (cmd, pool): (&'static str, &'static [ArgOption]) = match head_low.as_str() {
        "/theme" => ("/theme", THEME_ARGS),
        "/export" => ("/export", EXPORT_ARGS),
        "/baseline" | "/base" => ("/baseline", BASELINE_ARGS),
        "/layer" | "/cat" => ("/layer", LAYER_ARGS),
        _ => return None,
    };
    let q = rest.trim().to_ascii_lowercase();
    let matches: Vec<&'static ArgOption> = pool
        .iter()
        .filter(|o| q.is_empty() || o.value.starts_with(&q))
        .collect();
    Some((cmd, matches))
}

/// Filters indexed repository paths for inline `@path` autocomplete (borrowed, zero clones).
pub fn filter_repo_files<'a>(query: &str, files: &'a [String]) -> Vec<&'a str> {
    let q = query.trim().to_ascii_lowercase();
    let mut prefix: Vec<&'a str> = Vec::new();
    let mut contains: Vec<&'a str> = Vec::new();
    for f in files {
        let fl = f.to_ascii_lowercase();
        if q.is_empty() || fl.starts_with(&q) {
            prefix.push(f.as_str());
        } else if fl.contains(&q) {
            contains.push(f.as_str());
        }
    }
    prefix.extend(contains);
    prefix
}

/// Computes inline muted ghost suffix (`export ` after `/exp`).
pub fn ghost_hint_for_input(input: &str) -> Option<String> {
    let trimmed = input.trim_start();
    if !trimmed.starts_with('/') {
        return None;
    }
    let matches = filter_slash_commands(trimmed);
    let top = matches.first()?;
    if !trimmed.contains(' ') {
        let head_lower = trimmed.to_ascii_lowercase();
        if top.cmd.starts_with(&head_lower) && top.usage.len() > trimmed.len() {
            return Some(top.usage[trimmed.len()..].to_string());
        }
    }
    None
}

/// Tab-completes a partial slash command to its canonical verb.
pub fn complete_slash_input(input: &str) -> Option<String> {
    let matches = filter_slash_commands(input);
    let top = matches.first()?;
    let needs_arg = top.usage.contains('<') || top.usage.contains('[');
    Some(if needs_arg {
        format!("{} ", top.cmd)
    } else {
        top.cmd.to_string()
    })
}

/// Parses an executed command line (with or without leading `/`) from the `❯` prompt box.
pub fn parse_slash_command(raw: &str) -> Result<SlashAction, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Empty command.".to_string());
    }
    let normalized = trimmed.strip_prefix('/').unwrap_or(trimmed);
    let mut parts = normalized.splitn(2, char::is_whitespace);
    let verb = parts.next().unwrap_or("").to_ascii_lowercase();
    let rest = parts.next().unwrap_or("").trim();

    match verb.as_str() {
        "scan" | "rescan" => Ok(if rest.is_empty() && trimmed.starts_with("/rescan") {
            SlashAction::Rescan
        } else {
            SlashAction::Scan(rest.to_string())
        }),
        "findings" | "ui" | "f" | "1" => Ok(SlashAction::OpenTriage(WorkspaceTab::Findings)),
        "sandbox" | "proof" | "sb" | "2" => Ok(SlashAction::Workspace(WorkspaceTab::Sandbox)),
        "rules" | "ru" | "3" => {
            if rest.is_empty() && trimmed == "/rules" {
                Ok(SlashAction::Rules(String::new()))
            } else {
                Ok(SlashAction::Rules(rest.to_string()))
            }
        }
        "overview" | "health" | "o" | "4" => Ok(SlashAction::Workspace(WorkspaceTab::Overview)),
        "explain" | "ex" => Ok(SlashAction::Explain(rest.to_string())),
        "replay" | "prove" => {
            if rest.is_empty() {
                Ok(SlashAction::ReplaySelected)
            } else {
                Ok(SlashAction::Replay(rest.to_string()))
            }
        }
        "fix" | "patch" => {
            let mut r_parts = rest.splitn(2, char::is_whitespace);
            let sub = r_parts.next().unwrap_or("");
            if sub.eq_ignore_ascii_case("save") {
                let target = r_parts.next().unwrap_or("").trim();
                let out = if target.is_empty() {
                    "fix.diff".to_string()
                } else {
                    target.to_string()
                };
                Ok(SlashAction::PatchSave(out))
            } else {
                Ok(SlashAction::Fix(rest.to_string()))
            }
        }
        "apply-check" | "apply" => Ok(SlashAction::ApplyCheck),
        "watch" => Ok(SlashAction::ToggleWatch),
        "proxy" => Ok(SlashAction::ShowProxyHelp),
        "lab" => Ok(SlashAction::ShowLabConfirm),
        "doctor" => Ok(SlashAction::Doctor),
        "commands" => Ok(SlashAction::ShowCommands),
        "trust" | "onboard" => Ok(SlashAction::OpenTrust),
        "color-audit" | "colors" => Ok(SlashAction::ColorAudit),
        "theme" => Ok(SlashAction::SetTheme(rest.to_ascii_lowercase())),
        "filter" | "search" => {
            if rest.eq_ignore_ascii_case("clear") {
                Ok(SlashAction::FilterQuery(String::new()))
            } else {
                Ok(SlashAction::FilterQuery(rest.to_string()))
            }
        }
        "layer" | "cat" => Ok(SlashAction::CategoryLayer(rest.to_ascii_lowercase())),
        "proven" => Ok(SlashAction::FilterStatus("proven")),
        "critical" => Ok(SlashAction::FilterStatus("critical")),
        "confirmed" => Ok(SlashAction::FilterStatus("confirmed")),
        "all" => Ok(SlashAction::FilterStatus("all")),
        "baseline" | "base" => {
            let op = if rest.is_empty() { "status" } else { rest };
            Ok(SlashAction::BaselineOp(op.to_ascii_lowercase()))
        }
        "export" => {
            if rest.is_empty() {
                Err("Specify `/export sarif`, `/export html`, `/export openvex`, or `/export pr-markdown`.".to_string())
            } else {
                Ok(SlashAction::ExportFormat(rest.to_ascii_lowercase()))
            }
        }
        "copy" | "y" => Ok(SlashAction::CopySelected),
        "edit" | "e" => Ok(SlashAction::OpenEditor),
        "logs" | "log" => Ok(SlashAction::ShowLogs),
        "clear" => Ok(SlashAction::ClearSession),
        "help" | "?" => Ok(SlashAction::ToggleHelp),
        "quit" | "exit" | "q" => Ok(SlashAction::Quit),
        other => {
            // Bare finding or rule IDs (e.g. `SMG-RACE-001`, `RACE-001`) map directly to `/explain`
            if !trimmed.starts_with('/') && rest.is_empty() && looks_like_finding_id(trimmed) {
                Ok(SlashAction::Explain(trimmed.to_string()))
            } else {
                Err(format!(
                    "Unknown command `{}` - type `/` for commands or a finding ID.",
                    other
                ))
            }
        }
    }
}

/// Returns true for bare finding/rule IDs typed directly at `❯` (e.g. `SMG-RACE-001`, `RACE-001`).
pub fn looks_like_finding_id(token: &str) -> bool {
    let t = token.trim();
    if t.len() < 4 || t.contains(char::is_whitespace) {
        return false;
    }
    let upper = t.to_ascii_uppercase();
    upper.starts_with("SMG-")
        || (upper.contains('-')
            && upper
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            && upper.chars().any(|c| c.is_ascii_digit())
            && upper.chars().any(|c| c.is_ascii_alphabetic()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_slash_autocomplete_at_mention_and_parser() {
        let list = filter_slash_commands("/re");
        assert!(list.iter().any(|c| c.cmd == "/replay"));

        let ghost = ghost_hint_for_input("/fi");
        assert_eq!(ghost.as_deref(), Some("ndings"));

        assert_eq!(complete_slash_input("/exp"), Some("/explain ".to_string()));
        assert_eq!(
            parse_slash_command("/export sarif").unwrap(),
            SlashAction::ExportFormat("sarif".to_string())
        );
        assert_eq!(
            parse_slash_command("/baseline write").unwrap(),
            SlashAction::BaselineOp("write".to_string())
        );
        assert_eq!(
            parse_slash_command("explain RACE-001").unwrap(),
            SlashAction::Explain("RACE-001".to_string())
        );
        assert_eq!(
            parse_slash_command("SMG-RACE-001").unwrap(),
            SlashAction::Explain("SMG-RACE-001".to_string())
        );
        assert_eq!(
            parse_slash_command("/patch SMG-RACE-001").unwrap(),
            SlashAction::Fix("SMG-RACE-001".to_string())
        );
        assert_eq!(
            parse_slash_command("/patch save").unwrap(),
            SlashAction::PatchSave("fix.diff".to_string())
        );
        assert_eq!(
            parse_slash_command("/patch save custom.diff").unwrap(),
            SlashAction::PatchSave("custom.diff".to_string())
        );
        assert_eq!(extract_at_mention("scan @src/pay"), Some("src/pay"));
        assert_eq!(extract_at_mention("scan ."), None);
        let sample_files: Vec<String> =
            vec!["src/routes/refund.mjs".into(), "src/export.js".into()];
        let hits = filter_repo_files("refund", &sample_files);
        assert_eq!(hits, vec!["src/routes/refund.mjs"]);

        // Argument autocomplete for the 4 locked finite-enum commands (P2_B10_003)
        let (cmd, opts) = active_arg_completion("/theme ").unwrap();
        assert_eq!(cmd, "/theme");
        assert_eq!(opts.len(), 3);
        assert_eq!(
            active_arg_completion("/export sa").unwrap().1[0].value,
            "sarif"
        );
        assert_eq!(active_arg_completion("/baseline ").unwrap().1.len(), 4);
        assert_eq!(active_arg_completion("/layer ").unwrap().1.len(), 9);
        assert!(active_arg_completion("/export sarif extra").is_none());
        assert!(active_arg_completion("/scan ").is_none());
        assert!(command_requires_arg(
            SLASH_COMMANDS.iter().find(|s| s.cmd == "/export").unwrap()
        ));
        assert!(!command_requires_arg(
            SLASH_COMMANDS
                .iter()
                .find(|s| s.cmd == "/findings")
                .unwrap()
        ));

        // Short aliases must be recognized as exact aliases and never hijacked by substring matches
        assert!(is_exact_slash_or_alias("/e"));
        assert!(is_exact_slash_or_alias("/y"));
        assert!(is_exact_slash_or_alias("/o"));
        assert!(!is_exact_slash_or_alias("/x"));
        assert!(!has_prefix_slash_match("/x"));
        assert!(has_prefix_slash_match("/pa"));
        assert!(has_prefix_slash_match("/doc"));

        // Bare `/` exposes every canonical slash command (all 28) for scrollable navigation
        let all = filter_slash_commands("/");
        assert_eq!(all.len(), SLASH_COMMANDS.len());
        assert_eq!(all.first().map(|c| c.cmd), Some("/patch"));
        assert_eq!(all.last().map(|c| c.cmd), Some("/quit"));
        assert!(all.iter().any(|c| c.cmd == "/help"));
        assert!(all.iter().any(|c| c.cmd == "/commands"));

        // Sliding 7-row viewport math stays smooth across top, middle, bottom, and wrap-around
        assert_eq!(compute_menu_window(28, 0, 0, 7), (0, 7));
        assert_eq!(compute_menu_window(28, 6, 0, 7), (0, 7));
        assert_eq!(compute_menu_window(28, 7, 0, 7), (1, 8));
        assert_eq!(compute_menu_window(28, 27, 1, 7), (21, 28));
        assert_eq!(compute_menu_window(28, 0, 21, 7), (0, 7));
        assert_eq!(compute_menu_window(3, 2, 5, 7), (0, 3));
        assert_eq!(compute_menu_window(0, 0, 0, 7), (0, 0));
    }
}
