//! Claude-Code-style hybrid TUI views strictly obeying **CLI Color System v1.0**.
//!
//! Zero background fills anywhere — selection and active tabs use true reverse video (`ESC[7m`).
//! Borders use single hairlines (`─`/`│`) for workspace splits and rounded/ASCII boxes ONLY for
//! welcome cards, prompt boxes, and focused overlays (`accent` border).

use crate::palette::{
    AT_MENU_VISIBLE_ROWS, DetailTab, SLASH_MENU_VISIBLE_ROWS, UiScreen, VerifyMode, WorkspaceTab,
    active_arg_completion, compute_menu_window, extract_at_mention, filter_repo_files,
    filter_slash_commands, ghost_hint_for_input,
};
use crate::theme::TuiTheme;
use crate::{
    ConfirmModal, CopyViewport, ExplainBlockSnapshot, PickerModal, ScanBlockSnapshot, SessionBlock,
    SessionIcon, TextSelection, TuiState, clip_right_chars, virtualized_window,
};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Clear, List, ListItem, ListState, Paragraph, Wrap};
use smg_graph::{Confidence, GuardKind, LatticeFinding, RULE_CATALOG, find_rule_doc};
use smg_sandbox::VerificationStatus;

/// Top-level render dispatcher across the 3 hybrid screens (`Session`, `Triage`, `Trust`).
pub(crate) fn render_app(f: &mut Frame, state: &mut TuiState) {
    let area = f.area();
    if area.width == 0 || area.height == 0 {
        return;
    }
    match state.screen {
        UiScreen::Session => render_session_screen(f, area, state),
        UiScreen::Triage => render_triage_screen(f, area, state),
        UiScreen::Trust => {
            state.copy_viewport.clear_area();
            render_trust_screen(f, area, state);
        }
    }
}

/// Captures exact rendered cells inside `area` for mouse drag-to-copy and highlights active
/// selection using reverse video (`ESC[7m`) only — strictly zero background fills.
fn capture_and_highlight_selection(
    buf: &mut ratatui::buffer::Buffer,
    area: Rect,
    sel: Option<TextSelection>,
    viewport: &mut CopyViewport,
) {
    viewport.capture_from_buffer(buf, area);
    let Some(s) = sel else {
        return;
    };
    if !s.is_non_empty() || area.width == 0 || area.height == 0 {
        return;
    }
    let ((sc_u16, sr_u16), (ec_u16, er_u16)) = s.normalized();
    let max_c = area.width - 1;
    let max_r = area.height - 1;
    let sr = sr_u16.min(max_r);
    let er = er_u16.min(max_r);
    let sc = sc_u16.min(max_c);
    let ec = ec_u16.min(max_c);
    for r in sr..=er {
        let c_start = if r == sr { sc } else { 0 };
        let c_end = if r == er { ec } else { max_c };
        for c in c_start..=c_end {
            let cell = &mut buf[(area.x + c, area.y + r)];
            let st = cell
                .style()
                .add_modifier(ratatui::style::Modifier::REVERSED);
            cell.set_style(st);
        }
    }
}

#[inline]
fn clamp_cursor_in_frame(f: &mut Frame, x: u16, y: u16) {
    let area = f.area();
    if area.width == 0 || area.height == 0 {
        return;
    }
    let cx = x.clamp(area.x, area.x + area.width - 1);
    let cy = y.clamp(area.y, area.y + area.height - 1);
    f.set_cursor_position((cx, cy));
}

#[inline]
fn safe_inline(s: &str) -> std::borrow::Cow<'_, str> {
    smg_core::sanitize_terminal_inline(s)
}

fn hrule_line(width: u16, theme: TuiTheme) -> Line<'static> {
    let hr = theme.symbols().hr.repeat(width as usize);
    Line::from(Span::styled(hr, theme.muted()))
}

fn session_pad(width: u16) -> usize {
    if width >= 60 { 2 } else { 1 }
}

fn session_hrule_line(width: u16, theme: TuiTheme) -> Line<'static> {
    let pad = session_pad(width);
    let inner = (width as usize).saturating_sub(pad * 2).max(1);
    Line::from(vec![
        Span::raw(" ".repeat(pad)),
        Span::styled(theme.symbols().hr.repeat(inner), theme.muted()),
    ])
}

/// Parsed numbered inline diff suitable for clean, git-header-free Session & Triage views.
pub(crate) struct NumberedDiffSummary {
    pub display_file: String,
    pub added: usize,
    pub removed: usize,
    pub lines: Vec<Line<'static>>,
}

fn parse_hunk_starts(header: &str) -> Option<(usize, usize)> {
    let rest = header.strip_prefix("@@ -")?;
    let end = rest.find(" @@")?;
    let mut parts = rest[..end].split_whitespace();
    let old_part = parts.next()?;
    let new_part = parts.next()?.strip_prefix('+')?;
    let old_start = old_part.split(',').next()?.parse::<usize>().ok()?;
    let new_start = new_part.split(',').next()?.parse::<usize>().ok()?;
    Some((old_start.max(1), new_start.max(1)))
}

/// Formats a unified diff into clean, numbered inline lines (`      3    code`, `      4  - old`,
/// `      4  + new`) without raw `--- a/`, `+++ b/`, or `@@ ... @@` clutter.
/// Automatically adds 1 surrounding context line from `file_lines` when a hunk omits context,
/// and right-aligns line numbers dynamically so 4+ digit line numbers never shift columns.
pub(crate) fn format_numbered_diff_lines(
    raw_diff: &str,
    file_lines: &[String],
    fallback_file: &str,
    max_w: usize,
    theme: TuiTheme,
) -> NumberedDiffSummary {
    let sym = theme.symbols();
    let mut display_file = fallback_file.to_string();
    let mut added = 0usize;
    let mut removed = 0usize;

    // First pass: collect entries so we can compute exact dynamic line-number column width (`>= 3`).
    enum DiffRow<'a> {
        Ellipsis,
        Ctx(usize, &'a str),
        Del(usize, &'a str),
        Add(usize, &'a str),
    }

    let raw_lines: Vec<&str> = raw_diff.lines().collect();
    let mut rows: Vec<DiffRow<'_>> = Vec::new();
    let mut max_ln = 1usize;
    let mut i = 0usize;

    while i < raw_lines.len() {
        let line = raw_lines[i];
        if let Some(rest) = line.strip_prefix("+++ ") {
            let cleaned = rest
                .split('\t')
                .next()
                .unwrap_or(rest)
                .trim()
                .trim_matches('"');
            let stripped = cleaned.strip_prefix("b/").unwrap_or(cleaned);
            if !stripped.is_empty() && stripped != "/dev/null" {
                display_file = stripped.to_string();
            }
            i += 1;
            continue;
        }
        if line.starts_with("--- ") || line.starts_with("diff ") || line.starts_with("index ") {
            i += 1;
            continue;
        }
        if let Some((old_start, new_start)) = parse_hunk_starts(line) {
            i += 1;
            let mut hunk_body: Vec<&str> = Vec::new();
            while i < raw_lines.len() {
                let l = raw_lines[i];
                if l.starts_with("@@ ")
                    || l.starts_with("--- ")
                    || l.starts_with("+++ ")
                    || l.starts_with("diff ")
                {
                    break;
                }
                if !l.starts_with("\\ No newline") {
                    hunk_body.push(l);
                }
                i += 1;
            }

            if !rows.is_empty() {
                rows.push(DiffRow::Ellipsis);
            }

            let has_leading_ctx = hunk_body.first().is_some_and(|l| l.starts_with(' '));
            if !has_leading_ctx
                && old_start > 1
                && let Some(prev_src) = file_lines.get(old_start - 2)
            {
                let ln = old_start - 1;
                max_ln = max_ln.max(ln);
                rows.push(DiffRow::Ctx(ln, prev_src.as_str()));
            }

            let mut old_ln = old_start;
            let mut new_ln = new_start;
            for hl in &hunk_body {
                if let Some(code) = hl.strip_prefix('-') {
                    max_ln = max_ln.max(old_ln);
                    rows.push(DiffRow::Del(old_ln, code));
                    old_ln += 1;
                    removed += 1;
                } else if let Some(code) = hl.strip_prefix('+') {
                    max_ln = max_ln.max(new_ln);
                    rows.push(DiffRow::Add(new_ln, code));
                    new_ln += 1;
                    added += 1;
                } else if let Some(code) = hl.strip_prefix(' ') {
                    max_ln = max_ln.max(new_ln);
                    rows.push(DiffRow::Ctx(new_ln, code));
                    old_ln += 1;
                    new_ln += 1;
                }
            }

            let has_trailing_ctx = hunk_body.last().is_some_and(|l| l.starts_with(' '));
            if !has_trailing_ctx
                && old_ln >= 1
                && let Some(next_src) = file_lines.get(old_ln - 1)
            {
                max_ln = max_ln.max(new_ln);
                rows.push(DiffRow::Ctx(new_ln, next_src.as_str()));
            }
            continue;
        }
        i += 1;
    }

    let ln_w = max_ln.to_string().len().max(3);
    let code_w = max_w.saturating_sub(6 + ln_w + 4).clamp(16, 512);
    let mut out: Vec<Line<'static>> = Vec::with_capacity(rows.len());

    for row in rows {
        match row {
            DiffRow::Ellipsis => {
                out.push(Line::from(Span::styled(
                    format!("      {}", sym.ellipsis),
                    theme.muted(),
                )));
            }
            DiffRow::Ctx(ln, code) => {
                let redacted = smg_report::redact_secrets_in_text(code);
                let safe = safe_inline(&redacted);
                out.push(Line::from(vec![
                    Span::raw("      "),
                    Span::styled(format!("{:>width$}  ", ln, width = ln_w), theme.muted()),
                    Span::styled(
                        format!("  {}", clip_right_chars(&safe, code_w, sym.ellipsis)),
                        theme.text(),
                    ),
                ]));
            }
            DiffRow::Del(ln, code) => {
                let redacted = smg_report::redact_secrets_in_text(code);
                let safe = safe_inline(&redacted);
                out.push(Line::from(vec![
                    Span::raw("      "),
                    Span::styled(format!("{:>width$}  ", ln, width = ln_w), theme.muted()),
                    Span::styled(
                        format!("- {}", clip_right_chars(&safe, code_w, sym.ellipsis)),
                        theme.danger(),
                    ),
                ]));
            }
            DiffRow::Add(ln, code) => {
                let redacted = smg_report::redact_secrets_in_text(code);
                let safe = safe_inline(&redacted);
                out.push(Line::from(vec![
                    Span::raw("      "),
                    Span::styled(format!("{:>width$}  ", ln, width = ln_w), theme.muted()),
                    Span::styled(
                        format!("+ {}", clip_right_chars(&safe, code_w, sym.ellipsis)),
                        theme.success(),
                    ),
                ]));
            }
        }
    }

    NumberedDiffSummary {
        display_file,
        added,
        removed,
        lines: out,
    }
}

pub(crate) fn format_diff_change_summary(added: usize, removed: usize) -> String {
    let a_word = if added == 1 { "line" } else { "lines" };
    format!("Added {} {}, removed {}", added, a_word, removed)
}

fn finding_proof_glyph(
    f: &LatticeFinding,
    verified: Option<&VerificationStatus>,
    theme: TuiTheme,
) -> &'static str {
    let sym = theme.symbols();
    if matches!(verified, Some(VerificationStatus::Proven))
        || f.status == "PROVEN"
        || f.confidence == Confidence::Proven
    {
        sym.proven
    } else if f.confidence == Confidence::Confirmed {
        sym.confirmed
    } else {
        sym.heuristic
    }
}

fn finding_badge_span(
    f: &LatticeFinding,
    verified: Option<&VerificationStatus>,
    theme: TuiTheme,
) -> Span<'static> {
    let sym = theme.symbols();
    if matches!(verified, Some(VerificationStatus::Mitigated)) || f.status == "MITIGATED" {
        return Span::styled(format!("{} FIX ", sym.ok), theme.success());
    }
    let glyph = finding_proof_glyph(f, verified, theme);
    theme.severity_badge(&f.severity, glyph)
}

fn missing_guard_note(guard: GuardKind) -> &'static str {
    match guard {
        GuardKind::Auth => "no authentication guard here",
        GuardKind::TxLock => "no lock or transaction here",
        GuardKind::SqlSanitizer => "no parameterized query here",
        GuardKind::CmdSanitizer => "no argv array or allow-list here",
        GuardKind::PathSanitizer => "no path canonicalization check here",
        GuardKind::SsrfSanitizer => "no outbound host allow-list here",
        GuardKind::XssSanitizer => "no HTML escaping or sanitizer here",
        GuardKind::CsrfProtection => "no CSRF token or SameSite check here",
        GuardKind::OwnershipCheck => "no tenant/owner predicate here",
        GuardKind::SecretPolicy => "hardcoded credential exposed here",
        GuardKind::ConfigPolicy => "insecure configuration policy here",
        GuardKind::DependencyPolicy => "reachable vulnerable dependency here",
        GuardKind::FrontendContract => "frontend contract drift here",
        GuardKind::LockOrdering => "lock ordering / await hazard here",
        GuardKind::ResourceCleanup => "resource handle leaked on error path",
        GuardKind::MemoryBounds => "unchecked bounds / overflow here",
        GuardKind::MobilePolicy => "insecure mobile storage / IPC / TLS",
        GuardKind::InputValidation => "missing positive / schema bound here",
    }
}

/// Renders the signature vertical witness rail (`●` entry -> `│` -> `●` hop -> `┆` break -> `■` sink).
/// Strictly obeys CLI Color System v1.0 Rule 1: ONLY `┆` is colored `danger`; the reason stays `text`!
pub(crate) fn build_witness_rail_lines(
    f: &LatticeFinding,
    active_hop: Option<usize>,
    max_w: usize,
    theme: TuiTheme,
) -> Vec<Line<'static>> {
    let sym = theme.symbols();
    let mut lines = Vec::new();
    let total = f.witness_path.len();

    if total == 0 {
        lines.push(Line::from(vec![
            Span::styled(format!("  {} ", sym.sink), theme.danger()),
            Span::styled(
                clip_right_chars(&f.entry_route, max_w.saturating_sub(24), sym.ellipsis),
                theme.text(),
            ),
            Span::styled(format!("  {}:{}", f.file, f.line), theme.muted()),
        ]));
        return lines;
    }

    for (idx, hop) in f.witness_path.iter().enumerate() {
        let is_sink = idx + 1 == total;
        let is_sel = active_hop == Some(idx);

        // Insert missing-guard break rail right before the sink (the visual signature!)
        if is_sink && total > 1 {
            lines.push(Line::from(vec![
                Span::styled(format!("  {}   ", sym.rail_break), theme.danger()),
                Span::styled(missing_guard_note(f.missing_guard), theme.text()),
            ]));
            lines.push(Line::from(Span::styled(
                format!("  {}", sym.vr),
                theme.muted(),
            )));
        }

        let dot_style = if is_sink {
            theme.danger()
        } else {
            theme.accent()
        };
        let dot_sym = if is_sink { sym.sink } else { sym.node };
        let short_file = hop.file.rsplit('/').next().unwrap_or(&hop.file);
        let loc = if is_sink {
            format!("sink {} {}:{}", sym.dot, short_file, hop.line)
        } else {
            format!("{}:{}", short_file, hop.line)
        };
        let label_avail = max_w.saturating_sub(loc.chars().count() + 10).max(12);
        let label_txt = clip_right_chars(&hop.symbol, label_avail, sym.ellipsis);
        let ptr = if is_sel { sym.prompt } else { " " };

        let label_span = if is_sel {
            Span::styled(format!(" {} ", label_txt), theme.reverse_bold())
        } else {
            Span::styled(label_txt, theme.text())
        };
        lines.push(Line::from(vec![
            Span::styled(format!("{} ", ptr), theme.accent()),
            Span::styled(format!("{} ", dot_sym), dot_style),
            label_span,
            Span::styled(format!("  {}", loc), theme.muted()),
        ]));

        if !is_sink {
            let role_note = if idx == 0 { "entry" } else { "call hop" };
            lines.push(Line::from(vec![
                Span::styled(format!("  {}   ", sym.vr), theme.muted()),
                Span::styled(role_note, theme.muted()),
            ]));
        }
    }

    lines
}

// ============================================================================
// SCREEN A: INLINE CLAUDE-CODE SESSION (`UiScreen::Session`)
// ============================================================================

/// Exact word-wrap visual row counter matching `ratatui::widgets::Paragraph::wrap(Wrap { trim: false })`.
/// Prevents under-scrolling when long lines wrap early at whitespace boundaries.
pub(crate) fn wrapped_visual_rows(lines: &[Line<'_>], width: usize) -> usize {
    let max_w = width.max(1);
    lines
        .iter()
        .map(|line| word_wrapped_line_rows(line, max_w))
        .sum()
}

fn char_display_width(ch: char) -> usize {
    let mut buf = [0u8; 4];
    let s = ch.encode_utf8(&mut buf);
    Span::raw(&*s).width()
}

fn word_wrapped_line_rows(line: &Line<'_>, max_w: usize) -> usize {
    if max_w == 0 {
        return 1;
    }
    let full: String = line.spans.iter().map(|s| s.content.as_ref()).collect();
    if full.is_empty() {
        return 1;
    }

    let mut rows = 1usize;
    let mut line_w = 0usize;
    let mut ws_w = 0usize;
    let mut word_w = 0usize;
    let mut has_word = false;

    let flush_word =
        |rows: &mut usize, line_w: &mut usize, ws_w: &mut usize, word_w: &mut usize| {
            if *word_w == 0 && *ws_w == 0 {
                return;
            }
            if *line_w > 0 && *line_w + *ws_w + *word_w > max_w {
                *rows += 1;
                *line_w = 0;
                // Ratatui WordWrapper drops the breaking whitespace at the wrap point.
                *ws_w = 0;
            }
            let total = *ws_w + *word_w;
            if *line_w == 0 && total > max_w {
                // Word (or leading indent + word) wider than a full row breaks across rows.
                let extra_rows = (total - 1) / max_w;
                *rows += extra_rows;
                *line_w = total - extra_rows * max_w;
            } else {
                *line_w += total;
                if *line_w > max_w {
                    let extra_rows = (*line_w - 1) / max_w;
                    *rows += extra_rows;
                    *line_w -= extra_rows * max_w;
                }
            }
            *ws_w = 0;
            *word_w = 0;
        };

    for ch in full.chars() {
        let cw = char_display_width(ch);
        if ch.is_whitespace() {
            if has_word {
                flush_word(&mut rows, &mut line_w, &mut ws_w, &mut word_w);
                has_word = false;
            }
            ws_w += cw.max(1);
        } else {
            has_word = true;
            word_w += cw;
        }
    }
    if has_word {
        flush_word(&mut rows, &mut line_w, &mut ws_w, &mut word_w);
    } else if ws_w > 0 && line_w + ws_w > max_w {
        // Trailing whitespace with `trim: false` can advance onto another row.
        let total = line_w + ws_w;
        rows += (total - 1) / max_w;
    }

    rows
}

/// Computes a horizontally scrolled visible window of `input` around char cursor `cursor_char`
/// so long commands never clip off the right edge of the prompt.
fn visible_prompt_slice(
    input: &str,
    cursor_char: usize,
    avail_w: usize,
    ellipsis: &str,
) -> (String, usize, bool) {
    let chars: Vec<char> = input.chars().collect();
    let cur = cursor_char.min(chars.len());
    let widths: Vec<usize> = chars.iter().map(|&c| char_display_width(c)).collect();
    let total_w: usize = widths.iter().sum();

    if total_w <= avail_w {
        let cursor_col: usize = widths[..cur].iter().sum();
        return (input.to_string(), cursor_col, true);
    }

    let ell_w = Span::raw(ellipsis).width();
    let inner_w = avail_w.saturating_sub(ell_w).max(4);
    let cursor_total_w: usize = widths[..cur].iter().sum();

    // Choose start char index so cursor sits cleanly inside [0..=inner_w]
    let mut start = 0usize;
    if cursor_total_w > inner_w {
        let target_skip = cursor_total_w - inner_w;
        let mut skipped = 0usize;
        while start < cur && skipped < target_skip {
            skipped += widths[start];
            start += 1;
        }
    }
    let show_left_ell = start > 0;
    let budget = if show_left_ell {
        avail_w.saturating_sub(ell_w)
    } else {
        avail_w
    };

    let mut end = start;
    let mut used = 0usize;
    while end < chars.len() && used + widths[end] <= budget {
        used += widths[end];
        end += 1;
    }

    let mut out = String::new();
    let mut cursor_col = 0usize;
    if show_left_ell {
        out.push_str(ellipsis);
        cursor_col += ell_w;
    }
    for &c in &chars[start..end] {
        out.push(c);
    }
    cursor_col += widths[start..cur.min(end)].iter().sum::<usize>();
    let at_end = end == chars.len() && cur == chars.len();
    (out, cursor_col, at_end)
}

fn inset_horizontal(area: Rect, pad: u16) -> Rect {
    let p = pad.min(area.width / 4);
    Rect {
        x: area.x + p,
        y: area.y,
        width: area.width.saturating_sub(p * 2).max(1),
        height: area.height,
    }
}

fn render_session_screen(f: &mut Frame, area: Rect, state: &mut TuiState) {
    if area.width == 0 || area.height == 0 {
        return;
    }
    let theme = state.theme;
    let sym = theme.symbols();
    let pad_n = session_pad(area.width);
    let pad_str = " ".repeat(pad_n);

    // Compute dynamic bottom dock height cleanly (ZERO top telemetry bar!)
    let spin_h: u16 = if state.bg_running.is_some()
        && state.confirm_modal.is_none()
        && state.picker_modal.is_none()
    {
        2
    } else {
        0
    };

    let mut modal_h: u16 = if let Some(ref cm) = state.confirm_modal {
        (cm.lines.len() + cm.options.len() + 5).min(14) as u16
    } else if let Some(ref pm) = state.picker_modal {
        (pm.items.len().min(8) + 4).min(14) as u16
    } else if state.rev_search.is_some() {
        4
    } else {
        0
    };

    let show_prompt =
        state.confirm_modal.is_none() && state.picker_modal.is_none() && state.rev_search.is_none();
    let prompt_h: u16 = if show_prompt { 3 } else { 0 };

    let mut below_h: u16 = if !show_prompt || state.bg_running.is_some() {
        1
    } else if state.prompt_input.starts_with('/') && !state.prompt_input.contains(' ') {
        let total = filter_slash_commands(&state.prompt_input).len();
        let vis = total.min(SLASH_MENU_VISIBLE_ROWS);
        let footer = usize::from(total > SLASH_MENU_VISIBLE_ROWS);
        (vis.max(1) + footer) as u16
    } else if let Some((_, opts)) = active_arg_completion(&state.prompt_input) {
        let total = opts.len();
        let vis = total.min(SLASH_MENU_VISIBLE_ROWS);
        let footer = usize::from(total > SLASH_MENU_VISIBLE_ROWS);
        (vis.max(1) + footer) as u16
    } else if let Some(at_q) = extract_at_mention(&state.prompt_input) {
        let total = filter_repo_files(at_q, &state.repo_files).len();
        let vis = total.min(AT_MENU_VISIBLE_ROWS);
        let footer = usize::from(total > AT_MENU_VISIBLE_ROWS);
        (vis.max(1) + 1 + footer) as u16
    } else if state.show_shortcuts {
        3
    } else {
        1
    };

    // Prioritize keeping `prompt_h` visible on compact viewports (e.g. 40x12)
    let min_stream_h = if area.height >= 8 { 4 } else { 1 };
    let max_dock_h = area.height.saturating_sub(min_stream_h);
    if spin_h + modal_h + prompt_h + below_h > max_dock_h {
        let remain_after_prompt = max_dock_h.saturating_sub(prompt_h + spin_h);
        if modal_h > remain_after_prompt {
            modal_h = remain_after_prompt;
        }
        let remain_below = max_dock_h.saturating_sub(prompt_h + spin_h + modal_h);
        below_h = below_h.min(remain_below);
    }
    let dock_h = (spin_h + modal_h + prompt_h + below_h).min(max_dock_h);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(min_stream_h), Constraint::Length(dock_h)])
        .split(area);

    // 1. Calm, headerless scrollback session stream (~90% of viewport)
    state.last_stream_width = chunks[0].width as usize;
    let stream_lines = build_session_stream_lines(state, chunks[0].width);
    let total_lines =
        wrapped_visual_rows(&stream_lines, chunks[0].width as usize).min(u16::MAX as usize) as u16;
    let view_h = chunks[0].height;
    let max_scroll = total_lines.saturating_sub(view_h);
    state.last_max_scroll = max_scroll;
    if state.session_follow_bottom {
        state.session_scroll = max_scroll;
    } else {
        state.session_scroll = state.session_scroll.min(max_scroll);
    }
    f.render_widget(
        Paragraph::new(stream_lines)
            .wrap(Wrap { trim: false })
            .scroll((state.session_scroll, 0)),
        chunks[0],
    );
    if show_prompt {
        capture_and_highlight_selection(
            f.buffer_mut(),
            chunks[0],
            state.text_sel,
            &mut state.copy_viewport,
        );
    } else {
        state.copy_viewport.clear_area();
    }

    // 2. Bottom interactive dock
    let dock_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(spin_h),
            Constraint::Length(modal_h),
            Constraint::Length(prompt_h),
            Constraint::Length(below_h),
        ])
        .split(chunks[1]);

    if spin_h > 0
        && let Some(ref bg) = state.bg_running
    {
        let frame = if theme.inner.animate {
            sym.spinner[bg.tick % sym.spinner.len()]
        } else {
            sym.info
        };
        let elapsed = bg.started.elapsed().as_secs();
        let bar_w = 16usize;
        let filled = ((bg.pct.min(100) as usize) * bar_w + 50) / 100;
        let empty = bar_w.saturating_sub(filled);
        let mut s_lines = vec![Line::from(vec![
            Span::raw(pad_str.clone()),
            Span::styled(format!("{} ", frame), theme.accent()),
            Span::styled(format!("{}{}  ", bg.label, sym.ellipsis), theme.text()),
            Span::styled(sym.bar_full.repeat(filled), theme.accent()),
            Span::styled(sym.bar_empty.repeat(empty), theme.muted()),
            Span::styled(
                format!(
                    " {}% {} {}s {} esc to interrupt",
                    bg.pct.min(100),
                    sym.dot,
                    elapsed,
                    sym.dot
                ),
                theme.muted(),
            ),
        ])];
        if !bg.phases.is_empty() {
            let mut spans = vec![Span::raw(format!("{}  ", pad_str))];
            for (lbl, done) in &bg.phases {
                if *done {
                    spans.push(Span::styled(format!("{} ", sym.check_on), theme.success()));
                } else {
                    spans.push(Span::styled(format!("{} ", sym.check_off), theme.muted()));
                }
                spans.push(Span::styled(format!("{}   ", lbl), theme.muted()));
            }
            s_lines.push(Line::from(spans));
        }
        f.render_widget(Paragraph::new(s_lines), dock_chunks[0]);
    }

    if modal_h > 0 {
        // Align dock modals to exact stream/hairline horizontal margins (`pad_n`).
        let modal_area = inset_horizontal(dock_chunks[1], pad_n as u16);
        if let Some(ref cm) = state.confirm_modal {
            render_confirm_box(f, modal_area, cm, theme);
        } else if let Some(ref pm) = state.picker_modal {
            render_picker_box(f, modal_area, pm, theme);
        } else if let Some(ref rq) = state.rev_search {
            render_reverse_search_box(f, modal_area, rq, &state.prompt_history, theme);
        }
    }

    // Open dual-hairline prompt (Claude Code / Reference Slide 7 — ZERO boxed side borders!)
    if prompt_h > 0 {
        let prompt_prefix_w = pad_n + Span::raw(sym.prompt).width() + 1;
        let avail_input_w = (dock_chunks[2].width as usize)
            .saturating_sub(prompt_prefix_w + pad_n)
            .max(8);

        let mut input_spans = vec![
            Span::raw(pad_str.clone()),
            Span::styled(format!("{} ", sym.prompt), theme.accent()),
        ];
        let mut cursor_col = 0usize;

        if state.prompt_input.is_empty() && state.bg_running.is_none() {
            input_spans.push(Span::styled(
                clip_right_chars(
                    "type a command or a finding ID",
                    avail_input_w,
                    sym.ellipsis,
                ),
                theme.muted(),
            ));
        } else {
            let (vis_text, col, at_end) = visible_prompt_slice(
                &state.prompt_input,
                state.prompt_cursor,
                avail_input_w,
                sym.ellipsis,
            );
            cursor_col = col;
            let vis_w = Span::raw(&vis_text).width();
            input_spans.push(Span::styled(vis_text, theme.text()));
            if at_end && let Some(ghost) = ghost_hint_for_input(&state.prompt_input) {
                let rem = avail_input_w.saturating_sub(vis_w);
                if rem > 0 {
                    input_spans.push(Span::styled(
                        clip_right_chars(&ghost, rem, ""),
                        theme.muted(),
                    ));
                }
            }
        }
        let prompt_lines = vec![
            session_hrule_line(dock_chunks[2].width, theme),
            Line::from(input_spans),
            session_hrule_line(dock_chunks[2].width, theme),
        ];
        f.render_widget(Paragraph::new(prompt_lines), dock_chunks[2]);

        if state.bg_running.is_none() && dock_chunks[2].width > 6 && dock_chunks[2].height >= 3 {
            let cx = (dock_chunks[2].x + (prompt_prefix_w + cursor_col) as u16)
                .min(dock_chunks[2].x + dock_chunks[2].width.saturating_sub(1));
            let cy = dock_chunks[2].y + 1;
            clamp_cursor_in_frame(f, cx, cy);
        }
    }

    if below_h > 0 {
        render_session_below(f, dock_chunks[3], state, show_prompt);
    }
}

fn render_scan_block_lines(
    snap: &ScanBlockSnapshot,
    state: &TuiState,
    pad: &str,
    inner_w: usize,
    theme: TuiTheme,
    out: &mut Vec<Line<'static>>,
) {
    let sym = theme.symbols();
    let secs = snap.elapsed_ms as f64 / 1000.0;
    let domains = if snap.active_domains.is_empty() {
        "core".to_string()
    } else {
        snap.active_domains.join(&format!(" {} ", sym.dot))
    };

    let telemetry_lines = vec![
        Line::from(Span::styled(
            format!(
                "Read     {} files {} {:.2}s",
                snap.parsed_files, sym.dot, secs
            ),
            theme.muted(),
        )),
        Line::from(Span::styled(
            format!(
                "Graph    {} symbols {} {} edges {} {} routes",
                snap.symbol_count, sym.dot, snap.edge_count, sym.dot, snap.route_entries
            ),
            theme.muted(),
        )),
        Line::from(Span::styled(
            format!(
                "Domains  {} {} {} rules {} {} chains",
                domains,
                sym.dot,
                RULE_CATALOG.len(),
                sym.dot,
                snap.chains_count
            ),
            theme.muted(),
        )),
        Line::from(Span::styled(
            format!("Baseline {} entries loaded", snap.baseline_count),
            theme.muted(),
        )),
    ];

    let mut not_checked = Vec::new();
    if snap.degraded_files > 0 {
        not_checked.push(format!("{} unparsed file(s)", snap.degraded_files));
    }
    if snap.verified_empty {
        not_checked.push("runtime proof (--boot-cmd)".into());
    }

    let findings_snapshot: Vec<&LatticeFinding> = snap
        .findings
        .iter()
        .filter(|f| snap.show_all || f.confidence >= Confidence::Confirmed || f.status == "PROVEN")
        .collect();
    let hidden_hints = snap.findings.len().saturating_sub(findings_snapshot.len());
    let meta = format!("{} files {} {:.2}s", snap.parsed_files, sym.dot, secs);

    let (dot_style, preview_line, body): (_, Line<'static>, Vec<Line<'static>>) =
        if findings_snapshot.is_empty() {
            let prev = Line::from(vec![
                Span::styled(format!("{} PASS", sym.ok), theme.success()),
                Span::styled("  0 blocking findings", theme.text()),
            ]);
            let mut body = Vec::new();
            if !not_checked.is_empty() {
                body.push(Line::from(vec![
                    Span::raw("      "),
                    Span::styled(format!("{} ", sym.warn), theme.warning()),
                    Span::styled(
                        format!("Not checked: {}", not_checked.join(", ")),
                        theme.text(),
                    ),
                ]));
            }
            (theme.success(), prev, body)
        } else {
            let fix_items: Vec<&LatticeFinding> = findings_snapshot
                .iter()
                .copied()
                .filter(|f| matches!(f.severity.as_str(), "CRITICAL" | "HIGH"))
                .collect();
            let rev_items: Vec<&LatticeFinding> = findings_snapshot
                .iter()
                .copied()
                .filter(|f| !matches!(f.severity.as_str(), "CRITICAL" | "HIGH"))
                .collect();

            let mut verdict_spans = vec![
                Span::styled(format!("{} NOT READY", sym.err), theme.danger()),
                Span::styled(
                    format!(
                        "  {} blocking {} {} review",
                        fix_items.len(),
                        sym.dot,
                        rev_items.len()
                    ),
                    theme.text(),
                ),
            ];
            if !snap.chains.is_empty() {
                verdict_spans.push(Span::styled(
                    format!(" {} {} chain", sym.dot, snap.chains.len()),
                    theme.muted(),
                ));
            }
            if hidden_hints > 0 {
                verdict_spans.push(Span::styled(
                    format!(" {} {} hints hidden", sym.dot, hidden_hints),
                    theme.muted(),
                ));
            }

            let mut body = Vec::new();
            // Dynamic column width adapts cleanly from 60-col narrow panes up to 178-col wide terminals
            let badge_est = if theme.inner.unicode { 6 } else { 8 };
            let id_col = 14usize;
            let title_w = inner_w
                .saturating_sub(6 + badge_est + 4 + id_col)
                .clamp(16, 56);
            let meta_w = inner_w.saturating_sub(14).max(20);
            let limit_fix = if snap.show_all {
                fix_items.len().min(50)
            } else {
                10.min(fix_items.len())
            };

            for f in fix_items.iter().take(limit_fix) {
                let ver = state.verified_map.get(&f.id).map(|v| &v.status);
                let glyph = finding_proof_glyph(f, ver, theme);
                let redacted_title = smg_report::redact_secrets_in_text(&f.title);
                let safe_title = safe_inline(&redacted_title);
                let clipped = clip_right_chars(&safe_title, title_w, sym.ellipsis);
                let pad_title = title_w.saturating_sub(Span::raw(&clipped).width());
                body.push(Line::from(vec![
                    Span::raw("      "),
                    theme.severity_badge(&f.severity, glyph),
                    Span::styled(
                        format!("  {}{}  ", clipped, " ".repeat(pad_title)),
                        theme.text(),
                    ),
                    Span::styled(safe_inline(&f.id).into_owned(), theme.text_bold()),
                ]));
                let loc_route = format!(
                    "{}:{}   {}",
                    safe_inline(&f.file),
                    f.line,
                    safe_inline(&f.entry_route)
                );
                body.push(Line::from(Span::styled(
                    format!(
                        "              {}",
                        clip_right_chars(&loc_route, meta_w, sym.ellipsis)
                    ),
                    theme.muted(),
                )));
            }
            if fix_items.len() > limit_fix {
                body.push(Line::from(Span::styled(
                    format!(
                        "              + {} more {} /findings or /scan --all",
                        fix_items.len() - limit_fix,
                        sym.dot
                    ),
                    theme.muted(),
                )));
            }

            let limit_rev = if snap.show_all {
                rev_items.len().min(50)
            } else {
                10.min(rev_items.len())
            };
            for f in rev_items.iter().take(limit_rev) {
                let ver = state.verified_map.get(&f.id).map(|v| &v.status);
                let glyph = finding_proof_glyph(f, ver, theme);
                let redacted_title = smg_report::redact_secrets_in_text(&f.title);
                let safe_title = safe_inline(&redacted_title);
                let clipped = clip_right_chars(&safe_title, title_w, sym.ellipsis);
                let pad_title = title_w.saturating_sub(Span::raw(&clipped).width());
                body.push(Line::from(vec![
                    Span::raw("      "),
                    theme.severity_badge(&f.severity, glyph),
                    Span::styled(
                        format!("  {}{}  ", clipped, " ".repeat(pad_title)),
                        theme.text(),
                    ),
                    Span::styled(safe_inline(&f.id).into_owned(), theme.text_bold()),
                ]));
            }
            if rev_items.len() > limit_rev {
                body.push(Line::from(Span::styled(
                    format!(
                        "              + {} more {} /findings",
                        rev_items.len() - limit_rev,
                        sym.dot
                    ),
                    theme.muted(),
                )));
            }

            if let Some(ch) = snap.chains.first() {
                body.push(Line::from(vec![
                    Span::raw("      "),
                    Span::styled("Chain  ", theme.muted()),
                    Span::styled(format!("{} + {} ", ch.rule_a, ch.rule_b), theme.text_bold()),
                    Span::styled(ch.chain_id.clone(), theme.muted()),
                ]));
            }

            if !not_checked.is_empty() {
                body.push(Line::from(vec![
                    Span::raw("      "),
                    Span::styled(format!("{} ", sym.warn), theme.warning()),
                    Span::styled(
                        format!("Not checked: {}", not_checked.join(", ")),
                        theme.text(),
                    ),
                ]));
            }
            (theme.danger(), Line::from(verdict_spans), body)
        };

    // Header
    out.push(Line::from(vec![
        Span::raw(pad.to_string()),
        Span::styled(format!("{} ", sym.node), dot_style),
        Span::styled("Scan", theme.text_bold()),
        Span::styled(format!("({})", snap.scope), theme.muted()),
        Span::styled(format!(" {} {}", sym.dot, meta), theme.muted()),
    ]));
    // Preview
    let mut prev_spans = vec![Span::styled(
        format!("{}  {} ", pad, sym.tree_corner),
        theme.muted(),
    )];
    prev_spans.extend(preview_line.spans);
    out.push(Line::from(prev_spans));
    // Body
    for bl in body {
        let mut sp = vec![Span::raw(pad.to_string())];
        sp.extend(bl.spans);
        out.push(Line::from(sp));
    }
    // Collapsible telemetry
    let expanded = state.expanded_blocks.contains(&snap.id);
    if !expanded {
        out.push(Line::from(Span::styled(
            format!(
                "{}    {} +{} lines (ctrl+o to expand)",
                pad,
                sym.ellipsis,
                telemetry_lines.len()
            ),
            theme.muted(),
        )));
    } else {
        out.push(Line::from(Span::styled(
            format!("{}    {} Scan telemetry (ctrl+o to collapse)", pad, sym.dot),
            theme.muted(),
        )));
        for cl in telemetry_lines {
            let mut sp = vec![Span::raw(format!("{}      ", pad))];
            sp.extend(cl.spans);
            out.push(Line::from(sp));
        }
    }
}

fn render_explain_block_lines(
    snap: &ExplainBlockSnapshot,
    pad: &str,
    inner_w: usize,
    theme: TuiTheme,
    out: &mut Vec<Line<'static>>,
) {
    let f = &snap.finding;
    let ver = snap.verified.as_ref();
    let snippet_file = snap.snippet_file.as_str();
    let snippet_line = snap.snippet_line;
    let snippet_lines = &snap.snippet_lines;
    let sym = theme.symbols();
    let proof_word = if matches!(ver.map(|v| &v.status), Some(VerificationStatus::Proven))
        || f.status == "PROVEN"
    {
        "proven"
    } else {
        f.confidence.as_str()
    };
    let glyph = finding_proof_glyph(f, ver.map(|v| &v.status), theme);
    let meta_txt = if f.id == f.rule_id {
        proof_word.to_string()
    } else {
        format!("{} {} {}", f.rule_id, sym.dot, proof_word)
    };

    out.push(Line::from(vec![
        Span::raw(pad.to_string()),
        Span::styled(format!("{} ", sym.node), theme.accent()),
        Span::styled("Explain", theme.text_bold()),
        Span::styled(format!("({})", f.id), theme.muted()),
        Span::styled(format!(" {} {}", sym.dot, meta_txt), theme.muted()),
    ]));
    out.push(Line::from(vec![
        Span::styled(format!("{}  {} ", pad, sym.tree_corner), theme.muted()),
        theme.severity_badge(&f.severity, glyph),
        Span::styled(
            format!("  {}", smg_report::redact_secrets_in_text(&f.title)),
            theme.text(),
        ),
    ]));

    let push_body = |out: &mut Vec<Line<'static>>, mut spans: Vec<Span<'static>>| {
        spans.insert(0, Span::raw(pad.to_string()));
        out.push(Line::from(spans));
    };

    out.push(Line::from(""));
    push_body(out, vec![Span::styled("  PATH", theme.text_bold())]);
    let rail_w = inner_w.saturating_sub(4).max(28);
    for rl in build_witness_rail_lines(f, None, rail_w, theme) {
        let mut sp = vec![Span::raw("  ")];
        sp.extend(rl.spans);
        push_body(out, sp);
    }

    if !snippet_lines.is_empty() {
        out.push(Line::from(""));
        push_body(
            out,
            vec![
                Span::styled("  CODE  ", theme.text_bold()),
                Span::styled(format!("{}:{}", snippet_file, snippet_line), theme.muted()),
            ],
        );
        let code_w = inner_w.saturating_sub(12).max(20);
        for (ln, raw) in snippet_lines {
            let safe = smg_report::redact_secrets_in_text(raw);
            let clipped = clip_right_chars(&safe, code_w, sym.ellipsis);
            if *ln == snippet_line {
                push_body(
                    out,
                    vec![
                        Span::styled("   > ", theme.danger_bold()),
                        Span::styled(format!("{:>3}  ", ln), theme.muted()),
                        Span::styled(clipped, theme.text_bold()),
                    ],
                );
            } else {
                push_body(
                    out,
                    vec![
                        Span::raw("     "),
                        Span::styled(format!("{:>3}  ", ln), theme.muted()),
                        Span::styled(clipped, theme.text()),
                    ],
                );
            }
        }
    }

    out.push(Line::from(""));
    push_body(
        out,
        vec![
            Span::styled("  PROOF  ", theme.text_bold()),
            Span::styled(
                format!("isolated sandbox {} network off", sym.dot),
                theme.muted(),
            ),
        ],
    );
    if let Some(v) = ver {
        push_body(
            out,
            vec![Span::styled(format!("    {}", v.evidence), theme.text())],
        );
    } else {
        push_body(
            out,
            vec![Span::styled(
                format!(
                    "    Static path confirmed {} run /replay to prove at runtime",
                    sym.dot
                ),
                theme.text(),
            )],
        );
    }

    out.push(Line::from(""));
    let fix_txt = if !f.remediation.is_empty() {
        f.remediation.clone()
    } else {
        find_rule_doc(&f.rule_id)
            .map(|d| d.remediation.to_string())
            .unwrap_or_else(|| "Apply required security guard.".to_string())
    };
    push_body(
        out,
        vec![
            Span::styled("  FIX    ", theme.text_bold()),
            Span::styled(fix_txt, theme.text()),
        ],
    );
    if let Some(doc) = find_rule_doc(&f.rule_id)
        && let Some(first_fix) = doc.fixed_example.lines().next()
    {
        push_body(
            out,
            vec![
                Span::raw("         "),
                Span::styled(format!("+ {}", first_fix.trim()), theme.success()),
            ],
        );
    }

    out.push(Line::from(""));
    push_body(
        out,
        vec![
            Span::raw("  "),
            Span::styled(format!("{} ", sym.info), theme.accent()),
            Span::styled("docs: ", theme.text()),
            Span::styled(
                format!("https://shellmind.dev/rules/{}", f.rule_id),
                theme.accent_underline(),
            ),
        ],
    );
}

/// Calm, fixed-footprint (`10 cols x 4 rows` = `20x8` half-block sub-pixel grid) living
/// animation for the Guard Sentinel emblem:
/// - Smooth `1/2`-cell vertical breathing (`Frame A` grounded <-> `Frame B` +0.5 row inhale)
///   strictly inside the same `10x4` bounding box — zero jumping or text shift.
/// - Symmetric half-block sub-pixel eye gazes preserving exact 6-subpixel spacing.
/// - 3-stage eyelid blink (`▀  ▀` -> `▄  ▄` -> `▁  ▁` -> `▄  ▄`) and subtle crown sheen.
/// - 100% ASCII-pure under `LC_ALL=C`, 100% static when `!animate`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SentinelFrame {
    pub row0: &'static str,
    pub row1_left: &'static str,
    pub visor: &'static str,
    pub row1_right: &'static str,
    pub row2: &'static str,
    pub row3: &'static str,
    pub crown_glint: bool,
    pub visor_is_scan: bool,
}

pub(crate) fn sentinel_emblem_frame(
    unicode: bool,
    animate: bool,
    bg_tick: Option<usize>,
    watch_active: bool,
    sentinel_tick: u64,
) -> SentinelFrame {
    // Frame A (grounded — exact approved Guard Sentinel #02 geometry)
    let frame_a = |visor: &'static str, crown_glint: bool, visor_is_scan: bool| -> SentinelFrame {
        if unicode {
            SentinelFrame {
                row0: " ▗▄████▄▖ ",
                row1_left: "▟█▌",
                visor,
                row1_right: "▐█▙",
                row2: " ▜▙▄▄▄▄▟▛ ",
                row3: "  ▝▀▄▄▀▘  ",
                crown_glint,
                visor_is_scan,
            }
        } else {
            SentinelFrame {
                row0: "  .----.  ",
                row1_left: "/[ ",
                visor,
                row1_right: " ]\\",
                row2: " '\\____/' ",
                row3: "   \\__/   ",
                crown_glint,
                visor_is_scan,
            }
        }
    };

    // Frame B (+1/2 sub-pixel smooth hover inhale inside the exact same 10x4 box)
    let frame_b = |visor: &'static str, crown_glint: bool, visor_is_scan: bool| -> SentinelFrame {
        if unicode {
            SentinelFrame {
                row0: " ▗██████▖ ",
                row1_left: "▟█▌",
                visor,
                row1_right: "▐█▙",
                row2: " ▜██████▛ ",
                row3: "  ▝▀▀▀▀▘  ",
                crown_glint,
                visor_is_scan,
            }
        } else {
            SentinelFrame {
                row0: "  ,----,  ",
                row1_left: "/[ ",
                visor,
                row1_right: " ]\\",
                row2: " '\\====/' ",
                row3: "   '--'   ",
                crown_glint,
                visor_is_scan,
            }
        }
    };

    let rest_a = if unicode { "▄  ▄" } else { "o  o" };
    if !animate {
        return frame_a(rest_a, false, false);
    }

    // Active scan / replay / patch: 6-frame ping-pong visor sweep + calm breath every 6 ticks
    if let Some(t) = bg_tick {
        const UNI_SCAN: [&str; 6] = ["█▁  ", "▁█▁ ", " ▁█▁", "  ▁█", " ▁█▁", "▁█▁ "];
        const ASC_SCAN: [&str; 6] = ["=   ", " =  ", "  = ", "   =", "  = ", " =  "];
        let visor = if unicode {
            UNI_SCAN[t % 6]
        } else {
            ASC_SCAN[t % 6]
        };
        let glint = t.is_multiple_of(6);
        return if (t / 6).is_multiple_of(2) {
            frame_a(visor, glint, true)
        } else {
            frame_b(visor, glint, true)
        };
    }

    let rest_b = if unicode { "▀  ▀" } else { "O  O" };
    let blink_a = if unicode { "▁  ▁" } else { "-  -" };
    let right_b = if unicode { "▝  ▝" } else { "O  O" };
    let left_b = if unicode { "▘  ▘" } else { "O  O" };

    // Live `/watch` patrol mode: 16-tick steady breath + symmetric left/right patrol + blink
    if watch_active {
        let phase = sentinel_tick % 16;
        return match phase {
            0..=2 => frame_a(rest_a, false, false),
            3..=4 => frame_b(rest_b, false, false),
            5..=7 => frame_b(right_b, phase == 6, false),
            8..=10 => frame_a(rest_a, false, false),
            11..=13 => frame_b(left_b, phase == 12, false),
            14 => frame_a(blink_a, false, false),
            _ => frame_a(rest_a, true, false),
        };
    }

    // Idle mode: 32-tick (3.84s @ 120ms) silky sub-pixel breathing cycle (first lift at 0.6s)
    let phase = sentinel_tick % 32;
    match phase {
        0..=4 => frame_a(rest_a, false, false),
        5..=7 => frame_b(rest_b, false, false),
        8..=10 => frame_b(right_b, phase == 9, false),
        11..=12 => frame_b(rest_b, false, false),
        13..=16 => frame_a(rest_a, false, false),
        17 => frame_a(blink_a, false, false),
        18..=20 => frame_a(rest_a, false, false),
        21..=23 => frame_b(rest_b, false, false),
        24..=26 => frame_b(left_b, phase == 25, false),
        27..=28 => frame_b(rest_b, false, false),
        29..=30 => frame_a(rest_a, false, false),
        _ => frame_a(blink_a, false, false),
    }
}

fn build_session_stream_lines(state: &TuiState, area_width: u16) -> Vec<Line<'static>> {
    let theme = state.theme;
    let sym = theme.symbols();
    let pad_n = session_pad(area_width);
    let pad = " ".repeat(pad_n);
    let inner_w = (area_width as usize).saturating_sub(pad_n * 2);
    let mut out: Vec<Line<'static>> = vec![Line::from("")];

    // 1. Guard Sentinel (#02) Open Minimal Welcome Header (4 rows, 20x8 sub-pixel exact symmetry;
    //    scrolls cleanly off top as commands run; live reactive visor eyes: success when 0 blocking,
    //    danger when blocking findings exist; live verify_mode sync; pure ASCII under LC_ALL=C).
    let cwd_display = state
        .project_root
        .file_name()
        .and_then(|s| s.to_str())
        .map(|name| name.to_string())
        .unwrap_or_else(|| state.project_root.display().to_string());
    let info_max = inner_w.saturating_sub(13).max(14);
    let cwd_short = clip_right_chars(
        &cwd_display,
        info_max.saturating_sub(24).max(10),
        sym.ellipsis,
    );
    let eyes_style = if state.blocking_count() == 0 {
        theme.success()
    } else {
        theme.danger()
    };

    let info_row_1 = clip_right_chars(
        &format!(
            "{} {} {} rules {} 32 layers",
            cwd_short,
            sym.dot,
            RULE_CATALOG.len(),
            sym.dot
        ),
        info_max,
        sym.ellipsis,
    );
    let (info_row_2_txt, info_row_2_warn) = match state.verify_mode {
        VerifyMode::LabTraffic => (
            clip_right_chars(
                &format!("{} lab {} sends traffic", sym.warn, sym.dot),
                info_max,
                sym.ellipsis,
            ),
            true,
        ),
        VerifyMode::SandboxBwrap => {
            if state.sandbox_isolated {
                (
                    clip_right_chars(
                        &format!(
                            "sandbox {} {} network off",
                            state.sandbox_backend_label, sym.dot
                        ),
                        info_max,
                        sym.ellipsis,
                    ),
                    false,
                )
            } else {
                (
                    clip_right_chars(
                        &format!(
                            "{} {} unavailable {} network off",
                            sym.warn, state.sandbox_backend_label, sym.dot
                        ),
                        info_max,
                        sym.ellipsis,
                    ),
                    true,
                )
            }
        }
        VerifyMode::StaticOnly => (
            clip_right_chars(
                &format!("static only {} network off", sym.dot),
                info_max,
                sym.ellipsis,
            ),
            false,
        ),
    };
    let info_row_2_style = if info_row_2_warn {
        theme.warning()
    } else {
        theme.muted()
    };
    let info_row_3 = clip_right_chars(
        &format!("/findings triage {} /patch <id> {} /help", sym.dot, sym.dot),
        info_max,
        sym.ellipsis,
    );

    let sf = sentinel_emblem_frame(
        theme.inner.unicode,
        theme.inner.animate,
        state.bg_running.as_ref().map(|b| b.tick),
        state.watch_active,
        state.sentinel_tick,
    );
    let crown_style = if sf.crown_glint {
        theme.accent_bold()
    } else {
        theme.accent()
    };
    let visor_style = if sf.visor_is_scan {
        theme.accent()
    } else {
        eyes_style
    };

    out.push(Line::from(vec![
        Span::raw(pad.clone()),
        Span::styled(sf.row0, crown_style),
        Span::raw("   "),
        Span::styled("ShellMind Guard", theme.text_bold()),
        Span::styled(format!(" v{}", env!("CARGO_PKG_VERSION")), theme.muted()),
    ]));
    out.push(Line::from(vec![
        Span::raw(pad.clone()),
        Span::styled(sf.row1_left, theme.accent()),
        Span::styled(sf.visor, visor_style),
        Span::styled(sf.row1_right, theme.accent()),
        Span::raw("   "),
        Span::styled(info_row_1, theme.muted()),
    ]));
    out.push(Line::from(vec![
        Span::raw(pad.clone()),
        Span::styled(sf.row2, theme.accent()),
        Span::raw("   "),
        Span::styled(info_row_2_txt, info_row_2_style),
    ]));
    out.push(Line::from(vec![
        Span::raw(pad.clone()),
        Span::styled(sf.row3, theme.accent()),
        Span::raw("   "),
        Span::styled(info_row_3, theme.muted()),
    ]));
    out.push(Line::from(""));

    // 2. Session blocks — all styled dynamically from `state.theme` & `inner_w` (live re-theme + live resize!)
    for (idx, blk) in state.session_blocks.iter().enumerate() {
        if idx > 0 {
            out.push(Line::from(""));
        }
        match blk {
            SessionBlock::UserPrompt(raw) => {
                out.push(Line::from(vec![
                    Span::raw(pad.clone()),
                    Span::styled(format!("{} ", sym.prompt), theme.accent()),
                    Span::styled(raw.clone(), theme.text()),
                ]));
            }
            SessionBlock::Note(note_line) => {
                let mut spans = vec![
                    Span::raw(pad.clone()),
                    Span::styled(format!("{} ", sym.info), theme.accent()),
                ];
                spans.extend(note_line.to_spans(theme));
                out.push(Line::from(spans));
            }
            SessionBlock::Scan(snap) => {
                render_scan_block_lines(snap, state, &pad, inner_w, theme, &mut out);
            }
            SessionBlock::Explain(snap) => {
                render_explain_block_lines(snap, &pad, inner_w, theme, &mut out);
            }
            SessionBlock::PatchDiff {
                fallback_file,
                file_lines,
                raw_diff,
                ..
            } => {
                let parsed = format_numbered_diff_lines(
                    raw_diff,
                    file_lines,
                    fallback_file,
                    inner_w.max(32),
                    theme,
                );
                let change_summary = format_diff_change_summary(parsed.added, parsed.removed);
                out.push(Line::from(vec![
                    Span::raw(pad.clone()),
                    Span::styled(format!("{} ", sym.node), theme.success()),
                    Span::styled("Patch", theme.text_bold()),
                    Span::styled(format!("({})", parsed.display_file), theme.muted()),
                    Span::styled(format!(" {} on a copy", sym.dot), theme.muted()),
                ]));
                out.push(Line::from(vec![
                    Span::styled(format!("{}  {} ", pad, sym.tree_corner), theme.muted()),
                    Span::styled(change_summary, theme.text()),
                ]));
                for bl in parsed.lines {
                    let mut spans = vec![Span::raw(pad.clone())];
                    spans.extend(bl.spans);
                    out.push(Line::from(spans));
                }
            }
            SessionBlock::Tool {
                id,
                icon,
                name,
                arg,
                meta,
                preview,
                body,
                collapsible_label,
                collapsible_lines,
            } => {
                let dot_style = match icon {
                    SessionIcon::Ok => theme.success(),
                    SessionIcon::Err => theme.danger(),
                    SessionIcon::Warn => theme.warning(),
                    SessionIcon::Info => theme.accent(),
                };
                let mut hdr = vec![
                    Span::raw(pad.clone()),
                    Span::styled(format!("{} ", sym.node), dot_style),
                    Span::styled(name.clone(), theme.text_bold()),
                ];
                if !arg.is_empty() {
                    hdr.push(Span::styled(format!("({})", arg), theme.muted()));
                }
                if !meta.is_empty() {
                    hdr.push(Span::styled(
                        format!(" {} {}", sym.dot, meta),
                        theme.muted(),
                    ));
                }
                out.push(Line::from(hdr));

                for (p_idx, pline) in preview.iter().enumerate() {
                    let prefix = if p_idx == 0 {
                        format!("{}  {} ", pad, sym.tree_corner)
                    } else {
                        format!("{}    ", pad)
                    };
                    let mut spans = vec![Span::styled(prefix, theme.muted())];
                    spans.extend(pline.to_spans(theme));
                    out.push(Line::from(spans));
                }

                for bl in body {
                    let mut spans = vec![Span::raw(pad.clone())];
                    spans.extend(bl.to_spans(theme));
                    out.push(Line::from(spans));
                }

                if !collapsible_lines.is_empty() {
                    let expanded = state.expanded_blocks.contains(id);
                    if !expanded {
                        out.push(Line::from(Span::styled(
                            format!(
                                "{}    {} +{} lines (ctrl+o to expand)",
                                pad,
                                sym.ellipsis,
                                collapsible_lines.len()
                            ),
                            theme.muted(),
                        )));
                    } else {
                        out.push(Line::from(Span::styled(
                            format!(
                                "{}    {} {} (ctrl+o to collapse)",
                                pad, sym.dot, collapsible_label
                            ),
                            theme.muted(),
                        )));
                        for cl in collapsible_lines {
                            let mut spans = vec![Span::raw(format!("{}      ", pad))];
                            spans.extend(cl.to_spans(theme));
                            out.push(Line::from(spans));
                        }
                    }
                }
            }
        }
    }

    if !state.session_blocks.is_empty() {
        out.push(Line::from(""));
    }

    out
}

fn render_confirm_box(f: &mut Frame, area: Rect, cm: &ConfirmModal, theme: TuiTheme) {
    let sym = theme.symbols();
    let mut lines = Vec::new();
    let mut title_spans = Vec::new();
    if let Some(ref danger_verb) = cm.danger_verb {
        title_spans.push(Span::styled(
            format!("{} ", danger_verb),
            theme.danger_bold(),
        ));
    } else if cm.warn_prefix {
        title_spans.push(Span::styled(format!("{} ", sym.warn), theme.warning()));
    }
    title_spans.push(Span::styled(cm.title.clone(), theme.text_bold()));
    lines.push(Line::from(title_spans));
    for l in &cm.lines {
        lines.push(Line::from(Span::styled(l.clone(), theme.muted())));
    }
    lines.push(Line::from(""));
    for (i, opt) in cm.options.iter().enumerate() {
        let sel = i == cm.selected;
        let label = format!("{}. {}", i + 1, opt);
        lines.push(Line::from(vec![
            Span::styled(
                if sel {
                    format!("{} ", sym.prompt)
                } else {
                    "  ".to_string()
                },
                theme.accent(),
            ),
            if sel {
                Span::styled(format!(" {} ", label), theme.reverse_bold())
            } else {
                Span::styled(label, theme.text())
            },
        ]));
    }
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(theme.box_block("Confirm", true)),
        area,
    );
}

fn render_picker_box(f: &mut Frame, area: Rect, pm: &PickerModal, theme: TuiTheme) {
    let sym = theme.symbols();
    let total = pm.items.len();
    let visible = area.height.saturating_sub(4).clamp(1, 8) as usize;
    let sel = if total == 0 {
        0
    } else {
        pm.selected.min(total - 1)
    };
    let (win_start, win_end) = virtualized_window(total, sel, visible);
    let title_str = if total > visible {
        format!("{} ({}/{})", pm.title, sel + 1, total)
    } else {
        pm.title.clone()
    };
    let mut lines = vec![
        Line::from(Span::styled(title_str, theme.text_bold())),
        Line::from(Span::styled(
            format!(
                "{} move {} Enter select {} Esc cancel",
                sym.arrow_ud, sym.dot, sym.dot
            ),
            theme.muted(),
        )),
    ];
    for (offset, it) in pm.items[win_start..win_end].iter().enumerate() {
        let i = win_start + offset;
        let is_sel = i == sel;
        let mut spans = vec![Span::styled(
            if is_sel {
                format!("{} ", sym.prompt)
            } else {
                "  ".to_string()
            },
            theme.accent(),
        )];
        if !it.prefix.is_empty() {
            spans.push(Span::styled(
                format!("{:<5} ", it.prefix),
                theme.style_for(it.prefix_role),
            ));
        }
        spans.push(if is_sel {
            Span::styled(format!(" {} ", it.label), theme.reverse_bold())
        } else {
            Span::styled(it.label.clone(), theme.text())
        });
        if !it.meta.is_empty() {
            spans.push(Span::styled(format!("  {}", it.meta), theme.muted()));
        }
        lines.push(Line::from(spans));
    }
    f.render_widget(Paragraph::new(lines).block(theme.box_block("", true)), area);
}

fn render_reverse_search_box(
    f: &mut Frame,
    area: Rect,
    query: &str,
    history: &[String],
    theme: TuiTheme,
) {
    let sym = theme.symbols();
    let ql = query.to_ascii_lowercase();
    let matched = history
        .iter()
        .find(|h| h.to_ascii_lowercase().contains(&ql))
        .map(String::as_str)
        .unwrap_or("(no match)");
    let lines = vec![
        Line::from(vec![
            Span::styled("(reverse-i-search) ", theme.accent()),
            Span::styled(format!("`{}`: ", query), theme.text()),
            Span::styled(matched, theme.text_bold()),
        ]),
        Line::from(Span::styled(
            format!(
                "Type to filter history {} Enter insert {} Esc cancel",
                sym.dot, sym.dot
            ),
            theme.muted(),
        )),
    ];
    f.render_widget(
        Paragraph::new(lines).block(theme.box_block("History", true)),
        area,
    );
    if area.width > 24 && area.height >= 3 {
        let prefix_w = Span::raw("(reverse-i-search) `").width();
        let query_w = Span::raw(query).width();
        let cx =
            (area.x + 1 + (prefix_w + query_w) as u16).min(area.x + area.width.saturating_sub(2));
        clamp_cursor_in_frame(f, cx, area.y + 1);
    }
}

fn render_session_below(f: &mut Frame, area: Rect, state: &mut TuiState, show_prompt: bool) {
    let theme = state.theme;
    let sym = theme.symbols();
    let pad_n = session_pad(area.width);
    let pad_str = " ".repeat(pad_n);
    state.menu_area = Rect::default();

    if !show_prompt {
        f.render_widget(
            Paragraph::new(Line::from(Span::styled(
                format!("{}  Enter confirm {} Esc cancel", pad_str, sym.dot),
                theme.muted(),
            ))),
            area,
        );
        return;
    }

    if state.bg_running.is_none()
        && state.prompt_input.starts_with('/')
        && !state.prompt_input.contains(' ')
    {
        let matches = filter_slash_commands(&state.prompt_input);
        let total = matches.len();
        let lines: Vec<Line> = if matches.is_empty() {
            state.menu_scroll = 0;
            vec![Line::from(vec![
                Span::raw(pad_str.clone()),
                Span::styled(format!("{} ", sym.err), theme.danger()),
                Span::styled(
                    format!("No command matches {}", state.prompt_input),
                    theme.text(),
                ),
            ])]
        } else {
            let sel = state.menu_selected.min(total - 1);
            let show_footer = total > SLASH_MENU_VISIBLE_ROWS && area.height > 1;
            let avail_vis = (area.height as usize)
                .saturating_sub(usize::from(show_footer))
                .clamp(1, SLASH_MENU_VISIBLE_ROWS);
            let (win_start, win_end) =
                compute_menu_window(total, sel, state.menu_scroll, avail_vis);
            state.menu_scroll = win_start;
            state.menu_area = Rect {
                x: area.x,
                y: area.y,
                width: area.width,
                height: (win_end - win_start) as u16,
            };
            let summary_max = (area.width as usize).saturating_sub(pad_n + 20);
            let mut out: Vec<Line> = matches[win_start..win_end]
                .iter()
                .enumerate()
                .map(|(offset, spec)| {
                    let abs_idx = win_start + offset;
                    let is_sel = abs_idx == sel;
                    Line::from(vec![
                        Span::raw(pad_str.clone()),
                        Span::styled(
                            if is_sel {
                                format!("{} ", sym.prompt)
                            } else {
                                "  ".to_string()
                            },
                            theme.accent(),
                        ),
                        if is_sel {
                            Span::styled(format!(" {:<15} ", spec.cmd), theme.reverse_bold())
                        } else {
                            Span::styled(format!(" {:<15} ", spec.cmd), theme.text_bold())
                        },
                        Span::styled(
                            format!(
                                " {}",
                                clip_right_chars(spec.summary, summary_max, sym.ellipsis)
                            ),
                            theme.muted(),
                        ),
                    ])
                })
                .collect();
            if show_footer {
                let avail_w = (area.width as usize).saturating_sub(pad_n + 2);
                let footer_txt = if avail_w >= 62 {
                    format!(
                        "{}/{} ({}-{}) {} {} or scroll {} PgUp/PgDn {} Tab complete {} Enter run",
                        sel + 1,
                        total,
                        win_start + 1,
                        win_end,
                        sym.dot,
                        sym.arrow_ud,
                        sym.dot,
                        sym.dot,
                        sym.dot,
                    )
                } else {
                    format!(
                        "{}/{} ({}-{}) {} {} scroll",
                        sel + 1,
                        total,
                        win_start + 1,
                        win_end,
                        sym.dot,
                        sym.arrow_ud,
                    )
                };
                out.push(Line::from(Span::styled(
                    format!(
                        "{}  {}",
                        pad_str,
                        clip_right_chars(&footer_txt, avail_w, sym.ellipsis)
                    ),
                    theme.muted(),
                )));
            }
            out
        };
        f.render_widget(Paragraph::new(lines), area);
        return;
    }

    if state.bg_running.is_none()
        && let Some((arg_cmd, opts)) = active_arg_completion(&state.prompt_input)
    {
        let total = opts.len();
        let lines: Vec<Line> = if opts.is_empty() {
            state.menu_scroll = 0;
            vec![Line::from(vec![
                Span::raw(pad_str.clone()),
                Span::styled(format!("{} ", sym.err), theme.danger()),
                Span::styled(
                    format!("No option for {} matches input", arg_cmd),
                    theme.text(),
                ),
            ])]
        } else {
            let sel = state.menu_selected.min(total - 1);
            let show_footer = total > SLASH_MENU_VISIBLE_ROWS && area.height > 1;
            let avail_vis = (area.height as usize)
                .saturating_sub(usize::from(show_footer))
                .clamp(1, SLASH_MENU_VISIBLE_ROWS);
            let (win_start, win_end) =
                compute_menu_window(total, sel, state.menu_scroll, avail_vis);
            state.menu_scroll = win_start;
            state.menu_area = Rect {
                x: area.x,
                y: area.y,
                width: area.width,
                height: (win_end - win_start) as u16,
            };
            let summary_max = (area.width as usize).saturating_sub(pad_n + 20);
            let mut out: Vec<Line> = opts[win_start..win_end]
                .iter()
                .enumerate()
                .map(|(offset, opt)| {
                    let abs_idx = win_start + offset;
                    let is_sel = abs_idx == sel;
                    Line::from(vec![
                        Span::raw(pad_str.clone()),
                        Span::styled(
                            if is_sel {
                                format!("{} ", sym.prompt)
                            } else {
                                "  ".to_string()
                            },
                            theme.accent(),
                        ),
                        if is_sel {
                            Span::styled(format!(" {:<15} ", opt.value), theme.reverse_bold())
                        } else {
                            Span::styled(format!(" {:<15} ", opt.value), theme.text_bold())
                        },
                        Span::styled(
                            format!(
                                " {}",
                                clip_right_chars(opt.summary, summary_max, sym.ellipsis)
                            ),
                            theme.muted(),
                        ),
                    ])
                })
                .collect();
            if show_footer {
                let avail_w = (area.width as usize).saturating_sub(pad_n + 2);
                let footer_txt = format!(
                    "{}/{} ({}-{}) {} {} scroll {} Tab/Enter pick",
                    sel + 1,
                    total,
                    win_start + 1,
                    win_end,
                    sym.dot,
                    sym.arrow_ud,
                    sym.dot,
                );
                out.push(Line::from(Span::styled(
                    format!(
                        "{}  {}",
                        pad_str,
                        clip_right_chars(&footer_txt, avail_w, sym.ellipsis)
                    ),
                    theme.muted(),
                )));
            }
            out
        };
        f.render_widget(Paragraph::new(lines), area);
        return;
    }

    if state.bg_running.is_none()
        && let Some(at_q) = extract_at_mention(&state.prompt_input)
    {
        let files = filter_repo_files(at_q, &state.repo_files);
        let total = files.len();
        let mut lines = vec![Line::from(Span::styled(
            format!("{}@ file scope (Tab/Enter insert)", pad_str),
            theme.muted(),
        ))];
        if files.is_empty() {
            state.menu_scroll = 0;
            lines.push(Line::from(vec![
                Span::raw(pad_str.clone()),
                Span::styled(format!("{} ", sym.err), theme.danger()),
                Span::styled(format!("No file matches @{}", at_q), theme.text()),
            ]));
        } else {
            let sel = state.menu_selected.min(total - 1);
            let show_footer = total > AT_MENU_VISIBLE_ROWS && area.height > 2;
            let avail_vis = (area.height as usize)
                .saturating_sub(1 + usize::from(show_footer))
                .clamp(1, AT_MENU_VISIBLE_ROWS);
            let (win_start, win_end) =
                compute_menu_window(total, sel, state.menu_scroll, avail_vis);
            state.menu_scroll = win_start;
            state.menu_area = Rect {
                x: area.x,
                y: area.y.saturating_add(1),
                width: area.width,
                height: (win_end - win_start) as u16,
            };
            for (offset, file) in files[win_start..win_end].iter().enumerate() {
                let abs_idx = win_start + offset;
                let is_sel = abs_idx == sel;
                lines.push(Line::from(vec![
                    Span::raw(pad_str.clone()),
                    Span::styled(
                        if is_sel {
                            format!("{} ", sym.prompt)
                        } else {
                            "  ".to_string()
                        },
                        theme.accent(),
                    ),
                    if is_sel {
                        Span::styled(format!(" @{} ", file), theme.reverse_bold())
                    } else {
                        Span::styled(format!("@{}", file), theme.text())
                    },
                    Span::styled("  scope target", theme.muted()),
                ]));
            }
            if show_footer {
                let avail_w = (area.width as usize).saturating_sub(pad_n + 2);
                let footer_txt = format!(
                    "{}/{} ({}-{}) {} {} or scroll",
                    sel + 1,
                    total,
                    win_start + 1,
                    win_end,
                    sym.dot,
                    sym.arrow_ud,
                );
                lines.push(Line::from(Span::styled(
                    format!(
                        "{}  {}",
                        pad_str,
                        clip_right_chars(&footer_txt, avail_w, sym.ellipsis)
                    ),
                    theme.muted(),
                )));
            }
        }
        f.render_widget(Paragraph::new(lines), area);
        return;
    }

    if state.show_shortcuts {
        let avail = (area.width as usize).saturating_sub(pad_n * 2 + 2);
        let rows_txt = if avail >= 68 {
            [
                "/ commands            @ scope file          Shift+Tab cycle mode",
                "Ctrl+O expand         Ctrl+R history        Esc Esc rewind",
                "/findings triage      /patch <id> fix       ? / Esc close keys",
            ]
        } else {
            [
                "/ cmds     @ file    Shift+Tab mode",
                "Ctrl+O exp Ctrl+R hist  Esc Esc rewind",
                "/findings  /patch <id>  ? / Esc close",
            ]
        };
        let lines: Vec<Line> = rows_txt
            .iter()
            .map(|r| {
                Line::from(Span::styled(
                    format!("{}  {}", pad_str, clip_right_chars(r, avail, sym.ellipsis)),
                    theme.muted(),
                ))
            })
            .collect();
        f.render_widget(Paragraph::new(lines), area);
        return;
    }

    // Exact Reference Slide 7 bottom status bar (responsive on narrow viewports — zero collision!):
    //   ✗ 2 blocking · sandbox bwrap · network off                             / commands · ? keys
    let full_right = format!("/ commands {} ? keys", sym.dot);
    let compact_right = format!("/ {} ?", sym.dot);
    let build_left = |compact: bool| -> Vec<Span<'static>> {
        let mut spans: Vec<Span<'static>> = vec![Span::raw(format!("{}  ", pad_str))];
        if let Some((ok, ref msg, at)) = state.copy_flash
            && at.elapsed() < std::time::Duration::from_millis(2500)
        {
            spans.push(Span::styled(
                format!("{} ", if ok { sym.ok } else { sym.err }),
                if ok { theme.success() } else { theme.danger() },
            ));
            spans.push(Span::styled(
                clip_right_chars(msg, if compact { 24 } else { 52 }, sym.ellipsis),
                theme.text(),
            ));
            return spans;
        }
        if state.bg_running.is_some() {
            spans.push(Span::styled("esc to interrupt", theme.muted()));
            return spans;
        }
        if state.watch_active {
            let blocking = state.blocking_count();
            spans.push(Span::styled(format!("{} ", sym.node), theme.success()));
            spans.push(Span::styled("watching ", theme.text()));
            let mut tags = Vec::new();
            if state.is_filter_active() {
                tags.push(state.filter_mode_label());
            }
            if state.hide_baselined {
                tags.push("net-new");
            }
            let suffix = if tags.is_empty() {
                String::new()
            } else {
                format!(" {} {}", sym.dot, tags.join(","))
            };
            spans.push(Span::styled(
                if compact {
                    format!("{} {} blk{}", sym.dot, blocking, suffix)
                } else {
                    format!(
                        "{} {} blocking{} {} Esc stops",
                        sym.dot, blocking, suffix, sym.dot
                    )
                },
                theme.muted(),
            ));
            return spans;
        }
        let blocking = state.blocking_count();
        if blocking > 0 {
            spans.push(Span::styled(format!("{} ", sym.err), theme.danger()));
            spans.push(Span::styled(
                format!("{} blocking ", blocking),
                theme.text(),
            ));
        } else {
            spans.push(Span::styled(format!("{} ", sym.ok), theme.success()));
            spans.push(Span::styled("0 blocking ", theme.text()));
        }
        match state.verify_mode {
            VerifyMode::LabTraffic => {
                spans.push(Span::styled(format!("{} ", sym.dot), theme.muted()));
                spans.push(Span::styled(format!("{} ", sym.warn), theme.warning()));
                spans.push(Span::styled(
                    if compact {
                        "lab".to_string()
                    } else {
                        format!("lab {} sends traffic", sym.dot)
                    },
                    theme.text(),
                ));
            }
            VerifyMode::SandboxBwrap => {
                if state.sandbox_isolated {
                    spans.push(Span::styled(
                        if compact {
                            format!("{} {}", sym.dot, state.sandbox_backend_label)
                        } else {
                            format!(
                                "{} sandbox {} {} network off",
                                sym.dot, state.sandbox_backend_label, sym.dot
                            )
                        },
                        theme.muted(),
                    ));
                } else {
                    spans.push(Span::styled(format!("{} ", sym.dot), theme.muted()));
                    spans.push(Span::styled(format!("{} ", sym.warn), theme.warning()));
                    spans.push(Span::styled(
                        if compact {
                            "static".to_string()
                        } else {
                            format!(
                                "{} unavailable {} network off",
                                state.sandbox_backend_label, sym.dot
                            )
                        },
                        theme.text(),
                    ));
                }
            }
            VerifyMode::StaticOnly => {
                spans.push(Span::styled(
                    if compact {
                        format!("{} static", sym.dot)
                    } else {
                        format!("{} static only {} network off", sym.dot, sym.dot)
                    },
                    theme.muted(),
                ));
            }
        }
        if state.is_filter_active() || state.hide_baselined {
            let mut tags = Vec::new();
            if state.is_filter_active() {
                tags.push(state.filter_mode_label());
            }
            if state.hide_baselined {
                tags.push("net-new");
            }
            spans.push(Span::styled(
                format!(" {} {}", sym.dot, tags.join(",")),
                theme.muted(),
            ));
        }
        spans
    };

    let total_w = area.width as usize;
    let mut left_spans = build_left(false);
    let mut right_txt = full_right;
    let left_w: usize = left_spans.iter().map(|s| s.width()).sum();
    let right_w = Span::raw(&right_txt).width();
    if left_w + right_w + pad_n + 2 > total_w {
        left_spans = build_left(true);
        let cw: usize = left_spans.iter().map(|s| s.width()).sum();
        if cw + right_w + pad_n + 2 > total_w {
            right_txt = compact_right;
        }
    }
    let final_left_w: usize = left_spans.iter().map(|s| s.width()).sum();
    let final_right_w = Span::raw(&right_txt).width();
    if final_left_w + final_right_w + pad_n < total_w {
        let gap = total_w - (final_left_w + final_right_w + pad_n);
        left_spans.push(Span::raw(" ".repeat(gap)));
        left_spans.push(Span::styled(right_txt, theme.muted()));
    }
    f.render_widget(Paragraph::new(Line::from(left_spans)), area);
}

// ============================================================================
// SCREEN B: FULL-SCREEN `smg ui` TRIAGE OVERLAY (`UiScreen::Triage`)
// Pixel-faithful to Reference Board 3 & Approved Canvas!
// ============================================================================

fn render_triage_screen(f: &mut Frame, area: Rect, state: &mut TuiState) {
    let theme = state.theme;
    let sym = theme.symbols();

    let toast_h = u16::from(!state.triage_toast.is_empty());
    let filter_h = u16::from(state.search_mode);

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(8),
            Constraint::Length(toast_h),
            Constraint::Length(filter_h),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .split(area);

    // 1. Clean single-line top bar (ZERO background pills, excludes MITIGATED, collision-free!)
    let to_fix = state.blocking_count();
    let to_rev = state
        .graph
        .findings
        .iter()
        .filter(|item| {
            let mitigated = matches!(
                state.verified_map.get(&item.id).map(|v| &v.status),
                Some(VerificationStatus::Mitigated)
            ) || item.status == "MITIGATED";
            !mitigated && !matches!(item.severity.as_str(), "CRITICAL" | "HIGH")
        })
        .count();
    let secs = state.elapsed_ms as f64 / 1000.0;
    let right_sym = if to_fix == 0 { sym.ok } else { sym.err };
    let right_sym_style = if to_fix == 0 {
        theme.success()
    } else {
        theme.danger()
    };
    let right_plain = format!(
        "{} {} to fix {} {} review {} {:.2}s",
        right_sym, to_fix, sym.dot, to_rev, sym.dot, secs
    );
    let right_w = Span::raw(&right_plain).width();
    let max_root_w = (area.width as usize)
        .saturating_sub(right_w + 10)
        .clamp(8, 36);
    let root_short = clip_right_chars(
        &safe_inline(&state.project_root.display().to_string()),
        max_root_w,
        sym.ellipsis,
    );
    let left_w = Span::raw(format!(" smg  {}", root_short)).width();
    let pad = (area.width as usize)
        .saturating_sub(left_w + right_w + 1)
        .max(1);
    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(" smg", theme.text_bold()),
            Span::styled(format!("  {}", root_short), theme.muted()),
            Span::raw(" ".repeat(pad)),
            Span::styled(format!("{} ", right_sym), right_sym_style),
            Span::styled(format!("{} to fix ", to_fix), theme.text()),
            Span::styled(format!("{} ", sym.dot), theme.muted()),
            Span::styled(format!("{} review ", to_rev), theme.text()),
            Span::styled(format!("{} {:.2}s", sym.dot, secs), theme.muted()),
        ])),
        chunks[0],
    );

    // 2. Reverse-video tab strip (` 1 Findings `  2 Proof  3 Rules  4 Health  │ Esc back)
    let compact_tabs = area.width < 84;
    let mut tab_spans = vec![Span::raw(if compact_tabs { " " } else { "  " })];
    for tab in WorkspaceTab::ALL {
        let active = state.workspace == tab;
        tab_spans.push(Span::styled(
            format!(" {} ", tab.label()),
            if active {
                theme.reverse_bold()
            } else {
                theme.text()
            },
        ));
        tab_spans.push(Span::raw(if compact_tabs { " " } else { "  " }));
    }
    if state.workspace == WorkspaceTab::Findings {
        tab_spans.push(Span::styled(format!("{} ", sym.vr), theme.muted()));
        tab_spans.push(Span::styled("t ", theme.accent()));
        tab_spans.push(Span::styled(state.detail_tab.label(), theme.text_bold()));
        tab_spans.push(Span::raw(if compact_tabs { " " } else { "  " }));
    }
    tab_spans.push(Span::styled(
        format!("{} Esc session", sym.vr),
        theme.muted(),
    ));
    f.render_widget(Paragraph::new(Line::from(tab_spans)), chunks[1]);

    // 3. Top hairline
    f.render_widget(Paragraph::new(hrule_line(area.width, theme)), chunks[2]);

    // 4. Workspace body
    let triage_copy_rect = match state.workspace {
        WorkspaceTab::Findings => render_triage_findings(f, chunks[3], state),
        WorkspaceTab::Sandbox => {
            state.queue_area = Rect::default();
            render_triage_proof(f, chunks[3], state);
            chunks[3]
        }
        WorkspaceTab::Rules => {
            state.queue_area = Rect::default();
            render_triage_rules(f, chunks[3], state);
            chunks[3]
        }
        WorkspaceTab::Overview => {
            state.queue_area = Rect::default();
            render_triage_health(f, chunks[3], state);
            chunks[3]
        }
    };
    if state.show_help {
        state.copy_viewport.clear_area();
    } else {
        capture_and_highlight_selection(
            f.buffer_mut(),
            triage_copy_rect,
            state.text_sel,
            &mut state.copy_viewport,
        );
    }

    // 5. Optional toast & inline `/` filter bar
    if toast_h > 0 {
        f.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(format!(" {} ", sym.info), theme.accent()),
                Span::styled(state.triage_toast.clone(), theme.text()),
            ])),
            chunks[4],
        );
    }
    if filter_h > 0 {
        f.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(format!(" {} /", sym.prompt), theme.accent()),
                Span::styled(state.search_query.clone(), theme.text()),
                Span::styled(
                    format!("  (Enter keep {} Esc clear)", sym.dot),
                    theme.muted(),
                ),
            ])),
            chunks[5],
        );
        let cx = (chunks[5].x
            + sym.prompt.chars().count() as u16
            + 3
            + Span::raw(&state.search_query).width() as u16)
            .min(chunks[5].x + chunks[5].width.saturating_sub(1));
        clamp_cursor_in_frame(f, cx, chunks[5].y);
    }

    // 6. Bottom hairline + responsive unboxed keybar (always reserves `Esc session` + `? help`)
    f.render_widget(Paragraph::new(hrule_line(area.width, theme)), chunks[6]);
    let right_anchor: &[(&str, &str)] = &[("?", " help  "), ("Esc", " session")];
    let right_anchor_w: usize = right_anchor
        .iter()
        .map(|(k, l)| Span::raw(*k).width() + Span::raw(*l).width())
        .sum();
    let priority_items: &[(&str, &str)] = match state.workspace {
        WorkspaceTab::Findings => &[
            (sym.arrow_ud, " move  "),
            (sym.arrow_lr, " hop  "),
            ("t", " pane  "),
            ("p", " prove  "),
            ("a", " fix  "),
            ("/", " filter  "),
            ("z", " zoom  "),
            ("C", " chains  "),
            ("h", " hints  "),
            ("b", " base  "),
            ("e", " $EDITOR  "),
            ("y", " copy  "),
        ],
        WorkspaceTab::Sandbox => &[
            (sym.arrow_ud, " scroll  "),
            ("p", " prove  "),
            ("a", " fix  "),
            ("r", " rescan  "),
        ],
        WorkspaceTab::Rules => &[
            (sym.arrow_ud, " rule  "),
            ("[/]", " scroll docs  "),
            ("y", " copy  "),
        ],
        WorkspaceTab::Overview => &[("r", " rescan  "), ("s", " sarif  ")],
    };
    let max_left_w = (area.width as usize).saturating_sub(right_anchor_w + 2);
    let mut keys = vec![Span::raw(" ")];
    let mut used_w = 1usize;
    for &(k, lbl) in priority_items {
        let item_w = Span::raw(k).width() + Span::raw(lbl).width();
        if used_w + item_w > max_left_w {
            break;
        }
        keys.push(Span::styled(k, theme.accent()));
        keys.push(Span::styled(lbl, theme.muted()));
        used_w += item_w;
    }
    let gap = (area.width as usize).saturating_sub(used_w + right_anchor_w + 1);
    if gap > 0 {
        keys.push(Span::raw(" ".repeat(gap)));
    }
    for &(k, lbl) in right_anchor {
        keys.push(Span::styled(k, theme.accent()));
        keys.push(Span::styled(lbl, theme.muted()));
    }
    f.render_widget(Paragraph::new(Line::from(keys)), chunks[7]);

    // Optional help overlay inside triage
    if state.show_help {
        render_help_overlay(f, area, state.help_scroll, theme);
    }
}

fn render_triage_findings(f: &mut Frame, area: Rect, state: &mut TuiState) -> Rect {
    let theme = state.theme;
    let sym = theme.symbols();

    if state.zoom_source {
        state.queue_area = Rect::default();
        render_source_zoom(f, area, state);
        return area;
    }

    // Borderless 2-column vertical rule split (39% left | 1ch vertical rule | rest right)
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(39),
            Constraint::Length(3),
            Constraint::Min(24),
        ])
        .split(area);

    state.queue_area = cols[0];
    render_triage_left_queue(f, cols[0], state);

    // Clean single vertical hairline `│`
    let vrule_lines: Vec<Line> = (0..cols[1].height)
        .map(|_| Line::from(Span::styled(format!(" {} ", sym.vr), theme.muted())))
        .collect();
    f.render_widget(Paragraph::new(vrule_lines), cols[1]);

    // Right inspector pane
    match state.detail_tab {
        DetailTab::TraceSource => render_triage_right_rail_code(f, cols[2], state),
        DetailTab::ProofDiff => render_triage_right_proof_diff(f, cols[2], state),
        DetailTab::RuleDocs => render_triage_right_rule_docs(f, cols[2], state),
    }
    cols[2]
}

fn render_triage_left_queue(f: &mut Frame, area: Rect, state: &mut TuiState) {
    let theme = state.theme;
    let sym = theme.symbols();
    state.refresh_filter_cache();

    let mut lines: Vec<Line> = Vec::new();
    let header_title = if state.show_chains {
        format!(" COMPOUND CHAINS ({})", state.cached_compound_chains_count)
    } else if !state.search_query.is_empty() {
        format!(
            " FINDING  /{}",
            clip_right_chars(&state.search_query, 14, sym.ellipsis)
        )
    } else {
        " FINDING".to_string()
    };
    lines.push(Line::from(Span::styled(header_title, theme.text_bold())));

    if state.show_chains {
        let chains = &state.cached_compound_chains;
        if chains.is_empty() {
            lines.push(Line::from(""));
            lines.push(Line::from(Span::styled(
                " No compound chains correlated in current findings.",
                theme.muted(),
            )));
        } else {
            let total = chains.len();
            let sel = state.chains_selected.min(total - 1);
            let visible_chains = (area.height.saturating_sub(4) as usize / 2).max(1);
            let (win_start, win_end) = virtualized_window(total, sel, visible_chains);
            state.virtual_window_start = win_start;
            let row_w = (area.width as usize).saturating_sub(5).max(12);
            for (offset, ch) in chains[win_start..win_end].iter().enumerate() {
                let i = win_start + offset;
                let is_sel = i == sel;
                let chain_lbl = clip_right_chars(
                    &format!("{} {}+{}", ch.chain_id, ch.rule_a, ch.rule_b),
                    row_w,
                    sym.ellipsis,
                );
                let meta_lbl = clip_right_chars(
                    &format!("{} {} {}", ch.anchor, sym.dot, ch.fix_first),
                    row_w,
                    sym.ellipsis,
                );
                lines.push(Line::from(vec![
                    Span::styled(
                        if is_sel {
                            format!("{} ", sym.prompt)
                        } else {
                            "  ".to_string()
                        },
                        theme.accent(),
                    ),
                    Span::styled(
                        if is_sel {
                            format!(" {} ", chain_lbl)
                        } else {
                            chain_lbl
                        },
                        if is_sel {
                            theme.reverse_bold()
                        } else {
                            theme.text()
                        },
                    ),
                ]));
                lines.push(Line::from(Span::styled(
                    format!("   {}", meta_lbl),
                    theme.muted(),
                )));
            }
        }
        while lines.len() + 1 < area.height as usize {
            lines.push(Line::from(""));
        }
        lines.push(Line::from(Span::styled(
            clip_right_chars(
                " j/k select · Press C to return to findings",
                area.width as usize,
                sym.ellipsis,
            ),
            theme.muted(),
        )));
        f.render_widget(Paragraph::new(lines), area);
        return;
    }

    let filtered_count = state.cached_filtered_indices.len();
    let sel_idx = if filtered_count == 0 {
        0
    } else {
        state.selected_idx.min(filtered_count - 1)
    };
    let visible_rows = area.height.saturating_sub(3).max(1) as usize;
    let (win_start, win_end) = virtualized_window(filtered_count, sel_idx, visible_rows);
    state.virtual_window_start = win_start;
    if filtered_count == 0 {
        state.list_state.select(None);
    } else {
        *state.list_state.offset_mut() = 0;
        state
            .list_state
            .select(Some(sel_idx.saturating_sub(win_start)));
    }

    if filtered_count == 0 {
        lines.push(Line::from(""));
        lines.push(Line::from(vec![
            Span::styled(format!(" {} ", sym.ok), theme.success()),
            Span::styled("No matching findings.", theme.text()),
        ]));
    } else {
        let chain_rules: std::collections::HashSet<&str> = state
            .cached_compound_chains
            .iter()
            .flat_map(|c| [c.rule_a.as_str(), c.rule_b.as_str()])
            .collect();
        let title_avail = (area.width as usize).saturating_sub(16).max(10);
        for (offset, &raw_idx) in state.cached_filtered_indices[win_start..win_end]
            .iter()
            .enumerate()
        {
            let idx = win_start + offset;
            let Some(item) = state.graph.findings.get(raw_idx) else {
                continue;
            };
            let is_sel = idx == sel_idx;
            let ver = state.verified_map.get(&item.id).map(|v| &v.status);
            let badge = finding_badge_span(item, ver, theme);
            let in_chain = chain_rules.contains(item.rule_id.as_str());
            let clean_title = smg_report::redact_secrets_in_text(&item.title);
            let avail = if in_chain {
                title_avail.saturating_sub(6).max(8)
            } else {
                title_avail
            };
            let clipped = clip_right_chars(&clean_title, avail, sym.ellipsis);
            let title_span = if is_sel {
                Span::styled(format!(" {} ", clipped), theme.reverse())
            } else if item.severity == "LOW" {
                Span::styled(clipped, theme.muted())
            } else {
                Span::styled(clipped, theme.text())
            };
            let mut row = vec![
                Span::styled(
                    if is_sel {
                        format!("{} ", sym.prompt)
                    } else {
                        "  ".to_string()
                    },
                    theme.accent(),
                ),
                badge,
                Span::raw(" "),
                title_span,
            ];
            if in_chain {
                row.push(Span::styled(" [C]", theme.danger()));
            }
            lines.push(Line::from(row));
        }
    }

    let hidden_heur = state
        .graph
        .findings
        .iter()
        .filter(|f| f.confidence == Confidence::Heuristic && f.status != "PROVEN")
        .count();
    while lines.len() + 1 < area.height as usize {
        lines.push(Line::from(""));
    }
    let mut foot_parts = vec![format!(
        "{} of {}",
        filtered_count,
        state.graph.findings.len()
    )];
    if state.is_filter_active() {
        foot_parts.push(format!("f:{}", state.filter_mode_label()));
    }
    if state.is_category_active() {
        foot_parts.push(format!("c:{}", state.category_filter_label()));
    }
    foot_parts.push(if state.show_heuristics {
        "hints(h)".to_string()
    } else {
        format!("{} hid(h)", hidden_heur)
    });
    foot_parts.push(if state.hide_baselined {
        "net-new(b)".to_string()
    } else {
        "all(b)".to_string()
    });
    let foot = format!(" {}", foot_parts.join(&format!(" {} ", sym.dot)));
    lines.push(Line::from(Span::styled(
        clip_right_chars(&foot, area.width as usize, sym.ellipsis),
        theme.muted(),
    )));

    f.render_widget(Paragraph::new(lines), area);
}

fn render_triage_right_rail_code(f: &mut Frame, area: Rect, state: &mut TuiState) {
    let theme = state.theme;
    let sym = theme.symbols();
    let max_w = area.width as usize;

    let Some(cur) = state.current_finding() else {
        f.render_widget(
            Paragraph::new(Line::from(Span::styled(
                "Select a finding to inspect its witness rail.",
                theme.muted(),
            ))),
            area,
        );
        return;
    };

    let ver = state.verified_map.get(&cur.id).map(|v| &v.status);
    let proof_txt = if matches!(ver, Some(VerificationStatus::Proven)) || cur.status == "PROVEN" {
        "proven"
    } else if matches!(ver, Some(VerificationStatus::Mitigated)) {
        "mitigated"
    } else {
        cur.confidence.as_str()
    };

    let mut lines = vec![
        Line::from(vec![
            Span::styled(format!("{}  ", cur.id), theme.text_bold()),
            finding_badge_span(&cur, ver, theme),
            Span::styled(
                format!(" {} {} {} {}", sym.dot, proof_txt, sym.dot, cur.rule_id),
                theme.muted(),
            ),
        ]),
        Line::from(""),
    ];

    let active_hop = if cur.witness_path.is_empty() {
        None
    } else {
        Some(state.selected_hop.min(cur.witness_path.len() - 1))
    };
    lines.extend(build_witness_rail_lines(&cur, active_hop, max_w, theme));
    lines.push(Line::from(""));

    // Tight source context synced to active witness hop (`>` danger pointer, zero bg fill!)
    let (snip_file, snip_line) = active_hop
        .and_then(|i| cur.witness_path.get(i))
        .map(|h| (h.file.clone(), h.line))
        .unwrap_or_else(|| (cur.file.clone(), cur.line));
    lines.push(Line::from(Span::styled(
        format!("{}:{}", snip_file, snip_line),
        theme.muted(),
    )));

    let all_lines = state.read_lines_contained(&snip_file);
    if all_lines.is_empty() {
        lines.push(Line::from(Span::styled(
            "  <source unavailable>",
            theme.muted(),
        )));
    } else {
        let target = snip_line.saturating_sub(1);
        let base_start = target.saturating_sub(2) as isize;
        let max_start = all_lines.len().saturating_sub(5) as isize;
        let start = (base_start + state.source_scroll).clamp(0, max_start.max(0)) as usize;
        let end = (start + 5).min(all_lines.len());
        for (i, raw) in all_lines[start..end].iter().enumerate() {
            let ln = start + i + 1;
            let safe = smg_report::redact_secrets_in_text(raw);
            let clipped = clip_right_chars(&safe, max_w.saturating_sub(9).max(12), sym.ellipsis);
            if ln == snip_line {
                lines.push(Line::from(vec![
                    Span::styled(" > ", theme.danger_bold()),
                    Span::styled(format!("{:>3}  ", ln), theme.muted()),
                    Span::styled(clipped, theme.text_bold()),
                ]));
            } else {
                lines.push(Line::from(vec![
                    Span::raw("   "),
                    Span::styled(format!("{:>3}  ", ln), theme.muted()),
                    Span::styled(clipped, theme.text()),
                ]));
            }
        }
    }

    lines.push(Line::from(""));
    let fix_txt = if !cur.remediation.is_empty() {
        cur.remediation.as_str()
    } else {
        "Apply the required guard before deploying."
    };
    lines.push(Line::from(vec![
        Span::styled("Fix  ", theme.text_bold()),
        Span::styled(
            clip_right_chars(fix_txt, max_w.saturating_sub(6), sym.ellipsis),
            theme.text(),
        ),
    ]));

    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
}

fn render_source_zoom(f: &mut Frame, area: Rect, state: &mut TuiState) {
    let theme = state.theme;
    let sym = theme.symbols();
    let Some(cur) = state.current_finding() else {
        return;
    };
    let (file, target_line) = cur
        .witness_path
        .get(
            state
                .selected_hop
                .min(cur.witness_path.len().saturating_sub(1)),
        )
        .map(|h| (h.file.clone(), h.line))
        .unwrap_or_else(|| (cur.file.clone(), cur.line));
    let all_lines = state.read_lines_contained(&file);
    let mut lines = vec![
        Line::from(vec![
            Span::styled(
                format!(" {} {} SOURCE ZOOM ", cur.id, sym.dot),
                theme.text_bold(),
            ),
            Span::styled(
                format!(
                    "{}:{}  (z exit zoom {} [/] scroll)",
                    file, target_line, sym.dot
                ),
                theme.muted(),
            ),
        ]),
        Line::from(""),
    ];
    let avail = area.height.saturating_sub(4) as usize;
    let base_start = target_line.saturating_sub(avail / 2 + 1) as isize;
    let max_start = all_lines.len().saturating_sub(avail) as isize;
    let start = (base_start + state.source_scroll).clamp(0, max_start.max(0)) as usize;
    let end = (start + avail).min(all_lines.len());
    for (i, raw) in all_lines[start..end].iter().enumerate() {
        let ln = start + i + 1;
        let safe = smg_report::redact_secrets_in_text(raw);
        let clipped = clip_right_chars(
            &safe,
            (area.width as usize).saturating_sub(10),
            sym.ellipsis,
        );
        if ln == target_line {
            lines.push(Line::from(vec![
                Span::styled(" > ", theme.danger_bold()),
                Span::styled(format!("{:>4}  ", ln), theme.muted()),
                Span::styled(clipped, theme.text_bold()),
            ]));
        } else {
            lines.push(Line::from(vec![
                Span::raw("   "),
                Span::styled(format!("{:>4}  ", ln), theme.muted()),
                Span::styled(clipped, theme.text()),
            ]));
        }
    }
    f.render_widget(Paragraph::new(lines), area);
}

fn render_triage_right_proof_diff(f: &mut Frame, area: Rect, state: &mut TuiState) {
    let theme = state.theme;
    let sym = theme.symbols();
    let Some(cur) = state.current_finding() else {
        return;
    };
    let mut lines = vec![
        Line::from(Span::styled(
            format!("{} {} PROOF & DIFF", cur.id, sym.dot),
            theme.text_bold(),
        )),
        Line::from(""),
    ];
    if let Some(v) = state.verified_map.get(&cur.id) {
        let (ico, ico_style, word) = match v.status {
            VerificationStatus::Proven => (sym.err, theme.danger(), "PROVEN"),
            VerificationStatus::Mitigated => (sym.ok, theme.success(), "MITIGATED"),
            _ => (sym.warn, theme.warning(), "UNVERIFIED"),
        };
        lines.push(Line::from(vec![
            Span::styled(format!("{} ", ico), ico_style),
            Span::styled(word, theme.text_bold()),
            Span::styled(format!("  {}", v.evidence), theme.text()),
        ]));
        lines.push(Line::from(Span::styled(
            format!("Replay: {}", v.replay_cmd),
            theme.muted(),
        )));
    } else {
        lines.push(Line::from(vec![
            Span::styled(format!("{} ", sym.warn), theme.warning()),
            Span::styled(
                format!(
                    "Static witness only {} press [p] to run {} replay",
                    sym.dot, state.sandbox_backend_label
                ),
                theme.text(),
            ),
        ]));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "DIFF  ([a] run isolated --apply-check)",
        theme.text_bold(),
    )));
    if let Some(diff) = state.patch_diff_for(&cur.id).map(str::to_string) {
        let diff_file = extract_diff_display_file(&diff, &cur.file);
        let file_lines = state.read_lines_contained(&diff_file);
        let parsed =
            format_numbered_diff_lines(&diff, &file_lines, &cur.file, area.width as usize, theme);
        if !parsed.lines.is_empty() {
            lines.push(Line::from(Span::styled(
                format!(
                    "  {} {}",
                    sym.tree_corner,
                    format_diff_change_summary(parsed.added, parsed.removed)
                ),
                theme.muted(),
            )));
            lines.extend(parsed.lines);
        } else {
            for l in diff.lines() {
                lines.push(Line::from(theme.style_diff_line(l)));
            }
        }
    } else if let Some(doc) = find_rule_doc(&cur.rule_id) {
        for l in doc.vulnerable_example.lines().take(5) {
            lines.push(Line::from(theme.style_diff_line(&format!("- {}", l))));
        }
        for l in doc.fixed_example.lines().take(5) {
            lines.push(Line::from(theme.style_diff_line(&format!("+ {}", l))));
        }
    } else {
        lines.push(Line::from(Span::styled(
            "Press [a] or run /patch to preview a fix on a copy.",
            theme.muted(),
        )));
    }
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
}

pub(crate) fn extract_diff_display_file(raw_diff: &str, fallback_file: &str) -> String {
    for line in raw_diff.lines() {
        if let Some(rest) = line.strip_prefix("+++ ") {
            let cleaned = rest
                .split('\t')
                .next()
                .unwrap_or(rest)
                .trim()
                .trim_matches('"');
            let stripped = cleaned.strip_prefix("b/").unwrap_or(cleaned);
            if !stripped.is_empty() && stripped != "/dev/null" {
                return stripped.to_string();
            }
        }
    }
    fallback_file.to_string()
}

fn render_triage_right_rule_docs(f: &mut Frame, area: Rect, state: &TuiState) {
    let theme = state.theme;
    let sym = theme.symbols();
    let Some(cur) = state.current_finding() else {
        return;
    };
    let mut lines = Vec::new();
    if let Some(doc) = find_rule_doc(&cur.rule_id) {
        lines.push(Line::from(vec![
            Span::styled(format!("{} ", doc.rule_id), theme.text_bold()),
            Span::styled(
                format!("{} {} {} {}", sym.dot, doc.severity, sym.dot, doc.layer),
                theme.muted(),
            ),
        ]));
        lines.push(Line::from(Span::styled(doc.title, theme.text_bold())));
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(doc.description, theme.text())));
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled("PATTERN", theme.text_bold())));
        for l in doc.vulnerable_example.lines().take(5) {
            lines.push(Line::from(theme.style_diff_line(&format!("- {}", l))));
        }
        for l in doc.fixed_example.lines().take(5) {
            lines.push(Line::from(theme.style_diff_line(&format!("+ {}", l))));
        }
        lines.push(Line::from(""));
        lines.push(Line::from(vec![
            Span::styled("Fix  ", theme.text_bold()),
            Span::styled(doc.remediation, theme.text()),
        ]));
        lines.push(Line::from(""));
        lines.push(Line::from(vec![
            Span::styled(format!("{} ", sym.info), theme.accent()),
            Span::styled("docs: ", theme.text()),
            Span::styled(
                format!("https://shellmind.dev/rules/{}", doc.rule_id),
                theme.accent_underline(),
            ),
        ]));
    } else {
        lines.push(Line::from(Span::styled(
            format!("{} {} {}", cur.rule_id, sym.dot, cur.title),
            theme.text_bold(),
        )));
    }
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
}

fn render_triage_proof(f: &mut Frame, area: Rect, state: &mut TuiState) {
    let theme = state.theme;
    let sym = theme.symbols();
    let (sb_sym, sb_style, sb_txt) = if state.sandbox_isolated {
        (
            sym.ok,
            theme.success(),
            format!("{} isolated", state.sandbox_backend_label),
        )
    } else {
        (
            sym.warn,
            theme.warning(),
            format!("{} unavailable", state.sandbox_backend_label),
        )
    };
    let mut lines = vec![
        Line::from(vec![
            Span::styled(" SANDBOX PROVER  ", theme.text_bold()),
            Span::styled(format!("{} ", sb_sym), sb_style),
            Span::styled(sb_txt, theme.text()),
            Span::styled(
                format!(
                    "  {} loopback 127.0.0.1:{} {} TLS={} {} cgroup-v2={}",
                    sym.dot,
                    state.sandbox_port,
                    sym.dot,
                    state.sandbox_tls,
                    sym.dot,
                    state.sandbox_cgroup_v2
                ),
                theme.muted(),
            ),
        ]),
        Line::from(Span::styled(
            format!(
                " Boot cmd: {}  {}  Verified: {}  {}  Events: {}",
                if state.sandbox_has_boot_cmd {
                    "configured"
                } else {
                    "not set (pass --boot-cmd)"
                },
                sym.dot,
                state.verified_map.len(),
                sym.dot,
                state.wire_feed.len()
            ),
            theme.muted(),
        )),
        Line::from(""),
    ];

    if let Some(cur) = state.current_finding() {
        lines.push(Line::from(vec![
            Span::styled(" TARGET  ", theme.text_bold()),
            Span::styled(
                format!("{} {} {}", cur.id, sym.dot, cur.entry_route),
                theme.text(),
            ),
        ]));
        if let Some(v) = state.verified_map.get(&cur.id) {
            lines.push(Line::from(vec![
                Span::styled(format!("  {} ", sym.info), theme.accent()),
                Span::styled(v.evidence.clone(), theme.text()),
            ]));
        } else {
            lines.push(Line::from(vec![
                Span::styled(format!("  {} ", sym.info), theme.accent()),
                Span::styled(
                    format!(
                        "Static witness ({}:{}) {} press [p] to replay",
                        cur.file, cur.line, sym.dot
                    ),
                    theme.text(),
                ),
            ]));
        }
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            " DIFF (--apply-check ready)",
            theme.text_bold(),
        )));
        if let Some(diff) = state.patch_diff_for(&cur.id).map(str::to_string) {
            let diff_file = extract_diff_display_file(&diff, &cur.file);
            let file_lines = state.read_lines_contained(&diff_file);
            let parsed = format_numbered_diff_lines(
                &diff,
                &file_lines,
                &cur.file,
                area.width as usize,
                theme,
            );
            if !parsed.lines.is_empty() {
                lines.push(Line::from(Span::styled(
                    format!(
                        "  {} {} ({})",
                        sym.tree_corner,
                        format_diff_change_summary(parsed.added, parsed.removed),
                        parsed.display_file
                    ),
                    theme.muted(),
                )));
                lines.extend(parsed.lines.into_iter().take(8));
            }
        } else if let Some(doc) = find_rule_doc(&cur.rule_id) {
            for l in doc.vulnerable_example.lines().take(3) {
                lines.push(Line::from(vec![
                    Span::raw(" "),
                    theme.style_diff_line(&format!("- {}", l)),
                ]));
            }
            for l in doc.fixed_example.lines().take(3) {
                lines.push(Line::from(vec![
                    Span::raw(" "),
                    theme.style_diff_line(&format!("+ {}", l)),
                ]));
            }
        }
        lines.push(Line::from(""));
    }

    lines.push(hrule_line(area.width, theme));
    lines.push(Line::from(Span::styled(
        " LIVE WIRE-ORACLE STREAM (j/k scroll)",
        theme.text_bold(),
    )));

    if state.wire_feed.is_empty() {
        lines.push(Line::from(Span::styled(
            "  No runtime replay events yet. Select a finding and press [p] or run /replay.",
            theme.muted(),
        )));
    } else {
        let max_rows = area.height.saturating_sub(lines.len() as u16 + 1).max(2) as usize;
        let skip = state
            .sandbox_scroll
            .min(state.wire_feed.len().saturating_sub(max_rows));
        for entry in state.wire_feed.iter().rev().skip(skip).take(max_rows) {
            let (ico, sty) = if entry.contains("PROVEN") || entry.contains("FAILED") {
                (sym.err, theme.danger())
            } else if entry.contains("MITIGATED") {
                (sym.ok, theme.success())
            } else {
                (sym.info, theme.accent())
            };
            lines.push(Line::from(vec![
                Span::styled(format!("  {} ", ico), sty),
                Span::styled(entry.clone(), theme.text()),
            ]));
        }
    }
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
}

fn render_triage_rules(f: &mut Frame, area: Rect, state: &TuiState) {
    let theme = state.theme;
    let sym = theme.symbols();
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(39),
            Constraint::Length(3),
            Constraint::Min(24),
        ])
        .split(area);

    let total = RULE_CATALOG.len();
    let sel = if total == 0 {
        0
    } else {
        state.rules_selected.min(total - 1)
    };
    let view_rows = cols[0].height.saturating_sub(2).max(1) as usize;
    let (win_start, win_end) = virtualized_window(total, sel, view_rows);

    let mut items = vec![ListItem::new(Line::from(Span::styled(
        format!(" RULE CATALOG ({}/{})", sel + 1, total),
        theme.text_bold(),
    )))];
    for (offset, rule) in RULE_CATALOG[win_start..win_end].iter().enumerate() {
        let i = win_start + offset;
        let is_sel = i == sel;
        let id_span = if is_sel {
            Span::styled(format!(" {} ", rule.rule_id), theme.reverse_bold())
        } else {
            Span::styled(rule.rule_id, theme.text())
        };
        items.push(ListItem::new(Line::from(vec![
            Span::styled(
                if is_sel {
                    format!("{} ", sym.prompt)
                } else {
                    "  ".to_string()
                },
                theme.accent(),
            ),
            id_span,
            Span::styled(format!("  {}", rule.layer), theme.muted()),
        ])));
    }
    let mut ls = ListState::default();
    f.render_stateful_widget(List::new(items), cols[0], &mut ls);

    let vrule: Vec<Line> = (0..cols[1].height)
        .map(|_| Line::from(Span::styled(format!(" {} ", sym.vr), theme.muted())))
        .collect();
    f.render_widget(Paragraph::new(vrule), cols[1]);

    if let Some(doc) = RULE_CATALOG.get(sel) {
        let mut r_lines = vec![
            Line::from(vec![
                Span::styled(format!("{} ", doc.rule_id), theme.text_bold()),
                Span::styled(
                    format!("{} {} {} {}", sym.dot, doc.severity, sym.dot, doc.layer),
                    theme.muted(),
                ),
            ]),
            Line::from(Span::styled(doc.title, theme.text_bold())),
            Line::from(""),
            Line::from(Span::styled(doc.description, theme.text())),
            Line::from(""),
            Line::from(Span::styled("PATTERN", theme.text_bold())),
        ];
        for l in doc.vulnerable_example.lines().take(6) {
            r_lines.push(Line::from(theme.style_diff_line(&format!("- {}", l))));
        }
        for l in doc.fixed_example.lines().take(6) {
            r_lines.push(Line::from(theme.style_diff_line(&format!("+ {}", l))));
        }
        r_lines.push(Line::from(""));
        r_lines.push(Line::from(vec![
            Span::styled("Fix  ", theme.text_bold()),
            Span::styled(doc.remediation, theme.text()),
        ]));
        r_lines.push(Line::from(""));
        r_lines.push(Line::from(vec![
            Span::styled(format!("{} ", sym.info), theme.accent()),
            Span::styled("docs: ", theme.text()),
            Span::styled(
                format!("https://shellmind.dev/rules/{}", doc.rule_id),
                theme.accent_underline(),
            ),
        ]));
        f.render_widget(
            Paragraph::new(r_lines)
                .wrap(Wrap { trim: false })
                .scroll((state.rules_doc_scroll, 0)),
            cols[2],
        );
    }
}

fn render_triage_health(f: &mut Frame, area: Rect, state: &TuiState) {
    let theme = state.theme;
    let sym = theme.symbols();
    let domains = if state.graph.active_domains.is_empty() {
        "core".to_string()
    } else {
        state.graph.active_domains.join(&format!(" {} ", sym.dot))
    };
    let (proven, mitigated, suspect) = state.proof_counts();
    let lines = vec![
        Line::from(Span::styled(" ENGINE & HONEST SCOPE", theme.text_bold())),
        Line::from(""),
        Line::from(vec![
            Span::styled("  Ingestion   ", theme.muted()),
            Span::styled(format!("{} ", sym.ok), theme.success()),
            Span::styled(
                format!(
                    "BLAKE3 + SQLite WAL {} {} files {} {}ms",
                    sym.dot, state.graph.parsed_files, sym.dot, state.elapsed_ms
                ),
                theme.text(),
            ),
        ]),
        Line::from(vec![
            Span::styled("  Graph       ", theme.muted()),
            Span::styled(format!("{} ", sym.ok), theme.success()),
            Span::styled(
                format!(
                    "{} symbols {} {} edges {} {} routes {} {} rules {} {} chains",
                    state.graph.symbol_count,
                    sym.dot,
                    state.graph.edge_count,
                    sym.dot,
                    state.graph.route_entries,
                    sym.dot,
                    RULE_CATALOG.len(),
                    sym.dot,
                    state.cached_compound_chains_count
                ),
                theme.text(),
            ),
        ]),
        Line::from(vec![
            Span::styled("  Domains     ", theme.muted()),
            Span::styled(format!("{} ", sym.ok), theme.success()),
            Span::styled(domains, theme.text()),
        ]),
        Line::from(vec![
            Span::styled("  Verdict     ", theme.muted()),
            Span::styled(format!("{} ", sym.proven), theme.danger()),
            Span::styled(format!("{} proven  ", proven), theme.text()),
            Span::styled(format!("{} ", sym.confirmed), theme.warning()),
            Span::styled(format!("{} suspect  ", suspect), theme.text()),
            Span::styled(format!("{} ", sym.ok), theme.success()),
            Span::styled(format!("{} mitigated", mitigated), theme.text()),
        ]),
        Line::from(vec![
            Span::styled("  Sandbox     ", theme.muted()),
            if state.sandbox_isolated {
                Span::styled(format!("{} ", sym.ok), theme.success())
            } else {
                Span::styled(format!("{} ", sym.warn), theme.warning())
            },
            Span::styled(
                if state.sandbox_isolated {
                    format!("{} active", state.sandbox_backend_label)
                } else {
                    format!("{} unavailable (static-only)", state.sandbox_backend_label)
                },
                theme.text(),
            ),
        ]),
        Line::from(vec![
            Span::styled("  Baseline    ", theme.muted()),
            Span::styled(format!("{} ", sym.info), theme.accent()),
            Span::styled(
                format!(
                    "{} entries in .shellmind-guard/baseline.json",
                    state.baseline_keys.len()
                ),
                theme.text(),
            ),
        ]),
        Line::from(""),
        Line::from(Span::styled(
            " NOT CHECKED (HONEST DISCLOSURE)",
            theme.text_bold(),
        )),
        Line::from(vec![
            Span::styled(format!("  {} ", sym.warn), theme.warning()),
            Span::styled(
                format!(
                    "{} degraded/unparsed file(s) {} runtime proof: {} {} live lab tools opt-in only",
                    state.graph.degraded_files,
                    sym.dot,
                    if state.sandbox_has_boot_cmd {
                        "enabled"
                    } else {
                        "not run (--boot-cmd)"
                    },
                    sym.dot
                ),
                theme.text(),
            ),
        ]),
    ];
    f.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
}

// ============================================================================
// SCREEN C: FIRST-RUN ONBOARDING & `--trust-repo-config` (`UiScreen::Trust`)
// ============================================================================

fn render_trust_screen(f: &mut Frame, area: Rect, state: &TuiState) {
    let theme = state.theme;
    let sym = theme.symbols();
    let box_area = if area.width < 70 || area.height < 24 {
        centered_rect(92, 92, area)
    } else {
        centered_rect(86, 78, area)
    };
    f.render_widget(Clear, box_area);

    let safe_root = safe_inline(&state.project_root.display().to_string()).into_owned();
    let lines = if state.trust_step == 0 {
        let opts = [
            "No, run in safe mode (ignore repo ignore_paths & allowlists)",
            "Yes, trust config files in this workspace (--trust-repo-config)",
        ];
        let mut out = vec![
            Line::from(vec![
                Span::styled(format!("{} ", sym.logo), theme.accent()),
                Span::styled(
                    format!("First-run safety check {} {}", sym.dot, safe_root),
                    theme.text_bold(),
                ),
            ]),
            Line::from(""),
            Line::from(Span::styled(
                "Untrusted repositories can suppress findings via ignore_paths or allowlists.",
                theme.text(),
            )),
            Line::from(Span::styled(
                "Do you trust the security configuration in this folder?",
                theme.text_bold(),
            )),
            Line::from(""),
        ];
        for (i, o) in opts.iter().enumerate() {
            let sel = i == state.trust_cursor;
            let txt = format!("{}. {}", i + 1, o);
            out.push(Line::from(vec![
                Span::styled(
                    if sel {
                        format!("{} ", sym.prompt)
                    } else {
                        "  ".to_string()
                    },
                    theme.accent(),
                ),
                if sel {
                    Span::styled(format!(" {} ", txt), theme.reverse_bold())
                } else {
                    Span::styled(txt, theme.text())
                },
            ]));
        }
        out.push(Line::from(""));
        out.push(Line::from(Span::styled(
            format!(
                "Enter continue {} Esc back to session {} Default is safe mode (No)",
                sym.dot, sym.dot
            ),
            theme.muted(),
        )));
        out
    } else {
        let opts = [
            ("ansi", "Default - uses your terminal colors (recommended)"),
            ("dark", "Exact xterm-256 hex for dark backgrounds (#1E1E1E)"),
            (
                "light",
                "Exact xterm-256 hex for light backgrounds (#FFFFFF)",
            ),
        ];
        let mut out = vec![
            Line::from(vec![
                Span::styled(format!("{} ", sym.logo), theme.accent()),
                Span::styled("Choose color theme (live preview)", theme.text_bold()),
            ]),
            Line::from(""),
        ];
        for (i, (name, desc)) in opts.iter().enumerate() {
            let sel = i == state.trust_cursor;
            let txt = format!("{}. {}", i + 1, name);
            out.push(Line::from(vec![
                Span::styled(
                    if sel {
                        format!("{} ", sym.prompt)
                    } else {
                        "  ".to_string()
                    },
                    theme.accent(),
                ),
                if sel {
                    Span::styled(format!(" {} ", txt), theme.reverse_bold())
                } else {
                    Span::styled(txt, theme.text())
                },
                Span::styled(format!("  {}", desc), theme.muted()),
            ]));
        }
        out.push(Line::from(""));
        out.push(Line::from(Span::styled("Preview:", theme.muted())));
        out.push(Line::from(vec![
            Span::raw("  "),
            Span::styled(format!("{} ", sym.ok), theme.success()),
            Span::styled("PASS  ", theme.text()),
            Span::styled(format!("{} ", sym.warn), theme.warning()),
            Span::styled("WARN  ", theme.text()),
            Span::styled(format!("{} ", sym.err), theme.danger()),
            Span::styled("CRIT  ", theme.text_bold()),
            Span::styled("+ fixed  ", theme.success()),
            Span::styled("- vuln", theme.danger()),
        ]));
        out.push(Line::from(""));
        out.push(Line::from(Span::styled(
            format!(
                "{} preview live {} Enter save & return {} Esc cancel",
                sym.arrow_ud, sym.dot, sym.dot
            ),
            theme.muted(),
        )));
        out
    };

    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .block(theme.box_block("Setup", true)),
        box_area,
    );
}

fn render_help_overlay(f: &mut Frame, area: Rect, scroll: u16, theme: TuiTheme) {
    let sym = theme.symbols();
    let modal = centered_rect(86, 88, area);
    f.render_widget(Clear, modal);
    let lines = vec![
        Line::from(Span::styled("Session Mode:", theme.text_bold())),
        Line::from(format!(
            "  /  @path          Slash menu & file scope (Tab complete {} {} pick)",
            sym.dot, sym.arrow_ud
        )),
        Line::from("  Shift+Tab         Cycle verify mode (static / sandbox / lab)"),
        Line::from("  Ctrl+O / Ctrl+R   Expand output / Reverse history search"),
        Line::from("  Ctrl+A / E / K    Start / End / Kill to end of line"),
        Line::from("  Ctrl+N / P        Next / Prev menu item or history"),
        Line::from("  Esc / Esc Esc     Interrupt or close / Rewind session"),
        Line::from("  Ctrl+L / U / W    Clear scrollback / Clear prompt / Delete word"),
        Line::from(""),
        Line::from(Span::styled("Triage Mode (/findings):", theme.text_bold())),
        Line::from(format!(
            "  1 / 2 / 3 / 4     Findings {} Proof {} Rules {} Health",
            sym.dot, sym.dot, sym.dot
        )),
        Line::from(format!(
            "  {} / j k          Move list  {}  {} / Tab  Step witness hops",
            sym.arrow_ud, sym.dot, sym.arrow_lr
        )),
        Line::from(format!(
            "  t / z / C         Cycle pane {} Zoom source {} Compound chains",
            sym.dot, sym.dot
        )),
        Line::from(format!(
            "  h / b / f / c / / Heuristics {} Baseline {} Filter {} Cat {} Search",
            sym.dot, sym.dot, sym.dot, sym.dot
        )),
        Line::from(format!(
            "  p / a / e / y     Replay proof {} Patch check {} $EDITOR {} Copy",
            sym.dot, sym.dot, sym.dot
        )),
        Line::from("  Esc / q           Return to session"),
    ];
    let inner_w = modal.width.saturating_sub(2) as usize;
    let inner_h = modal.height.saturating_sub(2) as usize;
    let total_rows = wrapped_visual_rows(&lines, inner_w.max(1));
    let max_scroll = total_rows.saturating_sub(inner_h).min(u16::MAX as usize) as u16;
    let clamped_scroll = scroll.min(max_scroll);
    f.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: false })
            .scroll((clamped_scroll, 0))
            .block(theme.box_block("Help (j/k scroll · Esc close)", true)),
        modal,
    );
}

pub(crate) fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let px = percent_x.min(100);
    let py = percent_y.min(100);
    let popup_layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - py) / 2),
            Constraint::Percentage(py),
            Constraint::Percentage((100 - py) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - px) / 2),
            Constraint::Percentage(px),
            Constraint::Percentage((100 - px) / 2),
        ])
        .split(popup_layout[1])[1]
}
