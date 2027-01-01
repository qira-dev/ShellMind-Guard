//! Ratatui styling adapter for **CLI Color System v1.0** (`smg_core::CliTheme`).
//!
//! Enforces zero background fills, true reverse video (`Modifier::REVERSED`) for selection
//! and active tabs, Solarized Dark safety (never `BOLD` on `Success` or `Warning`),
//! uncolored body text (`Color::Reset`), and true ASCII `+---+` borders under `LC_ALL=C`.

use ratatui::style::{Color, Modifier, Style};
use ratatui::symbols;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders};
use smg_core::{CliTheme, ColorDepth, Role, Symbols, ThemeName};

/// Semantic text role resolved dynamically against the active [`TuiTheme`] on every draw,
/// ensuring live `/theme` and `/trust` switches immediately recolor all existing session blocks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextRole {
    Text,
    TextBold,
    Muted,
    Accent,
    AccentBold,
    AccentUnderline,
    Success,
    Warning,
    Danger,
    DangerBold,
    Reverse,
    ReverseBold,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemSpan {
    pub text: String,
    pub role: TextRole,
}

impl SemSpan {
    pub fn new(text: impl Into<String>, role: TextRole) -> Self {
        let raw = text.into();
        let clean = smg_core::sanitize_terminal_inline(&raw).into_owned();
        Self { text: clean, role }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SemLine {
    pub spans: Vec<SemSpan>,
}

impl SemLine {
    pub fn new(spans: Vec<SemSpan>) -> Self {
        Self { spans }
    }

    pub fn single(text: impl Into<String>, role: TextRole) -> Self {
        Self {
            spans: vec![SemSpan::new(text, role)],
        }
    }

    pub fn to_spans(&self, theme: TuiTheme) -> Vec<Span<'static>> {
        self.spans
            .iter()
            .map(|s| Span::styled(s.text.clone(), theme.style_for(s.role)))
            .collect()
    }

    pub fn to_line(&self, theme: TuiTheme) -> Line<'static> {
        Line::from(self.to_spans(theme))
    }
}

/// True ASCII box border set (`+ + + + - |`) for `LC_ALL=C` and `TERM=dumb`.
pub const ASCII_BORDER_SET: symbols::border::Set = symbols::border::Set {
    top_left: "+",
    top_right: "+",
    bottom_left: "+",
    bottom_right: "+",
    vertical_left: "|",
    vertical_right: "|",
    horizontal_top: "-",
    horizontal_bottom: "-",
};

#[derive(Debug, Clone, Copy)]
pub struct TuiTheme {
    pub inner: CliTheme,
}

impl TuiTheme {
    pub fn new(inner: CliTheme) -> Self {
        Self { inner }
    }

    pub fn from_process(
        flag_theme: Option<ThemeName>,
        cfg_theme: ThemeName,
        flag_color: smg_core::ColorChoice,
        cfg_color: smg_core::ColorChoice,
        no_anim: bool,
        ascii_warn: bool,
    ) -> Self {
        use std::io::IsTerminal;
        Self {
            inner: CliTheme::from_process(
                flag_theme,
                cfg_theme,
                flag_color,
                cfg_color,
                std::io::stdout().is_terminal(),
                no_anim,
                ascii_warn,
            ),
        }
    }

    pub fn with_theme_name(mut self, name: ThemeName) -> Self {
        self.inner.name = name;
        self
    }

    pub const fn symbols(self) -> &'static Symbols {
        self.inner.symbols()
    }

    pub fn border_set(self) -> symbols::border::Set {
        if self.inner.unicode {
            symbols::border::ROUNDED
        } else {
            ASCII_BORDER_SET
        }
    }

    fn role_fg(self, role: Role) -> Option<Color> {
        if self.inner.depth == ColorDepth::None {
            return None;
        }
        let spec = role.spec(self.inner.name)?;
        if self.inner.name != ThemeName::Ansi && self.inner.depth.bits() >= 8 {
            match self.inner.depth {
                ColorDepth::TrueColor => Some(Color::Rgb(spec.r, spec.g, spec.b)),
                ColorDepth::Ansi256 => Some(Color::Indexed(spec.xterm256)),
                _ => None,
            }
        } else {
            match role {
                Role::Text | Role::Muted => None,
                Role::Accent => Some(Color::Blue),
                Role::Success => Some(Color::Green),
                Role::Warning => Some(Color::Yellow),
                Role::Danger => Some(Color::Red),
            }
        }
    }

    /// Main body text: NEVER sets fg or bg (inherits terminal default foreground).
    pub fn text(self) -> Style {
        Style::default()
    }

    /// Headings, IDs, bold commands/flags.
    pub fn text_bold(self) -> Style {
        if self.inner.styles {
            Style::default().add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        }
    }

    /// Hints, paths, timings, unfocused rules/borders, `@@` diff hunks, `LOW` findings.
    /// In `ansi` (and under `NO_COLOR` on TTY), uses true SGR 2 `DIM` with zero color override.
    pub fn muted(self) -> Style {
        if self.inner.name != ThemeName::Ansi
            && self.inner.depth.bits() >= 8
            && let Some(fg) = self.role_fg(Role::Muted)
        {
            return Style::default().fg(fg);
        }
        if self.inner.styles {
            Style::default().add_modifier(Modifier::DIM)
        } else {
            Style::default()
        }
    }

    /// Prompt `❯`, focused overlay borders, witness rail nodes `●`, keycaps, spinner, inline code.
    pub fn accent(self) -> Style {
        match self.role_fg(Role::Accent) {
            Some(fg) => Style::default().fg(fg),
            None => Style::default(),
        }
    }

    pub fn accent_bold(self) -> Style {
        let s = self.accent();
        if self.inner.styles {
            s.add_modifier(Modifier::BOLD)
        } else {
            s
        }
    }

    pub fn accent_underline(self) -> Style {
        let s = self.accent();
        if self.inner.styles {
            s.add_modifier(Modifier::UNDERLINED)
        } else {
            s
        }
    }

    /// Succeeded `✓`, mitigated, `+` diff lines. NEVER bold (Solarized Dark safety).
    pub fn success(self) -> Style {
        match self.role_fg(Role::Success) {
            Some(fg) => Style::default().fg(fg),
            None => Style::default(),
        }
    }

    /// Caution `⚠`, `MED` findings, lab traffic notice. NEVER bold (Solarized Dark safety).
    pub fn warning(self) -> Style {
        match self.role_fg(Role::Warning) {
            Some(fg) => Style::default().fg(fg),
            None => Style::default(),
        }
    }

    /// Failed `✗`, `HIGH` findings, missing guard rail `┆`, sink `■`, `-` diff lines.
    pub fn danger(self) -> Style {
        match self.role_fg(Role::Danger) {
            Some(fg) => Style::default().fg(fg),
            None => Style::default(),
        }
    }

    /// `CRIT` severity badge, `Delete` / `Overwrite` destructive action words, `>` code pointer.
    pub fn danger_bold(self) -> Style {
        let s = self.danger();
        if self.inner.styles {
            s.add_modifier(Modifier::BOLD)
        } else {
            s
        }
    }

    /// Selection & active tab highlight via true reverse video (`ESC[7m`) — ZERO background colors!
    pub fn reverse(self) -> Style {
        if self.inner.styles {
            Style::default().add_modifier(Modifier::REVERSED)
        } else {
            Style::default()
        }
    }

    pub fn reverse_bold(self) -> Style {
        if self.inner.styles {
            Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD)
        } else {
            Style::default()
        }
    }

    /// Focused overlay box (`accent` border) or unfocused welcome box (`muted` border),
    /// switching automatically to true ASCII `+---+` borders under `LC_ALL=C` / `TERM=dumb`.
    pub fn box_block<'a>(self, title: &'a str, focused: bool) -> Block<'a> {
        let mut blk = Block::default()
            .borders(Borders::ALL)
            .border_set(self.border_set())
            .border_style(if focused { self.accent() } else { self.muted() });
        if !title.is_empty() {
            blk = blk.title(Span::styled(
                format!(" {} ", title),
                if focused {
                    self.text_bold()
                } else {
                    self.muted()
                },
            ));
        }
        blk
    }

    /// Resolves a semantic [`TextRole`] into a concrete Ratatui [`Style`] for the active theme.
    pub fn style_for(self, role: TextRole) -> Style {
        match role {
            TextRole::Text => self.text(),
            TextRole::TextBold => self.text_bold(),
            TextRole::Muted => self.muted(),
            TextRole::Accent => self.accent(),
            TextRole::AccentBold => self.accent_bold(),
            TextRole::AccentUnderline => self.accent_underline(),
            TextRole::Success => self.success(),
            TextRole::Warning => self.warning(),
            TextRole::Danger => self.danger(),
            TextRole::DangerBold => self.danger_bold(),
            TextRole::Reverse => self.reverse(),
            TextRole::ReverseBold => self.reverse_bold(),
        }
    }

    /// Maps a finding severity string to its canonical CLI Color System v1.0 semantic role.
    pub fn severity_role(severity: &str) -> TextRole {
        match severity.trim().to_ascii_uppercase().as_str() {
            "CRITICAL" | "CRIT" => TextRole::DangerBold,
            "HIGH" => TextRole::Danger,
            "MEDIUM" | "MED" => TextRole::Warning,
            _ => TextRole::Muted,
        }
    }

    /// Maps a unified diff line to its semantic role.
    pub fn diff_line_role(line: &str) -> TextRole {
        if line.starts_with("+++") || line.starts_with("---") || line.starts_with("diff ") {
            TextRole::TextBold
        } else if line.starts_with("@@") {
            TextRole::Muted
        } else if line.starts_with('+') {
            TextRole::Success
        } else if line.starts_with('-') {
            TextRole::Danger
        } else {
            TextRole::Text
        }
    }

    /// Strict 6-role severity + proof glyph badge (`◆ CRIT`, `◇ HIGH`, `◇ MED `, `○ LOW `).
    pub fn severity_badge(self, severity: &str, proof_glyph: &str) -> Span<'static> {
        let short = match severity {
            "CRITICAL" => "CRIT",
            "HIGH" => "HIGH",
            "MEDIUM" => "MED ",
            "LOW" => "LOW ",
            _ => "INFO",
        };
        let label = format!("{proof_glyph} {short}");
        let style = self.style_for(Self::severity_role(severity));
        Span::styled(label, style)
    }

    /// Diff line styling per CLI Color System v1.0 §4 (`+` whole line success, `-` whole line danger,
    /// `@@` hunk muted, file headers bold text, context uncolored text).
    pub fn style_diff_line(self, line: &str) -> Span<'static> {
        Span::styled(line.to_string(), self.style_for(Self::diff_line_role(line)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use smg_core::{ColorChoice, EnvSnapshot};

    #[test]
    fn test_tui_theme_zero_background_and_solarized_safe() {
        let env = EnvSnapshot::default();
        let theme = TuiTheme::new(CliTheme::resolve(
            Some(ThemeName::Ansi),
            ThemeName::Ansi,
            ColorChoice::Always,
            ColorChoice::Auto,
            true,
            false,
            false,
            &env,
        ));
        // Zero background fills across all semantic styles
        for st in [
            theme.text(),
            theme.text_bold(),
            theme.muted(),
            theme.accent(),
            theme.success(),
            theme.warning(),
            theme.danger(),
            theme.danger_bold(),
            theme.reverse(),
        ] {
            assert_eq!(
                st.bg, None,
                "CLI Color System v1.0 forbids background fills"
            );
        }
        // Success and Warning NEVER carry BOLD (Solarized safety)
        assert!(!theme.success().add_modifier.contains(Modifier::BOLD));
        assert!(!theme.warning().add_modifier.contains(Modifier::BOLD));
        // Selection uses true reverse video
        assert!(theme.reverse().add_modifier.contains(Modifier::REVERSED));
    }
}
