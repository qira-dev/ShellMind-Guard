//! Canonical **CLI Color System v1.0** implementation shared by the `smg` CLI and `smg-tui`.
//!
//! Enforces every rule in `cli-color-system.md`:
//! - Strictly 6 roles: `Text`, `Muted`, `Accent`, `Success`, `Warning`, `Danger`.
//! - 3 themes: `Ansi` (default), `Dark` (xterm-256 hex on `#1E1E1E`), `Light` (xterm-256 hex on `#FFFFFF`).
//! - Main text is never colored; color applies to symbols and short labels (diff `+`/`-` lines are the exception).
//! - Never sets a background color (selection uses `❯` + reverse video `ESC[7m`).
//! - Never combines `bold` with `Success` or `Warning` (Solarized Dark safety).
//! - Never emits SGR `90` or bright ANSI `91`–`97`.
//! - Exact on/off precedence checked independently per stream (`stdout` vs `stderr`):
//!   `--color` flag -> config -> `NO_COLOR` -> `FORCE_COLOR=0` -> `FORCE_COLOR` -> TTY & `TERM!=dumb`.
//! - Full ASCII fallbacks when locale (`LC_ALL`/`LC_CTYPE`/`LANG`) is non-UTF-8 or `TERM=dumb`.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

pub const RESET_ALL: &str = "\x1b[0m";

/// The 3 supported themes. Default is strictly [`ThemeName::Ansi`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ThemeName {
    #[default]
    Ansi,
    Dark,
    Light,
}

impl ThemeName {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ansi => "ansi",
            Self::Dark => "dark",
            Self::Light => "light",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "ansi" => Some(Self::Ansi),
            "dark" => Some(Self::Dark),
            "light" => Some(Self::Light),
            _ => None,
        }
    }

    pub fn next(self) -> Self {
        match self {
            Self::Ansi => Self::Dark,
            Self::Dark => Self::Light,
            Self::Light => Self::Ansi,
        }
    }
}

/// Color enable policy (`--color` flag or `[ui].color` config).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ColorChoice {
    #[default]
    Auto,
    Always,
    Never,
}

impl ColorChoice {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Always => "always",
            Self::Never => "never",
        }
    }
}

/// Terminal color capability resolved for a specific output stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ColorDepth {
    None,
    Ansi16,
    Ansi256,
    TrueColor,
}

impl ColorDepth {
    pub fn bits(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Ansi16 => 4,
            Self::Ansi256 => 8,
            Self::TrueColor => 24,
        }
    }
}

/// The 6 canonical semantic roles. No raw color values in UI components.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Text,
    Muted,
    Accent,
    Success,
    Warning,
    Danger,
}

/// Exact RGB + xterm-256 index specification for a role in `dark` or `light` theme.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HexRoleSpec {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub xterm256: u8,
    pub ansi_sgr: &'static str,
}

impl Role {
    /// Returns the exact CLI Color System v1.0 color entry for `Dark` or `Light`.
    /// Returns `None` for [`Role::Text`] because main text is never colored.
    pub const fn spec(self, theme: ThemeName) -> Option<HexRoleSpec> {
        match (self, theme) {
            (Self::Text, _) => None,
            (Self::Muted, ThemeName::Light) => Some(HexRoleSpec {
                r: 95,
                g: 95,
                b: 95,
                xterm256: 59,
                ansi_sgr: "2",
            }),
            (Self::Muted, _) => Some(HexRoleSpec {
                r: 148,
                g: 148,
                b: 148,
                xterm256: 246,
                ansi_sgr: "2",
            }),
            (Self::Accent, ThemeName::Light) => Some(HexRoleSpec {
                r: 0,
                g: 95,
                b: 215,
                xterm256: 26,
                ansi_sgr: "34",
            }),
            (Self::Accent, _) => Some(HexRoleSpec {
                r: 135,
                g: 175,
                b: 255,
                xterm256: 111,
                ansi_sgr: "34",
            }),
            (Self::Success, ThemeName::Light) => Some(HexRoleSpec {
                r: 0,
                g: 95,
                b: 95,
                xterm256: 23,
                ansi_sgr: "32",
            }),
            (Self::Success, _) => Some(HexRoleSpec {
                r: 95,
                g: 215,
                b: 175,
                xterm256: 79,
                ansi_sgr: "32",
            }),
            (Self::Warning, ThemeName::Light) => Some(HexRoleSpec {
                r: 135,
                g: 95,
                b: 0,
                xterm256: 94,
                ansi_sgr: "33",
            }),
            (Self::Warning, _) => Some(HexRoleSpec {
                r: 255,
                g: 215,
                b: 95,
                xterm256: 221,
                ansi_sgr: "33",
            }),
            (Self::Danger, ThemeName::Light) => Some(HexRoleSpec {
                r: 135,
                g: 0,
                b: 0,
                xterm256: 88,
                ansi_sgr: "31",
            }),
            (Self::Danger, _) => Some(HexRoleSpec {
                r: 255,
                g: 95,
                b: 95,
                xterm256: 203,
                ansi_sgr: "31",
            }),
        }
    }
}

/// Unicode and ASCII symbol table matching CLI Color System v1.0 §6 and ShellMind Guard rails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Symbols {
    pub prompt: &'static str,
    pub ok: &'static str,
    pub warn: &'static str,
    pub err: &'static str,
    pub info: &'static str,
    pub dot: &'static str,
    pub bullet: &'static str,
    pub result: &'static str,
    pub tree_corner: &'static str,
    pub node: &'static str,
    pub vr: &'static str,
    pub hr: &'static str,
    pub rail_break: &'static str,
    pub sink: &'static str,
    pub proven: &'static str,
    pub confirmed: &'static str,
    pub heuristic: &'static str,
    pub check_on: &'static str,
    pub check_off: &'static str,
    pub bar_full: &'static str,
    pub bar_empty: &'static str,
    pub logo: &'static str,
    pub arrow_ud: &'static str,
    pub arrow_lr: &'static str,
    pub enter: &'static str,
    pub box_tl: &'static str,
    pub box_tr: &'static str,
    pub box_bl: &'static str,
    pub box_br: &'static str,
    pub ellipsis: &'static str,
    pub spinner: &'static [&'static str],
}

pub const UNICODE_SYMBOLS: Symbols = Symbols {
    prompt: "❯",
    ok: "✓",
    warn: "⚠",
    err: "✗",
    info: "•",
    dot: "·",
    bullet: "⏺",
    result: "⎿",
    tree_corner: "└",
    node: "●",
    vr: "│",
    hr: "─",
    rail_break: "┆",
    sink: "■",
    proven: "◆",
    confirmed: "◇",
    heuristic: "○",
    check_on: "☒",
    check_off: "☐",
    bar_full: "█",
    bar_empty: "░",
    logo: "✻",
    arrow_ud: "↑↓",
    arrow_lr: "←→",
    enter: "⏎",
    box_tl: "╭",
    box_tr: "╮",
    box_bl: "╰",
    box_br: "╯",
    ellipsis: "…",
    spinner: &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"],
};

pub const UNICODE_BANG_WARN_SYMBOLS: Symbols = Symbols {
    warn: "!",
    ..UNICODE_SYMBOLS
};

pub const ASCII_SYMBOLS: Symbols = Symbols {
    prompt: ">",
    ok: "[OK]",
    warn: "[WARN]",
    err: "[ERR]",
    info: "[i]",
    dot: "-",
    bullet: "*",
    result: "|_",
    tree_corner: "|_",
    node: "o",
    vr: "|",
    hr: "-",
    rail_break: ":",
    sink: "#",
    proven: "[*]",
    confirmed: "[o]",
    heuristic: "[.]",
    check_on: "[x]",
    check_off: "[ ]",
    bar_full: "#",
    bar_empty: "-",
    logo: "*",
    arrow_ud: "Up/Dn",
    arrow_lr: "L/R",
    enter: "Enter",
    box_tl: "+",
    box_tr: "+",
    box_bl: "+",
    box_br: "+",
    ellipsis: "...",
    spinner: &["|", "/", "-", "\\"],
};

/// Environment snapshot for deterministic detection and unit testing.
#[derive(Debug, Clone, Default)]
pub struct EnvSnapshot {
    pub no_color: Option<String>,
    pub force_color: Option<String>,
    pub colorterm: Option<String>,
    pub term: Option<String>,
    pub lc_all: Option<String>,
    pub lc_ctype: Option<String>,
    pub lang: Option<String>,
    pub clicolor: Option<String>,
    pub wt_session: Option<String>,
    pub term_program: Option<String>,
    pub no_animation: Option<String>,
    pub ascii_warn: Option<String>,
}

impl EnvSnapshot {
    pub fn from_process() -> Self {
        let get = |k: &str| std::env::var(k).ok();
        Self {
            no_color: get("NO_COLOR"),
            force_color: get("FORCE_COLOR"),
            colorterm: get("COLORTERM"),
            term: get("TERM"),
            lc_all: get("LC_ALL"),
            lc_ctype: get("LC_CTYPE"),
            lang: get("LANG"),
            clicolor: get("CLICOLOR"),
            wt_session: get("WT_SESSION"),
            term_program: get("TERM_PROGRAM"),
            no_animation: get("NO_ANIMATION").or_else(|| get("SMG_NO_ANIM")),
            ascii_warn: get("SMG_ASCII_WARN"),
        }
    }

    pub fn from_map(map: &HashMap<&str, &str>) -> Self {
        let get = |k: &str| map.get(k).map(|v| (*v).to_string());
        Self {
            no_color: get("NO_COLOR"),
            force_color: get("FORCE_COLOR"),
            colorterm: get("COLORTERM"),
            term: get("TERM"),
            lc_all: get("LC_ALL"),
            lc_ctype: get("LC_CTYPE"),
            lang: get("LANG"),
            clicolor: get("CLICOLOR"),
            wt_session: get("WT_SESSION"),
            term_program: get("TERM_PROGRAM"),
            no_animation: get("NO_ANIMATION").or_else(|| get("SMG_NO_ANIM")),
            ascii_warn: get("SMG_ASCII_WARN"),
        }
    }
}

/// Resolved terminal theme for a single stream (`stdout` or `stderr`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CliTheme {
    pub name: ThemeName,
    pub styles: bool,
    pub depth: ColorDepth,
    pub unicode: bool,
    pub ascii_warn: bool,
    pub animate: bool,
}

impl CliTheme {
    /// Resolves theme, styles, color depth, locale symbols, and animation policy
    /// following exact CLI Color System v1.0 §5 precedence.
    #[allow(clippy::too_many_arguments)]
    pub fn resolve(
        flag_theme: Option<ThemeName>,
        config_theme: ThemeName,
        flag_color: ColorChoice,
        config_color: ColorChoice,
        is_tty: bool,
        no_anim_flag: bool,
        ascii_warn_cfg: bool,
        env: &EnvSnapshot,
    ) -> Self {
        let name = flag_theme.unwrap_or(config_theme);
        let effective_color = match flag_color {
            ColorChoice::Always => ColorChoice::Always,
            ColorChoice::Never => ColorChoice::Never,
            ColorChoice::Auto => config_color,
        };

        let term_dumb = env
            .term
            .as_deref()
            .is_some_and(|t| t.eq_ignore_ascii_case("dumb"));
        let tty = is_tty && !term_dumb;

        let detect_depth = || -> ColorDepth {
            if let Some(ct) = env.colorterm.as_deref() {
                let lower = ct.to_ascii_lowercase();
                if lower == "truecolor" || lower == "24bit" {
                    return ColorDepth::TrueColor;
                }
            }
            if let Some(t) = env.term.as_deref()
                && t.to_ascii_lowercase().contains("256color")
            {
                return ColorDepth::Ansi256;
            }
            ColorDepth::Ansi16
        };

        let (styles, depth) = match effective_color {
            ColorChoice::Always => (true, detect_depth()),
            ColorChoice::Never => (tty, ColorDepth::None),
            ColorChoice::Auto => {
                let no_color_set = env.no_color.as_deref().is_some_and(|v| !v.is_empty());
                let force = env.force_color.as_deref().unwrap_or("");
                let clicolor = env.clicolor.as_deref().unwrap_or("");
                if no_color_set || force == "0" || (force.is_empty() && clicolor == "0") {
                    // NO_COLOR / FORCE_COLOR=0 / CLICOLOR=0 turns off color only; bold/dim/reverse may stay on TTY.
                    (tty, ColorDepth::None)
                } else if !force.is_empty() {
                    (true, detect_depth())
                } else if !tty {
                    (false, ColorDepth::None)
                } else {
                    (true, detect_depth())
                }
            }
        };

        // Locale check: LC_ALL -> LC_CTYPE -> LANG. Non-UTF-8 or TERM=dumb uses ASCII.
        // On Windows when locale env vars are unset, prefer modern Unicode terminals
        // (`WT_SESSION` / `TERM_PROGRAM` / `COLORTERM`) and fall back to ASCII on legacy conhost.
        let locale = env
            .lc_all
            .as_deref()
            .filter(|s| !s.is_empty())
            .or_else(|| env.lc_ctype.as_deref().filter(|s| !s.is_empty()))
            .or_else(|| env.lang.as_deref().filter(|s| !s.is_empty()));
        let unicode = if term_dumb {
            false
        } else if let Some(loc) = locale {
            loc.to_ascii_lowercase().contains("utf")
        } else {
            #[cfg(windows)]
            {
                env.wt_session.as_deref().is_some_and(|s| !s.is_empty())
                    || env.term_program.as_deref().is_some_and(|s| !s.is_empty())
                    || env.colorterm.as_deref().is_some_and(|s| !s.is_empty())
            }
            #[cfg(not(windows))]
            {
                true
            }
        };

        let ascii_warn = ascii_warn_cfg
            || env
                .ascii_warn
                .as_deref()
                .is_some_and(|v| !v.is_empty() && v != "0");
        let env_no_anim = env
            .no_animation
            .as_deref()
            .is_some_and(|v| !v.is_empty() && v != "0");
        let animate = tty && !no_anim_flag && !env_no_anim;

        Self {
            name,
            styles,
            depth,
            unicode,
            ascii_warn,
            animate,
        }
    }

    pub fn from_process(
        flag_theme: Option<ThemeName>,
        config_theme: ThemeName,
        flag_color: ColorChoice,
        config_color: ColorChoice,
        is_tty: bool,
        no_anim_flag: bool,
        ascii_warn_cfg: bool,
    ) -> Self {
        let env = EnvSnapshot::from_process();
        Self::resolve(
            flag_theme,
            config_theme,
            flag_color,
            config_color,
            is_tty,
            no_anim_flag,
            ascii_warn_cfg,
            &env,
        )
    }

    pub const fn symbols(self) -> &'static Symbols {
        if !self.unicode {
            &ASCII_SYMBOLS
        } else if self.ascii_warn {
            &UNICODE_BANG_WARN_SYMBOLS
        } else {
            &UNICODE_SYMBOLS
        }
    }

    pub fn has_color(self) -> bool {
        self.depth != ColorDepth::None
    }

    /// Styles `text` with strict CLI Color System v1.0 invariants:
    /// - `bold` is automatically suppressed on `Role::Success` and `Role::Warning` (Solarized safety).
    /// - `Role::Text` never emits color SGR codes.
    /// - `Role::Muted` in `Ansi` (or 16-color fallback) uses SGR `2` (dim, a style) when `styles` is true.
    /// - Returns raw `text` with zero escape bytes when piped / `TERM=dumb`.
    pub fn paint(
        self,
        text: &str,
        role: Role,
        bold: bool,
        underline: bool,
        reverse: bool,
    ) -> String {
        let mut on: Vec<String> = Vec::new();
        let mut off: Vec<&'static str> = Vec::new();

        // Solarized safety rule (§7): never combine bold with success or warning.
        let safe_bold = bold && !matches!(role, Role::Success | Role::Warning);

        if self.styles {
            if safe_bold {
                on.push("1".into());
                off.push("22");
            }
            if underline {
                on.push("4".into());
                off.push("24");
            }
            if reverse {
                on.push("7".into());
                off.push("27");
            }
        }

        if let Some(spec) = role.spec(self.name) {
            if self.name != ThemeName::Ansi && self.depth.bits() >= 8 {
                match self.depth {
                    ColorDepth::TrueColor => {
                        on.push(format!("38;2;{};{};{}", spec.r, spec.g, spec.b));
                        off.push("39");
                    }
                    ColorDepth::Ansi256 => {
                        on.push(format!("38;5;{}", spec.xterm256));
                        off.push("39");
                    }
                    _ => {}
                }
            } else if role == Role::Muted {
                // Dim is a style, not a color (allowed on TTY under NO_COLOR).
                if self.styles {
                    on.push("2".into());
                    off.push("22");
                }
            } else if self.depth != ColorDepth::None {
                on.push(spec.ansi_sgr.into());
                off.push("39");
            }
        }

        if on.is_empty() {
            text.to_string()
        } else {
            format!("\x1b[{}m{}\x1b[{}m", on.join(";"), text, off.join(";"))
        }
    }

    pub fn text_bold(self, s: &str) -> String {
        self.paint(s, Role::Text, true, false, false)
    }

    pub fn muted(self, s: &str) -> String {
        self.paint(s, Role::Muted, false, false, false)
    }

    pub fn accent(self, s: &str) -> String {
        self.paint(s, Role::Accent, false, false, false)
    }

    pub fn link(self, url: &str) -> String {
        self.paint(url, Role::Accent, false, true, false)
    }

    pub fn success(self, s: &str) -> String {
        self.paint(s, Role::Success, false, false, false)
    }

    pub fn warning(self, s: &str) -> String {
        self.paint(s, Role::Warning, false, false, false)
    }

    pub fn danger(self, s: &str) -> String {
        self.paint(s, Role::Danger, false, false, false)
    }

    pub fn danger_bold(self, s: &str) -> String {
        self.paint(s, Role::Danger, true, false, false)
    }

    pub fn reverse(self, s: &str) -> String {
        self.paint(s, Role::Text, false, false, true)
    }

    /// Colors ONLY the status symbol; leaves the message uncolored in terminal default foreground.
    pub fn status(self, role: Role, sym: &str, message: &str) -> String {
        format!("{} {}", self.paint(sym, role, false, false, false), message)
    }

    /// Renders a clean severity + proof glyph badge strictly within the 6 roles:
    /// - `CRITICAL`: `danger` + bold (`◆ CRIT`)
    /// - `HIGH`: `danger` (`◇ HIGH`)
    /// - `MEDIUM`: `warning` non-bold (`◇ MED`)
    /// - `LOW` / other: `muted` (`○ LOW`)
    pub fn severity_badge(self, severity: &str, proof_glyph: &str) -> String {
        let short = match severity {
            "CRITICAL" => "CRIT",
            "HIGH" => "HIGH",
            "MEDIUM" => "MED ",
            "LOW" => "LOW ",
            _ => "INFO",
        };
        let label = format!("{proof_glyph} {short}");
        match severity {
            "CRITICAL" => self.danger_bold(&label),
            "HIGH" => self.danger(&label),
            "MEDIUM" => self.warning(&label),
            _ => self.muted(&label),
        }
    }

    /// Renders a progress bar: filled = `accent`, empty = `muted`.
    pub fn progress_bar(self, pct: u8, width: usize) -> String {
        let sym = self.symbols();
        let clamped = pct.min(100) as usize;
        let filled = (clamped * width + 50) / 100;
        let empty = width.saturating_sub(filled);
        format!(
            "{}{}",
            self.accent(&sym.bar_full.repeat(filled)),
            self.muted(&sym.bar_empty.repeat(empty))
        )
    }
}

/// Computes WCAG 2.1 contrast ratio between two RGB triples (for theme self-verification).
pub fn wcag_contrast(a: (u8, u8, u8), b: (u8, u8, u8)) -> f64 {
    fn lum(rgb: (u8, u8, u8)) -> f64 {
        let chan = |v: u8| {
            let c = v as f64 / 255.0;
            if c <= 0.04045 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * chan(rgb.0) + 0.7152 * chan(rgb.1) + 0.0722 * chan(rgb.2)
    }
    let (hi, lo) = {
        let la = lum(a);
        let lb = lum(b);
        if la >= lb { (la, lb) } else { (lb, la) }
    };
    (hi + 0.05) / (lo + 0.05)
}

#[inline]
fn is_bidi_control(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}'
    )
}

#[inline]
fn needs_terminal_sanitization(input: &str, multiline: bool) -> bool {
    input.chars().any(|c| {
        let code = c as u32;
        if c == '\n' {
            !multiline
        } else {
            code <= 0x1F || (0x7F..=0x9F).contains(&code) || is_bidi_control(c)
        }
    })
}

fn sanitize_terminal_impl(input: &str, multiline: bool) -> std::borrow::Cow<'_, str> {
    if !needs_terminal_sanitization(input, multiline) {
        return std::borrow::Cow::Borrowed(input);
    }
    let bytes = input.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        let b = bytes[i];
        // 7-bit ESC sequences
        if b == 0x1B {
            if i + 1 >= len {
                break;
            }
            let next = bytes[i + 1];
            match next {
                // CSI: ESC [ ... (final byte 0x40..=0x7E)
                b'[' => {
                    i += 2;
                    while i < len {
                        let cb = bytes[i];
                        i += 1;
                        if (0x40..=0x7E).contains(&cb) {
                            break;
                        }
                    }
                }
                // OSC: ESC ] ... (BEL 0x07 | ST ESC \ | C1 ST U+009C)
                b']' => {
                    i += 2;
                    while i < len {
                        if bytes[i] == 0x07 {
                            i += 1;
                            break;
                        }
                        if bytes[i] == 0x1B && i + 1 < len && bytes[i + 1] == b'\\' {
                            i += 2;
                            break;
                        }
                        if bytes[i] == 0xC2 && i + 1 < len && bytes[i + 1] == 0x9C {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                }
                // DCS / SOS / PM / APC: ESC P|X|^|_ ... ST
                b'P' | b'X' | b'^' | b'_' => {
                    i += 2;
                    while i < len {
                        if bytes[i] == 0x1B && i + 1 < len && bytes[i + 1] == b'\\' {
                            i += 2;
                            break;
                        }
                        if bytes[i] == 0xC2 && i + 1 < len && bytes[i + 1] == 0x9C {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                }
                // 2-byte charset / mode sequences
                b'(' | b')' | b'*' | b'+' | b'#' | b'%' => {
                    i = (i + 3).min(len);
                }
                // Single-char ESC sequence (0x20..=0x7E)
                0x20..=0x7E => {
                    i += 2;
                }
                _ => {
                    i += 1;
                }
            }
            continue;
        }

        // Fast ASCII path
        if b < 0x80 {
            match b {
                b'\n' => {
                    if multiline {
                        out.push('\n');
                    } else {
                        out.push(' ');
                    }
                }
                b'\r' => {
                    if !multiline {
                        out.push(' ');
                    }
                }
                b'\t' => {
                    if multiline {
                        out.push_str("    ");
                    } else {
                        out.push(' ');
                    }
                }
                0x00..=0x1F | 0x7F => {}
                _ => out.push(b as char),
            }
            i += 1;
            continue;
        }

        // Valid UTF-8 scalar (input is &str)
        let Some(ch) = input[i..].chars().next() else {
            break;
        };
        i += ch.len_utf8();
        let code = ch as u32;

        // 8-bit C1 CSI (U+009B)
        if code == 0x9B {
            while i < len {
                let cb = bytes[i];
                i += 1;
                if (0x40..=0x7E).contains(&cb) {
                    break;
                }
            }
            continue;
        }
        // 8-bit C1 OSC/DCS/SOS/PM/APC
        if matches!(code, 0x90 | 0x98 | 0x9D | 0x9E | 0x9F) {
            while i < len {
                if code == 0x9D && bytes[i] == 0x07 {
                    i += 1;
                    break;
                }
                if bytes[i] == 0x1B && i + 1 < len && bytes[i + 1] == b'\\' {
                    i += 2;
                    break;
                }
                if bytes[i] == 0xC2 && i + 1 < len && bytes[i + 1] == 0x9C {
                    i += 2;
                    break;
                }
                i += 1;
            }
            continue;
        }
        // Remaining C1 controls (0x80..=0x9F)
        if (0x80..=0x9F).contains(&code) {
            continue;
        }
        // Trojan-Source BiDi controls rendered visibly (e.g. <U+202E>)
        // Bengali Virama (U+09CD), ZWNJ (U+200C), and ZWJ (U+200D) stay untouched.
        if is_bidi_control(ch) {
            use std::fmt::Write as _;
            let _ = write!(out, "<U+{code:04X}>");
            continue;
        }
        out.push(ch);
    }

    std::borrow::Cow::Owned(out)
}

/// Canonical linear sanitizer for multiline terminal / report text.
/// Strips 7-bit & 8-bit CSI/OSC/DCS/SOS/PM/APC, C0/C1/DEL, and `\r`; expands `\t` to 4 spaces;
/// replaces Trojan-Source BiDi controls with `<U+XXXX>`; preserves `\n` and Bengali ZWJ/ZWNJ/virama.
/// Returns `Cow::Borrowed` with zero allocation when input is already clean.
pub fn sanitize_terminal_text(input: &str) -> std::borrow::Cow<'_, str> {
    sanitize_terminal_impl(input, true)
}

/// Canonical linear sanitizer for single-line terminal cells, spans, table rows, and headers.
/// Identical to [`sanitize_terminal_text`] except `\r`, `\n`, and `\t` collapse to `' '`.
pub fn sanitize_terminal_inline(input: &str) -> std::borrow::Cow<'_, str> {
    sanitize_terminal_impl(input, false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_color_system_precedence_and_fallbacks() {
        let empty = EnvSnapshot::default();

        // 1. Default theme is ansi on TTY
        let t = CliTheme::resolve(
            None,
            ThemeName::Ansi,
            ColorChoice::Auto,
            ColorChoice::Auto,
            true,
            false,
            false,
            &empty,
        );
        assert_eq!(t.name, ThemeName::Ansi);
        assert!(t.styles);
        assert_eq!(t.depth, ColorDepth::Ansi16);
        #[cfg(not(windows))]
        assert!(t.unicode);
        #[cfg(windows)]
        {
            assert!(!t.unicode);
            let wt_env = EnvSnapshot::from_map(&HashMap::from([("WT_SESSION", "1")]));
            let t_wt = CliTheme::resolve(
                None,
                ThemeName::Ansi,
                ColorChoice::Auto,
                ColorChoice::Auto,
                true,
                false,
                false,
                &wt_env,
            );
            assert!(t_wt.unicode);
        }
        assert_eq!(t.danger("err"), "\x1b[31merr\x1b[39m");
        assert_eq!(t.muted("hint"), "\x1b[2mhint\x1b[22m");

        // 2. Pipe / non-TTY produces ZERO escape codes
        let pipe = CliTheme::resolve(
            None,
            ThemeName::Dark,
            ColorChoice::Auto,
            ColorChoice::Auto,
            false,
            false,
            false,
            &empty,
        );
        assert!(!pipe.styles);
        assert_eq!(pipe.depth, ColorDepth::None);
        assert_eq!(pipe.danger_bold("X"), "X");
        assert_eq!(pipe.muted("M"), "M");
        assert!(!pipe.danger_bold("X").contains('\x1b'));

        // 3. NO_COLOR beats FORCE_COLOR=1 (per cli-color-system.md §5!)
        let env_nc = EnvSnapshot::from_map(&HashMap::from([
            ("NO_COLOR", "1"),
            ("FORCE_COLOR", "1"),
            ("COLORTERM", "truecolor"),
        ]));
        let nc = CliTheme::resolve(
            Some(ThemeName::Dark),
            ThemeName::Ansi,
            ColorChoice::Auto,
            ColorChoice::Auto,
            true,
            false,
            false,
            &env_nc,
        );
        assert_eq!(nc.depth, ColorDepth::None);
        assert!(nc.styles); // bold/dim/reverse remain on TTY
        assert_eq!(nc.danger("err"), "err");
        assert_eq!(nc.text_bold("HEAD"), "\x1b[1mHEAD\x1b[22m");
        assert_eq!(nc.muted("dim"), "\x1b[2mdim\x1b[22m");

        // 4. --color=always overrides NO_COLOR and non-TTY
        let always = CliTheme::resolve(
            Some(ThemeName::Dark),
            ThemeName::Ansi,
            ColorChoice::Always,
            ColorChoice::Auto,
            false,
            false,
            false,
            &env_nc,
        );
        assert_eq!(always.depth, ColorDepth::TrueColor);
        assert_eq!(always.accent("hi"), "\x1b[38;2;135;175;255mhi\x1b[39m");

        // 5. FORCE_COLOR=0 disables color; FORCE_COLOR=1 enables in pipe
        let fc0 = EnvSnapshot::from_map(&HashMap::from([("FORCE_COLOR", "0")]));
        let t_fc0 = CliTheme::resolve(
            None,
            ThemeName::Ansi,
            ColorChoice::Auto,
            ColorChoice::Auto,
            true,
            false,
            false,
            &fc0,
        );
        assert_eq!(t_fc0.depth, ColorDepth::None);

        let fc1 = EnvSnapshot::from_map(&HashMap::from([
            ("FORCE_COLOR", "1"),
            ("TERM", "xterm-256color"),
        ]));
        let t_fc1 = CliTheme::resolve(
            Some(ThemeName::Light),
            ThemeName::Ansi,
            ColorChoice::Auto,
            ColorChoice::Auto,
            false,
            false,
            false,
            &fc1,
        );
        assert_eq!(t_fc1.depth, ColorDepth::Ansi256);
        assert_eq!(t_fc1.danger("x"), "\x1b[38;5;88mx\x1b[39m");

        // 6. TERM=dumb disables escape codes and switches to ASCII
        let dumb = EnvSnapshot::from_map(&HashMap::from([("TERM", "dumb")]));
        let t_dumb = CliTheme::resolve(
            None,
            ThemeName::Ansi,
            ColorChoice::Auto,
            ColorChoice::Auto,
            true,
            false,
            false,
            &dumb,
        );
        assert!(!t_dumb.styles);
        assert_eq!(t_dumb.depth, ColorDepth::None);
        assert!(!t_dumb.unicode);
        assert_eq!(t_dumb.symbols().prompt, ">");
        assert_eq!(t_dumb.symbols().ok, "[OK]");

        // 7. LC_ALL=C selects ASCII symbols
        let lc_c = EnvSnapshot::from_map(&HashMap::from([("LC_ALL", "C")]));
        let t_c = CliTheme::resolve(
            None,
            ThemeName::Ansi,
            ColorChoice::Auto,
            ColorChoice::Auto,
            true,
            false,
            false,
            &lc_c,
        );
        assert!(!t_c.unicode);
        assert_eq!(t_c.symbols().box_tl, "+");
    }

    #[test]
    fn test_solarized_safety_no_bold_on_success_or_warning() {
        let env = EnvSnapshot::default();
        let t = CliTheme::resolve(
            Some(ThemeName::Ansi),
            ThemeName::Ansi,
            ColorChoice::Always,
            ColorChoice::Auto,
            true,
            false,
            false,
            &env,
        );
        // Attempting bold on Success or Warning MUST strip SGR 1
        let s = t.paint("ok", Role::Success, true, false, false);
        let w = t.paint("warn", Role::Warning, true, false, false);
        assert_eq!(s, "\x1b[32mok\x1b[39m");
        assert_eq!(w, "\x1b[33mwarn\x1b[39m");
        // Bold on Danger is permitted (CRIT, Delete, Overwrite)
        let d = t.paint("CRIT", Role::Danger, true, false, false);
        assert_eq!(d, "\x1b[1;31mCRIT\x1b[22;39m");
    }

    #[test]
    fn test_hex_theme_wcag_contrast_exceeds_4_5() {
        for role in [
            Role::Muted,
            Role::Accent,
            Role::Success,
            Role::Warning,
            Role::Danger,
        ] {
            let dk = role.spec(ThemeName::Dark).unwrap();
            let lt = role.spec(ThemeName::Light).unwrap();
            let cd = wcag_contrast((dk.r, dk.g, dk.b), (0x1E, 0x1E, 0x1E));
            let cl = wcag_contrast((lt.r, lt.g, lt.b), (0xFF, 0xFF, 0xFF));
            assert!(cd >= 4.5, "dark {:?} contrast {:.2} < 4.5", role, cd);
            assert!(cl >= 4.5, "light {:?} contrast {:.2} < 4.5", role, cl);
        }
    }

    #[test]
    fn test_p2_b10_056_sanitize_terminal_text_and_zero_alloc_fast_path() {
        // Fast path: clean UTF-8 + Bengali conjuncts return Borrowed without allocating
        let clean = "নিরাপত্তা ক্ষ\u{200D}য ZWNJ\u{200C}x";
        assert!(matches!(
            sanitize_terminal_text(clean),
            std::borrow::Cow::Borrowed(_)
        ));
        assert!(matches!(
            sanitize_terminal_inline(clean),
            std::borrow::Cow::Borrowed(_)
        ));

        // Negative Control #1 (P2_B10_056): strip OSC 52, CSI, 8-bit C1, DCS/APC, expose BiDi, keep Bengali
        let poisoned = "\x1b]52;c;ZXYpbA==\x07\x1b[31mhi\x1b[0m\u{009B}1m!\x1bP1$r\x1b\\\x1b_apc\u{009C}\u{202E}evil নিরাপত্তা\r\nline2\tend";
        let sanitized = sanitize_terminal_text(poisoned);
        assert!(!sanitized.contains('\x1b'));
        assert!(!sanitized.contains('\x07'));
        assert!(!sanitized.contains('\r'));
        assert!(!sanitized.contains('\u{202E}'));
        assert!(sanitized.contains("<U+202E>"));
        assert!(sanitized.contains("নিরাপত্তা"));
        assert!(sanitized.contains("hi!\n") || sanitized.contains("hi!"));
        assert!(sanitized.contains("\nline2    end"));

        // Inline mode collapses newlines and tabs to single space
        let inline = sanitize_terminal_inline("a\r\nb\tc\u{2066}d");
        assert!(!inline.contains('\n'));
        assert!(!inline.contains('\r'));
        assert!(!inline.contains('\t'));
        assert_eq!(inline, "a  b c<U+2066>d");

        // Ensure dangling ESC and 8-bit OSC never panic
        assert_eq!(sanitize_terminal_text("ok\x1b"), "ok");
        assert_eq!(sanitize_terminal_text("\u{009D}0;title\x07x"), "x");
    }

    #[test]
    fn test_p2_b10_068_clicolor_zero_and_no_color_dark_theme() {
        let env_cc0 = EnvSnapshot::from_map(&HashMap::from([("CLICOLOR", "0")]));
        let t_cc0 = CliTheme::resolve(
            Some(ThemeName::Dark),
            ThemeName::Ansi,
            ColorChoice::Auto,
            ColorChoice::Auto,
            true,
            false,
            false,
            &env_cc0,
        );
        assert_eq!(t_cc0.depth, ColorDepth::None);

        let env_nc = EnvSnapshot::from_map(&HashMap::from([
            ("NO_COLOR", "1"),
            ("COLORTERM", "truecolor"),
        ]));
        let t_nc = CliTheme::resolve(
            Some(ThemeName::Dark),
            ThemeName::Ansi,
            ColorChoice::Auto,
            ColorChoice::Auto,
            true,
            false,
            false,
            &env_nc,
        );
        assert_eq!(t_nc.depth, ColorDepth::None);
        assert!(!t_nc.danger("CRITICAL").contains('\x1b'));
    }
}
