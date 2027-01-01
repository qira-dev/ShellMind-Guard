//! Localhost HTTP inspection proxy TUI (`smg proxy`): live request history,
//! Repeater (replay), Base64/URL/JWT decoder, bounded wordlist fuzzer, and
//! entry export. The proxy engine lives in the root crate and pushes
//! [`ProxyEntry`] snapshots into the shared history this view renders.

use crate::theme::TuiTheme;
use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE, URL_SAFE_NO_PAD};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::Frame;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::Style;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use smg_core::{
    CliTheme, ColorChoice, ThemeName, sanitize_terminal_inline, sanitize_terminal_text,
};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_INTRUDER_WORDS: usize = 100;
const INTRUDER_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_CAPTURE_IN_VIEW: usize = 64 * 1024;
const MAX_DECODER_INPUT_BYTES: usize = 256 * 1024;
const MAX_PASTE_BYTES: usize = 8 * 1024;

/// One captured proxy transaction (filled by the root proxy engine).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyEntry {
    pub id: u64,
    pub ts_unix_ms: u64,
    /// "http" = fully intercepted plain HTTP; "tls" = HTTPS CONNECT tunnel (logged, not decrypted).
    pub kind: String,
    pub method: String,
    pub url: String,
    pub status: u16,
    pub req_headers: String,
    pub req_body: String,
    pub resp_headers: String,
    pub resp_body: String,
    pub duration_ms: u128,
    pub replay_of: Option<u64>,
}

/// Live counters shared between the proxy engine and this TUI.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProxySummary {
    pub bind: String,
    pub connections: u64,
    pub http_intercepted: u64,
    pub https_tunneled: u64,
    pub errors: u64,
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn b64url_decode(segment: &str) -> Option<Vec<u8>> {
    let bare = segment.trim().trim_end_matches('=');
    let mut padded = bare.to_string();
    while !padded.len().is_multiple_of(4) {
        padded.push('=');
    }
    URL_SAFE.decode(padded.as_bytes()).ok()
}

fn pretty_json(raw: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(raw).ok()?;
    serde_json::to_string_pretty(&value).ok()
}

fn pct_decode(s: &str) -> String {
    let mut bytes = Vec::with_capacity(s.len());
    let raw = s.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%'
            && i + 2 < raw.len()
            && raw[i + 1].is_ascii_hexdigit()
            && raw[i + 2].is_ascii_hexdigit()
            && let Ok(hex) = std::str::from_utf8(&raw[i + 1..i + 3])
            && let Ok(v) = u8::from_str_radix(hex, 16)
        {
            bytes.push(v);
            i += 3;
            continue;
        }
        bytes.push(if raw[i] == b'+' { b' ' } else { raw[i] });
        i += 1;
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Deterministic multi-format decoder: Base64 (std + URL-safe) -> URL -> JWT.
/// Caps input at 256 KiB and sanitizes every decoded output against ANSI/OSC/BiDi injection (`P2_B7_029`).
pub fn decode_all(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return out;
    }
    let mut cut = trimmed.len().min(MAX_DECODER_INPUT_BYTES);
    while cut > 0 && !trimmed.is_char_boundary(cut) {
        cut -= 1;
    }
    let bounded = &trimmed[..cut];
    let is_b64ish = bounded
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '-' | '_' | '='));
    if is_b64ish {
        if let Ok(decoded) = STANDARD.decode(bounded) {
            let lossy = String::from_utf8_lossy(&decoded);
            out.push(("Base64".into(), sanitize_terminal_text(&lossy).into_owned()));
        } else if let Ok(decoded) = URL_SAFE_NO_PAD.decode(bounded.trim_end_matches('=')) {
            let lossy = String::from_utf8_lossy(&decoded);
            out.push((
                "Base64-URL".into(),
                sanitize_terminal_text(&lossy).into_owned(),
            ));
        }
    }
    if bounded.contains('%') {
        let dec = pct_decode(bounded);
        out.push(("URL".into(), sanitize_terminal_text(&dec).into_owned()));
    }
    let parts: Vec<&str> = bounded.split('.').collect();
    if parts.len() == 3
        && let (Some(header), Some(payload)) = (
            b64url_decode(parts[0]).and_then(|b| pretty_json(&b)),
            b64url_decode(parts[1]).and_then(|b| pretty_json(&b)),
        )
    {
        out.push((
            "JWT Header".into(),
            sanitize_terminal_text(&header).into_owned(),
        ));
        out.push((
            "JWT Payload".into(),
            sanitize_terminal_text(&payload).into_owned(),
        ));
    }
    out
}

fn is_forbidden_imds_or_link_local_ip(ip: std::net::IpAddr) -> bool {
    match ip {
        std::net::IpAddr::V4(v4) => {
            v4.octets()[0] == 0
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.octets() == [100, 100, 100, 200]
                || v4.octets() == [192, 0, 0, 192]
        }
        std::net::IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                is_forbidden_imds_or_link_local_ip(std::net::IpAddr::V4(mapped))
            } else {
                let segs = v6.segments();
                v6.is_unspecified()
                    || (segs[0] & 0xffc0) == 0xfe80
                    || (segs[0] == 0xfd00 && segs[1] == 0x0ec2)
                    || (segs[0] == 0x0064
                        && segs[1] == 0xff9b
                        && segs[2] == 0
                        && segs[3] == 0
                        && segs[4] == 0
                        && segs[5] == 0)
            }
        }
    }
}

fn is_lab_host_or_ip(clean_host: &str, addrs: &[std::net::SocketAddr]) -> bool {
    if clean_host == "localhost" || clean_host.ends_with(".localhost") {
        return true;
    }
    !addrs.is_empty()
        && addrs.iter().all(|a| {
            let ip = a.ip();
            ip.is_loopback() || matches!(ip, std::net::IpAddr::V4(v4) if v4.is_private())
        })
}

/// Fail-closed URL validation + DNS resolution returning pinned `SocketAddr`s so Repeater & Intruder
/// cannot suffer DNS-rebinding TOCTOU (`P2_B7_002`, `P2_B10_013`, `P2_B10_060`).
fn validate_and_resolve_proxy_tui_url(
    raw_url: &str,
) -> Result<(reqwest::Url, String, Vec<std::net::SocketAddr>)> {
    use std::net::ToSocketAddrs;
    let parsed = reqwest::Url::parse(raw_url.trim())
        .with_context(|| format!("invalid target URL '{raw_url}'"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        bail!("unsupported URL scheme '{}'", parsed.scheme());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("refusing URL with embedded credentials");
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("target URL is missing host"))?;
    let clean = host
        .trim()
        .trim_matches(['[', ']'])
        .trim_end_matches('.')
        .to_ascii_lowercase();
    if matches!(
        clean.as_str(),
        "metadata.google.internal"
            | "metadata.goog"
            | "metadata.azure.com"
            | "169.254.169.254"
            | "instance-data"
            | "instance-data.ec2.internal"
    ) {
        bail!("refusing cloud metadata host '{host}'");
    }
    let port = parsed.port_or_known_default().unwrap_or(80);
    if let Ok(ip) = clean.parse::<std::net::IpAddr>() {
        if is_forbidden_imds_or_link_local_ip(ip) {
            bail!("refusing cloud metadata / link-local / unspecified IP '{ip}'");
        }
        return Ok((parsed, clean, vec![std::net::SocketAddr::new(ip, port)]));
    }
    let addrs: Vec<std::net::SocketAddr> = (clean.as_str(), port)
        .to_socket_addrs()
        .with_context(|| format!("SSRF guard: DNS resolution failed for '{host}'"))?
        .collect();
    if addrs.is_empty() {
        bail!("SSRF guard: DNS returned no addresses for '{host}'");
    }
    for addr in &addrs {
        if is_forbidden_imds_or_link_local_ip(addr.ip()) {
            bail!(
                "refusing host '{host}' resolving to cloud metadata / link-local / unspecified IP '{}'",
                addr.ip()
            );
        }
    }
    Ok((parsed, clean, addrs))
}

/// Unconditional IMDS / link-local / unspecified host deny on final substituted
/// Repeater & Intruder destination URLs (Council T5 / `P2_B10_060`).
#[cfg(test)]
fn validate_proxy_tui_url(raw_url: &str) -> Result<reqwest::Url> {
    validate_and_resolve_proxy_tui_url(raw_url).map(|(u, _, _)| u)
}

fn build_pinned_client(
    host: &str,
    addrs: &[std::net::SocketAddr],
    timeout: Duration,
    allow_lab_self_signed: bool,
) -> Result<Client> {
    let mut cb = Client::builder()
        .timeout(timeout)
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(host, addrs);
    if allow_lab_self_signed && is_lab_host_or_ip(host, addrs) {
        // Only accept self-signed certs for local loopback/RFC1918 lab hosts.
        cb = cb.danger_accept_invalid_certs(true); // smg-ignore: SMG-CFG-TLS
    }
    Ok(cb.build()?)
}

/// Replays a captured intercepted-HTTP request (Repeater) with fail-closed DNS pinning and
/// `Policy::none()` redirect lock so redirects/DNS-rebinding cannot reach IMDS/link-local hosts.
pub fn replay_entry(_client: &Client, entry: &ProxyEntry) -> Result<ProxyEntry> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    if entry.kind != "http" && entry.kind != "https" {
        bail!(
            "kind '{}' cannot be replayed; only intercepted HTTP/HTTPS requests can",
            entry.kind
        );
    }
    let (parsed, clean_host, addrs) = validate_and_resolve_proxy_tui_url(&entry.url)?;
    let pinned_client = build_pinned_client(&clean_host, &addrs, Duration::from_secs(10), true)?;
    let method = reqwest::Method::from_bytes(entry.method.as_bytes())
        .with_context(|| format!("invalid replay method '{}'", entry.method))?;
    let mut req = pinned_client.request(method, parsed);
    for line in entry.req_headers.lines() {
        let Some((k, v)) = line.split_once(": ") else {
            continue;
        };
        let kl = k.to_ascii_lowercase();
        if matches!(
            kl.as_str(),
            "host" | "content-length" | "connection" | "accept-encoding" | "proxy-connection"
        ) {
            continue;
        }
        let Ok(hname) = reqwest::header::HeaderName::from_bytes(k.trim().as_bytes()) else {
            continue;
        };
        let Ok(hval) = reqwest::header::HeaderValue::from_str(v.trim()) else {
            continue;
        };
        req = req.header(hname, hval);
    }
    if !entry.req_body.is_empty() {
        req = req.body(entry.req_body.clone());
    }
    let started = Instant::now();
    let resp = req.send()?;
    let status = resp.status().as_u16();
    // Never follow redirects to forbidden metadata/link-local targets; surface redirect location clearly.
    if resp.status().is_redirection()
        && let Some(loc) = resp.headers().get(reqwest::header::LOCATION)
        && let Ok(loc_str) = loc.to_str()
        && let Ok(base_url) = reqwest::Url::parse(&entry.url)
        && let Ok(target) = base_url.join(loc_str)
        && validate_and_resolve_proxy_tui_url(target.as_str()).is_err()
    {
        bail!(
            "refused redirect to blocked target '{}'",
            sanitize_terminal_inline(target.as_str())
        );
    }
    let mut resp_headers = String::new();
    for (k, v) in resp.headers().iter() {
        resp_headers.push_str(&format!(
            "{}: {}\r\n",
            k.as_str(),
            v.to_str().unwrap_or("<binary>")
        ));
    }
    let mut bytes = Vec::new();
    let _ = std::io::Read::read_to_end(
        &mut std::io::Read::take(resp, (MAX_CAPTURE_IN_VIEW + 1) as u64),
        &mut bytes,
    );
    let elapsed_ms = started.elapsed().as_millis();
    let body = if bytes.len() > MAX_CAPTURE_IN_VIEW {
        String::from_utf8_lossy(&bytes[..MAX_CAPTURE_IN_VIEW]).into_owned()
    } else {
        String::from_utf8_lossy(&bytes).into_owned()
    };
    Ok(ProxyEntry {
        id: 0,
        ts_unix_ms: now_unix_ms(),
        kind: entry.kind.clone(),
        method: entry.method.clone(),
        url: entry.url.clone(),
        status,
        req_headers: entry.req_headers.clone(),
        req_body: entry.req_body.clone(),
        resp_headers,
        resp_body: body,
        duration_ms: elapsed_ms,
        replay_of: Some(entry.id),
    })
}

/// Bounded wordlist fuzzer (Intruder): GET `{url}` with `{FUZZ}` replaced per word.
/// Returns `(word, status, body_len)` where `status == 0` on SSRF block or network error.
pub fn intruder_run(
    url_template: &str,
    words: &[String],
    timeout: Duration,
) -> Vec<(String, u16, usize)> {
    intruder_run_detailed(url_template, words, timeout)
        .into_iter()
        .map(|(w, st, len, _note)| (w, st, len))
        .collect()
}

/// Detailed Intruder runner distinguishing SSRF-blocked vs network/timeout errors when `status == 0` (`P2_B7_055`).
fn intruder_run_detailed(
    url_template: &str,
    words: &[String],
    timeout: Duration,
) -> Vec<(String, u16, usize, &'static str)> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut results = Vec::new();
    for word in words.iter().take(MAX_INTRUDER_WORDS) {
        let url = url_template.replace("{FUZZ}", word);
        let Ok((parsed, clean_host, addrs)) = validate_and_resolve_proxy_tui_url(&url) else {
            results.push((word.clone(), 0, 0, "SSRF_BLOCKED"));
            continue;
        };
        let Ok(client) = build_pinned_client(&clean_host, &addrs, timeout, false) else {
            results.push((word.clone(), 0, 0, "NET_ERR"));
            continue;
        };
        let outcome = match client.get(parsed).send() {
            Ok(resp) => {
                let status = resp.status().as_u16();
                let mut buf = Vec::new();
                let _ = std::io::Read::read_to_end(
                    &mut std::io::Read::take(resp, MAX_CAPTURE_IN_VIEW as u64),
                    &mut buf,
                );
                (word.clone(), status, buf.len(), "")
            }
            Err(_) => (word.clone(), 0, 0, "NET_ERR"),
        };
        results.push(outcome);
    }
    results
}

const DIFF_MAX_LINES: usize = 1_500;

/// Line-based LCS diff: `' '` = same, `'-'` = only in `a`, `'+'` = only in `b`.
/// Uses identical fast-path + flat `Vec<u32>` DP buffer, bounded to `DIFF_MAX_LINES` per side
/// with an explicit truncation marker line when exceeded.
pub fn diff_lines(a: &str, b: &str) -> Vec<(char, String)> {
    if a == b {
        return a
            .lines()
            .take(DIFF_MAX_LINES)
            .map(|l| (' ', l.to_string()))
            .collect();
    }
    let all_a: Vec<&str> = a.lines().collect();
    let all_b: Vec<&str> = b.lines().collect();
    let truncated = all_a.len() > DIFF_MAX_LINES || all_b.len() > DIFF_MAX_LINES;
    let la = &all_a[..all_a.len().min(DIFF_MAX_LINES)];
    let lb = &all_b[..all_b.len().min(DIFF_MAX_LINES)];
    let n = la.len();
    let m = lb.len();
    let stride = m + 1;
    let mut dp = vec![0u32; (n + 1) * stride];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i * stride + j] = if la[i] == lb[j] {
                dp[(i + 1) * stride + (j + 1)] + 1
            } else {
                dp[(i + 1) * stride + j].max(dp[i * stride + (j + 1)])
            };
        }
    }
    let mut out = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    while i < n && j < m {
        if la[i] == lb[j] {
            out.push((' ', la[i].to_string()));
            i += 1;
            j += 1;
        } else if dp[(i + 1) * stride + j] >= dp[i * stride + (j + 1)] {
            out.push(('-', la[i].to_string()));
            i += 1;
        } else {
            out.push(('+', lb[j].to_string()));
            j += 1;
        }
    }
    while i < n {
        out.push(('-', la[i].to_string()));
        i += 1;
    }
    while j < m {
        out.push(('+', lb[j].to_string()));
        j += 1;
    }
    if truncated {
        out.push((
            ' ',
            format!(
                "... diff truncated at {DIFF_MAX_LINES} lines (export entries for full comparison)"
            ),
        ));
    }
    out
}

fn entry_transaction_text(entry: &ProxyEntry) -> String {
    format!(
        "{} {}\r\n{}\r\n{}\n--- response ({} {}) ---\r\n{}\r\n{}",
        entry.method,
        entry.url,
        entry.req_headers,
        entry.req_body,
        entry.status,
        entry.duration_ms,
        entry.resp_headers,
        entry.resp_body
    )
}

// ---------------------------------------------------------------------------
// TUI
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Default)]
struct IntruderState {
    url_field: String,
    wordlist_field: String,
    focus: usize, // 0 url, 1 wordlist
    results: Vec<(String, u16, usize, &'static str)>,
    message: Option<String>,
}

enum Modal {
    None,
    Decoder(Vec<(String, String)>, u16),
    Intruder(IntruderState),
    Diff(Vec<(char, String)>, u64, u64, u16),
}

struct App {
    entries: Arc<Mutex<Vec<Arc<ProxyEntry>>>>,
    summary: Arc<Mutex<ProxySummary>>,
    list_state: ListState,
    selected_id: Option<u64>,
    focus: usize, // 0 = history, 1 = request pane, 2 = response pane
    req_scroll: u16,
    resp_scroll: u16,
    modal: Modal,
    quit: bool,
    status_message: Option<String>,
    compare_from: Option<u64>,
    theme: TuiTheme,
}

impl App {
    fn selected(&self) -> Option<Arc<ProxyEntry>> {
        let entries = self.entries.lock().ok()?;
        if let Some(target_id) = self.selected_id
            && let Some(found) = entries.iter().rev().take(500).find(|e| e.id == target_id)
        {
            return Some(found.clone());
        }
        let idx = self.list_state.selected()?;
        let display_len = entries.len().min(500);
        if idx >= display_len {
            return None;
        }
        let logical_idx = entries.len().checked_sub(1 + idx)?;
        entries.get(logical_idx).cloned()
    }

    fn sync_selection(&mut self) {
        let Ok(entries) = self.entries.lock() else {
            return;
        };
        let display_len = entries.len().min(500);
        if display_len == 0 {
            self.selected_id = None;
            self.list_state.select(None);
            return;
        }
        if let Some(target_id) = self.selected_id
            && let Some(vis_idx) = entries
                .iter()
                .rev()
                .take(500)
                .position(|e| e.id == target_id)
        {
            self.list_state.select(Some(vis_idx));
            return;
        }
        let idx = self.list_state.selected().unwrap_or(0).min(display_len - 1);
        self.list_state.select(Some(idx));
        if let Some(logical_idx) = entries.len().checked_sub(1 + idx) {
            self.selected_id = entries.get(logical_idx).map(|e| e.id);
        }
    }

    fn select_next(&mut self, delta: i64) {
        self.sync_selection();
        let Ok(entries) = self.entries.lock() else {
            return;
        };
        let len = entries.len().min(500);
        if len == 0 {
            return;
        }
        let current = self.list_state.selected().unwrap_or(0) as i64;
        let next = (current + delta).clamp(0, len as i64 - 1) as usize;
        self.list_state.select(Some(next));
        self.selected_id = entries
            .len()
            .checked_sub(1 + next)
            .and_then(|i| entries.get(i).map(|e| e.id));
        self.req_scroll = 0;
        self.resp_scroll = 0;
    }

    fn push_entry(&mut self, entry: ProxyEntry) {
        let id = {
            let mut entries = match self.entries.lock() {
                Ok(e) => e,
                Err(_) => return,
            };
            const MAX_ENTRIES: usize = 5_000;
            let id = entries.iter().map(|e| e.id).max().unwrap_or(0) + 1;
            entries.push(Arc::new(ProxyEntry { id, ..entry }));
            if entries.len() > MAX_ENTRIES {
                let overflow = entries.len() - MAX_ENTRIES;
                entries.drain(0..overflow);
            }
            id
        };
        self.selected_id = Some(id);
        self.list_state.select(Some(0));
        self.status_message = Some(format!("entry #{id} captured"));
    }
}

fn detail_lines(content: &str, theme: TuiTheme) -> Vec<Line<'static>> {
    content
        .lines()
        .take(2_000)
        .enumerate()
        .map(|(i, l)| {
            let style = if i == 0 {
                theme.text_bold()
            } else {
                theme.text()
            };
            let clean = sanitize_terminal_inline(l.trim_end_matches('\r')).into_owned();
            Line::from(Span::styled(clean, style))
        })
        .collect()
}

fn status_style(status: u16, theme: TuiTheme) -> Style {
    match status {
        200..=299 => theme.success(),
        300..=399 => theme.accent(),
        400..=499 => theme.warning(),
        500..=599 => theme.danger(),
        _ => theme.muted(),
    }
}

fn draw(f: &mut Frame, app: &mut App) {
    let area = f.area();
    if area.width < 4 || area.height < 4 {
        return;
    }
    let theme = app.theme;
    let sym = theme.symbols();
    let summary = app
        .summary
        .lock()
        .ok()
        .map(|s| s.clone())
        .unwrap_or_default();
    let entries_len = app.entries.lock().map(|e| e.len()).unwrap_or(0);

    let toast_h = u16::from(app.status_message.is_some());
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(4),
            Constraint::Length(toast_h),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .split(area);

    // Clean single-line header (zero background pills!)
    let header = Line::from(vec![
        Span::styled(" smg proxy", theme.text_bold()),
        Span::styled(
            format!("  {}  ", sanitize_terminal_inline(&summary.bind)),
            theme.muted(),
        ),
        Span::styled(format!("{} ", sym.ok), theme.success()),
        Span::styled(
            format!(
                "conns: {} {} http: {} {} tls: {} {} errors: {} {} captured: {}",
                summary.connections,
                sym.dot,
                summary.http_intercepted,
                sym.dot,
                summary.https_tunneled,
                sym.dot,
                summary.errors,
                sym.dot,
                entries_len
            ),
            theme.muted(),
        ),
    ]);
    f.render_widget(Paragraph::new(header), chunks[0]);
    f.render_widget(
        Paragraph::new(Line::from(Span::styled(
            sym.hr.repeat(chunks[1].width as usize),
            theme.muted(),
        ))),
        chunks[1],
    );

    let main = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(38),
            Constraint::Length(3),
            Constraint::Min(24),
        ])
        .split(chunks[2]);

    // History list (newest first) with `❯` + reverse video (ZERO background fills!).
    app.sync_selection();
    let sel_vis = app.list_state.selected();
    let items: Vec<ListItem> = {
        let entries = app.entries.lock(); // smg-ignore: SMG-ENG-DEADLOCK
        match entries {
            Ok(entries) => entries
                .iter()
                .rev()
                .take(500)
                .enumerate()
                .map(|(i, e)| {
                    let is_sel = sel_vis == Some(i);
                    let kind_tag = if e.kind == "tls" { "TLS " } else { "HTTP" };
                    let replay_tag = if e.replay_of.is_some() { " [R]" } else { "" };
                    let status_txt = if e.status == 0 {
                        "  -".to_string()
                    } else {
                        format!("{:>3}", e.status)
                    };
                    let url_txt = format!(
                        "{} {}{}",
                        sanitize_terminal_inline(&e.method),
                        sanitize_terminal_inline(&e.url),
                        replay_tag
                    );
                    ListItem::new(Line::from(vec![
                        Span::styled(
                            if is_sel {
                                format!("{} ", sym.prompt)
                            } else {
                                "  ".to_string()
                            },
                            theme.accent(),
                        ),
                        Span::styled(format!("{kind_tag} "), theme.muted()),
                        Span::styled(format!("{status_txt} "), status_style(e.status, theme)),
                        if is_sel {
                            Span::styled(format!(" {url_txt} "), theme.reverse_bold())
                        } else {
                            Span::styled(url_txt, theme.text())
                        },
                    ]))
                })
                .collect(),
            Err(_) => Vec::new(),
        }
    };
    let hist_hdr = if app.focus == 0 {
        format!("HISTORY {}", sym.dot)
    } else {
        "HISTORY".to_string()
    };
    let hist_chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(1)])
        .split(main[0]);
    f.render_widget(
        Paragraph::new(Line::from(Span::styled(
            format!(" {hist_hdr}"),
            if app.focus == 0 {
                theme.accent_bold()
            } else {
                theme.text_bold()
            },
        ))),
        hist_chunks[0],
    );
    f.render_stateful_widget(List::new(items), hist_chunks[1], &mut app.list_state);

    let vrule: Vec<Line> = (0..main[1].height)
        .map(|_| Line::from(Span::styled(format!(" {} ", sym.vr), theme.muted())))
        .collect();
    f.render_widget(Paragraph::new(vrule), main[1]);

    // Detail panes (borderless hairline split)
    let detail = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage(48),
            Constraint::Length(1),
            Constraint::Min(3),
        ])
        .split(main[2]);

    let selected = app.selected();
    if let Some(entry) = selected {
        let req_content = format!(
            "{} {}\r\n{}\r\n{}",
            entry.method, entry.url, entry.req_headers, entry.req_body
        );
        let req_title = if let Some(orig) = entry.replay_of {
            format!("REQUEST (replay of #{orig})")
        } else {
            format!("REQUEST #{}", entry.id)
        };
        let req_split = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(detail[0]);
        f.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(
                    req_title,
                    if app.focus == 1 {
                        theme.accent_bold()
                    } else {
                        theme.text_bold()
                    },
                ),
                Span::styled(format!("  {}ms", entry.duration_ms), theme.muted()),
            ])),
            req_split[0],
        );
        f.render_widget(
            Paragraph::new(detail_lines(&req_content, theme))
                .wrap(Wrap { trim: false })
                .scroll((app.req_scroll, 0)),
            req_split[1],
        );

        f.render_widget(
            Paragraph::new(Line::from(Span::styled(
                sym.hr.repeat(detail[1].width as usize),
                theme.muted(),
            ))),
            detail[1],
        );

        let resp_content = format!("{}\r\n{}", entry.resp_headers, entry.resp_body);
        let resp_split = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(1), Constraint::Min(1)])
            .split(detail[2]);
        f.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(
                    "RESPONSE ",
                    if app.focus == 2 {
                        theme.accent_bold()
                    } else {
                        theme.text_bold()
                    },
                ),
                Span::styled(
                    if entry.status == 0 {
                        "TUNNEL".to_string()
                    } else {
                        entry.status.to_string()
                    },
                    status_style(entry.status, theme),
                ),
            ])),
            resp_split[0],
        );
        f.render_widget(
            Paragraph::new(detail_lines(&resp_content, theme))
                .wrap(Wrap { trim: false })
                .scroll((app.resp_scroll, 0)),
            resp_split[1],
        );
    } else {
        f.render_widget(
            Paragraph::new(Line::from(Span::styled(
                format!(
                    "No captured traffic yet {} point your app/browser at the proxy.",
                    sym.dot
                ),
                theme.muted(),
            ))),
            main[2],
        );
    }

    if let Some(ref msg) = app.status_message {
        f.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(format!(" {} ", sym.info), theme.accent()),
                Span::styled(sanitize_terminal_inline(msg).into_owned(), theme.text()),
                Span::styled("  (Esc dismiss)", theme.muted()),
            ])),
            chunks[3],
        );
    }

    f.render_widget(
        Paragraph::new(Line::from(Span::styled(
            sym.hr.repeat(chunks[4].width as usize),
            theme.muted(),
        ))),
        chunks[4],
    );

    // Compact 80-column-safe keybar (66 chars — never clips on 80x24 and never replaced by toasts!)
    let mut help_spans = vec![Span::raw(" ")];
    for (k, lbl) in [
        ("j/k", " sel  "),
        ("Tab", " pane  "),
        ("r", " replay  "),
        ("d", " dec  "),
        ("i", " fuzz  "),
        ("x", " diff  "),
        ("e", " exp  "),
        ("q", " quit"),
    ] {
        help_spans.push(Span::styled(k, theme.accent()));
        help_spans.push(Span::styled(lbl, theme.muted()));
    }
    f.render_widget(Paragraph::new(Line::from(help_spans)), chunks[5]);

    match &app.modal {
        Modal::Decoder(decoded, scroll) => draw_decoder_modal(f, decoded, *scroll, theme),
        Modal::Intruder(state) => draw_intruder_modal(f, state, theme),
        Modal::Diff(diff, from_id, to_id, scroll) => {
            draw_diff_modal(f, diff, *from_id, *to_id, *scroll, theme)
        }
        Modal::None => {}
    }
}

fn centered_rect(width: u16, height: u16, area: ratatui::layout::Rect) -> ratatui::layout::Rect {
    let w = width.min(area.width.saturating_sub(2)).max(10);
    let h = height.min(area.height.saturating_sub(2)).max(6);
    let popup = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Fill(1),
            Constraint::Length(h),
            Constraint::Fill(1),
        ])
        .split(area);
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Fill(1),
            Constraint::Length(w),
            Constraint::Fill(1),
        ])
        .split(popup[1])[1]
}

fn draw_decoder_modal(f: &mut Frame, decoded: &[(String, String)], scroll: u16, theme: TuiTheme) {
    let area = centered_rect(76, 20, f.area());
    f.render_widget(Clear, area);
    let mut lines: Vec<Line> = Vec::new();
    if decoded.is_empty() {
        lines.push(Line::from(Span::styled(
            "(no decodable content)",
            theme.muted(),
        )));
    }
    for (name, value) in decoded {
        lines.push(Line::from(Span::styled(
            format!(
                "{} {}",
                theme.symbols().hr.repeat(2),
                sanitize_terminal_inline(name)
            ),
            theme.text_bold(),
        )));
        for l in value.lines().take(200) {
            lines.push(Line::from(Span::styled(
                format!("  {}", sanitize_terminal_inline(l)),
                theme.text(),
            )));
        }
    }
    let inner_h = area.height.saturating_sub(2) as usize;
    let inner_w = area.width.saturating_sub(2).max(1) as usize;
    let wrapped_rows: usize = lines
        .iter()
        .map(|l| {
            let w: usize = l.spans.iter().map(|s| s.width()).sum();
            w.max(1).div_ceil(inner_w)
        })
        .sum();
    let max_scroll = wrapped_rows.saturating_sub(inner_h).min(u16::MAX as usize) as u16;
    let clamped_scroll = scroll.min(max_scroll);
    let title = format!(
        "Decoder (j/k scroll {} Esc close {} L{})",
        theme.symbols().dot,
        theme.symbols().dot,
        clamped_scroll + 1
    );
    f.render_widget(
        Paragraph::new(lines)
            .block(theme.box_block(&title, true))
            .wrap(Wrap { trim: false })
            .scroll((clamped_scroll, 0)),
        area,
    );
}

fn draw_intruder_modal(f: &mut Frame, state: &IntruderState, theme: TuiTheme) {
    let sym = theme.symbols();
    let area = centered_rect(84, 22, f.area());
    f.render_widget(Clear, area);
    let title = format!(
        "Intruder ({{FUZZ}}, GET, max 100 words {} Esc closes)",
        sym.dot
    );
    let block = theme.box_block(&title, true);
    let inner = block.inner(area);
    f.render_widget(block, area);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(1),
        ])
        .split(inner);

    let cursor = |on: bool| {
        if on {
            format!("{} ", sym.prompt)
        } else {
            "  ".into()
        }
    };
    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(cursor(state.focus == 0), theme.accent()),
            Span::styled("URL template: ", theme.muted()),
            Span::styled(
                sanitize_terminal_inline(&state.url_field).into_owned(),
                theme.text(),
            ),
        ])),
        rows[0],
    );
    f.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(cursor(state.focus == 1), theme.accent()),
            Span::styled("Wordlist file: ", theme.muted()),
            Span::styled(
                sanitize_terminal_inline(&state.wordlist_field).into_owned(),
                theme.text(),
            ),
        ])),
        rows[2],
    );
    // Real terminal cursor positioned inside the active input field and clamped within frame
    let active_row = if state.focus == 0 { rows[0] } else { rows[2] };
    let active_prefix_w = Span::raw(sym.prompt).width()
        + 1
        + if state.focus == 0 {
            "URL template: ".len()
        } else {
            "Wordlist file: ".len()
        };
    let active_val_w = if state.focus == 0 {
        Span::raw(sanitize_terminal_inline(&state.url_field)).width()
    } else {
        Span::raw(sanitize_terminal_inline(&state.wordlist_field)).width()
    };
    let frame_area = f.area();
    if active_row.width > 4
        && active_row.height > 0
        && frame_area.width > 0
        && frame_area.height > 0
    {
        let cx = (active_row
            .x
            .saturating_add((active_prefix_w + active_val_w) as u16))
        .min(active_row.x + active_row.width.saturating_sub(1))
        .min(frame_area.x + frame_area.width.saturating_sub(1));
        let cy = active_row.y.clamp(
            frame_area.y,
            frame_area.y + frame_area.height.saturating_sub(1),
        );
        f.set_cursor_position((cx, cy));
    }
    if let Some(msg) = &state.message {
        f.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(format!("{} ", sym.info), theme.accent()),
                Span::styled(sanitize_terminal_inline(msg).into_owned(), theme.text()),
            ])),
            rows[4],
        );
    }
    let result_items: Vec<ListItem> = state
        .results
        .iter()
        .map(|(word, status, len, note)| {
            let status_txt = if *status == 0 && !note.is_empty() {
                format!("{note:<12} ")
            } else {
                format!("{status:>3} ")
            };
            ListItem::new(Line::from(vec![
                Span::styled(status_txt, status_style(*status, theme)),
                Span::styled(format!("{len:>6}B "), theme.muted()),
                Span::styled(sanitize_terminal_inline(word).into_owned(), theme.text()),
            ]))
        })
        .collect();
    f.render_widget(
        List::new(result_items).block(
            Block::default()
                .borders(Borders::TOP)
                .border_set(theme.border_set())
                .border_style(theme.muted())
                .title(Span::styled(" Results ", theme.text_bold())),
        ),
        rows[5],
    );
}

fn draw_diff_modal(
    f: &mut Frame,
    diff: &[(char, String)],
    from_id: u64,
    to_id: u64,
    scroll: u16,
    theme: TuiTheme,
) {
    let area = centered_rect(88, 24, f.area());
    f.render_widget(Clear, area);
    let mut lines: Vec<Line> = Vec::new();
    let same = diff.iter().filter(|(t, _)| *t == ' ').count();
    let removed = diff.iter().filter(|(t, _)| *t == '-').count();
    let added = diff.iter().filter(|(t, _)| *t == '+').count();
    lines.push(Line::from(Span::styled(
        format!(" #{from_id} -> #{to_id}   same: {same}   removed: {removed}   added: {added} "),
        theme.reverse_bold(),
    )));
    for (tag, text) in diff.iter().take(900) {
        let style = match tag {
            '-' => theme.danger(),
            '+' => theme.success(),
            _ => theme.text(),
        };
        lines.push(Line::from(Span::styled(
            format!("{tag} {}", sanitize_terminal_inline(text)),
            style,
        )));
    }
    if diff.len() > 900 {
        lines.push(Line::from(Span::styled(
            format!(
                " ... {} more lines (export entries with `e` for the full text)",
                diff.len() - 900
            ),
            theme.muted(),
        )));
    }
    let inner_h = area.height.saturating_sub(2) as usize;
    let max_scroll = lines.len().saturating_sub(inner_h).min(u16::MAX as usize) as u16;
    let clamped_scroll = scroll.min(max_scroll);
    let title = format!(
        "Compare {} line diff A -> B (j/k scroll {} Esc closes {} L{})",
        theme.symbols().dot,
        theme.symbols().dot,
        theme.symbols().dot,
        clamped_scroll + 1
    );
    f.render_widget(
        Paragraph::new(lines)
            .block(theme.box_block(&title, true))
            .wrap(Wrap { trim: false })
            .scroll((clamped_scroll, 0)),
        area,
    );
}

/// Blocking TUI loop using default resolved CLI Color System v1.0 theme.
pub fn run_proxy_tui(
    entries: Arc<Mutex<Vec<Arc<ProxyEntry>>>>,
    summary: Arc<Mutex<ProxySummary>>,
) -> Result<()> {
    let theme = TuiTheme::from_process(
        None,
        ThemeName::Ansi,
        ColorChoice::Auto,
        ColorChoice::Auto,
        false,
        false,
    );
    run_proxy_tui_with_theme(entries, summary, theme.inner)
}

/// Blocking TUI loop with an explicit resolved [`CliTheme`].
pub fn run_proxy_tui_with_theme(
    entries: Arc<Mutex<Vec<Arc<ProxyEntry>>>>,
    summary: Arc<Mutex<ProxySummary>>,
    cli_theme: CliTheme,
) -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let mut term_guard = crate::TerminalGuard::init_with_options(false)?;

    let mut app = App {
        entries,
        summary,
        list_state: ListState::default(),
        selected_id: None,
        focus: 0,
        req_scroll: 0,
        resp_scroll: 0,
        modal: Modal::None,
        quit: false,
        status_message: None,
        compare_from: None,
        theme: TuiTheme::new(cli_theme),
    };

    enum ProxyBgMsg {
        ReplayOk(ProxyEntry),
        ReplayErr(String),
        IntruderDone(Vec<(String, u16, usize, &'static str)>),
    }
    let (bg_tx, bg_rx) = std::sync::mpsc::channel::<ProxyBgMsg>();

    let result = (|| -> Result<()> {
        loop {
            while let Ok(msg) = bg_rx.try_recv() {
                match msg {
                    ProxyBgMsg::ReplayOk(replayed) => {
                        app.push_entry(replayed);
                        app.status_message = Some("replay completed".into());
                    }
                    ProxyBgMsg::ReplayErr(e) => {
                        app.status_message = Some(format!("replay failed: {e}"));
                    }
                    ProxyBgMsg::IntruderDone(results) => {
                        let count = results.len();
                        let blocked = results
                            .iter()
                            .filter(|(_, _, _, n)| *n == "SSRF_BLOCKED")
                            .count();
                        if let Modal::Intruder(ref mut st) = app.modal {
                            st.results = results;
                            st.message = Some(if blocked > 0 {
                                format!("{count} word(s) tested ({blocked} SSRF blocked)")
                            } else {
                                format!("{count} word(s) tested")
                            });
                        } else {
                            app.status_message =
                                Some(format!("intruder finished: {count} word(s)"));
                        }
                    }
                }
            }
            term_guard.terminal_mut().draw(|f| draw(f, &mut app))?;
            if !event::poll(Duration::from_millis(250))? {
                continue;
            }
            let ev = match event::read() {
                Ok(e) => e,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::UnexpectedEof
                    ) =>
                {
                    break;
                }
                Err(_) => break,
            };
            if let Event::Paste(raw) = ev {
                if let Modal::Intruder(ref mut st) = app.modal {
                    let clean = sanitize_terminal_inline(&raw);
                    let mut cut = clean.len().min(MAX_PASTE_BYTES);
                    while cut > 0 && !clean.is_char_boundary(cut) {
                        cut -= 1;
                    }
                    let field = if st.focus == 0 {
                        &mut st.url_field
                    } else {
                        &mut st.wordlist_field
                    };
                    field.push_str(&clean[..cut]);
                }
                continue;
            }
            let Event::Key(key) = ev else {
                continue;
            };
            if !matches!(key.kind, KeyEventKind::Press | KeyEventKind::Repeat) {
                continue;
            }

            match &mut app.modal {
                Modal::Decoder(_, scroll) => match key.code {
                    KeyCode::Esc | KeyCode::Char('q') => app.modal = Modal::None,
                    KeyCode::Char('j') | KeyCode::Down => *scroll = scroll.saturating_add(1),
                    KeyCode::Char('k') | KeyCode::Up => *scroll = scroll.saturating_sub(1),
                    KeyCode::PageDown => *scroll = scroll.saturating_add(10),
                    KeyCode::PageUp => *scroll = scroll.saturating_sub(10),
                    KeyCode::Home | KeyCode::Char('g') => *scroll = 0,
                    _ => {}
                },
                Modal::Diff(_, _, _, scroll) => match key.code {
                    KeyCode::Esc | KeyCode::Char('q') => app.modal = Modal::None,
                    KeyCode::Char('j') | KeyCode::Down => *scroll = scroll.saturating_add(1),
                    KeyCode::Char('k') | KeyCode::Up => *scroll = scroll.saturating_sub(1),
                    KeyCode::PageDown => *scroll = scroll.saturating_add(10),
                    KeyCode::PageUp => *scroll = scroll.saturating_sub(10),
                    KeyCode::Home | KeyCode::Char('g') => *scroll = 0,
                    _ => {}
                },
                Modal::Intruder(state) => match key.code {
                    KeyCode::Esc => app.modal = Modal::None,
                    KeyCode::Tab => state.focus = (state.focus + 1) % 2,
                    KeyCode::Backspace => {
                        let field = if state.focus == 0 {
                            &mut state.url_field
                        } else {
                            &mut state.wordlist_field
                        };
                        field.pop();
                    }
                    KeyCode::Enter => {
                        if state.url_field.is_empty() || !state.url_field.contains("{FUZZ}") {
                            state.message = Some("URL must contain the {FUZZ} marker".into());
                        } else if state.wordlist_field.is_empty() {
                            state.message = Some("wordlist path required".into());
                        } else {
                            let wordlist_res =
                                std::fs::File::open(&state.wordlist_field).and_then(|f| {
                                    use std::io::Read;
                                    let mut buf = String::new();
                                    f.take(256 * 1024).read_to_string(&mut buf)?;
                                    Ok(buf)
                                });
                            match wordlist_res {
                                Ok(content) => {
                                    let words: Vec<String> = content
                                        .lines()
                                        .map(|l| l.trim().to_string())
                                        .filter(|l| !l.is_empty())
                                        .take(MAX_INTRUDER_WORDS)
                                        .collect();
                                    let url_tmpl = state.url_field.clone();
                                    let tx = bg_tx.clone();
                                    state.message = Some(format!(
                                        "running intruder ({} word(s)) in background...",
                                        words.len()
                                    ));
                                    std::thread::spawn(move || {
                                        let results = intruder_run_detailed(
                                            &url_tmpl,
                                            &words,
                                            INTRUDER_TIMEOUT,
                                        );
                                        let _ = tx.send(ProxyBgMsg::IntruderDone(results));
                                    });
                                }
                                Err(e) => {
                                    state.message = Some(format!("wordlist read failed: {e}"));
                                }
                            }
                        }
                    }
                    KeyCode::Char(c) => {
                        if key.modifiers.contains(KeyModifiers::CONTROL) && c == 'c' {
                            app.quit = true;
                            app.modal = Modal::None;
                        } else {
                            let field = if state.focus == 0 {
                                &mut state.url_field
                            } else {
                                &mut state.wordlist_field
                            };
                            field.push(c);
                        }
                    }
                    _ => {}
                },
                Modal::None => match key.code {
                    KeyCode::Esc => {
                        app.status_message = None;
                    }
                    KeyCode::Char('q') => app.quit = true,
                    KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                        app.quit = true;
                    }
                    KeyCode::Char('j') | KeyCode::Down => app.select_next(1),
                    KeyCode::Char('k') | KeyCode::Up => app.select_next(-1),
                    KeyCode::Tab => app.focus = (app.focus + 1) % 3,
                    KeyCode::PageDown => match app.focus {
                        1 => app.req_scroll = app.req_scroll.saturating_add(10),
                        2 => app.resp_scroll = app.resp_scroll.saturating_add(10),
                        _ => {}
                    },
                    KeyCode::PageUp => match app.focus {
                        1 => app.req_scroll = app.req_scroll.saturating_sub(10),
                        2 => app.resp_scroll = app.resp_scroll.saturating_sub(10),
                        _ => {}
                    },
                    KeyCode::Char('r') => {
                        let Some(entry) = app.selected() else {
                            app.status_message = Some("nothing selected".into());
                            continue;
                        };
                        let is_lab = reqwest::Url::parse(&entry.url)
                            .ok()
                            .and_then(|u| u.host_str().map(|s| s.to_ascii_lowercase()))
                            .is_some_and(|h| {
                                let clean = h.trim_matches(['[', ']']);
                                clean == "localhost"
                                    || clean.ends_with(".localhost")
                                    || clean.parse::<std::net::IpAddr>().is_ok_and(|ip| {
                                        ip.is_loopback()
                                            || matches!(ip, std::net::IpAddr::V4(v4) if v4.is_private())
                                    })
                            });
                        let mut cb = Client::builder()
                            .timeout(Duration::from_secs(10))
                            .redirect(reqwest::redirect::Policy::none());
                        if is_lab {
                            // Only accept self-signed certs for local loopback/RFC1918 lab hosts.
                            cb = cb.danger_accept_invalid_certs(true); // smg-ignore: SMG-CFG-TLS
                        }
                        let client = cb.build()?;
                        let tx = bg_tx.clone();
                        app.status_message = Some("replaying request in background...".into());
                        std::thread::spawn(move || match replay_entry(&client, &entry) {
                            Ok(replayed) => {
                                let _ = tx.send(ProxyBgMsg::ReplayOk(replayed));
                            }
                            Err(e) => {
                                let _ = tx.send(ProxyBgMsg::ReplayErr(e.to_string()));
                            }
                        });
                    }
                    KeyCode::Char('d') => {
                        let Some(entry) = app.selected() else {
                            app.status_message = Some("nothing selected".into());
                            continue;
                        };
                        let source = if entry.req_body.trim().is_empty() {
                            entry.resp_body.clone()
                        } else {
                            entry.req_body.clone()
                        };
                        app.modal = Modal::Decoder(decode_all(&source), 0);
                    }
                    KeyCode::Char('i') => {
                        app.modal = Modal::Intruder(IntruderState::default());
                    }
                    KeyCode::Char('e') => {
                        let Some(entry) = app.selected() else {
                            app.status_message = Some("nothing selected".into());
                            continue;
                        };
                        let content = format!(
                            "{} {}\n{}\n\n--- request body ---\n{}\n\n--- response ({} {}ms) ---\n{}\n{}",
                            entry.method,
                            entry.url,
                            entry.req_headers,
                            entry.req_body,
                            entry.status,
                            entry.duration_ms,
                            entry.resp_headers,
                            entry.resp_body
                        );
                        let export_res = (|| -> std::io::Result<std::path::PathBuf> {
                            let dir = std::env::temp_dir()
                                .join(format!("smg-proxy-exports-{}", std::process::id()));
                            std::fs::create_dir_all(&dir)?;
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::PermissionsExt;
                                let _ = std::fs::set_permissions(
                                    &dir,
                                    std::fs::Permissions::from_mode(0o700),
                                );
                            }
                            let path =
                                dir.join(format!("entry-{}-{}.txt", entry.id, now_unix_ms()));
                            let mut opts = std::fs::OpenOptions::new();
                            opts.write(true).create_new(true);
                            #[cfg(unix)]
                            {
                                use std::os::unix::fs::OpenOptionsExt;
                                opts.mode(0o600);
                            }
                            use std::io::Write as _;
                            let mut f = opts.open(&path)?;
                            f.write_all(content.as_bytes())?;
                            Ok(path)
                        })();
                        match export_res {
                            Ok(path) => {
                                app.status_message = Some(format!("exported to {}", path.display()))
                            }
                            Err(e) => app.status_message = Some(format!("export failed: {e}")),
                        }
                    }
                    KeyCode::Char('x') => {
                        let Some(entry) = app.selected() else {
                            app.status_message = Some("nothing selected".into());
                            continue;
                        };
                        match app.compare_from {
                            None => {
                                app.compare_from = Some(entry.id);
                                app.status_message = Some(format!(
                                    "compare-from: #{} (navigate to another entry and press x again)",
                                    entry.id
                                ));
                            }
                            Some(from_id) => {
                                if from_id == entry.id {
                                    app.status_message = Some(
                                        "compare target equals source; pick a different entry"
                                            .into(),
                                    );
                                    continue;
                                }
                                let entries = app.entries.lock().ok();
                                let Some(entries) = entries else {
                                    continue;
                                };
                                let Some(base) = entries.iter().find(|e| e.id == from_id) else {
                                    app.status_message = Some(format!(
                                        "compare-from #{} no longer captured",
                                        from_id
                                    ));
                                    app.compare_from = None;
                                    continue;
                                };
                                let diff = diff_lines(
                                    &entry_transaction_text(base),
                                    &entry_transaction_text(&entry),
                                );
                                app.modal = Modal::Diff(diff, from_id, entry.id, 0);
                                app.compare_from = None;
                            }
                        }
                    }
                    _ => {}
                },
            }
            if app.quit {
                break;
            }
        }
        Ok(())
    })();

    drop(term_guard);
    result
}

// ---------------------------------------------------------------------------
// Tests (pure helpers + replay/intruder against loopback mocks)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read as _, Write as _};
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn decode_all_handles_base64_url_and_jwt() {
        let out = decode_all("aGVsbG8=");
        assert_eq!(out[0].0, "Base64");
        assert_eq!(out[0].1, "hello");

        let out = decode_all("a%20b+c");
        assert!(out.iter().any(|(n, v)| n == "URL" && v == "a b c"));

        // JWT: header {"alg":"HS256","typ":"JWT"} payload {"sub":"1234567890"}
        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jWCNH6pQliPdpkIcTCZYMAAAKCNhXH8";
        let out = decode_all(jwt);
        assert!(
            out.iter()
                .any(|(n, v)| n == "JWT Header" && v.contains("HS256"))
        );
        assert!(
            out.iter()
                .any(|(n, v)| n == "JWT Payload" && v.contains("1234567890"))
        );
    }

    #[test]
    fn decode_all_is_empty_for_plain_text() {
        assert!(decode_all("just some plain sentence").is_empty());
    }

    #[test]
    fn diff_lines_marks_changes_and_preserves_order() {
        let a = "GET /a\r\nHost: x\r\nid=1\r\nfooter";
        let b = "GET /b\r\nHost: x\r\nid=2\r\nfooter\r\nextra";
        let diff = diff_lines(a, b);
        let tags: Vec<char> = diff.iter().map(|(t, _)| *t).collect();
        assert_eq!(tags, vec!['-', '+', ' ', '-', '+', ' ', '+']);
        let added: Vec<&str> = diff
            .iter()
            .filter(|(t, _)| *t == '+')
            .map(|(_, s)| s.as_str())
            .collect();
        assert_eq!(added, vec!["GET /b", "id=2", "extra"]);
        let removed: Vec<&str> = diff
            .iter()
            .filter(|(t, _)| *t == '-')
            .map(|(_, s)| s.as_str())
            .collect();
        assert_eq!(removed, vec!["GET /a", "id=1"]);
        // Identical texts produce only same-lines.
        assert!(diff_lines("a\n", "a\n").iter().all(|(t, _)| *t == ' '));
        // Long inputs are bounded.
        let big = "x\n".repeat(4_000);
        assert!(diff_lines(&big, &big).len() <= DIFF_MAX_LINES);
    }

    fn echo_server() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            for _ in 0..128 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                // Header names arrive lowercased from hyper, so match
                // case-insensitively.
                let echo = req
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("x-echo:"))
                    .and_then(|l| l.split_once(':'))
                    .map(|(_, v)| v.trim().to_string())
                    .unwrap_or_else(|| "no-echo".into());
                let body = format!("echo:{echo}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        format!("http://{addr}")
    }

    fn sample_entry(url: String) -> ProxyEntry {
        ProxyEntry {
            id: 7,
            ts_unix_ms: now_unix_ms(),
            kind: "http".into(),
            method: "GET".into(),
            url,
            status: 200,
            req_headers: "X-Echo: replay-token-42\r\n".into(),
            req_body: String::new(),
            resp_headers: String::new(),
            resp_body: String::new(),
            duration_ms: 0,
            replay_of: None,
        }
    }

    #[test]
    fn replay_entry_sends_headers_and_captures_response() {
        let base = echo_server();
        let entry = sample_entry(format!("{base}/echo"));
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = Client::builder()
            .timeout(Duration::from_secs(30))
            .build()
            .unwrap();
        let replayed = replay_entry(&client, &entry).unwrap();
        assert_eq!(replayed.status, 200);
        assert!(replayed.resp_body.contains("echo:replay-token-42"));
        assert_eq!(replayed.replay_of, Some(7));
    }

    #[test]
    fn replay_rejects_tls_tunnels() {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let entry = ProxyEntry {
            id: 1,
            ts_unix_ms: 0,
            kind: "tls".into(),
            method: "CONNECT".into(),
            url: "127.0.0.1:443".into(),
            status: 200,
            req_headers: String::new(),
            req_body: String::new(),
            resp_headers: String::new(),
            resp_body: String::new(),
            duration_ms: 0,
            replay_of: None,
        };
        let client = Client::builder().build().unwrap();
        assert!(replay_entry(&client, &entry).is_err());
    }

    #[test]
    fn intruder_run_reports_status_and_size() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            for _ in 0..32 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let word = req
                    .split(' ')
                    .nth(1)
                    .and_then(|p| p.split("w=").nth(1))
                    .unwrap_or("");
                let body = format!("hit:{word}");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        let results = intruder_run(
            &format!("http://{addr}/fuzz?w={{FUZZ}}"),
            &["admin".to_string(), "backup".to_string()],
            Duration::from_secs(10),
        );
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].0, "admin");
        assert_eq!(results[0].1, 200);
        assert!(results[0].2 > 0);
    }

    #[test]
    fn proxy_tui_zero_bg_fills_and_ascii_purity_under_lc_all_c() {
        use ratatui::backend::TestBackend;
        use smg_core::EnvSnapshot;
        use std::collections::HashMap;

        let ascii_env = EnvSnapshot::from_map(&HashMap::from([("LC_ALL", "C")]));
        let theme = TuiTheme::new(CliTheme::resolve(
            Some(ThemeName::Ansi),
            ThemeName::Ansi,
            ColorChoice::Auto,
            ColorChoice::Auto,
            true,
            false,
            false,
            &ascii_env,
        ));
        let entries = Arc::new(Mutex::new(vec![Arc::new(sample_entry(
            "http://127.0.0.1:3000/api/refund".into(),
        ))]));
        let summary = Arc::new(Mutex::new(ProxySummary {
            bind: "127.0.0.1:8099".into(),
            connections: 4,
            http_intercepted: 3,
            https_tunneled: 1,
            errors: 0,
        }));
        let mut app = App {
            entries,
            summary,
            list_state: ListState::default(),
            selected_id: Some(7),
            focus: 0,
            req_scroll: 0,
            resp_scroll: 0,
            modal: Modal::None,
            compare_from: None,
            status_message: None,
            quit: false,
            theme,
        };
        let backend = TestBackend::new(100, 28);
        let mut terminal = ratatui::Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(f, &mut app)).unwrap();
        let buf = terminal.backend().buffer();
        for y in 0..28 {
            for x in 0..100 {
                let cell = &buf[(x, y)];
                assert_eq!(
                    cell.bg,
                    ratatui::style::Color::Reset,
                    "proxy_tui must have 0 bg fills at ({x},{y})"
                );
                assert!(
                    cell.symbol().is_ascii(),
                    "proxy_tui leaked non-ASCII {:?} at ({x},{y}) under LC_ALL=C",
                    cell.symbol()
                );
            }
        }
    }

    #[test]
    fn test_p2_b10_060_063_065_ssrf_redirect_decode_and_sizes() {
        use ratatui::backend::TestBackend;

        // P2_B10_060: block IMDS, IPv4-mapped, decimal/hex/octal, fd00:ec2::254, fe80::1, 0.0.0.0/8, userinfo, file://
        for bad in [
            "http://169.254.169.254/latest/meta-data/",
            "http://[::ffff:169.254.169.254]/",
            "http://2852039166/",
            "http://0xa9fea9fe/",
            "http://[fd00:ec2::254]/",
            "http://[fe80::1]/",
            "http://0.0.0.0/",
            "http://0.1.2.3/",
            "http://user:pass@127.0.0.1/",
            "file:///etc/passwd",
        ] {
            assert!(
                validate_proxy_tui_url(bad).is_err(),
                "expected SSRF block on {bad}"
            );
        }

        // Redirect from loopback to 169.254.169.254 MUST be refused by replay_entry
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf);
                let resp = "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                let _ = stream.write_all(resp.as_bytes());
            }
        });
        let _ = rustls::crypto::ring::default_provider().install_default();
        let client = Client::builder().build().unwrap();
        let redir_entry = sample_entry(format!("http://{addr}/redirect"));
        let err = replay_entry(&client, &redir_entry).unwrap_err().to_string();
        assert!(err.contains("refused redirect"), "unexpected err: {err}");

        // P2_B7_029: decode_all strips ESC/NUL from decoded base64
        let encoded = STANDARD.encode("\x1b[31m\x00boom\u{202E}x");
        let decoded = decode_all(&encoded);
        assert!(!decoded.is_empty());
        assert!(!decoded[0].1.contains('\x1b'));
        assert!(!decoded[0].1.contains('\0'));
        assert!(decoded[0].1.contains("<U+202E>"));

        // P2_B7_055: intruder_run_detailed distinguishes SSRF_BLOCKED
        let det = intruder_run_detailed(
            "http://169.254.169.254/{FUZZ}",
            &["meta".to_string()],
            Duration::from_secs(1),
        );
        assert_eq!(det[0].1, 0);
        assert_eq!(det[0].3, "SSRF_BLOCKED");

        // diff_lines identical fast-path + truncation marker
        let same = diff_lines("a\nb\n", "a\nb\n");
        assert_eq!(same.len(), 2);
        assert!(same.iter().all(|(tag, _)| *tag == ' '));
        let big_a: String = (0..1_600).map(|i| format!("a{i}\n")).collect();
        let big_b: String = (0..1_600).map(|i| format!("b{i}\n")).collect();
        let trunc = diff_lines(&big_a, &big_b);
        assert!(trunc.last().unwrap().1.contains("truncated at"));

        // P2_B10_063: proxy_tui renders cleanly at 0x0, 40x12, 60x20, 80x24, 200x50
        let entries = Arc::new(Mutex::new(vec![Arc::new(sample_entry(
            "http://127.0.0.1:3000/\x1b[31m\r\nfoo".into(),
        ))]));
        let summary = Arc::new(Mutex::new(ProxySummary::default()));
        let mut app = App {
            entries,
            summary,
            list_state: ListState::default(),
            selected_id: Some(7),
            focus: 0,
            req_scroll: 0,
            resp_scroll: 0,
            modal: Modal::Decoder(decoded, 9999),
            compare_from: None,
            status_message: Some("ok\x1b[31m".into()),
            quit: false,
            theme: TuiTheme::new(CliTheme::resolve(
                Some(ThemeName::Ansi),
                ThemeName::Ansi,
                ColorChoice::Auto,
                ColorChoice::Auto,
                true,
                false,
                false,
                &smg_core::EnvSnapshot::default(),
            )),
        };
        for (w, h) in [(0, 0), (40, 12), (60, 20), (80, 24), (200, 50)] {
            let backend = TestBackend::new(w, h);
            let mut terminal = ratatui::Terminal::new(backend).unwrap();
            terminal.draw(|f| draw(f, &mut app)).unwrap();
        }
        // Intruder modal cursor clamping with wide UTF-8
        app.modal = Modal::Intruder(IntruderState {
            url_field: format!("http://127.0.0.1/{}", "বাংলা".repeat(30)),
            wordlist_field: String::new(),
            focus: 0,
            results: det,
            message: Some("done".into()),
        });
        for (w, h) in [(0, 0), (40, 12), (60, 20), (80, 24), (200, 50)] {
            let backend = TestBackend::new(w, h);
            let mut terminal = ratatui::Terminal::new(backend).unwrap();
            terminal.draw(|f| draw(f, &mut app)).unwrap();
        }
    }
}
