//! Unified SSRF-safe, DNS-pinned, redirect-revalidating, rate-limited, and bounded HTTP client
//! shared across `smg-dynamic` engines (`Phase 2 / Q92`).

use anyhow::{Context, Result, bail};
use reqwest::Method;
use reqwest::blocking::Client;
use reqwest::header::{HeaderName, HeaderValue};
use reqwest::redirect::Policy;
use std::collections::HashMap;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const MAX_POOLED_ORIGINS: usize = 64;

/// Configuration for [`SafeHttpClient`].
#[derive(Debug, Clone)]
pub struct SafeHttpConfig {
    pub allow_remote: bool,
    pub follow_redirects: bool,
    pub timeout: Duration,
    pub max_body_bytes: usize,
    pub max_redirects: usize,
    pub min_host_interval_ms: u64,
    pub user_agent: String,
    pub cancel: Option<Arc<AtomicBool>>,
}

impl Default for SafeHttpConfig {
    fn default() -> Self {
        Self {
            allow_remote: false,
            follow_redirects: true,
            timeout: Duration::from_secs(10),
            max_body_bytes: 2 * 1024 * 1024,
            max_redirects: 5,
            min_host_interval_ms: 0,
            user_agent: format!("ShellMind-Guard/{}", env!("CARGO_PKG_VERSION")),
            cancel: None,
        }
    }
}

/// Captured bounded HTTP response from [`SafeHttpClient`].
#[derive(Debug, Clone)]
pub struct SafeHttpResponse {
    pub final_url: String,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
    pub truncated: bool,
    pub elapsed_ms: u128,
}

impl SafeHttpResponse {
    /// UTF-8 lossy view of the bounded response body.
    pub fn body_lossy(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// Formats response headers as `name: value\r\n` lines for header/DSL matchers.
    pub fn headers_formatted(&self) -> String {
        let mut out = String::new();
        for (k, v) in &self.headers {
            out.push_str(k);
            out.push_str(": ");
            out.push_str(v);
            out.push_str("\r\n");
        }
        out
    }
}

/// Unconditionally denied cloud metadata / link-local / multicast / unspecified addresses
/// (including IPv4-mapped IPv6 `::ffff:169.254.169.254` and NAT64 `64:ff9b::/96`).
pub fn is_unconditionally_denied_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_denied_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return is_denied_v4(mapped);
            }
            if let Some(compat) = v6.to_ipv4()
                && !v6.is_loopback()
                && is_denied_v4(compat)
            {
                return true;
            }
            let segs = v6.segments();
            // RFC 6052 Well-Known Prefix 64:ff9b::/96 NAT64 embedded IPv4
            if segs[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
                let embedded = Ipv4Addr::new(
                    (segs[6] >> 8) as u8,
                    (segs[6] & 0xff) as u8,
                    (segs[7] >> 8) as u8,
                    (segs[7] & 0xff) as u8,
                );
                if is_denied_v4(embedded) {
                    return true;
                }
            }
            is_denied_v6(v6)
        }
    }
}

fn is_denied_v4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        // 169.254.169.254 (AWS/GCP/Azure IMDS) is already link-local,
        // plus 100.100.100.200 (Alibaba IMDS) and 192.0.0.192 (Oracle IMDS).
        || o == [100, 100, 100, 200]
        || o == [192, 0, 0, 192]
}

fn is_denied_v6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    v6.is_unspecified()
        || v6.is_multicast()
        // Link-local fe80::/10
        || (segs[0] & 0xffc0) == 0xfe80
        // AWS IPv6 IMDS fd00:ec2::254 / fd00:ec2::/32
        || (segs[0] == 0xfd00 && segs[1] == 0x0ec2)
}

/// Returns true for well-known cloud metadata hostnames or denied IP literals.
pub fn is_denied_metadata_host(host: &str) -> bool {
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
            | "metadata.tencentyun.com"
            | "metadata.packet.net"
    ) {
        return true;
    }
    if let Ok(ip) = clean.parse::<IpAddr>() {
        return is_unconditionally_denied_ip(ip);
    }
    false
}

/// Returns true for `localhost` and `*.local` lab aliases.
pub fn is_local_alias_hostname(host: &str) -> bool {
    let clean = host.trim().trim_end_matches('.').to_ascii_lowercase();
    clean == "localhost" || clean.ends_with(".local")
}

/// Returns true for local/private lab targets (loopback, RFC1918, IPv6 ULA/loopback),
/// never matching link-local, unspecified, or cloud metadata addresses.
pub fn is_private_or_loopback_ip(ip: IpAddr) -> bool {
    if is_unconditionally_denied_ip(ip) {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private(),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return mapped.is_loopback() || mapped.is_private();
            }
            v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00
        }
    }
}

/// Resolves DNS once, validates EVERY returned IPv4/IPv6 address against the scope policy
/// (unconditionally blocking IMDS, link-local, and IPv4-mapped IPv6 bypasses), and returns
/// the pinned `SocketAddr` list.
pub fn resolve_and_validate_addrs(
    host: &str,
    port: u16,
    allow_remote: bool,
) -> Result<Vec<SocketAddr>> {
    let clean_host = host.trim().trim_matches(['[', ']']);
    if clean_host.is_empty()
        || clean_host
            .chars()
            .any(|c| c.is_whitespace() || c.is_control())
    {
        bail!("SafeHttpClient: invalid or empty host '{host}'");
    }
    if is_denied_metadata_host(clean_host) {
        bail!(
            "SafeHttpClient blocked denied metadata/link-local host '{clean_host}' (unconditionally denied even with --allow-remote)"
        );
    }
    if let Ok(ip) = clean_host.parse::<IpAddr>() {
        if is_unconditionally_denied_ip(ip) {
            bail!(
                "SafeHttpClient blocked denied metadata/link-local address {} for '{}'",
                ip,
                clean_host
            );
        }
        if !allow_remote && !is_private_or_loopback_ip(ip) {
            bail!(
                "SafeHttpClient blocked remote address {} for '{}' (pass --allow-remote to permit external hosts)",
                ip,
                clean_host
            );
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }

    if !allow_remote && !is_local_alias_hostname(clean_host) {
        bail!(
            "SafeHttpClient blocked remote host '{clean_host}:{port}' (pass --allow-remote to permit external hosts)"
        );
    }

    let addrs: Vec<SocketAddr> = (clean_host, port)
        .to_socket_addrs()
        .with_context(|| format!("SafeHttpClient: DNS resolution failed for '{clean_host}'"))?
        .collect();
    if addrs.is_empty() {
        bail!("SafeHttpClient: DNS returned no addresses for '{clean_host}'");
    }
    for addr in &addrs {
        let ip = addr.ip();
        if is_unconditionally_denied_ip(ip) {
            bail!(
                "SafeHttpClient blocked denied metadata/link-local address {} for '{}'",
                ip,
                clean_host
            );
        }
        if !allow_remote && !is_private_or_loopback_ip(ip) {
            bail!(
                "SafeHttpClient blocked remote address {} for '{}' (pass --allow-remote to permit external hosts)",
                ip,
                clean_host
            );
        }
    }
    Ok(addrs)
}

/// Validates URL syntax, allowed scheme, absence of embedded credentials, and SSRF/scope rules.
pub fn validate_url_with_schemes(
    raw_url: &str,
    allow_remote: bool,
    allowed_schemes: &[&str],
) -> Result<reqwest::Url> {
    let parsed = reqwest::Url::parse(raw_url.trim())
        .with_context(|| format!("SafeHttpClient: invalid URL '{raw_url}'"))?;
    if !allowed_schemes
        .iter()
        .any(|s| parsed.scheme().eq_ignore_ascii_case(s))
    {
        bail!(
            "SafeHttpClient blocked unsupported scheme '{}'",
            parsed.scheme()
        );
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        bail!("SafeHttpClient refused URL with embedded credentials");
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("SafeHttpClient: URL missing host"))?;
    if is_denied_metadata_host(host) {
        bail!(
            "SafeHttpClient blocked denied metadata/link-local host '{host}' (unconditionally denied even with --allow-remote)"
        );
    }
    let clean = host.trim_matches(['[', ']']);
    let port = parsed.port_or_known_default().unwrap_or(80);
    if let Ok(ip) = clean.parse::<IpAddr>() {
        if is_unconditionally_denied_ip(ip) {
            bail!(
                "SafeHttpClient blocked denied metadata/link-local address {ip} (unconditionally denied even with --allow-remote)"
            );
        }
        if !allow_remote && !is_private_or_loopback_ip(ip) {
            bail!(
                "SafeHttpClient blocked non-lab remote target '{raw_url}' (pass --allow-remote to permit external hosts)"
            );
        }
        return Ok(parsed);
    }

    if is_local_alias_hostname(clean) {
        let _ = resolve_and_validate_addrs(clean, port, allow_remote)?;
        return Ok(parsed);
    }

    if !allow_remote {
        bail!(
            "SafeHttpClient blocked non-lab remote target '{raw_url}' (pass --allow-remote to permit external hosts)"
        );
    }

    // Even when `allow_remote == true`, if DNS resolves the hostname to any
    // cloud metadata / link-local / unspecified address, unconditionally deny.
    if let Ok(addrs) = (clean, port).to_socket_addrs() {
        for addr in addrs {
            if is_unconditionally_denied_ip(addr.ip()) {
                bail!(
                    "SafeHttpClient blocked host '{clean}' resolving to denied metadata/link-local address {}",
                    addr.ip()
                );
            }
        }
    }
    Ok(parsed)
}

/// Validates a URL against `allowed_schemes`, resolves DNS fail-closed, validates all
/// returned IPs, and returns `(parsed_url, clean_dns_host_opt, pinned_socket_addrs)`.
pub fn validate_and_resolve_url_with_schemes(
    raw_url: &str,
    allow_remote: bool,
    allowed_schemes: &[&str],
) -> Result<(reqwest::Url, Option<String>, Vec<SocketAddr>)> {
    let parsed = validate_url_with_schemes(raw_url, allow_remote, allowed_schemes)?;
    let host = parsed
        .host_str()
        .ok_or_else(|| anyhow::anyhow!("SafeHttpClient: URL missing host"))?;
    let clean = host.trim_matches(['[', ']']);
    let port = parsed.port_or_known_default().unwrap_or(80);
    let addrs = resolve_and_validate_addrs(clean, port, allow_remote)?;
    let dns_host = if clean.parse::<IpAddr>().is_ok() {
        None
    } else {
        Some(clean.to_string())
    };
    Ok((parsed, dns_host, addrs))
}

/// Validates an `http://` or `https://` URL and resolves + validates its pinned `SocketAddr`s.
pub fn validate_and_resolve_url(
    raw_url: &str,
    allow_remote: bool,
) -> Result<(reqwest::Url, Option<String>, Vec<SocketAddr>)> {
    validate_and_resolve_url_with_schemes(raw_url, allow_remote, &["http", "https"])
}

/// Builds a `reqwest::redirect::Policy` that re-validates every 3xx hop against
/// cloud metadata (`169.254.169.254`, `::ffff:169.254.169.254`, `fd00:ec2::254`),
/// link-local, embedded credentials, and lab-scope policy.
pub fn redirect_policy(allow_remote: bool, max_redirects: usize) -> Policy {
    Policy::custom(move |attempt| {
        if attempt.previous().len() >= max_redirects {
            return attempt.error(std::io::Error::other(format!(
                "SafeHttpClient: exceeded max redirects ({max_redirects})"
            )));
        }
        match validate_and_resolve_url(attempt.url().as_str(), allow_remote) {
            Ok(_) => attempt.follow(),
            Err(e) => attempt.error(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                e.to_string(),
            )),
        }
    })
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct PoolKey {
    host_lower: String,
    port: u16,
    pinned_addr: SocketAddr,
    is_lab: bool,
}

/// Unified SSRF-safe HTTP client with DNS pinning, per-hop redirect re-validation,
/// connection pooling per pinned origin, bounded streaming reads, per-host rate
/// limiting, and cooperative cancellation.
pub struct SafeHttpClient {
    cfg: SafeHttpConfig,
    last_hit: Mutex<HashMap<String, Instant>>,
    dns_pins: Mutex<HashMap<(String, u16), Vec<SocketAddr>>>,
    clients: Mutex<HashMap<PoolKey, Client>>,
}

impl SafeHttpClient {
    pub fn new(cfg: SafeHttpConfig) -> Self {
        crate::idor_audit::ensure_rustls_ring_provider();
        Self {
            cfg,
            last_hit: Mutex::new(HashMap::new()),
            dns_pins: Mutex::new(HashMap::new()),
            clients: Mutex::new(HashMap::new()),
        }
    }

    pub fn config(&self) -> &SafeHttpConfig {
        &self.cfg
    }

    fn check_cancelled(&self) -> Result<()> {
        if let Some(flag) = &self.cfg.cancel
            && flag.load(Ordering::Relaxed)
        {
            bail!("SafeHttpClient: request cancelled");
        }
        Ok(())
    }

    fn enforce_rate_limit(&self, host_key: &str) {
        if self.cfg.min_host_interval_ms == 0 {
            return;
        }
        let min_gap = Duration::from_millis(self.cfg.min_host_interval_ms);
        let sleep_for = {
            let mut guard = self.last_hit.lock().unwrap_or_else(|e| e.into_inner());
            let now = Instant::now();
            if let Some(&prev) = guard.get(host_key) {
                let elapsed = now.saturating_duration_since(prev);
                if elapsed < min_gap {
                    let wait = min_gap - elapsed;
                    guard.insert(host_key.to_string(), now + wait);
                    Some(wait)
                } else {
                    guard.insert(host_key.to_string(), now);
                    None
                }
            } else {
                guard.insert(host_key.to_string(), now);
                None
            }
        };
        if let Some(wait) = sleep_for {
            std::thread::sleep(wait);
        }
    }

    fn resolve_pinned(&self, clean_host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        let key = (clean_host.to_ascii_lowercase(), port);
        if let Some(cached) = self
            .dns_pins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .cloned()
        {
            return Ok(cached);
        }
        let resolved = resolve_and_validate_addrs(clean_host, port, self.cfg.allow_remote)?;
        let mut guard = self.dns_pins.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_POOLED_ORIGINS {
            guard.clear();
        }
        guard.insert(key, resolved.clone());
        Ok(resolved)
    }

    fn client_for_origin(
        &self,
        clean_host: &str,
        port: u16,
        pinned_addrs: &[SocketAddr],
    ) -> Result<Client> {
        let pinned = pinned_addrs[0];
        let is_lab = !pinned_addrs.is_empty()
            && pinned_addrs
                .iter()
                .all(|a| is_private_or_loopback_ip(a.ip()));
        let key = PoolKey {
            host_lower: clean_host.to_ascii_lowercase(),
            port,
            pinned_addr: pinned,
            is_lab,
        };
        if let Some(existing) = self
            .clients
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .cloned()
        {
            return Ok(existing);
        }

        let mut builder = Client::builder()
            .connect_timeout(Duration::from_secs(5).min(self.cfg.timeout))
            .timeout(self.cfg.timeout)
            .redirect(Policy::none())
            .user_agent(&self.cfg.user_agent);
        if clean_host.parse::<IpAddr>().is_err() {
            builder = builder.resolve_to_addrs(clean_host, pinned_addrs);
        }
        if is_lab {
            // smg-ignore: SMG-CFG-TLS (strictly gated on local/loopback lab hosts; remote hosts enforce OS TLS)
            builder = builder.danger_accept_invalid_certs(true);
        }
        let client = builder.build().context("SafeHttpClient: build client")?;
        let mut guard = self.clients.lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_POOLED_ORIGINS {
            guard.clear();
        }
        guard.insert(key, client.clone());
        Ok(client)
    }

    /// Executes an HTTP request using [`SafeHttpConfig::follow_redirects`] and
    /// [`SafeHttpConfig::max_redirects`].
    pub fn send(
        &self,
        method: Method,
        url: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
    ) -> Result<SafeHttpResponse> {
        self.send_with_redirect_limit(
            method,
            url,
            headers,
            body,
            self.cfg.follow_redirects,
            self.cfg.max_redirects,
        )
    }

    /// Executes an HTTP request with single DNS resolution, IP pinning, optional per-hop
    /// 3xx redirect re-validation, and bounded streaming body reading.
    pub fn send_with_redirect_limit(
        &self,
        method: Method,
        url: &str,
        headers: &[(String, String)],
        body: Option<&[u8]>,
        follow_redirects: bool,
        max_redirects: usize,
    ) -> Result<SafeHttpResponse> {
        let start = Instant::now();
        let mut current_url = reqwest::Url::parse(url.trim())
            .with_context(|| format!("SafeHttpClient: invalid URL '{url}'"))?;
        let initial_origin = (
            current_url.scheme().to_ascii_lowercase(),
            current_url
                .host_str()
                .unwrap_or("")
                .trim_matches(['[', ']'])
                .to_ascii_lowercase(),
            current_url.port_or_known_default().unwrap_or(80),
        );
        let mut current_method = method;
        let mut current_body = body.map(|b| b.to_vec());
        let hop_limit = if follow_redirects { max_redirects } else { 0 };

        for hop in 0..=hop_limit {
            self.check_cancelled()?;
            if !matches!(current_url.scheme(), "http" | "https") {
                bail!(
                    "SafeHttpClient blocked unsupported scheme '{}'",
                    current_url.scheme()
                );
            }
            if !current_url.username().is_empty() || current_url.password().is_some() {
                bail!("SafeHttpClient refused URL with embedded credentials");
            }
            let raw_host = current_url
                .host_str()
                .ok_or_else(|| anyhow::anyhow!("SafeHttpClient: URL missing host"))?
                .to_string();
            let clean_host = raw_host.trim_matches(['[', ']']).to_string();
            let port = current_url.port_or_known_default().unwrap_or(80);
            let pinned_addrs = self.resolve_pinned(&clean_host, port)?;

            self.enforce_rate_limit(&format!("{}:{}", clean_host.to_ascii_lowercase(), port));

            let client = self.client_for_origin(&clean_host, port, &pinned_addrs)?;
            let mut req = client.request(current_method.clone(), current_url.clone());
            let current_origin = (
                current_url.scheme().to_ascii_lowercase(),
                clean_host.to_ascii_lowercase(),
                port,
            );
            let is_cross_origin = hop > 0 && current_origin != initial_origin;
            for (k, v) in headers {
                if is_cross_origin
                    && (k.eq_ignore_ascii_case("authorization")
                        || k.eq_ignore_ascii_case("proxy-authorization")
                        || k.eq_ignore_ascii_case("cookie")
                        || k.eq_ignore_ascii_case("x-api-key"))
                {
                    continue;
                }
                if let (Ok(name), Ok(val)) = (
                    HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(v),
                ) {
                    req = req.header(name, val);
                }
            }
            if let Some(ref b) = current_body {
                req = req.body(b.clone());
            }

            let mut resp = req.send().with_context(|| {
                format!(
                    "SafeHttpClient: request to '{}://{}:{}' failed",
                    current_url.scheme(),
                    clean_host,
                    port
                )
            })?;
            let status = resp.status().as_u16();
            let resp_headers: Vec<(String, String)> = resp
                .headers()
                .iter()
                .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
                .collect();

            if follow_redirects
                && matches!(status, 301 | 302 | 303 | 307 | 308)
                && let Some((_, loc)) = resp_headers
                    .iter()
                    .find(|(k, _)| k.eq_ignore_ascii_case("location"))
            {
                if hop >= max_redirects {
                    bail!("SafeHttpClient: exceeded max redirects ({max_redirects})");
                }
                current_url = current_url.join(loc).with_context(|| {
                    format!("SafeHttpClient: invalid redirect location '{loc}'")
                })?;
                if matches!(status, 301..=303)
                    && !matches!(current_method, Method::GET | Method::HEAD)
                {
                    current_method = Method::GET;
                    current_body = None;
                }
                continue;
            }

            let cap = self.cfg.max_body_bytes;
            let mut buf = Vec::with_capacity(cap.min(64 * 1024));
            let mut limited = (&mut resp).take((cap as u64).saturating_add(1));
            let _ = limited.read_to_end(&mut buf);
            let truncated = buf.len() > cap;
            if truncated {
                buf.truncate(cap);
            }

            return Ok(SafeHttpResponse {
                final_url: current_url.to_string(),
                status,
                headers: resp_headers,
                body: buf,
                truncated,
                elapsed_ms: start.elapsed().as_millis(),
            });
        }

        bail!("SafeHttpClient: redirect loop terminated unexpectedly")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;

    #[test]
    fn blocks_imds_and_ipv4_mapped_ipv6_imds() {
        assert!(is_unconditionally_denied_ip(
            "169.254.169.254".parse().unwrap()
        ));
        assert!(is_unconditionally_denied_ip(
            "::ffff:169.254.169.254".parse().unwrap()
        ));
        assert!(is_unconditionally_denied_ip(
            "64:ff9b::a9fe:a9fe".parse().unwrap()
        ));
        assert!(is_unconditionally_denied_ip("fe80::1".parse().unwrap()));
        assert!(is_unconditionally_denied_ip(
            "fd00:ec2::254".parse().unwrap()
        ));
        assert!(is_unconditionally_denied_ip(
            "100.100.100.200".parse().unwrap()
        ));
        assert!(is_unconditionally_denied_ip("192.0.0.192".parse().unwrap()));

        assert!(resolve_and_validate_addrs("169.254.169.254", 80, true).is_err());
        assert!(resolve_and_validate_addrs("::ffff:169.254.169.254", 80, true).is_err());
        assert!(resolve_and_validate_addrs("[::ffff:169.254.169.254]", 80, true).is_err());
        assert!(resolve_and_validate_addrs("64:ff9b::a9fe:a9fe", 80, true).is_err());
        assert!(resolve_and_validate_addrs("metadata.google.internal", 80, true).is_err());
        assert!(
            validate_and_resolve_url("http://[::ffff:169.254.169.254]/latest/meta-data/", true)
                .is_err()
        );
        assert!(
            validate_and_resolve_url("http://2852039166/latest/meta-data/", true).is_err(),
            "decimal-encoded 169.254.169.254 must be blocked"
        );
        assert!(
            validate_and_resolve_url("http://user:secret@127.0.0.1:8080/", false).is_err(),
            "embedded URL credentials must be blocked"
        );

        let remote_client = SafeHttpClient::new(SafeHttpConfig {
            allow_remote: true,
            ..Default::default()
        });
        assert!(
            remote_client
                .send(
                    Method::GET,
                    "http://[::ffff:169.254.169.254]/latest/meta-data/",
                    &[],
                    None
                )
                .is_err()
        );
    }

    #[test]
    fn blocks_redirect_hop_to_imds_ipv6_mapped_and_remote_scope_and_bounds_body() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || {
            for _ in 0..5 {
                if let Ok((mut stream, _)) = listener.accept() {
                    let mut req_buf = [0u8; 1024];
                    let n = stream.read(&mut req_buf).unwrap_or(0);
                    let req_str = String::from_utf8_lossy(&req_buf[..n]);
                    if req_str.starts_with("GET /redir-v6") {
                        let _ = stream.write_all(
                            b"HTTP/1.1 302 Found\r\nLocation: http://[::ffff:169.254.169.254]/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    } else if req_str.starts_with("GET /redir-remote") {
                        let _ = stream.write_all(
                            b"HTTP/1.1 302 Found\r\nLocation: http://93.184.216.34/secret\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    } else if req_str.starts_with("GET /redir") {
                        let _ = stream.write_all(
                            b"HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/meta-data/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                        );
                    } else {
                        let big = "A".repeat(4096);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            big.len(),
                            big
                        );
                        let _ = stream.write_all(resp.as_bytes());
                    }
                }
            }
        });

        let client = SafeHttpClient::new(SafeHttpConfig {
            allow_remote: false,
            max_body_bytes: 256,
            ..Default::default()
        });

        // 1. Redirect to IPv4 IMDS must be rejected
        let redir_err = client
            .send(Method::GET, &format!("http://{addr}/redir"), &[], None)
            .unwrap_err();
        assert!(
            redir_err.to_string().contains("metadata/link-local"),
            "unexpected error: {redir_err}"
        );

        // 2. Redirect to IPv4-mapped IPv6 IMDS (::ffff:169.254.169.254) must be rejected even with allow_remote=true
        let remote_client = SafeHttpClient::new(SafeHttpConfig {
            allow_remote: true,
            max_body_bytes: 256,
            ..Default::default()
        });
        let redir_v6_err = remote_client
            .send(Method::GET, &format!("http://{addr}/redir-v6"), &[], None)
            .unwrap_err();
        assert!(
            redir_v6_err.to_string().contains("metadata/link-local"),
            "unexpected v6 mapped IMDS error: {redir_v6_err}"
        );

        // 3. Redirect from loopback to public remote IP must be rejected when allow_remote=false
        let redir_remote_err = client
            .send(
                Method::GET,
                &format!("http://{addr}/redir-remote"),
                &[],
                None,
            )
            .unwrap_err();
        assert!(
            redir_remote_err.to_string().contains("remote"),
            "unexpected remote redirect error: {redir_remote_err}"
        );

        // 4. Non-redirect mode returns raw 302 response with Location header intact
        let raw_302 = client
            .send_with_redirect_limit(
                Method::GET,
                &format!("http://{addr}/redir-remote"),
                &[],
                None,
                false,
                0,
            )
            .unwrap();
        assert_eq!(raw_302.status, 302);
        assert!(raw_302.headers_formatted().contains("93.184.216.34"));

        // 5. Oversized body must be truncated cleanly at max_body_bytes
        let ok = client
            .send(Method::GET, &format!("http://{addr}/big"), &[], None)
            .unwrap();
        assert_eq!(ok.status, 200);
        assert!(ok.truncated);
        assert_eq!(ok.body.len(), 256);

        let _ = handle.join();
    }
}
