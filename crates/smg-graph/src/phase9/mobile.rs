use super::make_phase9_finding;
use crate::ast::{Confidence, GuardKind, LocalStaticFinding, SinkKind, node_text, strip_comments};
use regex::Regex;
use smg_core::Language;
use std::path::Path;
use std::sync::OnceLock;
use tree_sitter::Node;

fn sensitive_key_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)["'](?:[a-z0-9_.-]*_)?(auth|token|access_?token|refresh_?token|id_?token|auth_?token|jwt|secret|password|passwd|pin|api_?key|private_?key|credential|session_?id|bearer)(?:_[a-z0-9_.-]*)?["']"#,
        )
        .expect("valid sensitive key regex")
    })
}

fn manifest_tag_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?is)<(activity-alias|activity|service|receiver|provider|application)\b([^>]*)>"#,
        )
        .expect("valid android manifest regex")
    })
}

fn xml_attr_eq_ci(attrs_low: &str, key: &str, expected: &str) -> bool {
    let mut rest = attrs_low;
    while let Some(pos) = rest.find(key) {
        let left_ok = pos == 0
            || !rest.as_bytes()[pos - 1].is_ascii_alphanumeric()
                && rest.as_bytes()[pos - 1] != b'_'
                && rest.as_bytes()[pos - 1] != b'-';
        let after = &rest[pos + key.len()..];
        if left_ok {
            let trimmed = after.trim_start();
            if let Some(after_eq) = trimmed.strip_prefix('=') {
                let val_part = after_eq.trim_start();
                for q in ['"', '\''] {
                    if let Some(after_q) = val_part.strip_prefix(q)
                        && let Some(end_q) = after_q.find(q)
                    {
                        if after_q[..end_q].trim() == expected {
                            return true;
                        }
                        break;
                    }
                }
            }
        }
        rest = after;
    }
    false
}

fn xml_has_attr(attrs_low: &str, key: &str) -> bool {
    let mut rest = attrs_low;
    while let Some(pos) = rest.find(key) {
        let left_ok = pos == 0
            || !rest.as_bytes()[pos - 1].is_ascii_alphanumeric()
                && rest.as_bytes()[pos - 1] != b'_'
                && rest.as_bytes()[pos - 1] != b'-';
        let after = &rest[pos + key.len()..];
        if left_ok && after.trim_start().starts_with('=') {
            return true;
        }
        rest = after;
    }
    false
}

/// Returns true if `s` contains Kotlin/Dart string interpolation (`$ident` or `${...}`),
/// excluding currency literals like `$100`.
fn has_dollar_var_interpolation(s: &str) -> bool {
    let bytes = s.as_bytes();
    for i in 0..bytes.len().saturating_sub(1) {
        if bytes[i] == b'$' {
            if i > 0 && bytes[i - 1] == b'\\' {
                continue;
            }
            let next = bytes[i + 1];
            if next == b'{' || next.is_ascii_alphabetic() || next == b'_' {
                return true;
            }
        }
    }
    false
}

/// Scans Android/iOS mobile manifests and network security XML/plist files.
pub fn scan_mobile_config(rel_path: &str, source: &str) -> Vec<LocalStaticFinding> {
    if smg_core::is_test_source_path(rel_path) {
        return Vec::new();
    }
    let rel_low = rel_path.replace('\\', "/").to_ascii_lowercase();
    if rel_low.contains("/src/debug/") || rel_low.contains("/androidtest/") {
        return Vec::new();
    }
    let fname = Path::new(rel_path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    let mut findings = Vec::new();

    if fname == "AndroidManifest.xml" {
        scan_android_manifest(rel_path, source, &mut findings);
    } else if fname == "network_security_config.xml" {
        scan_network_security_config(rel_path, source, &mut findings);
    } else if fname == "Info.plist" {
        scan_info_plist(rel_path, source, &mut findings);
    } else if fname == "build.gradle" || fname == "build.gradle.kts" {
        scan_android_gradle(rel_path, source, &mut findings);
    } else if fname == "Podfile" {
        scan_ios_podfile(rel_path, source, &mut findings);
    } else if fname == "pubspec.yaml" {
        scan_flutter_pubspec(rel_path, source, &mut findings);
    }
    findings
}

fn strip_non_url_line_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i + 1 < bytes.len() {
        if bytes[i] == b'/' && bytes[i + 1] == b'/' && (i == 0 || bytes[i - 1] != b':') {
            return &line[..i];
        }
        i += 1;
    }
    line
}

fn scan_android_gradle(rel_path: &str, source: &str, out: &mut Vec<LocalStaticFinding>) {
    let mut release_depth: Option<i32> = None;
    for (idx, line) in source.lines().enumerate() {
        let code = strip_non_url_line_comment(line);
        let low = code.trim().to_ascii_lowercase();
        if low.is_empty() {
            continue;
        }
        let opens = low.bytes().filter(|&b| b == b'{').count() as i32;
        let closes = low.bytes().filter(|&b| b == b'}').count() as i32;
        if release_depth.is_none()
            && (low.starts_with("release ")
                || low.starts_with("release{")
                || low.contains("getbyname(\"release\")")
                || low.contains("create(\"release\")")
                || low.contains("named(\"release\")"))
            && opens > 0
        {
            release_depth = Some(opens - closes);
            if release_depth == Some(0) {
                release_depth = None;
            }
        } else if let Some(d) = release_depth {
            let next_d = d + opens - closes;
            release_depth = if next_d <= 0 { None } else { Some(next_d) };
        }
        let in_release_block = release_depth.is_some();
        if in_release_block
            && (low.contains("minifyenabled false")
                || low.contains("minifyenabled = false")
                || low.contains("isminifyenabled = false"))
        {
            out.push(make_phase9_finding(
                "SMG-MOB-STORAGE",
                "MEDIUM",
                "Android release build disables R8/ProGuard code obfuscation (`minifyEnabled false`)".into(),
                rel_path,
                idx + 1,
                "build.gradle",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Set `minifyEnabled true` (or `isMinifyEnabled = true`) in the Android `release` buildType.",
            ));
        }
        if in_release_block
            && (low.contains("debuggable true")
                || low.contains("debuggable = true")
                || low.contains("isdebuggable = true"))
        {
            out.push(make_phase9_finding(
                "SMG-MOB-IPC",
                "HIGH",
                "Android release build explicitly enables `debuggable true`".into(),
                rel_path,
                idx + 1,
                "build.gradle",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Set `debuggable false` for all release builds.",
            ));
        }
        if low.contains("http://")
            && (low.contains("maven") || low.contains("url"))
            && !low.contains("http://localhost")
            && !low.contains("http://127.0.0.1")
            && !low.contains("systemproperty(")
        {
            out.push(make_phase9_finding(
                "SMG-MOB-TLS",
                "HIGH",
                "Android Gradle repository uses insecure cleartext `http://` URL (MITM dependency risk)".into(),
                rel_path,
                idx + 1,
                "build.gradle",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Use `https://` for all Gradle Maven repositories.",
            ));
        }
    }
}

fn scan_ios_podfile(rel_path: &str, source: &str, out: &mut Vec<LocalStaticFinding>) {
    for (idx, line) in source.lines().enumerate() {
        let low = line.trim().to_ascii_lowercase();
        if low.starts_with('#') {
            continue;
        }
        if low.starts_with("source ") && low.contains("http://") {
            out.push(make_phase9_finding(
                "SMG-MOB-TLS",
                "HIGH",
                "iOS `Podfile` pulls CocoaPods specs over cleartext `http://`".into(),
                rel_path,
                idx + 1,
                "Podfile",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Use `https://cdn.cocoapods.org/` or HTTPS git remotes in `Podfile`.",
            ));
        }
    }
}

fn scan_flutter_pubspec(rel_path: &str, source: &str, out: &mut Vec<LocalStaticFinding>) {
    for (idx, line) in source.lines().enumerate() {
        let low = line.trim().to_ascii_lowercase();
        if low.starts_with('#') {
            continue;
        }
        if low.contains("url:") && low.contains("http://") {
            out.push(make_phase9_finding(
                "SMG-MOB-TLS",
                "HIGH",
                "Flutter `pubspec.yaml` references dependency over cleartext `http://`".into(),
                rel_path,
                idx + 1,
                "pubspec.yaml",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Use `https://` URLs for all Flutter git/hosted package dependencies.",
            ));
        }
    }
}

fn blank_xml_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut rest = src;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        if let Some(end_rel) = rest[start + 4..].find("-->") {
            let comment = &rest[start..start + 4 + end_rel + 3];
            for ch in comment.chars() {
                out.push(if ch == '\n' { '\n' } else { ' ' });
            }
            rest = &rest[start + 4 + end_rel + 3..];
        } else {
            // Unclosed XML comment: blank to EOF without duplicating prefix
            for ch in rest[start..].chars() {
                out.push(if ch == '\n' { '\n' } else { ' ' });
            }
            rest = "";
            break;
        }
    }
    out.push_str(rest);
    out
}

fn line_at_byte(src: &str, byte_offset: usize) -> usize {
    src[..byte_offset.min(src.len())]
        .bytes()
        .filter(|&b| b == b'\n')
        .count()
        + 1
}

fn scan_android_manifest(rel_path: &str, raw_source: &str, out: &mut Vec<LocalStaticFinding>) {
    let cleaned = blank_xml_comments(raw_source);
    let source = cleaned.as_str();
    let source_low = source.to_ascii_lowercase();
    let mut app_has_permission = false;
    for cap in manifest_tag_re().captures_iter(source) {
        let Some(full) = cap.get(0) else {
            continue;
        };
        let tag = cap
            .get(1)
            .map(|m| m.as_str().to_ascii_lowercase())
            .unwrap_or_default();
        let raw_attrs = cap.get(2).map(|m| m.as_str()).unwrap_or("");
        let self_closing = raw_attrs.trim_end().ends_with('/');
        let attrs = raw_attrs.trim_end().trim_end_matches('/');
        let ln = line_at_byte(source, full.start());
        let attrs_low = attrs.to_ascii_lowercase();
        let body_low = if tag == "application" || self_closing {
            ""
        } else {
            let close_tag = format!("</{tag}>");
            source_low[full.end()..]
                .find(&close_tag)
                .map(|end_rel| &source_low[full.end()..full.end() + end_rel])
                .unwrap_or("")
        };

        if tag == "application" {
            if xml_has_attr(&attrs_low, "android:permission") {
                app_has_permission = true;
            }
            if xml_attr_eq_ci(&attrs_low, "android:usescleartexttraffic", "true") {
                out.push(make_phase9_finding(
                    "SMG-MOB-TLS",
                    "HIGH",
                    "Android `android:usesCleartextTraffic=\"true\"` permits plaintext HTTP traffic".into(),
                    rel_path,
                    ln,
                    "AndroidManifest.xml",
                    SinkKind::MobileSecurity,
                    GuardKind::MobilePolicy,
                    Confidence::Confirmed,
                    "Set `android:usesCleartextTraffic=\"false\"` and enforce HTTPS via `network_security_config.xml`.",
                ));
            }
            if xml_attr_eq_ci(&attrs_low, "android:allowbackup", "true") {
                out.push(make_phase9_finding(
                    "SMG-MOB-STORAGE",
                    "MEDIUM",
                    "Android `android:allowBackup=\"true\"` permits ADB/cloud extraction of app storage".into(),
                    rel_path,
                    ln,
                    "AndroidManifest.xml",
                    SinkKind::MobileSecurity,
                    GuardKind::MobilePolicy,
                    Confidence::Confirmed,
                    "Set `android:allowBackup=\"false\"` or configure strict `fullBackupContent`/`dataExtractionRules` exclusions.",
                ));
            }
            if xml_attr_eq_ci(&attrs_low, "android:debuggable", "true") {
                out.push(make_phase9_finding(
                    "SMG-MOB-IPC",
                    "HIGH",
                    "Android `android:debuggable=\"true\"` hardcoded in manifest".into(),
                    rel_path,
                    ln,
                    "AndroidManifest.xml",
                    SinkKind::MobileSecurity,
                    GuardKind::MobilePolicy,
                    Confidence::Confirmed,
                    "Remove `android:debuggable=\"true\"` from `AndroidManifest.xml` so release APKs are non-debuggable.",
                ));
            }
            continue;
        }

        let is_launcher = matches!(tag.as_str(), "activity" | "activity-alias")
            && ((body_low.contains("android.intent.action.main")
                && body_low.contains("android.intent.category.launcher"))
                || xml_attr_eq_ci(&attrs_low, "android:enabled", "false")
                || attrs_low.contains("managespaceactivity")
                || attrs_low.contains("launcheralias")
                || attrs_low.contains("launchbridgeactivity"));
        // GAP-233: Android 12+ requires `android:exported="true"` without custom permissions on public
        // system-dispatched intent receivers (`MediaButtonReceiver`, `MEDIA_BUTTON`, `CAMERA_BUTTON`)
        // and public deep-link `ACTION_VIEW` activities with explicit `<intent-filter>` `<data>` schemes.
        let is_public_system_intent_component = (tag == "receiver"
            && (attrs_low.contains("mediabuttonreceiver")
                || body_low.contains("android.intent.action.media_button")
                || body_low.contains("android.intent.action.camera_button")))
            || (matches!(tag.as_str(), "activity" | "activity-alias")
                && body_low.contains("android.intent.action.view")
                && body_low.contains("<data "));
        if is_launcher || is_public_system_intent_component {
            continue;
        }

        let explicitly_exported = xml_attr_eq_ci(&attrs_low, "android:exported", "true");
        let explicitly_disabled = xml_attr_eq_ci(&attrs_low, "android:exported", "false");
        let has_intent_filter = body_low.contains("<intent-filter");
        let has_permission = app_has_permission
            || xml_has_attr(&attrs_low, "android:permission")
            || xml_has_attr(&attrs_low, "android:readpermission")
            || xml_has_attr(&attrs_low, "android:writepermission");

        if (explicitly_exported || (has_intent_filter && !explicitly_disabled)) && !has_permission {
            out.push(make_phase9_finding(
                "SMG-MOB-IPC",
                "HIGH",
                format!(
                    "Exported Android `<{}>` component lacks `android:permission` protection (IPC hijacking risk)",
                    tag
                ),
                rel_path,
                ln,
                &tag,
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Set `android:exported=\"false\"` for internal components, or require a `signature`-level `android:permission`.",
            ));
        }
    }
}

fn scan_network_security_config(
    rel_path: &str,
    raw_source: &str,
    out: &mut Vec<LocalStaticFinding>,
) {
    let cleaned = blank_xml_comments(raw_source);
    let mut in_debug_overrides = false;
    let mut in_local_domain = false;
    for (idx, line) in cleaned.lines().enumerate() {
        let ln = idx + 1;
        let low = line.to_ascii_lowercase();
        if low.contains("<debug-overrides") {
            in_debug_overrides = true;
        } else if low.contains("</debug-overrides>") {
            in_debug_overrides = false;
        }
        if low.contains("<domain-config") {
            in_local_domain = false;
        }
        if low.contains("<domain")
            && (low.contains("localhost") || low.contains("127.0.0.1") || low.contains("10.0.2.2"))
        {
            in_local_domain = true;
        }
        if low.contains("</domain-config>") {
            in_local_domain = false;
        }
        if in_debug_overrides || in_local_domain {
            continue;
        }
        if low.contains("cleartexttrafficpermitted=\"true\"") {
            out.push(make_phase9_finding(
                "SMG-MOB-TLS",
                "HIGH",
                "Android `network_security_config.xml` sets `cleartextTrafficPermitted=\"true\"`".into(),
                rel_path,
                ln,
                "network_security_config.xml",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Set `cleartextTrafficPermitted=\"false\"` in `base-config` and enforce TLS certificate pinning.",
            ));
        }
        if low.contains("<certificates") && low.contains("src=\"user\"") {
            out.push(make_phase9_finding(
                "SMG-MOB-TLS",
                "HIGH",
                "Android `network_security_config.xml` trusts user-installed root CAs in release config".into(),
                rel_path,
                ln,
                "network_security_config.xml",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Restrict `src=\"user\"` exclusively to `<debug-overrides>` instead of `<base-config>`.",
            ));
        }
    }
}

fn scan_info_plist(rel_path: &str, raw_source: &str, out: &mut Vec<LocalStaticFinding>) {
    let cleaned = blank_xml_comments(raw_source);
    let lines: Vec<&str> = cleaned.lines().collect();
    for (idx, line) in lines.iter().enumerate() {
        for key in [
            "NSAllowsArbitraryLoads",
            "NSAllowsArbitraryLoadsInWebContent",
            "NSExceptionAllowsInsecureHTTPLoads",
        ] {
            if let Some(pos) = line.find(key) {
                let after_on_line = &line[pos + key.len()..];
                let immediate_next = lines.get(idx + 1).copied().unwrap_or("");
                let candidate = if after_on_line.contains("<true/>")
                    || after_on_line.contains("<true />")
                    || after_on_line.contains("<false/>")
                    || after_on_line.contains("<false />")
                {
                    after_on_line
                        .split("</key>")
                        .nth(1)
                        .unwrap_or(after_on_line)
                } else {
                    immediate_next
                };
                if candidate.contains("<true/>") || candidate.contains("<true />") {
                    out.push(make_phase9_finding(
                        "SMG-MOB-TLS",
                        "HIGH",
                        format!("iOS `Info.plist` weakens App Transport Security (`{} = true`)", key),
                        rel_path,
                        idx + 1,
                        "Info.plist",
                        SinkKind::MobileSecurity,
                        GuardKind::MobilePolicy,
                        Confidence::Confirmed,
                        "Remove ATS exceptions or restrict strictly via `NSExceptionDomains` with TLS 1.2+.",
                    ));
                }
            }
        }
        if line.contains("TLSv1.0") || line.contains("TLSv1.1") {
            out.push(make_phase9_finding(
                "SMG-MOB-TLS",
                "HIGH",
                "iOS `Info.plist` permits legacy TLS 1.0/1.1 via `NSExceptionMinimumTLSVersion`"
                    .into(),
                rel_path,
                idx + 1,
                "Info.plist",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Set `NSExceptionMinimumTLSVersion` to `TLSv1.2` or higher.",
            ));
        }
        if line.contains("UIFileSharingEnabled") {
            let next = lines.get(idx + 1).copied().unwrap_or("");
            if line.contains("<true") || next.contains("<true") {
                out.push(make_phase9_finding(
                    "SMG-MOB-STORAGE",
                    "MEDIUM",
                    "iOS `Info.plist` enables `UIFileSharingEnabled = true` (exposes app Documents via iTunes/Finder)".into(),
                    rel_path,
                    idx + 1,
                    "Info.plist",
                    SinkKind::MobileSecurity,
                    GuardKind::MobilePolicy,
                    Confidence::Confirmed,
                    "Set `UIFileSharingEnabled` to `<false/>` unless user file sharing is explicitly required.",
                ));
            }
        }
    }
}

/// Scans Kotlin, Java, Swift, Dart, and React Native JS/TS mobile application sources for
/// `SMG-MOB-STORAGE`, `SMG-MOB-IPC`, and `SMG-MOB-TLS` (MobSF-Scan 100% parity).
pub fn analyze_mobile_ast(
    root: Node,
    src: &[u8],
    rel_path: &str,
    lang: Language,
    out: &mut Vec<LocalStaticFinding>,
) {
    let raw_code = node_text(root, src);
    let cleaned = strip_comments(raw_code);
    let low_full = cleaned.to_ascii_lowercase();
    let lines: Vec<&str> = cleaned.lines().collect();

    match lang {
        Language::Kotlin | Language::Java => {
            scan_android_code(rel_path, &lines, &low_full, out);
        }
        Language::Swift => {
            scan_swift_mobile(rel_path, &lines, &low_full, out);
        }
        Language::Dart => {
            scan_dart_mobile(rel_path, &lines, &low_full, out);
        }
        Language::JavaScript | Language::TypeScript
            if low_full.contains("react-native") || low_full.contains("asyncstorage") =>
        {
            scan_react_native_mobile(rel_path, &lines, &low_full, out);
        }
        _ => {}
    }
}

fn scan_android_code(
    rel_path: &str,
    lines: &[&str],
    _full_low: &str,
    out: &mut Vec<LocalStaticFinding>,
) {
    for (idx, line) in lines.iter().enumerate() {
        let ln = idx + 1;
        let trimmed = line.trim();
        let low = trimmed.to_ascii_lowercase();
        let local_win = lines[idx.saturating_sub(20)..(idx + 12).min(lines.len())]
            .join("\n")
            .to_ascii_lowercase();
        let has_encrypted_prefs = local_win.contains("encryptedsharedpreferences");
        let has_keystore = local_win.contains("androidkeystore") || local_win.contains("masterkey");

        // 1. SMG-MOB-STORAGE: Unencrypted SharedPreferences storing sensitive tokens/secrets or world-readable mode
        if low.contains("mode_world_readable") || low.contains("mode_world_writeable") {
            out.push(make_phase9_finding(
                "SMG-MOB-STORAGE",
                "HIGH",
                "Android `MODE_WORLD_READABLE` / `MODE_WORLD_WRITEABLE` exposes app storage to other apps".into(),
                rel_path,
                ln,
                "android_storage",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Use `Context.MODE_PRIVATE` and `EncryptedSharedPreferences` backed by Android Keystore.",
            ));
        }

        let is_prefs_write = low.contains(".putstring(")
            || (low.contains("sharedpreferences") && low.contains(".edit("));
        let is_benign_clear_or_bool =
            low.contains(".remove(") || low.contains(".getboolean(") || low.contains(".contains(");
        if !has_encrypted_prefs
            && !has_keystore
            && is_prefs_write
            && !is_benign_clear_or_bool
            && sensitive_key_re().is_match(trimmed)
        {
            out.push(make_phase9_finding(
                "SMG-MOB-STORAGE",
                "HIGH",
                "Sensitive credential/token written to plaintext Android `SharedPreferences`".into(),
                rel_path,
                ln,
                "SharedPreferences",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Store tokens, secrets, and PINs in `EncryptedSharedPreferences` / Android `Keystore` instead of plaintext `SharedPreferences`.",
            ));
        }

        // 2. SMG-MOB-IPC: Unsafe WebView JS bridge / exported registerReceiver / PendingIntent / implicit Intent
        if low.contains("pendingintent.") && low.contains("flag_mutable") && low.contains("intent(")
        {
            out.push(make_phase9_finding(
                "SMG-MOB-IPC",
                "HIGH",
                "Android `PendingIntent.FLAG_MUTABLE` paired with implicit `Intent` risks Intent hijacking".into(),
                rel_path,
                ln,
                "PendingIntent",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Use `PendingIntent.FLAG_IMMUTABLE` or bind explicit component/package on the wrapped `Intent`.",
            ));
        }

        if low.contains("addjavascriptinterface(") {
            out.push(make_phase9_finding(
                "SMG-MOB-IPC",
                "HIGH",
                "Android `WebView.addJavascriptInterface()` exposes native objects to web content".into(),
                rel_path,
                ln,
                "addJavascriptInterface",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Avoid `addJavascriptInterface` for untrusted URLs; validate origins strictly or use `androidx.webkit.WebViewCompat.addWebMessageListener`.",
            ));
        }

        if low.contains("setallowfileaccessfromfileurls(true)")
            || low.contains("setallowuniversalaccessfromfileurls(true)")
            || low.contains("allowfileaccessfromfileurls = true")
            || low.contains("allowuniversalaccessfromfileurls = true")
            || low.contains("setallowfileaccess(true)")
            || low.contains("allowfileaccess = true")
        {
            out.push(make_phase9_finding(
                "SMG-MOB-IPC",
                "HIGH",
                "Android WebView enables file/cross-file URL access (`allowFileAccess = true` / `allowFileAccessFromFileURLs = true`)".into(),
                rel_path,
                ln,
                "WebViewSettings",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Keep `allowFileAccess = false`, `allowFileAccessFromFileURLs = false`, and `allowUniversalAccessFromFileURLs = false` on WebView settings.",
            ));
        }

        if low.contains("registerreceiver(")
            && !low.contains("unregisterreceiver(")
            && !low.contains("localbroadcastmanager")
        {
            let call_win = lines[idx..lines.len().min(idx + 6)]
                .join(" ")
                .to_ascii_lowercase();
            let call_span = call_win.split(';').next().unwrap_or(&call_win);
            let has_export_flag = call_span.contains("receiver_not_exported")
                || call_span.contains("receiver_exported");
            if !has_export_flag && call_span.matches(',').count() <= 2 {
                out.push(make_phase9_finding(
                    "SMG-MOB-IPC",
                    "MEDIUM",
                    "Dynamic `registerReceiver()` without `RECEIVER_NOT_EXPORTED` or signature permission".into(),
                    rel_path,
                    ln,
                    "registerReceiver",
                    SinkKind::MobileSecurity,
                    GuardKind::MobilePolicy,
                    Confidence::Confirmed,
                    "Pass `Context.RECEIVER_NOT_EXPORTED` (Android 13+) or specify a signature broadcast permission.",
                ));
            }
        }

        if (low.contains("sendbroadcast(") || low.contains("startservice("))
            && low.contains("intent(")
            && !low.contains(".setpackage(")
            && !low.contains(".setcomponent(")
        {
            out.push(make_phase9_finding(
                "SMG-MOB-IPC",
                "MEDIUM",
                "Implicit `Intent` dispatched via `sendBroadcast`/`startService` without package target".into(),
                rel_path,
                ln,
                "Intent",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Heuristic,
                "Restrict `Intent` with `.setPackage(...)`, explicit `ComponentName`, or `LocalBroadcastManager`.",
            ));
        }

        // 3. SMG-MOB-TLS: TrustManager / HostnameVerifier / WebView SslError bypass
        if low.contains("override fun checkservertrusted(")
            || low.contains("public void checkservertrusted(")
        {
            let window = lines[idx..lines.len().min(idx + 6)].join(" ");
            let wlow = window.to_ascii_lowercase();
            let has_throw_or_verify = wlow.contains("throw ")
                || wlow.contains("checkvalidity")
                || wlow.contains("verify(")
                || wlow.contains(".checkservertrusted(")
                || wlow.contains("checkserverorfallback");
            if !has_throw_or_verify {
                out.push(make_phase9_finding(
                    "SMG-MOB-TLS",
                    "CRITICAL",
                    "Custom `X509TrustManager.checkServerTrusted()` does not validate or reject untrusted certificates".into(),
                    rel_path,
                    ln,
                    "X509TrustManager",
                    SinkKind::MobileSecurity,
                    GuardKind::MobilePolicy,
                    Confidence::Confirmed,
                    "Remove custom trust-all `X509TrustManager` and rely on system CA validation + certificate pinning.",
                ));
            }
        }

        if (low.contains("hostnameverifier")
            && (low.contains("-> true") || low.contains("return true")))
            || low.contains("allow_all_hostname_verifier")
        {
            out.push(make_phase9_finding(
                "SMG-MOB-TLS",
                "CRITICAL",
                "TLS hostname verification disabled (`HostnameVerifier` unconditionally returns `true`)".into(),
                rel_path,
                ln,
                "HostnameVerifier",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Use default strict `HostnameVerifier` (`HttpsURLConnection.getDefaultHostnameVerifier()`).",
            ));
        }

        if low.contains("sslerrorhandler") || low.contains("onreceivedsslerror") {
            let window = lines[idx..lines.len().min(idx + 5)]
                .join(" ")
                .to_ascii_lowercase();
            if window.contains(".proceed(") {
                out.push(make_phase9_finding(
                    "SMG-MOB-TLS",
                    "CRITICAL",
                    "WebView `onReceivedSslError` calls `handler.proceed()` ignoring TLS errors".into(),
                    rel_path,
                    ln,
                    "onReceivedSslError",
                    SinkKind::MobileSecurity,
                    GuardKind::MobilePolicy,
                    Confidence::Confirmed,
                    "Call `handler.cancel()` inside `onReceivedSslError` instead of `handler.proceed()`.",
                ));
            }
        }

        // 4. Phase 23 MobSF-Scan 100% Android Parity:
        // Weak cipher (ECB/DES/RC4), hardcoded IV, WebView file-URL & debug, sensitive Log/Clipboard, SQLite SQLi, BiometricPrompt without CryptoObject
        if low.contains("cipher.getinstance(")
            && (low.contains("/ecb/")
                || low.contains("\"aes\"")
                || low.contains("\"des\"")
                || low.contains("\"desede")
                || low.contains("\"rc4"))
        {
            out.push(make_phase9_finding(
                "SMG-MOB-STORAGE",
                "HIGH",
                "Android weak/ECB symmetric cipher (`Cipher.getInstance` with ECB/DES/RC4)".into(),
                rel_path,
                ln,
                "Cipher.getInstance",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Use `AES/GCM/NoPadding` with a random 12-byte IV via Android Keystore.",
            ));
        }
        if low.contains("ivparameterspec(")
            && (low.contains(".getbytes(")
                || low.contains("new byte[]{")
                || low.contains("bytearrayof("))
        {
            out.push(make_phase9_finding(
                "SMG-MOB-STORAGE",
                "HIGH",
                "Android `IvParameterSpec` initialized with hardcoded static IV bytes".into(),
                rel_path,
                ln,
                "IvParameterSpec",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Generate a fresh cryptographically random IV via `SecureRandom` for every encryption operation.",
            ));
        }
        if low.contains("setwebcontentsdebuggingenabled(true)") {
            out.push(make_phase9_finding(
                "SMG-MOB-IPC",
                "MEDIUM",
                "Android `WebView.setWebContentsDebuggingEnabled(true)` enabled unconditionally"
                    .into(),
                rel_path,
                ln,
                "WebView",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Guard `setWebContentsDebuggingEnabled` behind `BuildConfig.DEBUG`.",
            ));
        }
        if (low.contains("log.d(")
            || low.contains("log.v(")
            || low.contains("log.i(")
            || low.contains("log.e("))
            && sensitive_key_re().is_match(trimmed)
        {
            out.push(make_phase9_finding(
                "SMG-MOB-STORAGE",
                "MEDIUM",
                "Android `Log.*` writes sensitive credential/token material to logcat".into(),
                rel_path,
                ln,
                "android.util.Log",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Never log tokens, passwords, or secrets to Android logcat.",
            ));
        }
        if low.contains("clipdata.newplaintext(") && sensitive_key_re().is_match(trimmed) {
            out.push(make_phase9_finding(
                "SMG-MOB-STORAGE",
                "MEDIUM",
                "Android `ClipData.newPlainText` copies sensitive credential to global clipboard".into(),
                rel_path,
                ln,
                "ClipboardManager",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Avoid placing secrets on the system clipboard, or mark `ClipDescription.EXTRA_IS_SENSITIVE = true`.",
            ));
        }
        // GAP-232: Check a 3-line window for multi-line parameterized `rawQuery("SELECT ... WHERE x = ?", args)`
        // and constant-only DDL (`CREATE TABLE ` + `ClassName.UPPER_CONST` / `ALTER TABLE` / `DROP TABLE`).
        let sql_window = lines[idx..(idx + 3).min(lines.len())].join(" ");
        let sql_win_low = sql_window.to_ascii_lowercase();
        let is_parameterized_raw_query = low.contains(".rawquery(")
            && sql_window.contains('?')
            && sql_window.contains(',')
            && !sql_win_low.contains(", null)")
            && !sql_win_low.contains(",null)");
        let is_constant_ddl = low.contains(".execsql(")
            && (sql_win_low.contains("create table")
                || sql_win_low.contains("alter table")
                || sql_win_low.contains("drop table")
                || sql_win_low.contains("create index"))
            && !sql_win_low.contains("intent")
            && !sql_win_low.contains("request")
            && !sql_win_low.contains("getstringextra")
            && !sql_win_low.contains("user");
        let is_schema_migration_int = rel_path.to_ascii_lowercase().contains("migration")
            && low.contains(".execsql(")
            && !low.contains("intent")
            && !low.contains("request");
        if (low.contains(".rawquery(") || low.contains(".execsql("))
            && !is_parameterized_raw_query
            && !is_constant_ddl
            && !is_schema_migration_int
            && (trimmed.contains(" + ") || has_dollar_var_interpolation(trimmed))
        {
            out.push(make_phase9_finding(
                "SMG-MOB-STORAGE",
                "HIGH",
                "Android SQLite `rawQuery`/`execSQL` concatenates dynamic input (local SQL injection)".into(),
                rel_path,
                ln,
                "SQLiteDatabase",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Use parameterized `?` selectionArgs with `rawQuery(sql, selectionArgs)` or Room `@Query`.",
            ));
        }
        if low.contains("biometricprompt.authenticate(") && !low.contains(',') {
            out.push(make_phase9_finding(
                "SMG-MOB-IPC",
                "MEDIUM",
                "Android `BiometricPrompt.authenticate(promptInfo)` called without `CryptoObject` (boolean auth bypass risk)".into(),
                rel_path,
                ln,
                "BiometricPrompt",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Bind biometric authentication to a Keystore-backed `BiometricPrompt.CryptoObject`.",
            ));
        }
    }
}

fn scan_swift_mobile(
    rel_path: &str,
    lines: &[&str],
    _full_low: &str,
    out: &mut Vec<LocalStaticFinding>,
) {
    for (idx, line) in lines.iter().enumerate() {
        let ln = idx + 1;
        let trimmed = line.trim();
        let low = trimmed.to_ascii_lowercase();

        // 1. SMG-MOB-STORAGE: UserDefaults storing secrets/tokens (skip nil/bool deletes & check kSecAttrAccessibleAlways)
        let is_ud_delete_or_bool =
            low.contains(".set(nil,") || low.contains(".set(true,") || low.contains(".set(false,");
        if low.contains("userdefaults")
            && low.contains(".set(")
            && !is_ud_delete_or_bool
            && sensitive_key_re().is_match(trimmed)
        {
            let local_win = lines[idx.saturating_sub(10)..(idx + 5).min(lines.len())]
                .join("\n")
                .to_ascii_lowercase();
            let local_uses_keychain =
                local_win.contains("secitemadd") || local_win.contains("keychain");
            if !local_uses_keychain {
                out.push(make_phase9_finding(
                    "SMG-MOB-STORAGE",
                    "HIGH",
                    "Sensitive token/secret stored in unencrypted iOS `UserDefaults`".into(),
                    rel_path,
                    ln,
                    "UserDefaults",
                    SinkKind::MobileSecurity,
                    GuardKind::MobilePolicy,
                    Confidence::Confirmed,
                    "Store tokens, keys, and passwords in iOS Keychain (`SecItemAdd` with `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`).",
                ));
            }
        }
        if trimmed.contains("kSecAttrAccessibleAlways")
            || trimmed.contains("kSecAttrAccessibleAlwaysThisDeviceOnly")
        {
            out.push(make_phase9_finding(
                "SMG-MOB-STORAGE",
                "HIGH",
                "iOS Keychain uses deprecated insecure `kSecAttrAccessibleAlways` accessibility (readable while device locked)".into(),
                rel_path,
                ln,
                "kSecAttrAccessible",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Use `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly` or `kSecAttrAccessibleWhenUnlockedThisDeviceOnly`.",
            ));
        }
        if trimmed.contains("UIWebView") && !trimmed.starts_with("//") {
            out.push(make_phase9_finding(
                "SMG-MOB-IPC",
                "HIGH",
                "Deprecated `UIWebView` lacks WKWebView out-of-process sandboxing and modern security controls".into(),
                rel_path,
                ln,
                "UIWebView",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Migrate from deprecated `UIWebView` to `WKWebView` with strict navigation policy and disabled file URL access.",
            ));
        }
        if low.contains("allowfileaccessfromfileurls") && low.contains("true") {
            out.push(make_phase9_finding(
                "SMG-MOB-IPC",
                "HIGH",
                "iOS WKWebView enables `allowFileAccessFromFileURLs` (local file disclosure risk)"
                    .into(),
                rel_path,
                ln,
                "WKWebView",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Keep `allowFileAccessFromFileURLs` disabled on `WKPreferences`.",
            ));
        }

        // 2. SMG-MOB-IPC: Unvalidated iOS deep-link / URL scheme forwarded to WebView
        if (low.contains("openurl")
            || low.contains("func application(") && low.contains("open url:"))
            && lines[idx..lines.len().min(idx + 12)].iter().any(|l| {
                l.to_ascii_lowercase().contains("webview.load")
                    || l.to_ascii_lowercase().contains("load(urlrequest")
            })
            && !lines[idx..lines.len().min(idx + 12)].iter().any(|l| {
                let ll = l.to_ascii_lowercase();
                ll.contains("url.host")
                    || ll.contains("allowedhosts")
                    || ll.contains("url.scheme ==")
            })
        {
            out.push(make_phase9_finding(
                "SMG-MOB-IPC",
                "HIGH",
                "iOS deep-link URL handler passes unvalidated URL directly into `WebView.load()`".into(),
                rel_path,
                ln,
                "onOpenURL",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Validate `url.scheme` and `url.host` against an explicit allowlist before opening deep links.",
            ));
        }

        // 3. SMG-MOB-TLS: URLSession challenge trust bypass
        if low.contains(".usecredential")
            && low.contains("urlcredential(trust:")
            && !lines[idx.saturating_sub(12)..idx].iter().any(|l| {
                let ll = l.to_ascii_lowercase();
                ll.contains("sectrustevaluate")
                    || ll.contains("servertrustevaluator")
                    || ll.contains(".evaluate(")
                    || ll.contains("pinned")
                    || ll.contains("seccertificate")
            })
        {
            out.push(make_phase9_finding(
                "SMG-MOB-TLS",
                "CRITICAL",
                "iOS `URLSessionDelegate` calls `completionHandler(.useCredential, URLCredential(trust:))` without certificate pinning/evaluation".into(),
                rel_path,
                ln,
                "URLSessionDelegate",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Evaluate server trust via `SecTrustEvaluateWithError` and compare against pinned public keys/certificates.",
            ));
        }

        // 4. Phase 23 MobSF-Scan 100% iOS Parity:
        if trimmed.contains("NSFileProtectionNone") || trimmed.contains("FileProtectionType.none") {
            out.push(make_phase9_finding(
                "SMG-MOB-STORAGE",
                "HIGH",
                "iOS file protection disabled (`NSFileProtectionNone` / `FileProtectionType.none`)"
                    .into(),
                rel_path,
                ln,
                "FileProtectionType",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Use `FileProtectionType.complete` or `completeUntilFirstUserAuthentication`.",
            ));
        }
        if trimmed.contains("UIWebView(") {
            out.push(make_phase9_finding(
                "SMG-MOB-IPC",
                "MEDIUM",
                "Deprecated insecure iOS `UIWebView` used instead of `WKWebView`".into(),
                rel_path,
                ln,
                "UIWebView",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Migrate from `UIWebView` to `WKWebView` with isolated process sandboxing.",
            ));
        }
        if low.contains("uipasteboard.general") && sensitive_key_re().is_match(trimmed) {
            out.push(make_phase9_finding(
                "SMG-MOB-STORAGE",
                "MEDIUM",
                "iOS `UIPasteboard.general` copies sensitive credential to global pasteboard".into(),
                rel_path,
                ln,
                "UIPasteboard",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Avoid copying secrets to `UIPasteboard.general` or set `localOnly` + short `expirationDate`.",
            ));
        }
        if trimmed.contains("kCCAlgorithmDES") || trimmed.contains("kCCOptionECBMode") {
            out.push(make_phase9_finding(
                "SMG-MOB-STORAGE",
                "HIGH",
                "iOS CommonCrypto uses weak algorithm or ECB mode (`kCCAlgorithmDES` / `kCCOptionECBMode`)".into(),
                rel_path,
                ln,
                "CommonCrypto",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Use `CryptoKit` `AES.GCM` or `ChaChaPoly` instead of DES/ECB.",
            ));
        }
    }
}

fn scan_dart_mobile(
    rel_path: &str,
    lines: &[&str],
    _full_low: &str,
    out: &mut Vec<LocalStaticFinding>,
) {
    for (idx, line) in lines.iter().enumerate() {
        let ln = idx + 1;
        let trimmed = line.trim();
        let low = trimmed.to_ascii_lowercase();

        // 1. SMG-MOB-STORAGE: SharedPreferences / GetStorage / unencrypted Hive storing sensitive tokens/secrets
        let is_prefs_receiver = low.contains("sharedpreferences") || low.contains("prefs.");
        if is_prefs_receiver && low.contains(".setstring(") && sensitive_key_re().is_match(trimmed)
        {
            let local_win = lines[idx.saturating_sub(10)..(idx + 5).min(lines.len())]
                .join("\n")
                .to_ascii_lowercase();
            if !local_win.contains("fluttersecurestorage") {
                out.push(make_phase9_finding(
                    "SMG-MOB-STORAGE",
                    "HIGH",
                    "Sensitive credential/token saved in plaintext Flutter `SharedPreferences`"
                        .into(),
                    rel_path,
                    ln,
                    "SharedPreferences",
                    SinkKind::MobileSecurity,
                    GuardKind::MobilePolicy,
                    Confidence::Confirmed,
                    "Use `FlutterSecureStorage` (Keychain/EncryptedSharedPreferences) instead of `SharedPreferences` for tokens and secrets.",
                ));
            }
        }
        if (low.contains("getstorage().write(")
            || (low.contains("hive.openbox") && !low.contains("encryptioncipher")))
            && sensitive_key_re().is_match(trimmed)
        {
            let local_win = lines[idx.saturating_sub(10)..(idx + 5).min(lines.len())]
                .join("\n")
                .to_ascii_lowercase();
            if !local_win.contains("fluttersecurestorage") {
                out.push(make_phase9_finding(
                    "SMG-MOB-STORAGE",
                    "HIGH",
                    "Sensitive secret written to unencrypted Flutter local box (`GetStorage` / `Hive` without encryptionCipher)".into(),
                    rel_path,
                    ln,
                    "Hive/GetStorage",
                    SinkKind::MobileSecurity,
                    GuardKind::MobilePolicy,
                    Confidence::Confirmed,
                    "Store sensitive tokens in `FlutterSecureStorage` or encrypt Hive boxes with `HiveAesCipher`.",
                ));
            }
        }

        // 2. SMG-MOB-TLS: HttpClient.badCertificateCallback = (...) => true & InAppWebView proceed
        if low.contains("servertrustauthresponseaction.proceed") {
            out.push(make_phase9_finding(
                "SMG-MOB-TLS",
                "CRITICAL",
                "Flutter `InAppWebView` proceeds past TLS error via `ServerTrustAuthResponseAction.PROCEED`".into(),
                rel_path,
                ln,
                "InAppWebView",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Reject untrusted TLS challenges with `ServerTrustAuthResponseAction.CANCEL`.",
            ));
        }
        if low.contains("badcertificatecallback") {
            let window = lines[idx..lines.len().min(idx + 3)].join(" ");
            if window.contains("=> true") || window.contains("return true") {
                out.push(make_phase9_finding(
                    "SMG-MOB-TLS",
                    "CRITICAL",
                    "Flutter `HttpClient.badCertificateCallback` unconditionally accepts invalid TLS certificates".into(),
                    rel_path,
                    ln,
                    "badCertificateCallback",
                    SinkKind::MobileSecurity,
                    GuardKind::MobilePolicy,
                    Confidence::Confirmed,
                    "Remove `badCertificateCallback => true` or verify pinned certificate SHA-256 fingerprints strictly.",
                ));
            }
        }

        // 3. Phase 23 MobSF-Scan Flutter SQLite rawQuery interpolation (SQLi)
        if (low.contains(".rawquery(")
            || low.contains(".rawinsert(")
            || low.contains(".rawdelete(")
            || low.contains(".rawupdate("))
            && (has_dollar_var_interpolation(trimmed) || trimmed.contains(" + "))
        {
            out.push(make_phase9_finding(
                "SMG-MOB-STORAGE",
                "HIGH",
                "Flutter `sqflite` raw SQL call interpolates dynamic input (local SQL injection)"
                    .into(),
                rel_path,
                ln,
                "sqflite",
                SinkKind::MobileSecurity,
                GuardKind::MobilePolicy,
                Confidence::Confirmed,
                "Pass `?` placeholders and a separate arguments list to `db.rawQuery(sql, [arg])`.",
            ));
        }
    }
}

fn scan_react_native_mobile(
    rel_path: &str,
    lines: &[&str],
    _full_low: &str,
    out: &mut Vec<LocalStaticFinding>,
) {
    for (idx, line) in lines.iter().enumerate() {
        let ln = idx + 1;
        let trimmed = line.trim();
        let low = trimmed.to_ascii_lowercase();
        if low.contains("asyncstorage.setitem(") && sensitive_key_re().is_match(trimmed) {
            let local_win = lines[idx.saturating_sub(10)..(idx + 5).min(lines.len())]
                .join("\n")
                .to_ascii_lowercase();
            let local_uses_secure = local_win.contains("react-native-keychain")
                || local_win.contains("expo-secure-store")
                || local_win.contains("encrypted-storage");
            if !local_uses_secure {
                out.push(make_phase9_finding(
                    "SMG-MOB-STORAGE",
                    "HIGH",
                    "React Native `AsyncStorage.setItem` stores sensitive token/secret in unencrypted storage".into(),
                    rel_path,
                    ln,
                    "AsyncStorage",
                    SinkKind::MobileSecurity,
                    GuardKind::MobilePolicy,
                    Confidence::Confirmed,
                    "Store credentials in `react-native-keychain` or `expo-secure-store` instead of `AsyncStorage`.",
                ));
            }
        }
    }
}
